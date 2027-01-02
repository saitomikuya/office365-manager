import asyncio
import random
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from app.core.security import encode_graph_ref, escape_odata_str, generate_strong_password
from app.db.database import db_session
from app.services.cache import get_or_load_async, invalidate_org_user_cache, org_cache, user_cache, role_cache
from app.services.graph_client import GraphAPIError, GraphCredentials, extract_batch_error_message, graph_client
from app.services.org_service import get_org_credentials, get_org_domains, get_subscribed
from app.services.sku_service import get_sku_map

_ROLE_CACHE_TTL = 1800.0
_LICENSE_RETRY_DELAYS: Tuple[float, ...] = (1.5, 2.5, 4.0, 5.0, 6.0, 7.0, 8.0)
_LICENSE_INITIAL_DELAY_RANGE: Tuple[float, float] = (0.6, 1.1)


class DirectoryConflict(ValueError):
    """The submitted editor snapshot no longer matches Microsoft Graph."""


def _check_baseline(label, expected, current, removing):
    if (expected is None and removing) or (expected is not None and set(expected) != current):
        added = len(current - set(expected or []))
        removed = len(set(expected or []) - current)
        raise DirectoryConflict(f"{label}已变化（新增 {added}，移除 {removed}）。未覆盖，请刷新后重新核对。")


def _safe_mail_nickname(local_part: str, fallback: str = "user") -> str:
    """Sanitize a UPN local part into a Graph/Exchange-compatible mailNickname."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "", (local_part or "").strip()).strip(".")
    if not cleaned:
        cleaned = re.sub(r"[^A-Za-z0-9._-]", "", (fallback or "user").strip()).strip(".") or "user"
    return cleaned[:64]


def _is_retryable_license_error(
    exc: GraphAPIError,
    *,
    newly_created: bool,
    usage_location_just_set: bool,
) -> bool:
    if exc.error_code == "WriteUncertain" or exc.status_code not in (400, 404, 409, 412, 423):
        return False
    code = (exc.error_code or "").lower()
    msg = (exc.message or "").lower()
    if exc.status_code in (409, 412, 423) or "concurrency" in code or "concurrency" in msg or "try again" in msg:
        return True
    if newly_created and (
        exc.status_code == 404
        or code == "request_resourcenotfound"
        or "does not exist" in msg
        or "not present" in msg
        or "not found" in msg
        or "cannot find" in msg
    ):
        return True
    if (newly_created or usage_location_just_set) and exc.status_code == 400 and (
        "usage location" in msg or "usagelocation" in msg
    ):
        return True
    return False


async def assign_licenses_with_retry(
    creds: GraphCredentials,
    user_ref: str,
    add_sku_ids: List[str],
    remove_sku_ids: Optional[List[str]] = None,
    *,
    newly_created: bool = False,
    usage_location_just_set: bool = False,
    stagger_newly_created: bool = False,
    cancel_event: Optional[asyncio.Event] = None,
    retry_delays: Optional[Tuple[float, ...]] = None,
) -> Any:
    """Call /assignLicense with optional stagger and bounded retry for Entra ID eventual-consistency lags."""
    delays = _LICENSE_RETRY_DELAYS if retry_delays is None else retry_delays
    body = {
        "addLicenses": [{"skuId": sid, "disabledPlans": []} for sid in add_sku_ids if sid],
        "removeLicenses": [sid for sid in (remove_sku_ids or []) if sid],
    }

    async def _wait(wait_s: float, from_exc: Optional[BaseException] = None) -> None:
        if cancel_event is not None:
            if wait_s > 0:
                try:
                    await asyncio.wait_for(cancel_event.wait(), timeout=wait_s)
                except asyncio.TimeoutError:
                    pass
            if cancel_event.is_set():
                if from_exc is not None:
                    raise GraphAPIError("任务已终止，许可未分配", error_code="TaskCancelled") from from_exc
                raise GraphAPIError("任务已终止，许可未分配", error_code="TaskCancelled")
        elif wait_s > 0:
            await asyncio.sleep(wait_s)

    if newly_created and stagger_newly_created and _LICENSE_INITIAL_DELAY_RANGE[1] > 0:
        lo, hi = _LICENSE_INITIAL_DELAY_RANGE
        await _wait(random.uniform(lo, hi))

    max_attempts = len(delays) + 1
    for attempt in range(max_attempts):
        if cancel_event is not None and cancel_event.is_set():
            raise GraphAPIError("任务已终止，许可未分配", error_code="TaskCancelled")
        try:
            return await graph_client.request(
                creds,
                "POST",
                f"/users/{encode_graph_ref(user_ref)}/assignLicense",
                json_body=body,
            )
        except GraphAPIError as exc:
            if attempt >= len(delays) or not _is_retryable_license_error(
                exc,
                newly_created=newly_created,
                usage_location_just_set=usage_location_just_set,
            ):
                raise
            base_wait = delays[attempt]
            wait_s = base_wait + random.uniform(0.05, 0.35) if base_wait > 0 else 0.0
            await _wait(wait_s, from_exc=exc)


async def get_tenant_country_code(creds: GraphCredentials) -> str:
    cache_key = f"{creds.org_id}:country_code"
    cached = org_cache.get(cache_key)
    if isinstance(cached, str) and len(cached) == 2:
        return cached
    try:
        info = await graph_client.request(creds, "GET", "/organization", params={"$select": "countryLetterCode"})
        if isinstance(info, dict) and info.get("value"):
            code = info["value"][0].get("countryLetterCode")
            if code and isinstance(code, str) and len(code.strip()) == 2:
                normalized = code.strip().upper()
                org_cache.set(cache_key, normalized, ttl_seconds=3600.0)
                return normalized
    except GraphAPIError:
        raise
    except (AttributeError, IndexError, TypeError):
        pass
    raise GraphAPIError("未能核实组织地区，请手动指定使用地区后重试")


async def list_directory_roles(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    """Return all directory role definitions merged with active role info for an organization."""
    cache_key = f"{org_id}:role_defs"

    async def _load():
        creds, _ = get_org_credentials(org_id)
        role_defs = await graph_client.get_all_pages(
            creds,
            "/roleManagement/directory/roleDefinitions",
            params={"$select": "id,displayName,description,isBuiltIn,isEnabled"},
        )
        roles = [
            {
                "id": r.get("id"),
                "display_name": r.get("displayName") or "",
                "description": r.get("description") or "",
                "is_built_in": bool(r.get("isBuiltIn", True)),
                "is_enabled": bool(r.get("isEnabled", True)),
            }
            for r in role_defs
            if r.get("id") and r.get("isEnabled", True)
        ]
        roles.sort(key=lambda r: (
            0 if r["display_name"] == "Global Administrator" else (1 if r["display_name"] == "Privileged Role Administrator" else 2),
            r["display_name"],
        ))
        return roles

    return await get_or_load_async(org_cache, cache_key, _ROLE_CACHE_TTL, _load, force_refresh=force_refresh)


async def list_activated_roles(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    """Return activated directory roles currently holding members in the tenant (cached)."""
    cache_key = f"{org_id}:activated_roles"

    async def _load() -> List[Dict[str, Any]]:
        creds, _ = get_org_credentials(org_id)
        activated = await graph_client.get_all_pages(creds, "/directoryRoles")
        roles = [
            {
                "id": r.get("roleTemplateId") or r.get("id"),
                "role_template_id": r.get("roleTemplateId"),
                "display_name": r.get("displayName") or "",
                "description": r.get("description") or "",
            }
            for r in activated
            if r.get("id")
        ]
        roles.sort(key=lambda r: (
            0 if r["display_name"] == "Global Administrator" else (1 if r["display_name"] == "Privileged Role Administrator" else 2),
            r["display_name"],
        ))
        return roles

    return await get_or_load_async(org_cache, cache_key, 300.0, _load, force_refresh=force_refresh)


async def _get_role_assignment_map(
    creds: GraphCredentials, force_refresh: bool = False
) -> Tuple[Dict[str, List[Dict[str, str]]], Dict[str, str]]:
    """Fetch all role assignments expanded with roleDefinition to map principalId -> list of roles."""
    cache_key = f"{creds.org_id}:role_assignments"

    async def _load():
        assignments = await graph_client.get_all_pages(
            creds,
            "/roleManagement/directory/roleAssignments",
            params={"$expand": "roleDefinition($select=id,displayName)"},
        )
        user_roles: Dict[str, List[Dict[str, str]]] = {}
        role_names: Dict[str, str] = {}
        for a in assignments:
            pid = a.get("principalId")
            rd = a.get("roleDefinition") or {}
            rid = rd.get("id") or a.get("roleDefinitionId")
            rname = rd.get("displayName") or rid or ""
            if rid and rname:
                role_names[rid] = rname
            if pid and rid:
                user_roles.setdefault(pid, []).append({"id": rid, "display_name": rname, "assignment_id": a.get("id", "")})
        result = (user_roles, role_names)
        return result

    return await get_or_load_async(org_cache, cache_key, 300.0, _load, force_refresh=force_refresh)


def _account_state(user: Dict[str, Any]) -> Optional[bool]:
    enabled = user.get("accountEnabled")
    return enabled if type(enabled) is bool else None


def _read_licenses(user: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    entries = user.get("assignedLicenses")
    if isinstance(entries, list) and all(isinstance(x, dict) and isinstance(x.get("skuId"), str)
                                         and x.get("skuId") for x in entries):
        return entries
    return None


def _format_user_row(
    u: Dict[str, Any],
    user_roles_map: Optional[Dict[str, List[Dict[str, str]]]],
    sku_id_to_name: Dict[str, str],
) -> Dict[str, Any]:
    uid = u.get("id") or ""
    assigned = _read_licenses(u)
    license_labels = [
        {
            "sku_id": lic.get("skuId"),
            "product_name": sku_id_to_name.get(lic.get("skuId") or "", lic.get("skuId") or ""),
        }
        for lic in assigned or []
    ]
    roles = (user_roles_map or {}).get(uid, [])
    return {
        "id": uid,
        "roles_unknown": user_roles_map is None,
        "licenses_unknown": assigned is None,
        "display_name": u.get("displayName") or "",
        "given_name": u.get("givenName") or "",
        "surname": u.get("surname") or "",
        "user_principal_name": u.get("userPrincipalName") or "",
        "mail": u.get("mail") or "",
        "account_enabled": _account_state(u),
        "usage_location": u.get("usageLocation") or "",
        "created_at": u.get("createdDateTime"),
        "roles": [{"id": r["id"], "display_name": r["display_name"]} for r in roles],
        "licenses": license_labels,
    }


async def _get_sku_id_to_product_name(creds: GraphCredentials, force_refresh: bool = False) -> Dict[str, str]:
    cache_key = f"{creds.org_id}:sku_names"

    if not force_refresh:
        cached_names = org_cache.get(cache_key)
        if isinstance(cached_names, dict):
            return cached_names
        cached_skus = org_cache.get(f"{creds.org_id}:skus")
        if isinstance(cached_skus, list):
            derived = {
                s["sku_id"]: s.get("product_name") or s["sku_id"]
                for s in cached_skus
                if isinstance(s, dict) and s.get("sku_id")
            }
            org_cache.set(cache_key, derived, ttl_seconds=600.0)
            return derived

    async def _load():
        with db_session() as db:
            sku_map = get_sku_map(db)
        skus = await get_subscribed(creds, force_refresh)
        out: Dict[str, str] = {}
        for s in skus:
            sid = s.get("skuId")
            part = s.get("skuPartNumber") or ""
            if sid:
                out[sid] = sku_map.get(part) or part.replace("_", " ").title()
        return out

    try:
        return await get_or_load_async(org_cache, cache_key, 600.0, _load, force_refresh=force_refresh)
    except Exception:
        return {}


_USER_LIST_FIELDS = ("id,displayName,givenName,surname,userPrincipalName,mail,accountEnabled,"
                     "usageLocation,createdDateTime,assignedLicenses")


async def _read_by_id(creds: GraphCredentials, user_ids: List[str], fields: str) -> Dict[str, Any]:
    result = {}
    for start in range(0, len(user_ids), 15):
        chunk = user_ids[start:start + 15]
        values = ",".join(f"'{escape_odata_str(uid)}'" for uid in chunk)
        response = await graph_client.request(
            creds, "GET", "/users",
            params={"$filter": f"id in ({values})", "$select": fields, "$top": len(chunk)},
        )
        rows = response.get("value") if isinstance(response, dict) else None
        if not isinstance(rows, list) or response.get("@odata.nextLink"):
            raise GraphAPIError("目录结果不完整，请稍后刷新")
        for row in rows:
            if not isinstance(row, dict) or row.get("id") not in chunk or row["id"] in result:
                raise GraphAPIError("目录包含重复或未知记录，请稍后刷新")
            result[row["id"]] = row
    return result


async def read_changed_users(org_id: str, user_ids: List[str]) -> List[Dict[str, Any]]:
    """Reconcile display state after *acknowledged* writes. Never authorize a write with these rows."""
    creds, _ = get_org_credentials(org_id)
    rows = await _read_by_id(creds, user_ids, _USER_LIST_FIELDS)
    results = []
    for row in rows.values():
        if _account_state(row) is None or not row.get("userPrincipalName") or _read_licenses(row) is None:
            raise GraphAPIError("账号状态或许可不完整，请稍后刷新")
        results.append(_format_user_row(row, None, {}))
    return results


async def user_badges(org_id: str, user_ids: List[str], refresh: bool = False) -> Dict[str, Any]:
    """Display-only metadata. Authorizations always read live directory state."""
    creds, _ = get_org_credentials(org_id)
    try:
        (roles, _), skus = await asyncio.gather(
            _get_role_assignment_map(creds, force_refresh=refresh),
            _get_sku_id_to_product_name(creds, force_refresh=refresh),
        )
    except GraphAPIError as exc:
        if exc.status_code == 429:
            raise
        roles = None
        skus = await _get_sku_id_to_product_name(creds)
    return {"roles": {uid: [{"id": r["id"], "display_name": r["display_name"]}
                            for r in (roles or {}).get(uid, [])] for uid in user_ids},
            "roles_unknown": roles is None, "sku_names": skus}


async def _role_members(creds, role_id, fields):
    assignments = await graph_client.get_all_pages(
        creds, "/roleManagement/directory/roleAssignments",
        params={"$filter": f"roleDefinitionId eq '{escape_odata_str(role_id)}'", "$expand": "principal($select=id)"},
    )
    users, groups = set(), set()
    incomplete = False
    for row in assignments:
        pid = row.get("principalId")
        principal = row.get("principal") or {}
        kind = principal.get("@odata.type")
        if not pid or principal.get("id", pid) != pid:
            incomplete = True
        elif kind == "#microsoft.graph.group":
            groups.add(pid)
        elif kind == "#microsoft.graph.user":
            users.add(pid)
        elif kind != "#microsoft.graph.servicePrincipal":
            # Try resolving a historical reference but never infer complete membership.
            users.add(pid)
            incomplete = True
    for gid in groups:
        try:
            members = await graph_client.get_all_pages(
                creds, f"/groups/{encode_graph_ref(gid)}/transitiveMembers", params={"$select": "id"},
            )
        except GraphAPIError as exc:
            if exc.status_code == 429:
                raise
            raise GraphAPIError("无法核实组授予的角色，请检查目录和组成员读取权限后重新加载") from exc
        for member in members:
            kind, mid = member.get("@odata.type"), member.get("id")
            if mid and kind == "#microsoft.graph.user":
                users.add(mid)
            elif not mid or kind not in ("#microsoft.graph.group", "#microsoft.graph.servicePrincipal",
                                         "#microsoft.graph.device", "#microsoft.graph.orgContact"):
                incomplete = True

    ordered = sorted(users)
    found = []
    # Limit both parallel reads and task creation, even for a very large group.
    async def chunk(ids):
        try:
            return await _read_by_id(creds, ids, fields)
        except GraphAPIError as exc:
            if exc.status_code != 404:
                raise
            recovered = {}
            for uid in ids:
                person = await graph_client.request(creds, "GET", f"/users/{encode_graph_ref(uid)}",
                                                    params={"$select": fields}, allow_404=True)
                if person and person.get("id") == uid:
                    recovered[uid] = person
            return recovered

    for start in range(0, len(ordered), 45):
        window = ordered[start:start + 45]
        result = await asyncio.gather(*(chunk(window[i:i + 15]) for i in range(0, len(window), 15)))
        for rows in result:
            found.extend(rows.values())
    if len(found) != len(ordered) or any(not row.get("userPrincipalName") for row in found):
        incomplete = True
    found.sort(key=lambda row: ((row.get("userPrincipalName") or "").lower(), row["id"]))
    return found, incomplete


async def list_users(
    org_id: str,
    search: str = "",
    role_id: str = "",
    domain: str = "",
    account_enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
    force_refresh: bool = False,
    expanded: bool = True,
    page_cache=None,
    defer_badges: bool = False,
    all_role_members: bool = False,
) -> Dict[str, Any]:
    page = max(1, page)
    page_size = max(10, min(page_size, 200))
    search_clean = search.strip()
    domain_clean = domain.strip().lstrip("@").lower()
    if domain_clean and not re.fullmatch(r"[a-z0-9.-]+", domain_clean):
        domain_clean = ""

    pages = page_cache if page_cache is not None else user_cache
    page_cache_key = (
        f"{org_id}:users_page:{defer_badges}:{all_role_members}:{expanded}:{search_clean.lower()}:{role_id}:{domain_clean}:{account_enabled}:{page}:{page_size}"
    )
    cursor_key = f"{org_id}:users_cursor:{expanded}:{search_clean.lower()}:{domain_clean}:{account_enabled}:{page_size}"
    updated_cursor: Dict[str, Any] = {}

    def store_cursor() -> None:
        if updated_cursor:
            pages.set(cursor_key, updated_cursor, ttl_seconds=60.0)

    async def _load() -> Dict[str, Any]:
        creds, _ = get_org_credentials(org_id)
        select_fields = _USER_LIST_FIELDS

        # Fetch role map and SKU names in parallel (best-effort, cached)
        async def _safe(coro, default):
            try:
                return await coro
            except Exception:
                return default

        async def load_meta():
            if defer_badges:
                return (None, {}), {}
            return await asyncio.gather(
                _safe(_get_role_assignment_map(creds, force_refresh=force_refresh), (None, {})),
                _get_sku_id_to_product_name(creds, force_refresh=force_refresh),
            )

        meta = asyncio.create_task(load_meta())
        if role_id:
            if all_role_members:
                fetched, incomplete = await _role_members(creds, role_id, select_fields)
            else:
                fetched, incomplete = await get_or_load_async(
                    role_cache, f"{org_id}:{creds.config_version}:{role_id}", 25.0,
                    lambda: _role_members(creds, role_id, select_fields), force_refresh=force_refresh,
                )
            filtered: List[Dict[str, Any]] = []
            q = search_clean.lower()
            for u in fetched:
                if not u:
                    continue
                if account_enabled is not None and _account_state(u) != account_enabled:
                    continue
                if domain_clean and not (u.get("userPrincipalName") or "").lower().endswith(f"@{domain_clean}"):
                    continue
                if q:
                    hay = " ".join([
                        u.get("displayName") or "",
                        u.get("userPrincipalName") or "",
                        u.get("givenName") or "",
                        u.get("surname") or "",
                        u.get("mail") or "",
                    ]).lower()
                    if q not in hay:
                        continue
                filtered.append(u)

            (roles_by_user, _), sku_id_map = await meta
            total = len(filtered)
            total_pages = max(1, (total + page_size - 1) // page_size)
            eff_page = min(page, total_pages)
            slice_users = filtered if all_role_members else filtered[(eff_page - 1) * page_size : eff_page * page_size]
            return {
                "incomplete": incomplete,
                "warning": "部分角色成员未核实，已暂停导出和批量操作。请检查权限并刷新。" if incomplete else None,
                "items": [_format_user_row(u, roles_by_user, sku_id_map) for u in slice_users],
                "total": total,
                "page": eff_page,
                "page_size": page_size,
                "total_pages": total_pages,
            }

        # Mode 2: Standard listing with optional search, domain, and status filter
        filters: List[str] = []
        headers: Dict[str, str] = {"ConsistencyLevel": "eventual"}
        if domain_clean:
            safe_dom = domain_clean.replace("'", "''")
            filters.append(f"endswith(userPrincipalName,'@{safe_dom}')")
        if search_clean:
            safe_q = search_clean.replace("'", "''")
            if search_clean.startswith("@") and len(search_clean) > 1:
                filters.append(f"endswith(userPrincipalName,'{safe_q}')")
            else:
                filters.append(
                    f"(startswith(displayName,'{safe_q}') or startswith(userPrincipalName,'{safe_q}') "
                    f"or startswith(givenName,'{safe_q}') or startswith(surname,'{safe_q}') or startswith(mail,'{safe_q}'))"
                )
        if account_enabled is not None:
            filters.append(f"accountEnabled eq {'true' if account_enabled else 'false'}")

        params: Dict[str, Any] = {"$select": select_fields, "$top": str(page_size), "$count": "true"}
        if filters:
            params["$filter"] = " and ".join(filters)

        # Walk nextLink to reach the requested page using cached cursors to avoid re-crawling from page 1
        cursor_state = None if force_refresh else pages.get(cursor_key)
        if not isinstance(cursor_state, dict):
            cursor_state = {"links": {}, "total": None}
        cursor_state = dict(cursor_state)
        links: Dict[int, str] = dict(cursor_state.get("links") or {})
        total_count: Optional[int] = cursor_state.get("total")

        start_page = 1
        next_url: Optional[str] = "/users"
        current_params: Optional[Dict[str, Any]] = params

        # Mid-string matching on small tenants uses local paging, not the empty
        # startsWith cursor. Keep only references to the bounded scan results.
        if page > 1 and "matches" in cursor_state:
            matches = cursor_state["matches"]
            (roles_by_user, _), sku_id_map = await meta
            offset = (page - 1) * page_size
            return {
                "items": [_format_user_row(u, roles_by_user, sku_id_map) for u in matches[offset:offset + page_size]],
                "total": len(matches), "page": page, "page_size": page_size,
                "total_pages": max(1, (len(matches) + page_size - 1) // page_size),
            }

        if page > 1 and links:
            best_prev = max((p for p in links.keys() if p < page), default=0)
            if best_prev >= 1 and links.get(best_prev):
                start_page = best_prev + 1
                next_url = links[best_prev]
                current_params = None

        current_data: Dict[str, Any] = {}
        for p_idx in range(start_page, page + 1):
            resp = await graph_client.request(creds, "GET", next_url, params=current_params, extra_headers=headers)
            current_params = None
            if not isinstance(resp, dict) or not isinstance(resp.get("value"), list):
                raise GraphAPIError("用户列表响应不完整，请重试")
            if p_idx == 1:
                links.clear()
                total_count = None
                cursor_state.pop("matches", None)
            if total_count is None and "@odata.count" in resp:
                try:
                    total_count = int(resp["@odata.count"])
                except Exception:
                    pass
            current_data = resp
            next_link = resp.get("@odata.nextLink")
            if next_link:
                links[p_idx] = str(next_link)
            if p_idx < page:
                if not next_link:
                    current_data = {"value": []}
                    break
                next_url = str(next_link)
            else:
                next_url = str(next_link) if next_link else None

        raw_items = current_data.get("value", []) if isinstance(current_data, dict) else []

        # No prefix matches. A direct page request must also use the fallback.
        if (
            expanded and start_page == 1 and not links
            and not raw_items
            and search_clean
            and not search_clean.startswith("@")
            and re.search(r"[A-Za-z0-9\u4e00-\u9fff._-]", search_clean)
        ):
            q_tok = re.sub(r'["\\]', "", search_clean).strip()
            if q_tok:
                fallback_filters: List[str] = []
                if domain_clean:
                    safe_dom = domain_clean.replace("'", "''")
                    fallback_filters.append(f"endswith(userPrincipalName,'@{safe_dom}')")
                if account_enabled is not None:
                    fallback_filters.append(f"accountEnabled eq {'true' if account_enabled else 'false'}")
                search_params: Dict[str, Any] = {
                    "$select": select_fields,
                    "$top": str(page_size),
                    "$count": "true",
                    "$search": f'"displayName:{q_tok}" OR "userPrincipalName:{q_tok}" OR "mail:{q_tok}"',
                }
                if fallback_filters:
                    search_params["$filter"] = " and ".join(fallback_filters)
                try:
                    s_resp = await graph_client.request(
                        creds,
                        "GET",
                        "/users",
                        params=search_params,
                        extra_headers={"ConsistencyLevel": "eventual"},
                    )
                    if isinstance(s_resp, dict) and isinstance(s_resp.get("value"), list) and s_resp["value"]:
                        current_data = s_resp
                        count = s_resp.get("@odata.count")
                        total_count = int(count) if count is not None else None
                        for idx in range(1, page + 1):
                            link = current_data.get("@odata.nextLink")
                            if link:
                                links[idx] = str(link)
                            if idx == page:
                                break
                            if not link:
                                current_data = {"value": []}
                                break
                            current_data = await graph_client.request(
                                creds, "GET", str(link), extra_headers=headers
                            )
                        raw_items = current_data["value"]
                    elif search_clean.lower() not in ("", "true", "false"):
                        # Client-side substring scan fallback for tenants where Graph tokenization misses mid-string
                        # (only safe & fast when tenant total users <= 1000)
                        try:
                            scan_resp = await graph_client.request(
                                creds,
                                "GET",
                                "/users",
                                params={"$top": "1", "$count": "true", "$select": "id"},
                                extra_headers={"ConsistencyLevel": "eventual"},
                            )
                            approx_total = int(scan_resp.get("@odata.count", 9999)) if isinstance(scan_resp, dict) else 9999
                        except Exception:
                            approx_total = 9999
                        if approx_total <= 1000:
                            all_users_key = f"{org_id}:all_users_scan"
                            all_users = await get_or_load_async(
                                pages,
                                all_users_key,
                                60.0,
                                lambda: graph_client.get_all_pages(creds, "/users", params={"$select": select_fields}, max_pages=12),
                                force_refresh=force_refresh,
                            )
                            ql = search_clean.lower()
                            matched = [
                                u for u in all_users
                                if (account_enabled is None or _account_state(u) == account_enabled)
                                and (not domain_clean or (u.get("userPrincipalName") or "").lower().endswith(f"@{domain_clean}"))
                                and ql in " ".join([
                                    u.get("displayName") or "",
                                    u.get("userPrincipalName") or "",
                                    u.get("givenName") or "",
                                    u.get("surname") or "",
                                    u.get("mail") or "",
                                ]).lower()
                            ]
                            cursor_state["matches"] = matched
                            offset = (page - 1) * page_size
                            raw_items = matched[offset:offset + page_size]
                            total_count = len(matched)
                            current_data = {"value": raw_items}
                except GraphAPIError as exc:
                    if exc.status_code != 400 or links:
                        raise
                except (KeyError, TypeError, ValueError) as exc:
                    raise GraphAPIError("搜索响应不完整，请重试") from exc

        cursor_state["links"] = links
        cursor_state["total"] = total_count
        updated_cursor.update(cursor_state)

        (roles_by_user, _), sku_id_map = await meta
        if total_count is None:
            has_next = bool(current_data.get("@odata.nextLink")) if isinstance(current_data, dict) else False
            total_count = (page - 1) * page_size + len(raw_items) + (page_size if has_next else 0)
        total_pages = max(1, (total_count + page_size - 1) // page_size)

        return {
            "items": [_format_user_row(u, roles_by_user, sku_id_map) for u in raw_items],
            "total": total_count,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
        }

    return await get_or_load_async(
        pages, page_cache_key, 25.0, _load, force_refresh=force_refresh, on_store=store_cursor
    )


async def get_user_detail(org_id: str, user_id: str) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    enc_user_id = encode_graph_ref(user_id)
    safe_user_id = escape_odata_str(user_id)
    select_fields = (
        "id,displayName,givenName,surname,userPrincipalName,mail,"
        "accountEnabled,usageLocation,createdDateTime,lastPasswordChangeDateTime,userType,assignedLicenses,licenseAssignmentStates"
    )
    user_task = graph_client.request(creds, "GET", f"/users/{enc_user_id}", params={"$select": select_fields})
    roles_task = graph_client.get_all_pages(
        creds,
        "/roleManagement/directory/roleAssignments",
        params={"$filter": f"principalId eq '{safe_user_id}'", "$expand": "roleDefinition($select=id,displayName)"},
    )
    user, roles_raw, names = await asyncio.gather(
        user_task, roles_task, _get_sku_id_to_product_name(creds), return_exceptions=True
    )
    if isinstance(user, BaseException):
        raise user
    roles_unknown = isinstance(roles_raw, BaseException)
    if roles_unknown:
        roles_raw = []
    if not isinstance(names, dict):
        names = {}

    roles = []
    for a in roles_raw:
        rd = a.get("roleDefinition") or {}
        rid = rd.get("id") or a.get("roleDefinitionId")
        if rid:
            roles.append(
                {
                    "assignment_id": a.get("id"),
                    "id": rid,
                    "display_name": rd.get("displayName") or rid,
                }
            )

    licenses = []
    assigned = _read_licenses(user)
    for lic in assigned or []:
        sid = lic.get("skuId")
        if not sid:
            continue
        source = _license_source(user, sid)
        licenses.append({"sku_id": sid, "sku_part_number": sid, "product_name": names.get(sid, sid),
                         "inherited": source == "group", "source_unknown": source == "unknown"})

    return {
        "roles_unknown": roles_unknown,
        "licenses_unknown": assigned is None,
        "id": user.get("id"),
        "display_name": user.get("displayName") or "",
        "given_name": user.get("givenName") or "",
        "surname": user.get("surname") or "",
        "user_principal_name": user.get("userPrincipalName") or "",
        "mail": user.get("mail") or "",
        "account_enabled": _account_state(user),
        "usage_location": user.get("usageLocation") or "",
        "user_type": user.get("userType") or "Member",
        "created_at": user.get("createdDateTime"),
        "last_password_change_at": user.get("lastPasswordChangeDateTime"),
        "roles": roles,
        "licenses": licenses,
    }


async def assign_roles_with_retry(
    creds: GraphCredentials,
    user_id: str,
    role_definition_ids: List[str],
    attempts: int = 4,
) -> List[str]:
    errors: List[str] = []
    for role_id in role_definition_ids:
        payload = {"principalId": user_id, "roleDefinitionId": role_id, "directoryScopeId": "/"}
        assigned = False
        last_err = ""
        for i in range(attempts):
            try:
                await graph_client.request(creds, "POST", "/roleManagement/directory/roleAssignments", json_body=payload)
                assigned = True
                break
            except GraphAPIError as exc:
                last_err = exc.message
                if exc.error_code == "WriteUncertain" or (exc.status_code or 0) >= 500:
                    raise GraphAPIError("角色分配结果待核实，请先刷新目录", error_code="WriteUncertain") from exc
                if exc.status_code == 400 and "already exists" in exc.message.lower():
                    assigned = True
                    break
                if exc.status_code not in (404, 409, 412, 423):
                    break
                if i < attempts - 1:
                    await asyncio.sleep(2.5)
        if not assigned:
            errors.append(f"角色 {role_id} 分配失败: {last_err}")
    return errors


async def create_user(
    org_id: str,
    display_name: str,
    local_part: str,
    domain: str,
    given_name: Optional[str] = None,
    surname: Optional[str] = None,
    password: Optional[str] = None,
    force_change_password: bool = True,
    usage_location: Optional[str] = None,
    account_enabled: bool = True,
    sku_ids: Optional[List[str]] = None,
    role_definition_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    local_part = local_part.strip()
    domain = domain.strip()
    display_name = display_name.strip()
    if not display_name or not local_part or not domain:
        raise ValueError("显示名称、用户名和域名为必填")

    if domain.lower() not in {d["id"].lower() for d in (await get_org_domains(org_id))["domains"] if d["is_verified"]}:
        raise ValueError("域名未通过本组织验证，请重新选择")
    upn = f"{local_part}@{domain}"
    clean_pw = (password or "").strip()
    initial_password = clean_pw if clean_pw else generate_strong_password()
    loc = (usage_location or "").strip().upper() or await get_tenant_country_code(creds)

    payload: Dict[str, Any] = {
        "accountEnabled": bool(account_enabled),
        "userType": "Member",
        "displayName": display_name,
        "mailNickname": _safe_mail_nickname(local_part),
        "userPrincipalName": upn,
        "usageLocation": loc,
        "passwordProfile": {
            "forceChangePasswordNextSignIn": bool(force_change_password),
            "password": initial_password,
        },
    }
    if given_name and given_name.strip():
        payload["givenName"] = given_name.strip()
    if surname and surname.strip():
        payload["surname"] = surname.strip()

    created = await graph_client.request(creds, "POST", "/users", json_body=payload)
    new_user_id = created.get("id") if isinstance(created, dict) else None
    if not new_user_id:
        invalidate_org_user_cache(org_id)
        raise GraphAPIError("账号创建结果待核实，请先查询账号，勿重复创建", error_code="WriteUncertain")
    warnings: List[str] = []
    license_status = "skipped"
    role_status = "skipped"

    if new_user_id and sku_ids:
        clean_skus = [sid for sid in sku_ids if sid]
        if clean_skus:
            try:
                await assign_licenses_with_retry(
                    creds,
                    new_user_id,
                    add_sku_ids=clean_skus,
                    newly_created=True,
                )
            except GraphAPIError as exc:
                pending = exc.error_code == "WriteUncertain" or (exc.status_code or 0) >= 500
                license_status = "pending" if pending else "failed"
                warnings.append("许可分配结果待核实" if pending else f"许可未分配。{exc.message}")
            else:
                license_status = "success"

    if new_user_id and role_definition_ids:
        clean_roles = [r for r in role_definition_ids if r]
        if clean_roles:
            try:
                role_errs = await assign_roles_with_retry(creds, new_user_id, clean_roles, attempts=4)
                warnings.extend(role_errs)
                role_status = "failed" if role_errs else "success"
            except GraphAPIError as exc:
                role_status = "pending"
                warnings.append(exc.message)

    invalidate_org_user_cache(org_id, include_roles=bool(role_definition_ids))
    return {
        "id": new_user_id,
        "user_principal_name": upn,
        "display_name": display_name,
        "password": initial_password,
        "usage_location": loc,
        "warnings": warnings,
        "license_status": license_status,
        "role_status": role_status,
        "status": ("pending" if "pending" in (license_status, role_status)
                   else "partial" if warnings else "success"),
    }


async def update_user(
    org_id: str,
    user_id: str,
    display_name: Optional[str] = None,
    given_name: Optional[str] = None,
    surname: Optional[str] = None,
    usage_location: Optional[str] = None,
    account_enabled: Optional[bool] = None,
    new_password: Optional[str] = None,
    force_change_password: bool = False,
    original: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    enc_user_id = encode_graph_ref(user_id)
    patch: Dict[str, Any] = {}
    if display_name is not None:
        patch["displayName"] = display_name.strip()
    if given_name is not None:
        patch["givenName"] = given_name.strip() or None
    if surname is not None:
        patch["surname"] = surname.strip() or None
    if usage_location is not None and usage_location.strip():
        patch["usageLocation"] = usage_location.strip().upper()
    if account_enabled is not None:
        patch["accountEnabled"] = bool(account_enabled)
    if new_password and new_password.strip():
        patch["passwordProfile"] = {
            "forceChangePasswordNextSignIn": bool(force_change_password),
            "password": new_password.strip(),
        }

    if not patch:
        return {"updated": False}
    if original is not None:
        fields = [k for k in patch if k != "passwordProfile"]
        if fields:
            current = await graph_client.request(creds, "GET", f"/users/{enc_user_id}",
                                                 params={"$select": ",".join(fields)})
            for key in fields:
                if key == "accountEnabled":
                    if _account_state(current) is None or _account_state(current) is not _account_state(original):
                        raise DirectoryConflict("账号状态已变化或未核实，请刷新后核对。")
                elif key not in original or key not in current or (current[key] or "") != (original[key] or ""):
                    raise DirectoryConflict("用户信息已变化，请刷新后核对。已保留其他管理员的更改。")
    await graph_client.request(creds, "PATCH", f"/users/{enc_user_id}", json_body=patch)
    invalidate_org_user_cache(org_id)
    return {"updated": True, "fields": list(patch.keys())}


def _license_source(user, sku_id):
    states = user.get("licenseAssignmentStates")
    if not isinstance(states, list):
        return "unknown"
    by_group = False
    for state in states:
        if not isinstance(state, dict) or state.get("skuId") != sku_id:
            continue
        if "assignedByGroup" in state and state["assignedByGroup"] is None:
            return "direct"
        if state.get("assignedByGroup"):
            by_group = True
    return "group" if by_group else "unknown"


def validate_removal(user, sku_ids):
    if not sku_ids:
        return
    if not isinstance(user, dict) or _read_licenses(user) is None:
        raise GraphAPIError("许可来源未核实，已停止回收")
    current = {lic["skuId"] for lic in user["assignedLicenses"]}
    for sid in sku_ids:
        source = _license_source(user, sid)
        if source == "group":
            raise GraphAPIError("组继承的许可请在所属组内调整")
        if source != "direct" or sid not in current:
            raise GraphAPIError("未核实到直接分配的许可，已停止回收")


async def removal_exclusions(creds, user_ids, sku_ids):
    """Read live assignment origins in small groups. Never reuse display snapshots."""
    fields = "id,assignedLicenses,licenseAssignmentStates"
    rows = await _read_by_id(creds, [uid for uid in user_ids if "@" not in uid], fields)
    errors = {}
    for idx, uid in enumerate(user_ids):
        try:
            row = rows.get(uid)
            if "@" in uid:
                row = await graph_client.request(creds, "GET", f"/users/{encode_graph_ref(uid)}",
                                                 params={"$select": fields})
            validate_removal(row, sku_ids)
        except GraphAPIError as exc:
            errors[idx] = {"id": uid, "success": False, "message": exc.message}
    return errors


async def update_user_licenses(
    org_id: str,
    user_id: str,
    target_sku_ids: Optional[List[str]] = None,
    add_sku_ids: Optional[List[str]] = None,
    remove_sku_ids: Optional[List[str]] = None,
    ensure_usage_location: Optional[str] = None,
    original_sku_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    enc_user_id = encode_graph_ref(user_id)
    user = None
    if target_sku_ids is not None or original_sku_ids is not None or remove_sku_ids:
        user = await graph_client.request(creds, "GET", f"/users/{enc_user_id}",
                                          params={"$select": "assignedLicenses,licenseAssignmentStates,usageLocation"})
        current_lics = _read_licenses(user)
        if not isinstance(current_lics, list):
            raise ValueError("无法读取现有许可，已停止保存")
        current_ids = {lic.get("skuId") for lic in current_lics if lic.get("skuId")}
    if target_sku_ids is not None:
        target_ids = {s for s in target_sku_ids if s}
        to_add = sorted(target_ids - current_ids)
        to_remove = sorted(current_ids - target_ids)
    else:
        to_add = [s for s in (add_sku_ids or []) if s]
        to_remove = [s for s in (remove_sku_ids or []) if s]
    if user is not None:
        _check_baseline("许可", original_sku_ids, current_ids, target_sku_ids is not None and to_remove)
        validate_removal(user, to_remove)

    if set(to_add) & set(to_remove):
        raise ValueError("同一许可不能同时分配和回收")
    if not to_add and not to_remove:
        return {"added": [], "removed": []}

    # Ensure usageLocation exists when adding licenses
    loc_patched = False
    if to_add:
        user_info = user if user is not None and "usageLocation" in user else await graph_client.request(
            creds, "GET", f"/users/{enc_user_id}", params={"$select": "usageLocation"}
        )
        if isinstance(user_info, dict) and not user_info.get("usageLocation"):
            loc = (ensure_usage_location or "").strip().upper() or await get_tenant_country_code(creds)
            await graph_client.request(creds, "PATCH", f"/users/{enc_user_id}", json_body={"usageLocation": loc})
            loc_patched = True

    await assign_licenses_with_retry(
        creds,
        user_id,
        add_sku_ids=to_add,
        remove_sku_ids=to_remove,
        usage_location_just_set=loc_patched,
    )
    invalidate_org_user_cache(org_id)
    return {"added": to_add, "removed": to_remove}


async def update_user_roles(org_id: str, user_id: str, target_role_ids: List[str],
                            original_role_ids: Optional[List[str]] = None) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    safe_user_id = escape_odata_str(user_id)
    current = await graph_client.get_all_pages(
        creds,
        "/roleManagement/directory/roleAssignments",
        params={"$filter": f"principalId eq '{safe_user_id}'"},
    )
    current_map: Dict[str, str] = {}
    for a in current:
        rid = a.get("roleDefinitionId")
        aid = a.get("id")
        if not rid or not aid or rid in current_map or a.get("directoryScopeId", "/") != "/":
            raise DirectoryConflict("角色包含非全局范围或不完整的分配，请在目录中单独核实")
        current_map[rid] = aid

    target_set = {r for r in target_role_ids if r}
    current_set = set(current_map.keys())
    to_add = sorted(target_set - current_set)
    to_remove = sorted(current_set - target_set)
    _check_baseline("角色", original_role_ids, current_set, to_remove)
    try:
        errs = await assign_roles_with_retry(creds, user_id, to_add, attempts=3)
        if errs:
            raise GraphAPIError("旧角色已保留。" + "。".join(errs), status_code=400)
        for rid in to_remove:
            try:
                await graph_client.request(creds, "DELETE", f"/roleManagement/directory/roleAssignments/{encode_graph_ref(current_map[rid])}")
            except GraphAPIError as exc:
                raise GraphAPIError("角色变更未全部完成，请刷新核实。" + exc.message,
                                    status_code=exc.status_code, error_code=exc.error_code) from exc
        return {"added": to_add, "removed": to_remove}
    finally:
        invalidate_org_user_cache(org_id, include_roles=True)


async def revoke_user_sessions(org_id: str, user_id: str) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    resp = await graph_client.request(creds, "POST", f"/users/{encode_graph_ref(user_id)}/revokeSignInSessions")
    return {"revoked": True, "result": resp}


async def delete_user(org_id: str, user_id: str, checked=None) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    clean_uid = (user_id or "").strip()
    enc_uid = encode_graph_ref(clean_uid)
    protected, upns = checked or await list_protected_admin_principals(creds)
    if clean_uid.lower() in protected | upns:
        raise GraphAPIError("该账号拥有目录角色，已阻止删除。请先独立核对角色交接")
    await graph_client.request(creds, "DELETE", f"/users/{enc_uid}")
    invalidate_org_user_cache(org_id)
    return {"deleted": True}


async def list_protected_admin_principals(creds: GraphCredentials) -> Tuple[Set[str], Set[str]]:
    """Collect ALL user IDs and lowercase UPNs holding any directory role using parallel full pagination."""
    protected_ids: Set[str] = set()
    protected_upns: Set[str] = set()

    async def _scan_directory_roles() -> None:
        roles = await graph_client.get_all_pages(creds, "/directoryRoles", params={"$select": "id,displayName"})
        sem = asyncio.Semaphore(8)

        async def _scan_role(role: Dict[str, Any]) -> None:
            rid = role.get("id")
            if not rid:
                raise GraphAPIError("目录角色缺少标识，已停止删除")
            async with sem:
                members = await graph_client.get_all_pages(
                    creds,
                    f"/directoryRoles/{rid}/members",
                    params={"$select": "id,userPrincipalName"},
                )
                for m in members:
                    if not m.get("id"):
                        raise GraphAPIError("角色成员缺少标识，已停止删除")
                    protected_ids.add(str(m["id"]).lower())
                    if m.get("userPrincipalName"):
                        protected_upns.add(str(m["userPrincipalName"]).lower())

        await asyncio.gather(*[_scan_role(r) for r in roles])

    async def _scan_role_assignments() -> None:
        # An incomplete role/group scan must never authorize a destructive operation.
        assignments = await graph_client.get_all_pages(
            creds, "/roleManagement/directory/roleAssignments",
            params={"$expand": "principal"}
        )
        groups: Set[str] = set()
        for assignment in assignments:
            pid = assignment.get("principalId")
            if not pid:
                raise GraphAPIError("角色成员信息不完整，已停止删除")
            protected_ids.add(str(pid).lower())
            principal = assignment.get("principal") or {}
            if principal.get("userPrincipalName"):
                protected_upns.add(str(principal["userPrincipalName"]).lower())
            kind = principal.get("@odata.type", "")
            if kind.endswith("group"):
                groups.add(pid)
            elif kind not in ("#microsoft.graph.user", "#microsoft.graph.servicePrincipal"):
                raise GraphAPIError("无法核实角色主体类型，已停止删除。请核对目录读取权限")
        if groups:
            async def _scan_group(gid: str) -> None:
                members = await graph_client.get_all_pages(
                    creds, f"/groups/{encode_graph_ref(gid)}/transitiveMembers", params={"$select": "id,userPrincipalName"}
                )
                for member in members:
                    if not member.get("id"):
                        raise GraphAPIError("组成员信息不完整，已停止删除")
                    protected_ids.add(member["id"].lower())
                    if member.get("userPrincipalName"):
                        protected_upns.add(str(member["userPrincipalName"]).lower())
            await asyncio.gather(*[_scan_group(gid) for gid in groups])

    await asyncio.gather(_scan_directory_roles(), _scan_role_assignments())
    return protected_ids, protected_upns


async def resolve_login_names(creds: GraphCredentials, upns: List[str]) -> List[Dict[str, Any]]:
    """Resolve exactly the reviewed logins. Never scan the directory as a fallback."""
    if not 1 <= len(upns) <= 5000:
        raise ValueError("请提供 1 至 5000 个有效登录名")
    fields = "id,displayName,userPrincipalName"
    by_name = {}
    ids = set()
    # Bound both filter complexity and URL length for long guest names.
    groups: List[List[str]] = []
    for upn in upns:
        if not groups or len(groups[-1]) == 15 or sum(map(len, groups[-1])) + len(upn) > 1200:
            groups.append([])
        groups[-1].append(upn)
    for chunk in groups:
        if len(chunk) == 1:
            person = await graph_client.request(creds, "GET", f"/users/{encode_graph_ref(chunk[0])}",
                                                params={"$select": fields}, allow_404=True)
            rows = [person] if person else []
        else:
            condition = " or ".join(f"userPrincipalName eq '{escape_odata_str(u)}'" for u in chunk)
            result = await graph_client.request(creds, "GET", "/users", params={
                "$select": fields, "$filter": condition, "$top": len(chunk),
            })
            rows = result.get("value") if isinstance(result, dict) else None
            if not isinstance(rows, list) or result.get("@odata.nextLink"):
                raise GraphAPIError("账号名单不完整，请重新核对")
        wanted = {u.lower() for u in chunk}
        for row in rows:
            login = str(row.get("userPrincipalName") or "").lower() if isinstance(row, dict) else ""
            uid = row.get("id") if isinstance(row, dict) else None
            if not uid or login not in wanted or login in by_name or uid in ids:
                raise GraphAPIError("目录返回的账号标识重复或不匹配，已停止核对")
            by_name[login] = row
            ids.add(uid)
    missing = [upn for upn in upns if upn.lower() not in by_name]
    if missing:
        raise ValueError(f"未找到 {len(missing)} 个账号，请检查组织与登录名（{ '、'.join(missing[:3]) }）")
    return [by_name[u.lower()] for u in upns]


async def list_normal_users_for_delete(
    org_id: str, exclude_upns: Optional[List[str]] = None, wanted: Optional[List[str]] = None
) -> List[Dict[str, str]]:
    creds, _ = get_org_credentials(org_id)
    protected_ids, protected_upns = await list_protected_admin_principals(creds)
    whitelist = {u.strip().lower() for u in (exclude_upns or []) if u and u.strip()}

    users = (await resolve_login_names(creds, wanted) if wanted is not None
             else await graph_client.get_all_pages(
                 creds, "/users", params={"$select": "id,displayName,userPrincipalName"}
             ))
    deletable: List[Dict[str, str]] = []
    for u in users:
        uid = str(u.get("id") or "").lower()
        upn = str(u.get("userPrincipalName") or "")
        upn_lower = upn.lower()
        if not upn or not uid:
            raise GraphAPIError("账号身份不完整，已停止删除")
        if uid in protected_ids or upn_lower in protected_upns or upn_lower in whitelist:
            continue
        deletable.append(
            {
                "id": u.get("id") or "",
                "display_name": u.get("displayName") or "",
                "user_principal_name": upn,
            }
        )
    return deletable


# ---------------------------------------------------------------------------
# Recycle Bin (Deleted Users)
# ---------------------------------------------------------------------------

async def list_deleted_users(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    cache_key = f"{org_id}:deleted_users"

    async def _load() -> List[Dict[str, Any]]:
        creds, _ = get_org_credentials(org_id)
        raw = await graph_client.get_all_pages(
            creds,
            "/directory/deletedItems/microsoft.graph.user",
            params={"$select": "id,displayName,userPrincipalName,mail,mailNickname,deletedDateTime"},
        )
        now = datetime.now(timezone.utc)
        items: List[Dict[str, Any]] = []
        for u in raw:
            deleted_str = u.get("deletedDateTime")
            days_remaining: Optional[int] = None
            if deleted_str:
                try:
                    dt = datetime.fromisoformat(deleted_str.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    purge_at = dt + timedelta(days=30)
                    days_remaining = max(0, (purge_at - now).days)
                except Exception:
                    pass
            items.append(
                {
                    "id": u.get("id"),
                    "display_name": u.get("displayName") or "",
                    "user_principal_name": u.get("userPrincipalName") or "",
                    "mail": u.get("mail") or "",
                    "mail_nickname": u.get("mailNickname") or "",
                    "deleted_at": deleted_str,
                    "days_remaining": days_remaining,
                }
            )
        items.sort(key=lambda x: x.get("deleted_at") or "", reverse=True)
        return items

    return await get_or_load_async(org_cache, cache_key, 45.0, _load, force_refresh=force_refresh)


async def restore_deleted_user(org_id: str, user_id: str) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    resp = await graph_client.request(creds, "POST", f"/directory/deletedItems/{encode_graph_ref(user_id)}/restore")
    invalidate_org_user_cache(org_id)
    return {"restored": True, "user": resp}


async def permanent_delete_user(org_id: str, user_id: str) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    await graph_client.request(creds, "DELETE", f"/directory/deletedItems/{encode_graph_ref(user_id)}")
    invalidate_org_user_cache(org_id)
    return {"deleted": True}


async def batch_deleted_users_action(
    org_id: str, user_ids: List[str], action: str
) -> Dict[str, Any]:
    if action not in ("restore", "permanent_delete"):
        raise ValueError("action 仅支持 restore 或 permanent_delete")
    clean_ids = [uid for uid in user_ids if uid]
    if not clean_ids:
        return {"total": 0, "success": 0, "fail": 0, "results": []}

    if len(set(uid.lower().strip() for uid in clean_ids)) != len(clean_ids):
        raise ValueError("请勿重复选择同一账号")
    encoded_ids = [encode_graph_ref(uid) for uid in clean_ids]
    creds, _ = get_org_credentials(org_id)
    specs = [
        {
            "id": str(idx),
            "method": "POST" if action == "restore" else "DELETE",
            "url": f"/directory/deletedItems/{enc_uid}/restore" if action == "restore" else f"/directory/deletedItems/{enc_uid}",
        }
        for idx, enc_uid in enumerate(encoded_ids)
    ]
    batch_res = await graph_client.batch_request(
        creds, specs, chunk_size=20, max_concurrency=3, retry_404_attempts=2
    )
    results: List[Dict[str, Any]] = []
    for idx, uid in enumerate(clean_ids):
        status_code, body = batch_res.get(str(idx), (500, None))
        if 200 <= status_code < 300:
            results.append({"id": uid, "success": True, "message": "操作成功"})
        else:
            results.append({"id": uid, "success": False, "pending": status_code >= 500,
                            "message": extract_batch_error_message(status_code, body)})

    ok = sum(1 for r in results if r["success"])
    fail = len(results) - ok
    invalidate_org_user_cache(org_id)
    return {"total": len(results), "success": ok, "fail": fail,
            "pending": sum(1 for r in results if r.get("pending")), "results": results}
