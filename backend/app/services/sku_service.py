import csv
import io
import json
from typing import Dict, List, Optional, Tuple

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.services.cache import org_cache
from app.db.models import SkuMapping, utcnow

_SEED_CACHE: Optional[Dict[str, str]] = None


def get_builtin_sku_seed() -> Dict[str, str]:
    global _SEED_CACHE
    if _SEED_CACHE is not None:
        return _SEED_CACHE
    seed: Dict[str, str] = {}
    if settings.seed_sku_path.exists():
        try:
            raw = json.loads(settings.seed_sku_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                seed = {
                    str(k).strip(): str(v).strip()
                    for k, v in raw.items()
                    if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
                }
        except Exception:
            seed = {}
    _SEED_CACHE = seed
    return seed


def fallback_product_name(sku_part_number: str) -> str:
    return (sku_part_number or "").replace("_", " ").title()


def get_sku_map(db: Session) -> Dict[str, str]:
    key = "local:sku_mapping"
    with org_cache._lock:
        value = org_cache.get(key)
        if value is None:
            rows = db.execute(select(SkuMapping.sku_part_number, SkuMapping.product_name)).all()
            value = {row[0]: row[1] for row in rows}
            org_cache.set(key, value, 3600)
        return value


def get_product_name(db: Session, sku_part_number: Optional[str], sku_map: Optional[Dict[str, str]] = None) -> str:
    if not sku_part_number:
        return ""
    if sku_map is not None:
        return sku_map.get(sku_part_number) or fallback_product_name(sku_part_number)
    row = db.get(SkuMapping, sku_part_number)
    if row:
        return row.product_name
    return fallback_product_name(sku_part_number)


def list_sku_mappings(
    db: Session,
    search: str = "",
    page: int = 1,
    page_size: int = 50,
    custom_only: bool = False,
) -> Tuple[List[SkuMapping], int]:
    stmt = select(SkuMapping)
    count_stmt = select(func.count(SkuMapping.sku_part_number))
    if search:
        pattern = f"%{search.strip()}%"
        cond = or_(
            SkuMapping.sku_part_number.ilike(pattern),
            SkuMapping.product_name.ilike(pattern),
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    if custom_only:
        stmt = stmt.where(SkuMapping.is_custom.is_(True))
        count_stmt = count_stmt.where(SkuMapping.is_custom.is_(True))

    total = db.scalar(count_stmt) or 0
    stmt = stmt.order_by(SkuMapping.is_custom.desc(), SkuMapping.sku_part_number.asc())
    offset = max(page - 1, 0) * page_size
    items = list(db.scalars(stmt.offset(offset).limit(page_size)).all())
    return items, total


def upsert_sku_mapping(db: Session, sku_part_number: str, product_name: str, is_custom: bool = True) -> SkuMapping:
    key = sku_part_number.strip()
    name = product_name.strip()
    if not key or not name:
        raise ValueError("SKU 名称和产品名称不能为空")
    existing = db.get(SkuMapping, key)
    if existing:
        existing.product_name = name
        existing.is_custom = is_custom
        existing.updated_at = utcnow()
        db.commit()
        db.refresh(existing)
        return existing
    item = SkuMapping(sku_part_number=key, product_name=name, is_custom=is_custom, updated_at=utcnow())
    db.add(item)
    db.commit()
    db.refresh(item)
    return item


def delete_sku_mapping(db: Session, sku_part_number: str) -> Optional[str]:
    """Delete a custom SKU mapping or restore a modified built-in mapping to its default name."""
    key = sku_part_number.strip()
    item = db.get(SkuMapping, key)
    if not item:
        return None
    seed_map = get_builtin_sku_seed()
    if key in seed_map:
        if item.is_custom:
            item.product_name = seed_map[key]
            item.is_custom = False
            item.updated_at = utcnow()
            db.commit()
            return "reset"
        raise ValueError("内置默认 SKU 映射受保护，不可直接删除；如需修改请点击编辑")
    db.delete(item)
    db.commit()
    return "deleted"


def import_sku_mappings_json(db: Session, raw_bytes: bytes) -> Dict[str, int]:
    try:
        data = json.loads(raw_bytes.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"JSON 解析失败: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON 必须是 { \"SKU_PART_NUMBER\": \"产品中文名称\" } 对象格式")

    added = 0
    updated = 0
    skipped = 0
    now = utcnow()
    for k, v in data.items():
        if not isinstance(k, str) or not isinstance(v, str):
            skipped += 1
            continue
        key = k.strip()
        val = v.strip()
        if not key or not val:
            skipped += 1
            continue
        existing = db.get(SkuMapping, key)
        if existing:
            if existing.product_name != val:
                existing.product_name = val
                existing.is_custom = True
                existing.updated_at = now
                updated += 1
            else:
                skipped += 1
        else:
            db.add(SkuMapping(sku_part_number=key, product_name=val, is_custom=True, updated_at=now))
            added += 1
    db.commit()
    return {"added": added, "updated": updated, "skipped": skipped}


def import_sku_mappings_csv(db: Session, raw_bytes: bytes) -> Dict[str, int]:
    """Import SKU mappings from custom CSV or official Microsoft Licensing CSV."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("gb18030", errors="replace")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV 文件缺少表头")

    fields_lower = {f.strip().lower(): f for f in reader.fieldnames if f}
    sku_col = (
        fields_lower.get("sku_part_number")
        or fields_lower.get("string_id")
        or fields_lower.get("sku名称")
        or fields_lower.get("sku")
    )
    name_col = (
        fields_lower.get("product_name")
        or fields_lower.get("product_display_name")
        or fields_lower.get("产品名称")
        or fields_lower.get("name")
    )
    if not sku_col or not name_col:
        raise ValueError("CSV 表头需包含 sku_part_number/String_Id 与 product_name/Product_Display_Name")

    added = 0
    updated = 0
    skipped = 0
    now = utcnow()
    seen: Dict[str, str] = {}

    for row in reader:
        sku = (row.get(sku_col) or "").strip()
        name = (row.get(name_col) or "").strip()
        if not sku or not name:
            skipped += 1
            continue
        seen[sku] = name

    for sku, name in seen.items():
        existing = db.get(SkuMapping, sku)
        if existing:
            if existing.product_name != name:
                existing.product_name = name
                existing.is_custom = True
                existing.updated_at = now
                updated += 1
            else:
                skipped += 1
        else:
            db.add(SkuMapping(sku_part_number=sku, product_name=name, is_custom=True, updated_at=now))
            added += 1

    db.commit()
    return {"added": added, "updated": updated, "skipped": skipped}


def export_sku_mappings_json(db: Session) -> str:
    rows = db.scalars(select(SkuMapping).order_by(SkuMapping.sku_part_number.asc())).all()
    data = {row.sku_part_number: row.product_name for row in rows}
    return json.dumps(data, ensure_ascii=False, indent=2)
