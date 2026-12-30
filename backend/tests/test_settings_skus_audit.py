import io
import json


def test_sku_mappings_crud_and_import_export(auth_client):
    # Seeded with > 200 mappings from sku_product_mapping.json
    initial = auth_client.get("/api/skus?page_size=20")
    assert initial.status_code == 200
    assert initial.json()["total"] > 200

    # Upsert custom SKU
    saved = auth_client.post(
        "/api/skus",
        json={"sku_part_number": "MY_CUSTOM_SKU", "product_name": "自定义测试许可"},
    )
    assert saved.status_code == 200
    assert saved.json()["is_custom"] is True

    # Import JSON
    payload = json.dumps({"IMPORT_JSON_SKU": "JSON导入许可"}).encode("utf-8")
    imp_j = auth_client.post("/api/skus/import", files={"file": ("map.json", io.BytesIO(payload), "application/json")})
    assert imp_j.status_code == 200
    assert imp_j.json()["added"] == 1

    # Import Microsoft-style CSV
    csv_payload = "String_Id,Product_Display_Name\nCSV_MS_SKU,CSV导入许可\n".encode("utf-8")
    imp_c = auth_client.post("/api/skus/import", files={"file": ("ms.csv", io.BytesIO(csv_payload), "text/csv")})
    assert imp_c.status_code == 200
    assert imp_c.json()["added"] == 1

    # Export contains all custom SKUs
    exp = auth_client.get("/api/skus/export")
    assert exp.status_code == 200
    exported_dict = exp.json()
    assert exported_dict["MY_CUSTOM_SKU"] == "自定义测试许可"
    assert exported_dict["CSV_MS_SKU"] == "CSV导入许可"

    # Delete custom SKU
    del_r = auth_client.delete("/api/skus/MY_CUSTOM_SKU")
    assert del_r.status_code == 200


def test_settings_and_audit_logs(auth_client):
    s = auth_client.get("/api/settings")
    assert s.status_code == 200
    assert "license_low_threshold" in s.json()

    upd = auth_client.put(
        "/api/settings",
        json={"settings": {"license_low_threshold": "10", "license_expiry_warning_days": "45"}},
    )
    assert upd.status_code == 200
    assert upd.json()["license_low_threshold"] == "10"

    logs = auth_client.get("/api/audit-logs?category=settings")
    assert logs.status_code == 200
    assert logs.json()["total"] >= 1
    assert logs.json()["items"][0]["action"] == "更新系统与预警配置"


def test_full_audit_export_redacts_legacy_codes(auth_client):
    import csv
    from app.db.database import db_session
    from app.db.models import AuditLog

    with db_session() as db:
        db.bulk_save_objects([AuditLog(category="self_register", action=f"模拟 {i}", detail="测试" * 64) for i in range(5010)])
        db.add(AuditLog(category="self_register", action="创建通用注册口令", target="OLD-PASSCODE"))
        db.add(AuditLog(category="self_register", action="用户自助注册成功", actor="public",
                        detail="入口: 甲 | 注册码: OLD-PASSCODE | 已登记"))
    assert not auth_client.get("/api/audit-logs?search=OLD-PASSCODE").json()["total"]
    assert auth_client.get("/api/audit-logs/export?category=self_register&expected_count=5011").status_code == 409
    export = auth_client.get("/api/audit-logs/export?category=self_register&expected_count=5012")
    rows = list(csv.reader(io.StringIO(export.content.decode("utf-8-sig"))))
    assert len(rows) == 5013 and int(export.headers["X-Record-Count"]) == 5012
    assert "OLD-PASSCODE" not in export.text
    for path in ["/api/audit-logs", "/api/dashboard"]:
        assert "OLD-PASSCODE" not in auth_client.get(path).text


def test_operation_key_not_replayed_after_new_session(auth_client):
    headers = {"Idempotency-Key": "simulated-save-001"}
    payload = {"settings": {"timezone": "Asia/Shanghai"}}
    assert auth_client.put("/api/settings", json=payload, headers=headers).status_code == 200
    auth_client.post("/api/auth/logout")
    auth_client.post("/api/auth/login", json={"username": "admin", "password": "Test-Workspace#18"})
    assert auth_client.put("/api/settings", json=payload, headers=headers).status_code == 409
