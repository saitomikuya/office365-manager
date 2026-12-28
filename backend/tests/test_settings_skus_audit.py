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
