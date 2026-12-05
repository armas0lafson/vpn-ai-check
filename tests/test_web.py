from fastapi.testclient import TestClient

from vpn_ai_check.models import AuditReport
from vpn_ai_check.web import _store, app


def test_web_index_and_status_zero_cdn():
    client = TestClient(app)
    r = client.get("/")
    assert r.status_code == 200
    assert "VPN · AI NetCheck" in r.text
    assert "Ориентиры по платформам" in r.text
    assert "Чекап подписки" in r.text
    assert "btn-test-scope" in r.text
    assert "btn--orange" in r.text
    assert "Zero-Retention (127.0.0.1)" in r.text
    assert "Только для временных ключей от юзеров и провайдеров" in r.text
    assert "view-audit-series" in r.text
    assert "Арена VPN" in r.text
    assert "Профили" in r.text
    assert "Методика" in r.text
    assert "sandbox-scope" in r.text
    assert "preset-btn" in r.text
    assert "view-docs" in r.text
    assert "LIVE_AUDIT // CONSOLE" in r.text
    assert "Рекомендации: что есть и чего не хватает" in r.text
    assert "fonts.googleapis.com" not in r.text

    arena = client.get("/api/arena")
    assert arena.status_code == 200
    assert "items" in arena.json()
    assert "leaders" in arena.json()
    assert "cdn.jsdelivr.net" not in r.text

    css = client.get("/static/styles.css")
    assert css.status_code == 200
    assert "color-scheme: light dark" in css.text

    st = client.get("/api/status")
    assert st.status_code == 200
    data = st.json()
    assert "offline_db" in data
    assert "server_epoch_ms" in data


def test_zero_key_series_aggregate_endpoint():
    client = TestClient(app)
    r1 = AuditReport(
        id="zk_test_nl",
        label="NL Node",
        provider_name="TestZeroKey",
        vpn_score=92,
        score=92,
        primary_ai_ip="198.51.100.11",
        primary_ai_country="NL",
        median_latency_ms=85,
        subscores={"ai": 96, "streaming": 70, "ru_compat": 90, "purity": 92, "geo": 55},
    )
    r2 = AuditReport(
        id="zk_test_us",
        label="US Node",
        provider_name="TestZeroKey",
        vpn_score=88,
        score=88,
        primary_ai_ip="198.51.100.22",
        primary_ai_country="US",
        median_latency_ms=140,
        subscores={"ai": 82, "streaming": 95, "ru_compat": 85, "purity": 88, "geo": 55},
    )
    _store.save(r1)
    _store.save(r2)
    created_id = None
    try:
        resp = client.post(
            "/api/series/aggregate",
            json={"provider_name": "TestZeroKey", "audit_ids": ["zk_test_nl", "zk_test_us"], "price_amount": 300, "price_currency": "RUB"},
        )
        assert resp.status_code == 200
        body = resp.json()
        created_id = body["report"]["id"]
        sub = body["batch_matrix"]["subscores"]
        assert sub["ai"] == 96
        assert sub["streaming"] == 95
        assert sub["geo"] == 55
        assert body["batch_matrix"]["total_tested"] == 2
        assert body["report"]["price_amount"] == 300
    finally:
        _store.delete("zk_test_nl")
        _store.delete("zk_test_us")
        if created_id:
            _store.delete(created_id)
