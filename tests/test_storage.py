from pathlib import Path

from vpn_ai_check.models import AuditReport
from vpn_ai_check.storage import AuditHistoryStore


def test_sqlite_history_save_list_get_delete(tmp_path: Path):
    store = AuditHistoryStore(db_path=tmp_path / "test_history.sqlite")
    r1 = AuditReport(id="a1", label="US Reality", score=95, grade="excellent", primary_ai_ip="198.51.100.203", primary_ai_country="US", ru_direct_ip="203.0.113.57", split_tunnel_ok=True)
    r2 = AuditReport(id="a2", label="NL Hysteria2", score=88, grade="excellent", primary_ai_ip="192.0.2.1", primary_ai_country="NL", ru_direct_ip="203.0.113.57", split_tunnel_ok=True)

    store.save(r1)
    store.save(r2)

    items = store.list_recent(limit=10)
    assert len(items) == 2
    assert {it["id"] for it in items} == {"a1", "a2"}

    loaded = store.get("a1")
    assert loaded is not None
    assert loaded.label == "US Reality"
    assert loaded.score == 95

    assert store.delete("a1") is True
    assert store.get("a1") is None
    assert store.delete("nonexistent") is False
