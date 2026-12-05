from pathlib import Path

from vpn_ai_check.offline_db import OfflineReputationDB


def test_offline_db_cidr_tor_and_ffraud_matching(tmp_path: Path):
    (tmp_path / "x4b_vpn.txt").write_text("# comment\n203.0.113.0/24\n", encoding="utf-8")
    (tmp_path / "x4b_datacenter.txt").write_text("198.51.100.0/24\n", encoding="utf-8")
    (tmp_path / "secops_tor.txt").write_text("192.0.2.99\n", encoding="utf-8")
    (tmp_path / "ffraud_asn.txt").write_text("asn,name\nAS64512,BadHost\n", encoding="utf-8")

    db = OfflineReputationDB(data_dir=tmp_path)
    db.load()

    res_vpn = db.check_ip("203.0.113.42", asn="AS64512", run_dnsbl=False)
    assert res_vpn.in_x4b_vpn is True
    assert res_vpn.in_x4b_datacenter is False
    assert res_vpn.in_tor_exits is False
    assert res_vpn.in_ffraud_asn is True

    res_tor = db.check_ip("192.0.2.99", asn="AS13335", run_dnsbl=False)
    assert res_tor.in_tor_exits is True
    assert res_tor.in_ffraud_asn is False

    res_dc = db.check_ip("198.51.100.7", run_dnsbl=False)
    assert res_dc.in_x4b_datacenter is True
    assert res_dc.in_x4b_vpn is False
