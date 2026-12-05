from vpn_ai_check.models import (
    AuditReport,
    DnsLeakResult,
    Ipv6LeakResult,
    OfflineReputationResult,
    OnlineReputationResult,
    QuicCheckResult,
    ServiceProbe,
    WebRtcClientInfo,
)
from vpn_ai_check.scoring import evaluate_report, mask_ip, render_ai_markdown_report


def _clean_report() -> AuditReport:
    return AuditReport(
        id="test123",
        label="US VPS",
        services=[
            ServiceProbe(id="claude_web", name="Claude Web", group="anthropic", url="https://claude.ai/cdn-cgi/trace", ok=True, status_code=200, ip="198.51.100.203", country="US", supported_region=True, latency_ms=120),
            ServiceProbe(id="claude_api", name="Anthropic API", group="anthropic", url="https://api.anthropic.com/cdn-cgi/trace", ok=True, status_code=200, ip="198.51.100.203", country="US", supported_region=True, latency_ms=130),
            ServiceProbe(id="chatgpt_web", name="ChatGPT Web", group="openai", url="https://chatgpt.com/cdn-cgi/trace", ok=True, status_code=200, ip="198.51.100.203", country="US", supported_region=True, latency_ms=110),
            ServiceProbe(id="openai_api", name="OpenAI API", group="openai", url="https://api.openai.com/cdn-cgi/trace", ok=True, status_code=200, ip="198.51.100.203", country="US", supported_region=True, latency_ms=115),
            ServiceProbe(id="gemini_web", name="Google Gemini", group="google", url="https://gemini.google.com/", ok=True, status_code=302, supported_region=True, latency_ms=140),
            ServiceProbe(id="ru_ip_mail", name="Mail.ru (IP РФ)", group="ru_direct", url="https://ip.mail.ru/", ok=True, status_code=200, ip="203.0.113.57", latency_ms=35),
        ],
        dns_leak=DnsLeakResult(checked=True, resolver_ip="192.0.2.11", is_ru_dns=False),
        ipv6_leak=Ipv6LeakResult(checked=True, leaked=False),
        quic_check=QuicCheckResult(checked=True, udp443_blocked=True),
        webrtc=WebRtcClientInfo(checked=True, public_ips=[], leaked_mismatch=False, timezone="Europe/Moscow", languages=["ru-RU"]),
        offline_reputation=OfflineReputationResult(ip="198.51.100.203", in_x4b_datacenter=True),
        online_reputation=OnlineReputationResult(enabled=False),
    )


def test_clean_personal_vps_scores_excellent():
    rep = evaluate_report(_clean_report())
    # Red-Team split scoring: datacenter=-3 on vpn_score (97), timezone mismatch=-8 ONLY on env_score (92)
    assert rep.vpn_score == 97
    assert rep.env_score == 92
    assert rep.score == 96
    assert rep.grade == "excellent"
    assert rep.split_tunnel_ok is True
    assert rep.primary_ai_ip == "198.51.100.203"
    assert rep.ru_direct_ip == "203.0.113.57"
    gemini = next(s for s in rep.services if s.id == "gemini_web")
    assert gemini.ip == "198.51.100.203"
    assert gemini.country == "US"
    assert len(rep.platforms) == 12
    assert {"claude", "chatgpt", "gemini", "github", "youtube", "netflix", "disney", "spotify", "tiktok", "discord", "facebook", "amazon"} == {p.id for p in rep.platforms}
    assert all(5 <= p.connect_probability <= 99 for p in rep.platforms)
    assert {g.role for g in rep.recommendations} == {"vpn_master", "operator", "ai_assistant"}


def test_sandbox_bare_node_does_not_penalize_ru_via_vpn():
    rep = _clean_report()
    rep.sandbox_mode = True
    rep.services[5].ip = "198.51.100.203"
    evaluate_report(rep)
    codes = {f.code for f in rep.findings}
    assert "SANDBOX_BARE_NODE" in codes
    assert "RU_GOING_VIA_VPN" not in codes


def test_restricted_region_and_webrtc_leak_penalized_heavily():
    rep = _clean_report()
    rep.services[0].country = "RU"
    rep.services[0].supported_region = False
    rep.webrtc.leaked_mismatch = True
    rep.webrtc.public_ips = ["203.0.113.57"]
    evaluate_report(rep)
    assert rep.vpn_score <= 55
    assert rep.env_score <= 70
    codes = {f.code for f in rep.findings}
    assert "CLAUDE_RESTRICTED_REGION" in codes
    assert "WEBRTC_LEAK" in codes


def test_split_route_mismatch_and_ru_via_vpn_detected():
    rep = _clean_report()
    rep.services[1].ip = "198.51.100.10"  # Different IP for Anthropic API
    rep.services[5].ip = "198.51.100.203"  # RU exit matches VPS IP
    evaluate_report(rep)
    codes = {f.code for f in rep.findings}
    assert "SPLIT_ROUTE_ANTHROPIC" in codes
    assert "RU_GOING_VIA_VPN" in codes
    assert rep.split_tunnel_ok is False


def test_mask_ip_and_ai_markdown_report():
    assert mask_ip("198.51.100.203") == "198.51.x.x"
    assert mask_ip("2001:db8:5::10") == "2001:db8::xxxx"
    rep = evaluate_report(_clean_report())
    md_masked = render_ai_markdown_report(rep, mask_ips=True)
    assert "198.51.100.203" not in md_masked
    assert "198.51.x.x" in md_masked
    assert "203.0.x.x" in md_masked
    md_full = render_ai_markdown_report(rep, mask_ips=False)
    assert "198.51.100.203" in md_full


def test_targeted_gemini_scope_no_false_penalties_and_single_card():
    rep = AuditReport(
        id="gem01",
        label="NL Gemini",
        sandbox_mode=True,
        target_scope="gemini",
        services=[
            ServiceProbe(id="cloudflare", name="Cloudflare Trace", group="cloudflare", url="https://1.1.1.1/cdn-cgi/trace", ok=True, status_code=200, ip="198.51.100.42", country="NL", supported_region=True, latency_ms=90),
            ServiceProbe(id="gemini_web", name="Google Gemini", group="google", url="https://gemini.google.com/", ok=True, status_code=200, supported_region=True, latency_ms=250),
            ServiceProbe(id="gemini_api", name="Gemini API", group="google", url="https://generativelanguage.googleapis.com/", ok=True, status_code=404, supported_region=True, latency_ms=180),
        ],
        dns_leak=DnsLeakResult(checked=True, resolver_ip="192.0.2.11", is_ru_dns=False),
        ipv6_leak=Ipv6LeakResult(checked=True, leaked=False),
        quic_check=QuicCheckResult(checked=True, udp443_blocked=True),
        offline_reputation=OfflineReputationResult(ip="198.51.100.42", in_x4b_datacenter=True),
    )
    evaluate_report(rep)
    codes = {f.code for f in rep.findings}
    assert "CLAUDE_UNREACHABLE" not in codes
    assert "OPENAI_UNREACHABLE" not in codes
    assert "GOOGLE_AI_OK" in codes
    assert rep.vpn_score >= 95
    assert [p.id for p in rep.platforms] == ["gemini"]
