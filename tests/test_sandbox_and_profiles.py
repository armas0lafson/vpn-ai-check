import asyncio
import base64
import json

from vpn_ai_check.profiles import COUNTRY_DEFAULTS, PLATFORM_URLS
from vpn_ai_check.sandbox import (
    _parse_subscription_userinfo,
    build_singbox_config,
    build_xray_config,
    extract_brand_from_url,
    parse_share_uri,
    parse_subscription_with_meta,
    select_default_unique_locations,
)
from vpn_ai_check.scoring import compute_geo_subscore, compute_preset_score
from vpn_ai_check.storage import compute_price_and_value


def test_parse_vless_reality_and_build_xray_config():
    uri = (
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443"
        "?security=reality&pbk=PUBKEY123&sni=example.com&sid=abcd&fp=firefox&flow=xtls-rprx-vision&type=tcp#DemoUS"
    )
    node = parse_share_uri(uri)
    assert node.protocol == "vless"
    assert node.name == "DemoUS"
    assert node.host == "198.51.100.10"
    assert node.port == 443

    cfg = build_xray_config(node, socks_port=18900)
    assert cfg["inbounds"][0]["port"] == 18900
    out = cfg["outbounds"][0]
    assert out["protocol"] == "vless"
    assert out["streamSettings"]["realitySettings"]["publicKey"] == "PUBKEY123"


def test_parse_hysteria2_and_build_singbox_config():
    uri = "hy2://secret-auth@203.0.113.5:8443?sni=hy2.example.com&insecure=1#DemoNL"
    node = parse_share_uri(uri)
    assert node.protocol == "hysteria2"
    assert node.name == "DemoNL"
    assert node.port == 8443

    cfg = build_singbox_config(node, socks_port=18901)
    assert cfg["inbounds"][0]["listen_port"] == 18901
    out = cfg["outbounds"][0]
    assert out["type"] == "hysteria2"
    assert out["password"] == "secret-auth"
    assert out["tls"]["server_name"] == "hy2.example.com"


def test_parse_vmess_and_shadowsocks():
    vmess_obj = {"ps": "DemoVMess", "add": "192.0.2.5", "port": "443", "id": "aaaa-bbbb", "aid": 0, "net": "ws", "tls": "tls", "host": "ws.example.com", "path": "/ws"}
    vmess_uri = "vmess://" + base64.b64encode(json.dumps(vmess_obj).encode()).decode()
    vnode = parse_share_uri(vmess_uri)
    assert vnode.protocol == "vmess"
    assert vnode.name == "DemoVMess"
    vcfg = build_xray_config(vnode, socks_port=18902)
    assert vcfg["outbounds"][0]["protocol"] == "vmess"

    ss_userinfo = base64.b64encode(b"aes-256-gcm:mypass").decode()
    ss_node = parse_share_uri(f"ss://{ss_userinfo}@198.51.100.8:8388#DemoSS")
    assert ss_node.protocol == "ss"
    assert ss_node.details["method"] == "aes-256-gcm"
    assert ss_node.details["password"] == "mypass"


def test_profile_defaults_and_urls_cover_key_platforms():
    for key in ("claude", "chatgpt", "gemini", "amazon", "paypal", "tiktok", "netflix", "discord", "github"):
        assert key in PLATFORM_URLS
    assert "US" in COUNTRY_DEFAULTS and "RU" in COUNTRY_DEFAULTS


def test_brand_extraction_userinfo_unique_locations_and_arena_value():
    assert extract_brand_from_url("https://sub.pandaonline.org/demo-token-123") == "Pandaonline"
    uinfo = _parse_subscription_userinfo("upload=1073741824; download=2147483648; total=10737418240; expire=1900000000")
    assert uinfo is not None
    assert uinfo["used_gb"] == 3.0
    assert uinfo["total_gb"] == 10.0
    assert uinfo["remaining_gb"] == 7.0
    assert uinfo["expire_iso"] is not None

    # Value index favors fair price/quality over overpriced VPN and penalizes trash VPN
    _, vi_good_cheap = compute_price_and_value(90, 200, "RUB")
    _, vi_expensive = compute_price_and_value(94, 900, "RUB")
    _, vi_trash = compute_price_and_value(25, 50, "RUB")
    assert vi_good_cheap > vi_expensive
    assert vi_good_cheap > vi_trash

    # Default unique location selector picks diverse countries up to 10
    nodes = [
        parse_share_uri(f"vless://1111@198.51.100.{i}:443#🇺🇸 US-{i}") for i in range(1, 5)
    ] + [
        parse_share_uri("vless://1111@198.51.100.10:443#🇳🇱 NL-1"),
        parse_share_uri("vless://1111@198.51.100.11:443#🇩🇪 DE-1"),
    ]
    sel = select_default_unique_locations(nodes, max_default=3)
    assert sel == [0, 4, 5]


def test_json_array_subscription_and_dummy_separation():
    json_sub = json.dumps([
        {
            "remarks": "🇳🇱 Нидерланды [Fragment]",
            "meta": {"serverDescription": "x2 10 Gbit/s | GSL Network"},
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "198.51.100.42", "port": 443, "users": [{"id": "1111"}]}]},
                    "streamSettings": {"network": "tcp", "security": "reality"},
                }
            ],
            "routing": {"rules": [{"type": "field", "domain": ["geosite:ru"], "outboundTag": "direct"}]},
        },
        {
            "remarks": "🚫 Отключена поддержка HWID · Поддержка @demo_support",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "0.0.0.0", "port": 1, "users": [{"id": "0"}]}]},
                }
            ],
        },
    ])
    res = asyncio.run(parse_subscription_with_meta(json_sub))
    assert res["has_routing_rules"] is True
    assert len(res["nodes"]) == 1
    assert res["nodes"][0].name == "🇳🇱 Нидерланды [Fragment]"
    assert res["nodes"][0].server_description == "x2 10 Gbit/s | GSL Network"
    assert "VLESS" in res["nodes"][0].proto_badge
    assert len(res["info_notices"]) == 1
    assert "HWID" in res["info_notices"][0]


def test_five_subscores_and_four_arena_presets():
    assert compute_geo_subscore(1) == 55
    assert compute_geo_subscore(4) == 75
    assert compute_geo_subscore(10) == 90
    assert compute_geo_subscore(20) == 100

    # Small AI+RU specialist vs big Netflix provider
    ai_specialist = {"ai": 96, "streaming": 40, "ru_compat": 95, "purity": 92, "geo": 55}
    netflix_giant = {"ai": 55, "streaming": 98, "ru_compat": 40, "purity": 85, "geo": 100}

    assert compute_preset_score(ai_specialist, "work_ai") > compute_preset_score(netflix_giant, "work_ai")
    assert compute_preset_score(netflix_giant, "streaming") > compute_preset_score(ai_specialist, "streaming")
    assert compute_preset_score(ai_specialist, "daily_ru") > compute_preset_score(netflix_giant, "daily_ru")
    assert 0 <= compute_preset_score(ai_specialist, "universal") <= 100
