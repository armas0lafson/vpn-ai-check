from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, unquote_plus, urlparse

import httpx

from .models import AuditReport
from .probes import BROWSER_UA, LogCallback

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"

LOCATION_PATTERNS: list[tuple[str, str]] = [
    ("US", r"🇺🇸|\b(us|usa|united states|new york|dallas|los angeles|miami|chicago|seattle|ashburn)\b|сша|америк"),
    ("NL", r"🇳🇱|\b(nl|netherlands|amsterdam|holland)\b|нидерланд|голланд"),
    ("DE", r"🇩🇪|\b(de|germany|frankfurt|berlin|munich|falkenstein)\b|герман|франкфурт"),
    ("GB", r"🇬🇧|\b(gb|uk|london|britain|england)\b|великобритан|лондон|англи"),
    ("FI", r"🇫🇮|\b(fi|finland|helsinki)\b|финлянд|хельсинк"),
    ("PL", r"🇵🇱|\b(pl|poland|warsaw)\b|польш|варшав"),
    ("FR", r"🇫🇷|\b(fr|france|paris)\b|франц|париж"),
    ("SE", r"🇸🇪|\b(se|sweden|stockholm)\b|швец|стокгольм"),
    ("CH", r"🇨🇭|\b(ch|switzerland|zurich)\b|швейцар|цюрих"),
    ("AT", r"🇦🇹|\b(at|austria|vienna)\b|австри|вен"),
    ("CZ", r"🇨🇿|\b(cz|czech|prague)\b|чехи|праг"),
    ("TR", r"🇹🇷|\b(tr|turkey|istanbul)\b|турц|стамбул"),
    ("SG", r"🇸🇬|\b(sg|singapore)\b|сингапур"),
    ("JP", r"🇯🇵|\b(jp|japan|tokyo)\b|япон|токио"),
    ("CA", r"🇨🇦|\b(ca|canada|toronto|montreal)\b|канад|торонто"),
    ("AL", r"🇦🇱|\b(al|albania|tirana)\b|албан"),
    ("MD", r"🇲🇩|\b(md|moldova|chisinau)\b|молдов"),
    ("KZ", r"🇰🇿|\b(kz|kazakhstan|almaty)\b|казахстан|алмат"),
    ("BY", r"🇧🇾|\b(by|belarus|minsk)\b|беларус|минск"),
    ("LV", r"🇱🇻|\b(lv|latvia|riga)\b|латви|риг"),
    ("EE", r"🇪🇪|\b(ee|estonia|tallinn)\b|эстон|таллин"),
    ("UA", r"🇺🇦|\b(ua|ukraine|kyiv)\b|украин|киев"),
    ("HK", r"🇭🇰|\b(hk|hong kong)\b|гонконг"),
    ("AE", r"🇦🇪|\b(ae|uae|dubai)\b|оаэ|дубай"),
    ("IL", r"🇮🇱|\b(il|israel|tel aviv)\b|израил"),
]


INFO_BANNER_RE = re.compile(
    r"(hwid|app not supported|поддержк|обатитесь|обратитесь|недоступ|истек|expired|support|t\.me/|обновите|инфо|осталось|трафик|подписк|blocked|error)",
    flags=re.IGNORECASE,
)


def is_info_dummy_node(name: str, host: str, port: int) -> bool:
    """Detect informational placeholder entries (e.g. 'HWID disabled', 'App not supported', 0.0.0.0:1, 127.0.0.1:1)."""
    if host in ("127.0.0.1", "0.0.0.0", "localhost", "::1", "custom-json") or port <= 1:
        if host != "custom-json" or INFO_BANNER_RE.search(name or ""):
            return True
    if INFO_BANNER_RE.search(name or ""):
        return True
    return False


@dataclass
class ParsedNode:
    name: str
    protocol: str
    host: str
    port: int
    raw: str
    details: dict[str, Any]
    location_hint: str = "OTHER"
    is_info_dummy: bool = False
    server_description: str = ""
    proto_badge: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "protocol": self.protocol,
            "host": self.host,
            "port": self.port,
            "location_hint": self.location_hint,
            "is_info_dummy": self.is_info_dummy,
            "server_description": self.server_description,
            "proto_badge": self.proto_badge or self.protocol.upper(),
            "raw": self.raw,
        }


def detect_location_hint(name: str, host: str = "") -> str:
    haystack = f"{name} {host}".lower()
    for code, pat in LOCATION_PATTERNS:
        if re.search(pat, haystack, flags=re.IGNORECASE):
            return code
    return host.split(".")[0].upper()[:8] if host else "OTHER"


def extract_brand_from_url(url: str) -> str:
    """Extract clean human-readable provider name from a subscription URL (e.g. sub.pandaonline.org -> PandaOnline)."""
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return ""
    if not host:
        return ""
    parts = [p for p in host.split(".") if p]
    # Strip common subscription subdomains
    skip_sub = {"sub", "subs", "api", "vpn", "panel", "s", "my", "get", "www", "node", "cdn", "link", "app"}
    core = parts[-2] if len(parts) >= 2 else parts[0]
    if core in skip_sub and len(parts) >= 3:
        core = parts[-3]
    cleaned = re.sub(r"[^a-zA-Z0-9а-яА-Я-]+", " ", core).strip()
    if not cleaned:
        return host
    return cleaned[0].upper() + cleaned[1:]


def _decode_header_title(val: str | None) -> str | None:
    if not val:
        return None
    v = val.strip()
    if v.lower().startswith("base64:"):
        try:
            return _decode_b64_text(v[7:]).strip()
        except Exception:
            return None
    return unquote(v).strip() or None


def _parse_subscription_userinfo(header_val: str | None) -> dict[str, Any] | None:
    """Parse standard subscription-userinfo header: upload=..; download=..; total=..; expire=.."""
    if not header_val:
        return None
    kv: dict[str, int] = {}
    for part in header_val.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            try:
                kv[k.strip().lower()] = int(float(v.strip()))
            except ValueError:
                continue
    if not kv:
        return None

    used_bytes = kv.get("upload", 0) + kv.get("download", 0)
    total_bytes = kv.get("total", 0)
    expire_ts = kv.get("expire", 0)

    info: dict[str, Any] = {
        "used_gb": round(used_bytes / (1024**3), 2),
        "total_gb": round(total_bytes / (1024**3), 2) if total_bytes > 0 else None,
        "remaining_gb": round(max(0, total_bytes - used_bytes) / (1024**3), 2) if total_bytes > 0 else None,
        "expire_iso": None,
        "days_left": None,
    }
    if expire_ts > 0:
        dt = datetime.fromtimestamp(expire_ts, tz=timezone.utc)
        info["expire_iso"] = dt.strftime("%Y-%m-%d")
        info["days_left"] = max(0, int((expire_ts - time.time()) / 86400))
    return info


def _pad_b64(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    rem = len(s) % 4
    if rem:
        s += "=" * (4 - rem)
    return s


def _decode_b64_text(s: str) -> str:
    return base64.b64decode(_pad_b64(s)).decode("utf-8", errors="replace")


def _parse_json_config_node(obj: dict[str, Any]) -> ParsedNode:
    host = "custom-json"
    port = 0
    proto = "json"
    security = ""
    network = ""
    outbounds = obj.get("outbounds") or []
    if outbounds and isinstance(outbounds, list):
        first = outbounds[0]
        proto = str(first.get("protocol") or first.get("type") or "json")
        ss = first.get("streamSettings") or {}
        security = str(ss.get("security") or "")
        network = str(ss.get("network") or "")
        vnext = (first.get("settings") or {}).get("vnext") or []
        if vnext:
            host = str(vnext[0].get("address", host))
            port = int(vnext[0].get("port", 0))
        elif first.get("server"):
            host = str(first["server"])
            port = int(first.get("server_port", 0))
        elif (first.get("settings") or {}).get("address"):
            host = str(first["settings"]["address"])
            port = int(first["settings"].get("port", 0))
    name = str(obj.get("remarks") or f"JSON ({proto})")
    meta = obj.get("meta") if isinstance(obj.get("meta"), dict) else {}
    desc = str((meta or {}).get("serverDescription") or "").strip()
    badge_parts = [p.upper() for p in (proto, network, security, "JSON") if p]
    node = ParsedNode(
        name=name,
        protocol="raw_json",
        host=host,
        port=port,
        raw=json.dumps(obj, ensure_ascii=False),
        details={"json": obj},
        location_hint=detect_location_hint(name, host),
        server_description=desc,
        proto_badge=" · ".join(badge_parts),
    )
    node.is_info_dummy = is_info_dummy_node(node.name, node.host, node.port)
    return node


def parse_share_uri(uri: str) -> ParsedNode:
    raw = uri.strip()
    if raw.startswith("{"):
        return _parse_json_config_node(json.loads(raw))

    lower = raw.lower()
    if lower.startswith("vmess://"):
        body = json.loads(_decode_b64_text(raw[8:]))
        name = str(body.get("ps") or f"VMess {body.get('add')}")
        host = str(body["add"])
        return ParsedNode(
            name=name,
            protocol="vmess",
            host=host,
            port=int(body["port"]),
            raw=raw,
            details=body,
            location_hint=detect_location_hint(name, host),
        )

    if lower.startswith("vless://"):
        u = urlparse(raw)
        qs = {k: v[0] for k, v in parse_qs(u.query).items()}
        name = unquote_plus(u.fragment) if u.fragment else f"VLESS {u.hostname}"
        host = u.hostname or ""
        return ParsedNode(
            name=name,
            protocol="vless",
            host=host,
            port=int(u.port or 443),
            raw=raw,
            details={"uuid": unquote(u.username or ""), "params": qs},
            location_hint=detect_location_hint(name, host),
        )

    if lower.startswith("trojan://"):
        u = urlparse(raw)
        qs = {k: v[0] for k, v in parse_qs(u.query).items()}
        name = unquote_plus(u.fragment) if u.fragment else f"Trojan {u.hostname}"
        host = u.hostname or ""
        return ParsedNode(
            name=name,
            protocol="trojan",
            host=host,
            port=int(u.port or 443),
            raw=raw,
            details={"password": unquote(u.username or ""), "params": qs},
            location_hint=detect_location_hint(name, host),
        )

    if lower.startswith("hy2://") or lower.startswith("hysteria2://"):
        norm = "https://" + raw.split("://", 1)[1]
        u = urlparse(norm)
        qs = {k: v[0] for k, v in parse_qs(u.query).items()}
        name = unquote_plus(u.fragment) if u.fragment else f"Hysteria2 {u.hostname}"
        auth = unquote(u.username or "")
        if u.password:
            auth = f"{auth}:{unquote(u.password)}"
        host = u.hostname or ""
        return ParsedNode(
            name=name,
            protocol="hysteria2",
            host=host,
            port=int(u.port or 443),
            raw=raw,
            details={"auth": auth, "params": qs},
            location_hint=detect_location_hint(name, host),
        )

    if lower.startswith("ss://"):
        rest = raw[5:]
        frag = ""
        if "#" in rest:
            rest, frag = rest.split("#", 1)
            frag = unquote_plus(frag)
        if "?" in rest:
            rest = rest.split("?", 1)[0]
        if "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = _decode_b64_text(userinfo)
            method, password = userinfo.split(":", 1)
            host, port_s = hostport.rsplit(":", 1)
        else:
            decoded = _decode_b64_text(rest)
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)
            host, port_s = hostport.rsplit(":", 1)
        clean_host = host.strip("[]")
        name = frag or f"SS {clean_host}"
        return ParsedNode(
            name=name,
            protocol="ss",
            host=clean_host,
            port=int(port_s),
            raw=raw,
            details={"method": method, "password": password},
            location_hint=detect_location_hint(name, clean_host),
        )

    raise ValueError("Неподдерживаемый формат ключа. Поддерживаются: vless://, vmess://, trojan://, ss://, hy2://, подписка https:// или JSON.")


def select_default_unique_locations(nodes: list[ParsedNode], max_default: int = 10) -> list[int]:
    """Select up to max_default indices prioritizing real (non-dummy) unique locations."""
    selected: list[int] = []
    seen_locs: set[str] = set()
    for idx, n in enumerate(nodes):
        if n.is_info_dummy:
            continue
        if len(selected) >= max_default:
            break
        if n.location_hint not in seen_locs:
            seen_locs.add(n.location_hint)
            selected.append(idx)
    if len(selected) < min(max_default, sum(1 for n in nodes if not n.is_info_dummy)):
        for idx, n in enumerate(nodes):
            if n.is_info_dummy:
                continue
            if len(selected) >= max_default:
                break
            if idx not in selected:
                selected.append(idx)
    return selected


async def parse_subscription_with_meta(input_text: str, proxy: str | None = None) -> dict[str, Any]:
    """Parse key(s), JSON object/array, or subscription URL with full Happ/Remnawave metadata & clean dummy separation."""
    text = input_text.strip()
    empty_res: dict[str, Any] = {
        "provider_name": "",
        "announce": None,
        "support_url": None,
        "web_page_url": None,
        "update_interval_hours": None,
        "hwid_required": False,
        "userinfo": None,
        "has_routing_rules": False,
        "hwid_warning": None,
        "info_notices": [],
        "nodes": [],
        "default_selected": [],
    }
    if not text:
        return empty_res

    provider_name = ""
    announce: str | None = None
    support_url: str | None = None
    web_page_url: str | None = None
    update_interval_hours: int | None = None
    hwid_required = False
    userinfo: dict[str, Any] | None = None
    has_routing = False
    source_url: str | None = None

    def _extract_nodes_from_body(body_str: str) -> tuple[list[ParsedNode], bool]:
        found_routing = "rules:" in body_str
        extracted: list[ParsedNode] = []
        s = body_str.strip()
        if s.startswith("["):
            try:
                arr = json.loads(s)
                if isinstance(arr, list):
                    for item in arr:
                        if isinstance(item, dict):
                            if (item.get("routing") or {}).get("rules"):
                                found_routing = True
                            extracted.append(_parse_json_config_node(item))
                    return extracted, found_routing
            except Exception:
                pass
        if s.startswith("{"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    if (obj.get("routing") or {}).get("rules"):
                        found_routing = True
                    return [_parse_json_config_node(obj)], found_routing
            except Exception:
                pass
        for line in s.splitlines():
            ln = line.strip()
            if not ln:
                continue
            if any(ln.lower().startswith(p) for p in ("vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://")):
                try:
                    nd = parse_share_uri(ln)
                    nd.is_info_dummy = is_info_dummy_node(nd.name, nd.host, nd.port)
                    extracted.append(nd)
                except Exception:
                    continue
        return extracted, found_routing

    if text.startswith("http://") or text.startswith("https://"):
        source_url = text
        provider_name = extract_brand_from_url(text)
        ua_candidates = [
            ("v2rayN", {"User-Agent": "v2rayN/7.0"}),
            ("FlClash", {"User-Agent": "FlClash/0.8.72"}),
            ("Happ", {"User-Agent": "Happ/2.4.0"}),
        ]
        chosen_body = ""
        chosen_hdrs: dict[str, str] = {}
        async with httpx.AsyncClient(proxy=proxy, timeout=12.0, follow_redirects=True) as client:
            for _ua_name, hdr_req in ua_candidates:
                resp = await client.get(text, headers=hdr_req)
                resp.raise_for_status()
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                raw_b = resp.text.strip()
                dec_b = raw_b
                if not dec_b.startswith(("[", "{")) and "://" not in dec_b and not dec_b.startswith("proxies:"):
                    try:
                        dec_b = _decode_b64_text(dec_b)
                    except Exception:
                        pass
                probe_nodes, _ = _extract_nodes_from_body(dec_b)
                chosen_body = dec_b
                chosen_hdrs = hdrs
                if any(not n.is_info_dummy for n in probe_nodes):
                    break

        title = _decode_header_title(chosen_hdrs.get("profile-title"))
        if title:
            provider_name = title
        elif "content-disposition" in chosen_hdrs:
            m = re.search(r'filename="?([^";]+)"?', chosen_hdrs["content-disposition"])
            if m:
                provider_name = unquote(m.group(1)).rsplit(".", 1)[0]

        announce = _decode_header_title(chosen_hdrs.get("announce"))
        support_url = chosen_hdrs.get("support-url")
        web_page_url = chosen_hdrs.get("profile-web-page-url") or chosen_hdrs.get("subscription-renew-url")
        if chosen_hdrs.get("profile-update-interval"):
            try:
                update_interval_hours = int(float(chosen_hdrs["profile-update-interval"]))
            except ValueError:
                pass
        hwid_required = (
            chosen_hdrs.get("subscription-always-hwid-enable", "").lower() == "true"
            or chosen_hdrs.get("x-hwid-not-supported", "").lower() == "true"
        )
        userinfo = _parse_subscription_userinfo(chosen_hdrs.get("subscription-userinfo"))
        has_routing = any(k in chosen_hdrs for k in ("routing", "routing-enable", "happ-routing"))
        text = chosen_body

    all_parsed, body_routing = _extract_nodes_from_body(text)
    has_routing = has_routing or body_routing

    # Cleanly separate informational dummy entries from real testable VPN servers!
    real_nodes = [n for n in all_parsed if not n.is_info_dummy]
    info_notices = [n.name for n in all_parsed if n.is_info_dummy and n.name]

    hwid_warning = None
    if not real_nodes and (hwid_required or info_notices):
        hwid_warning = (
            "У этой подписки включена защита HWID (привязка к устройству в официальном клиенте Happ/FlClash), "
            "поэтому сервер отдал только витрину и заглушку. Чтобы протестировать этот VPN: "
            "1) подключитесь в вашем клиенте и нажмите «Проверить подключение» во вкладке «Аудит сети», "
            "или 2) экспортируйте JSON / ключ vless:// из клиента и вставьте его сюда."
        )

    if not provider_name and real_nodes:
        provider_name = extract_brand_from_url(f"https://{real_nodes[0].host}") or real_nodes[0].name

    return {
        "provider_name": provider_name,
        "source_url": source_url,
        "announce": announce,
        "support_url": support_url,
        "web_page_url": web_page_url,
        "update_interval_hours": update_interval_hours,
        "hwid_required": hwid_required,
        "userinfo": userinfo,
        "has_routing_rules": has_routing,
        "hwid_warning": hwid_warning,
        "info_notices": info_notices,
        "nodes": real_nodes,
        "default_selected": select_default_unique_locations(real_nodes, max_default=10),
    }


async def parse_subscription_or_keys(input_text: str, proxy: str | None = None) -> list[ParsedNode]:
    res = await parse_subscription_with_meta(input_text, proxy=proxy)
    return res["nodes"]


def build_xray_config(node: ParsedNode, socks_port: int) -> dict[str, Any]:
    inbound = {
        "tag": "sandbox-in",
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": True},
    }

    if node.protocol == "raw_json":
        cfg = json.loads(json.dumps(node.details["json"]))
        cfg["inbounds"] = [inbound]
        cfg["log"] = {"loglevel": "warning"}
        return cfg

    outbound: dict[str, Any]
    if node.protocol == "vless":
        p = node.details["params"]
        sec = p.get("security", "none")
        net = p.get("type", "tcp")
        stream: dict[str, Any] = {"network": net, "security": sec}
        if sec == "reality":
            stream["realitySettings"] = {
                "serverName": p.get("sni", node.host),
                "fingerprint": p.get("fp", "chrome"),
                "publicKey": p.get("pbk", ""),
                "shortId": p.get("sid", ""),
                "spiderX": p.get("spx", "/"),
            }
        elif sec == "tls":
            stream["tlsSettings"] = {
                "serverName": p.get("sni", node.host),
                "fingerprint": p.get("fp", "chrome"),
                "allowInsecure": p.get("allowInsecure", "0") in ("1", "true"),
            }
        if net == "ws":
            stream["wsSettings"] = {"path": p.get("path", "/"), "headers": {"Host": p.get("host", p.get("sni", node.host))}}
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": p.get("serviceName", "")}
        elif net == "xhttp":
            stream["xhttpSettings"] = {"path": p.get("path", "/"), "host": p.get("host", "")}
        outbound = {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": node.host,
                    "port": node.port,
                    "users": [{
                        "id": node.details["uuid"],
                        "encryption": p.get("encryption", "none"),
                        "flow": p.get("flow", ""),
                    }],
                }]
            },
            "streamSettings": stream,
        }
    elif node.protocol == "trojan":
        p = node.details["params"]
        sec = p.get("security", "tls")
        net = p.get("type", "tcp")
        stream = {"network": net, "security": sec}
        if sec == "tls":
            stream["tlsSettings"] = {
                "serverName": p.get("sni", node.host),
                "fingerprint": p.get("fp", "chrome"),
                "allowInsecure": p.get("allowInsecure", "0") in ("1", "true"),
            }
        if net == "ws":
            stream["wsSettings"] = {"path": p.get("path", "/"), "headers": {"Host": p.get("host", node.host)}}
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": p.get("serviceName", "")}
        outbound = {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {"servers": [{"address": node.host, "port": node.port, "password": node.details["password"]}]},
            "streamSettings": stream,
        }
    elif node.protocol == "vmess":
        b = node.details
        net = b.get("net", "tcp")
        tls = b.get("tls", "")
        stream = {"network": net, "security": "tls" if tls == "tls" else "none"}
        if tls == "tls":
            stream["tlsSettings"] = {"serverName": b.get("sni") or b.get("host") or node.host, "allowInsecure": True}
        if net == "ws":
            stream["wsSettings"] = {"path": b.get("path", "/"), "headers": {"Host": b.get("host", node.host)}}
        outbound = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": node.host,
                    "port": node.port,
                    "users": [{"id": b["id"], "alterId": int(b.get("aid", 0)), "security": b.get("scy", "auto")}],
                }]
            },
            "streamSettings": stream,
        }
    elif node.protocol == "ss":
        outbound = {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": node.host,
                    "port": node.port,
                    "method": node.details["method"],
                    "password": node.details["password"],
                }]
            },
        }
    else:
        raise ValueError(f"Xray sandbox builder does not directly support protocol '{node.protocol}' — use sing-box.")

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [inbound],
        "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}],
    }


def build_singbox_config(node: ParsedNode, socks_port: int) -> dict[str, Any]:
    inbounds = [{"type": "socks", "tag": "sandbox-in", "listen": "127.0.0.1", "listen_port": socks_port}]

    if node.protocol == "hysteria2":
        p = node.details["params"]
        out: dict[str, Any] = {
            "type": "hysteria2",
            "tag": "proxy",
            "server": node.host,
            "server_port": node.port,
            "password": node.details["auth"],
            "tls": {
                "enabled": True,
                "server_name": p.get("sni", node.host),
                "insecure": p.get("insecure", "0") in ("1", "true"),
            },
        }
        if p.get("obfs"):
            out["obfs"] = {"type": p["obfs"], "password": p.get("obfs-password", "")}
    elif node.protocol == "vless":
        p = node.details["params"]
        sec = p.get("security", "none")
        out = {
            "type": "vless",
            "tag": "proxy",
            "server": node.host,
            "server_port": node.port,
            "uuid": node.details["uuid"],
        }
        if p.get("flow"):
            out["flow"] = p["flow"]
        if sec in ("tls", "reality"):
            tls_obj: dict[str, Any] = {
                "enabled": True,
                "server_name": p.get("sni", node.host),
                "utls": {"enabled": True, "fingerprint": p.get("fp", "chrome")},
            }
            if sec == "reality":
                tls_obj["reality"] = {
                    "enabled": True,
                    "public_key": p.get("pbk", ""),
                    "short_id": p.get("sid", ""),
                }
            out["tls"] = tls_obj
    elif node.protocol == "trojan":
        p = node.details["params"]
        out = {
            "type": "trojan",
            "tag": "proxy",
            "server": node.host,
            "server_port": node.port,
            "password": node.details["password"],
            "tls": {
                "enabled": True,
                "server_name": p.get("sni", node.host),
                "insecure": p.get("allowInsecure", "0") in ("1", "true"),
            },
        }
    elif node.protocol == "ss":
        out = {
            "type": "shadowsocks",
            "tag": "proxy",
            "server": node.host,
            "server_port": node.port,
            "method": node.details["method"],
            "password": node.details["password"],
        }
    else:
        raise ValueError(f"sing-box builder does not support protocol '{node.protocol}'")

    return {
        "log": {"level": "warn"},
        "inbounds": inbounds,
        "outbounds": [out, {"type": "direct", "tag": "direct"}],
    }


def discover_cores() -> dict[str, str | None]:
    found: dict[str, str | None] = {"xray": None, "sing_box": None}
    exe_ext = ".exe" if os.name == "nt" else ""
    targets = {"xray": f"xray{exe_ext}", "sing_box": f"sing-box{exe_ext}"}

    for key, fname in targets.items():
        local_p = BIN_DIR / fname
        if local_p.is_file():
            found[key] = str(local_p)
            continue
        in_path = shutil.which(fname)
        if in_path:
            found[key] = in_path

    if os.name == "nt" and (not found["xray"] or not found["sing_box"]):
        home = Path.home()
        search_roots = [
            home / "Desktop" / "ВПН",
            home / "Desktop" / "VPN",
            Path(os.environ.get("LOCALAPPDATA", "")),
            Path(os.environ.get("APPDATA", "")),
        ]
        for root in search_roots:
            if not root or not root.exists():
                continue
            for key, fname in targets.items():
                if found[key]:
                    continue
                patterns = [f"*/{fname}", f"*/*/{fname}", f"*/*/*/{fname}", f"*/*/*/*/{fname}"]
                matches: list[Path] = []
                for pat in patterns:
                    matches.extend(root.glob(pat))
                if matches:
                    best = max(matches, key=lambda p: (p.stat().st_mtime, p.stat().st_size))
                    found[key] = str(best)

    return found


async def download_official_xray_core(proxy: str | None = None) -> dict[str, Any]:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    api_url = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
    async with httpx.AsyncClient(proxy=proxy, timeout=30.0, follow_redirects=True) as client:
        rel = await client.get(api_url, headers={"User-Agent": "vpn-ai-check/1.0"})
        rel.raise_for_status()
        data = rel.json()
        asset_name = "Xray-windows-64.zip" if os.name == "nt" else "Xray-linux-64.zip"
        asset = next((a for a in data.get("assets", []) if a["name"] == asset_name), None)
        if not asset:
            return {"ok": False, "error": f"Не найден релиз {asset_name}"}
        dl = await client.get(asset["browser_download_url"])
        dl.raise_for_status()

    zip_path = BIN_DIR / asset_name
    zip_path.write_bytes(dl.content)
    exe_name = "xray.exe" if os.name == "nt" else "xray"
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.namelist():
            if member.lower() == exe_name:
                target = BIN_DIR / exe_name
                target.write_bytes(zf.read(member))
                break
    zip_path.unlink(missing_ok=True)
    return {"ok": True, "version": data.get("tag_name"), "path": str(BIN_DIR / exe_name)}


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def _wait_for_port(port: int, proc: subprocess.Popen[bytes], timeout: float = 4.5) -> None:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if proc.poll() is not None:
            err = (proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else "").strip()
            raise RuntimeError(f"Ядро завершилось с кодом {proc.returncode}: {err[:240]}")
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=0.25)
            writer.close()
            await writer.wait_closed()
            return
        except Exception:
            await asyncio.sleep(0.15)
    raise RuntimeError(f"Локальный порт песочницы 127.0.0.1:{port} не поднялся за {timeout}с")


async def run_light_speed_test(proxy_url: str, max_bytes: int = 4_000_000) -> dict[str, Any]:
    """Lightweight streaming speed test with multi-CDN fallback (Red-Team Fix #5: survives blocked speedtest domains)."""
    sources = [
        ("Cloudflare", f"https://speed.cloudflare.com/__down?bytes={max_bytes}"),
        ("Hetzner CDN", "https://ash-speed.hetzner.com/100MB.bin"),
        ("OVH Proof", "https://proof.ovh.net/files/10Mb.dat"),
    ]
    errors: list[str] = []
    for src_name, url in sources:
        started = time.perf_counter()
        ttfb_ms: int | None = None
        total = 0
        try:
            async with httpx.AsyncClient(proxy=proxy_url, timeout=12.0, headers={"User-Agent": BROWSER_UA}) as client:
                async with client.stream("GET", url) as resp:
                    resp.raise_for_status()
                    async for chunk in resp.aiter_bytes(chunk_size=65536):
                        if ttfb_ms is None:
                            ttfb_ms = int((time.perf_counter() - started) * 1000)
                        total += len(chunk)
                        if total >= max_bytes:
                            break
            elapsed = max(0.05, time.perf_counter() - started)
            mbps = round((total * 8) / (elapsed * 1_000_000), 2)
            return {
                "ok": True,
                "source": src_name,
                "mbps": mbps,
                "ttfb_ms": ttfb_ms,
                "bytes": total,
                "elapsed_sec": round(elapsed, 2),
            }
        except Exception as exc:
            errors.append(f"{src_name}: {str(exc)[:60]}")

    return {
        "ok": False,
        "blocked_by_provider": True,
        "note": "Спидтест-домены ограничены правилами провайдера (без штрафа к баллу).",
        "error": "; ".join(errors[:2]),
    }


async def run_sandbox_audit(
    *,
    key_or_json: str,
    label: str = "",
    provider_name: str = "",
    target_scope: str = "full",
    online_reputation: bool = False,
    run_speed_test: bool = True,
    price_amount: float | None = None,
    price_currency: str = "RUB",
    save_history: bool = True,
    on_log: LogCallback | None = None,
    audit_fn: Any = None,
) -> dict[str, Any]:
    async def emit(level: str, tag: str, msg: str) -> None:
        if on_log is not None:
            await on_log(level, tag, msg)

    node = parse_share_uri(key_or_json)
    cores = discover_cores()

    use_singbox = node.protocol == "hysteria2"
    if use_singbox:
        core_path = cores["sing_box"]
        if not core_path:
            raise RuntimeError("Для ключа Hysteria2 требуется sing-box.exe (не найден локально).")
        core_kind = "sing-box"
    else:
        core_path = cores["xray"] or cores["sing_box"]
        if not core_path:
            raise RuntimeError("Не найдено локальное ядро xray.exe или sing-box.exe. Нажмите «Скачать Xray-core».")
        core_kind = "xray" if core_path == cores["xray"] else "sing-box"

    port = _find_free_port()
    await emit(
        "info",
        "SANDBOX",
        f"Поднимаем изолированный {core_kind} на 127.0.0.1:{port} для «{node.name}» ({node.protocol}://{node.host}:{node.port})...",
    )

    cfg = build_singbox_config(node, port) if core_kind == "sing-box" else build_xray_config(node, port)

    tmp_file = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    tmp_path = tmp_file.name
    try:
        json.dump(cfg, tmp_file, ensure_ascii=False, indent=2)
        tmp_file.close()

        cmd = [core_path, "run", "-c", tmp_path]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=creationflags,
        )
        try:
            await _wait_for_port(port, proc)
            proxy_url = f"socks5://127.0.0.1:{port}"
            await emit("ok", "SANDBOX", f"Песочница активна ({proxy_url}) — быстрый pre-flight тест (3.5с)...")

            # Fast pre-flight liveness check so dead/dummy nodes fail in 3.5s instead of hanging 45s!
            preflight_ok = False
            try:
                async with httpx.AsyncClient(proxy=proxy_url, timeout=3.5) as pf_client:
                    pf_resp = await pf_client.get("https://1.1.1.1/cdn-cgi/trace")
                    preflight_ok = pf_resp.status_code == 200 and "ip=" in pf_resp.text
            except Exception:
                preflight_ok = False

            if not preflight_ok:
                raise RuntimeError(f"Узел «{node.name}» ({node.host}:{node.port}) не отвечает через туннель (pre-flight 3.5с).")

            effective_label = label.strip() or f"[DEMO] {node.name}"
            effective_provider = provider_name.strip() or extract_brand_from_url(f"https://{node.host}") or node.name
            report: AuditReport = await audit_fn(
                label=effective_label,
                provider_name=effective_provider,
                proxy=proxy_url,
                sandbox_mode=True,
                target_scope=target_scope,
                online_reputation=online_reputation,
                price_amount=price_amount,
                price_currency=price_currency,
                save_history=save_history,
                on_log=on_log,
            )

            speed: dict[str, Any] | None = None
            if run_speed_test and target_scope == "full" and report.primary_ai_ip:
                await emit("info", "SPEED", "Лёгкий замер скорости (4 МБ, fallback Cloudflare → Hetzner → OVH)...")
                speed = await run_light_speed_test(proxy_url)
                if speed.get("ok"):
                    report.speed_mbps = speed["mbps"]
                    report.speed_note = f"{speed['source']} ({speed['ttfb_ms']} мс TTFB)"
                    await emit("ok", "SPEED", f"Скорость ({speed['source']}): {speed['mbps']} Мбит/с | TTFB: {speed['ttfb_ms']} мс")
                else:
                    report.speed_note = speed.get("note")
                    await emit("info", "SPEED", speed.get("note") or f"Спидтест пропущен: {speed.get('error')}")

            return {
                "node": node.to_dict(),
                "core_used": core_kind,
                "speed": speed,
                "report": report,
            }
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
            await emit("dim", "SANDBOX", f"Временный процесс {core_kind} (порт {port}) остановлен.")
    finally:
        try:
            Path(tmp_path).unlink(missing_ok=True)
        except Exception:
            pass


async def run_batch_sandbox_audit(
    *,
    raw_keys: list[str],
    provider_name: str,
    target_scope: str = "full",
    has_routing_rules: bool = False,
    online_reputation: bool = False,
    run_speed_test: bool = True,
    price_amount: float | None = None,
    price_currency: str = "RUB",
    on_log: LogCallback | None = None,
    audit_fn: Any = None,
    store: Any = None,
) -> dict[str, Any]:
    """Multi-node provider audit: tests each selected location and builds the Best-Node Matrix + 5 DxOMark subscores."""
    from .scoring import compute_geo_subscore, compute_preset_score

    async def emit(level: str, tag: str, msg: str) -> None:
        if on_log is not None:
            await on_log(level, tag, msg)

    total = len(raw_keys)
    await emit(
        "info",
        "BATCH",
        f"Мульти-аудит «{provider_name}» [режим {target_scope.upper()}]: {total} локаций (по 2 параллельно)...",
    )

    sem = asyncio.Semaphore(2)

    async def _run_one(idx: int, raw_key: str) -> dict[str, Any]:
        async with sem:
            node = parse_share_uri(raw_key)
            await emit("info", "BATCH", f"[{idx + 1}/{total}] Старт узла: {node.name} ({node.location_hint})...")
            try:
                res = await run_sandbox_audit(
                    key_or_json=raw_key,
                    label=f"{provider_name} · {node.name}",
                    provider_name=provider_name,
                    target_scope=target_scope,
                    online_reputation=online_reputation,
                    run_speed_test=run_speed_test and target_scope == "full",
                    price_amount=None,
                    save_history=True,
                    on_log=None,
                    audit_fn=audit_fn,
                )
                rep: AuditReport = res["report"]
                if store is not None and rep.speed_mbps is not None:
                    store.save(rep)
                sub = rep.subscores or {}
                ai_avg = sub.get("ai", rep.vpn_score)
                stream_avg = sub.get("streaming", rep.vpn_score)
                comm_avg = next((p.rule_score for p in rep.platforms if p.id == "amazon"), rep.vpn_score)
                alive = bool(rep.primary_ai_ip and any(s.ok for s in rep.services if s.group != "ru_direct"))
                spd_str = f"{rep.speed_mbps} Mbps" if rep.speed_mbps else "—"
                await emit(
                    "ok" if alive else "fail",
                    "BATCH",
                    f"[{idx + 1}/{total}] {node.name:<22} -> VPN {rep.vpn_score}/100 | {rep.primary_ai_country or '?'} | {rep.median_latency_ms or '?'}ms | {spd_str}",
                )
                return {
                    "ok": alive,
                    "audit_id": rep.id,
                    "node": node.to_dict(),
                    "vpn_score": rep.vpn_score,
                    "country": rep.primary_ai_country,
                    "ip": rep.primary_ai_ip,
                    "median_latency_ms": rep.median_latency_ms,
                    "speed_mbps": rep.speed_mbps,
                    "ai_score": ai_avg,
                    "streaming_score": stream_avg,
                    "commerce_score": comm_avg,
                    "report": rep,
                }
            except Exception as exc:
                await emit("fail", "BATCH", f"[{idx + 1}/{total}] {node.name} -> ОШИБКА: {str(exc)[:90]}")
                return {
                    "ok": False,
                    "audit_id": None,
                    "node": node.to_dict(),
                    "vpn_score": 0,
                    "error": str(exc)[:140],
                    "report": None,
                }

    node_results = list(await asyncio.gather(*[_run_one(i, k) for i, k in enumerate(raw_keys)]))
    alive_items = [r for r in node_results if r["ok"] and r["report"] is not None]

    best_ai = max(alive_items, key=lambda x: (x["ai_score"], -(x["median_latency_ms"] or 9999)), default=None)
    best_stream = max(alive_items, key=lambda x: (x["streaming_score"], -(x["median_latency_ms"] or 9999)), default=None)
    best_comm = max(alive_items, key=lambda x: (x["commerce_score"], x["vpn_score"]), default=None)
    fastest_ping = min(
        [x for x in alive_items if x.get("median_latency_ms") is not None],
        key=lambda x: x["median_latency_ms"],
        default=None,
    )
    fastest_speed = max(
        [x for x in alive_items if x.get("speed_mbps") is not None],
        key=lambda x: x["speed_mbps"],
        default=None,
    )

    def _brief(item: dict[str, Any] | None) -> dict[str, Any] | None:
        if not item:
            return None
        return {
            "audit_id": item["audit_id"],
            "name": item["node"]["name"],
            "country": item.get("country"),
            "vpn_score": item["vpn_score"],
            "ai_score": item.get("ai_score"),
            "streaming_score": item.get("streaming_score"),
            "commerce_score": item.get("commerce_score"),
            "median_latency_ms": item.get("median_latency_ms"),
            "speed_mbps": item.get("speed_mbps"),
        }

    # 5-component DxOMark Provider Subscores (best node per category, never penalizes small quality VPNs!)
    unique_countries = len({x["country"] for x in alive_items if x.get("country")})
    if alive_items:
        provider_subscores = {
            "ai": best_ai["ai_score"] if best_ai else 0,
            "streaming": best_stream["streaming_score"] if best_stream else 0,
            "ru_compat": 92 if has_routing_rules else 75,
            "purity": max(x["vpn_score"] for x in alive_items),
            "geo": compute_geo_subscore(unique_countries),
        }
        provider_score = compute_preset_score(provider_subscores, "universal")
    else:
        provider_subscores = {"ai": 0, "streaming": 0, "ru_compat": 0, "purity": 0, "geo": 0}
        provider_score = 0

    matrix = {
        "provider_name": provider_name,
        "target_scope": target_scope,
        "total_tested": total,
        "alive_count": len(alive_items),
        "unique_countries": unique_countries,
        "provider_score": provider_score,
        "subscores": provider_subscores,
        "best_ai": _brief(best_ai),
        "best_streaming": _brief(best_stream),
        "best_commerce": _brief(best_comm),
        "fastest_ping": _brief(fastest_ping),
        "fastest_speed": _brief(fastest_speed),
        "nodes": [
            {
                "ok": x["ok"],
                "audit_id": x["audit_id"],
                "name": x["node"]["name"],
                "protocol": x["node"]["protocol"],
                "country": x.get("country"),
                "vpn_score": x["vpn_score"],
                "ai_score": x.get("ai_score"),
                "streaming_score": x.get("streaming_score"),
                "median_latency_ms": x.get("median_latency_ms"),
                "speed_mbps": x.get("speed_mbps"),
                "error": x.get("error"),
            }
            for x in node_results
        ],
    }

    anchor_report: AuditReport | None = (best_ai or (alive_items[0] if alive_items else None) or {}).get("report")
    summary_report: AuditReport | None = None
    if anchor_report is not None:
        summary_report = anchor_report.model_copy(deep=True)
        summary_report.id = f"prv_{uuid.uuid4().hex[:8]}"
        summary_report.label = f"[ПРОВАЙДЕР] {provider_name} ({len(alive_items)}/{total} узлов)"
        summary_report.provider_name = provider_name
        summary_report.vpn_score = provider_score
        summary_report.score = provider_score
        summary_report.subscores = provider_subscores
        summary_report.price_amount = price_amount
        summary_report.price_currency = price_currency.upper() if price_currency.upper() in ("RUB", "USD", "EUR") else "RUB"  # type: ignore[assignment]
        if fastest_ping and fastest_ping.get("median_latency_ms"):
            summary_report.median_latency_ms = fastest_ping["median_latency_ms"]
        if fastest_speed and fastest_speed.get("speed_mbps"):
            summary_report.speed_mbps = fastest_speed["speed_mbps"]
        summary_report.nodes_summary = matrix
        if store is not None:
            store.save(summary_report)
            await emit("ok", "ARENA", f"Провайдер «{provider_name}» ({provider_score}/100, 5 субиндексов) добавлен на Арену VPN!")

    return {
        "matrix": matrix,
        "summary_report": summary_report,
    }
