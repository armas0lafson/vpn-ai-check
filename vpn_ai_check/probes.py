from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from typing import Any, Awaitable, Callable

import dns.resolver
import httpx

from .models import (
    DnsLeakResult,
    Ipv6LeakResult,
    OnlineReputationResult,
    QuicCheckResult,
    ServiceProbe,
)

# Countries officially restricted by OpenAI / Anthropic / Gemini
RESTRICTED_COUNTRIES = {
    "RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU", "VE", "AF", "SD", "SS", "MM",
}

CLOUDFLARE_TRACE_TARGETS: list[tuple[str, str, str, str]] = [
    ("claude_web", "Claude Web", "anthropic", "https://claude.ai/cdn-cgi/trace"),
    ("claude_api", "Anthropic API", "anthropic", "https://api.anthropic.com/cdn-cgi/trace"),
    ("claude_platform", "Claude Console", "anthropic", "https://platform.claude.com/cdn-cgi/trace"),
    ("chatgpt_web", "ChatGPT Web", "openai", "https://chatgpt.com/cdn-cgi/trace"),
    ("openai_api", "OpenAI API", "openai", "https://api.openai.com/cdn-cgi/trace"),
    ("openai_auth", "OpenAI Auth", "openai", "https://auth.openai.com/cdn-cgi/trace"),
    ("openai_sora", "Sora (OpenAI)", "openai", "https://sora.chatgpt.com/cdn-cgi/trace"),
    ("perplexity", "Perplexity", "ai_other", "https://www.perplexity.ai/cdn-cgi/trace"),
    ("grok", "Grok (xAI)", "ai_other", "https://grok.com/cdn-cgi/trace"),
    ("mistral", "Le Chat (Mistral)", "ai_other", "https://chat.mistral.ai/cdn-cgi/trace"),
    ("cloudflare", "Cloudflare 1.1.1.1", "cloudflare", "https://1.1.1.1/cdn-cgi/trace"),
]

GOOGLE_AI_TARGETS: list[tuple[str, str, str]] = [
    ("google_main", "Google", "https://www.google.com/generate_204"),
    ("youtube", "YouTube", "https://www.youtube.com/generate_204"),
    ("gemini_web", "Google Gemini", "https://gemini.google.com/"),
    ("gemini_api", "Gemini API", "https://generativelanguage.googleapis.com/"),
]

# Global platforms from the user's service checklist
GLOBAL_PLATFORM_TARGETS: list[tuple[str, str, str, str, str]] = [
    ("github", "GitHub", "dev_web", "https://api.github.com/zen", "GitHub Edge"),
    ("netflix", "Netflix", "media_social", "https://www.netflix.com/title/80018499", "Netflix CDN"),
    ("disney", "Disney+", "media_social", "https://www.disneyplus.com/", "Disney Edge"),
    ("prime_video", "Prime Video", "media_social", "https://www.primevideo.com/", "Amazon Edge"),
    ("spotify", "Spotify", "media_social", "https://open.spotify.com/", "Spotify Edge"),
    ("tiktok", "TikTok", "media_social", "https://www.tiktok.com/favicon.ico", "TikTok CDN"),
    ("discord", "Discord", "media_social", "https://discord.com/login", "Discord CF"),
]

# Russian services that should route directly via home RU ISP
RU_DIRECT_TARGETS: list[tuple[str, str, str, bool]] = [
    ("ru_gosuslugi", "Госуслуги", "https://www.gosuslugi.ru/", False),
    ("ru_sberbank", "Сбербанк", "https://www.sberbank.ru/", False),
    ("ru_vk", "VK", "https://vk.com/", True),
    ("ru_yandex", "Яндекс", "https://yandex.ru/", True),
    ("ru_kinopoisk", "Кинопоиск", "https://www.kinopoisk.ru/", True),
    ("ru_wildberries", "Wildberries (.ru)", "https://www.wildberries.ru/", True),
]

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

LogCallback = Callable[[str, str, str], Awaitable[None]]


def parse_cdn_cgi_trace(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def is_country_supported(cc: str | None) -> bool | None:
    if not cc or len(cc) != 2:
        return None
    return cc.upper() not in RESTRICTED_COUNTRIES


async def _emit(cb: LogCallback | None, level: str, tag: str, msg: str) -> None:
    if cb is not None:
        await cb(level, tag, msg)


async def probe_cf_trace(
    client: httpx.AsyncClient,
    probe_id: str,
    name: str,
    group: Any,
    url: str,
    on_log: LogCallback | None = None,
) -> ServiceProbe:
    started = time.perf_counter()
    try:
        resp = await client.get(url)
        latency = int((time.perf_counter() - started) * 1000)
        data = parse_cdn_cgi_trace(resp.text)
        ip = data.get("ip")
        loc = data.get("loc")
        colo = data.get("colo")
        http_ver = data.get("http")
        ok = resp.status_code == 200 and bool(ip)
        sup = is_country_supported(loc)
        await _emit(
            on_log,
            "ok" if (ok and sup is not False) else "fail",
            "TRACE",
            f"{name:<18} -> {ip or 'n/a'} [{loc or '?'} / {colo or '?'}] {latency}ms",
        )
        return ServiceProbe(
            id=probe_id,
            name=name,
            group=group,
            url=url,
            ok=ok,
            status_code=resp.status_code,
            ip=ip,
            country=loc,
            colo=colo,
            http_version=http_ver,
            latency_ms=latency,
            supported_region=sup,
            error=None if ok else f"HTTP {resp.status_code}",
        )
    except Exception as exc:
        latency = int((time.perf_counter() - started) * 1000)
        await _emit(on_log, "fail", "TRACE", f"{name:<18} -> ERROR: {str(exc)[:80]} ({latency}ms)")
        return ServiceProbe(
            id=probe_id,
            name=name,
            group=group,
            url=url,
            ok=False,
            latency_ms=latency,
            error=str(exc)[:140],
        )


async def probe_aws_checkip(
    client: httpx.AsyncClient,
    on_log: LogCallback | None = None,
) -> ServiceProbe:
    started = time.perf_counter()
    url = "https://checkip.amazonaws.com/"
    try:
        resp = await client.get(url)
        latency = int((time.perf_counter() - started) * 1000)
        ip = resp.text.strip()
        ipaddress.IPv4Address(ip)
        ok = resp.status_code == 200
        await _emit(on_log, "ok", "AWS", f"Amazon / AWS       -> {ip} [AWS Edge] {latency}ms")
        return ServiceProbe(
            id="aws_checkip",
            name="Amazon / AWS",
            group="cloud_infra",
            url=url,
            ok=ok,
            status_code=resp.status_code,
            ip=ip,
            colo="AWS Edge",
            latency_ms=latency,
        )
    except Exception as exc:
        latency = int((time.perf_counter() - started) * 1000)
        await _emit(on_log, "warn", "AWS", f"Amazon / AWS       -> FAIL: {str(exc)[:70]}")
        return ServiceProbe(
            id="aws_checkip",
            name="Amazon / AWS",
            group="cloud_infra",
            url=url,
            ok=False,
            latency_ms=latency,
            colo="AWS Edge",
            error=str(exc)[:140],
        )


async def probe_google_service(
    client: httpx.AsyncClient,
    probe_id: str,
    name: str,
    url: str,
    on_log: LogCallback | None = None,
) -> ServiceProbe:
    started = time.perf_counter()
    try:
        resp = await client.get(url, follow_redirects=False)
        latency = int((time.perf_counter() - started) * 1000)
        server_hdr = resp.headers.get("server") or "Google Edge"
        edge_label = f"Google ({server_hdr})" if "google" not in server_hdr.lower() else server_hdr
        if probe_id == "gemini_api":
            blocked = resp.status_code == 403 or "not available" in resp.text.lower()
            ok = not blocked and resp.status_code in (200, 400, 404)
        elif probe_id in ("google_main", "youtube"):
            ok = resp.status_code in (200, 204, 301, 302)
        else:
            location = resp.headers.get("location", "").lower()
            blocked = "unavailable" in location or "not supported" in resp.text.lower()
            ok = not blocked and resp.status_code in (200, 301, 302, 303, 307)
        await _emit(
            on_log,
            "ok" if ok else "fail",
            "GOOGLE",
            f"{name:<18} -> HTTP {resp.status_code} [{edge_label}] {latency}ms",
        )
        return ServiceProbe(
            id=probe_id,
            name=name,
            group="google",
            url=url,
            ok=ok,
            status_code=resp.status_code,
            ip_note="Через VPN (без CF trace)",
            colo=edge_label,
            latency_ms=latency,
            supported_region=ok,
            error=None if ok else f"Geo/HTTP {resp.status_code}",
        )
    except Exception as exc:
        latency = int((time.perf_counter() - started) * 1000)
        await _emit(on_log, "fail", "GOOGLE", f"{name:<18} -> ERROR: {str(exc)[:80]}")
        return ServiceProbe(
            id=probe_id,
            name=name,
            group="google",
            url=url,
            ok=False,
            colo="Google Edge",
            latency_ms=latency,
            error=str(exc)[:140],
        )


async def probe_global_platform(
    client: httpx.AsyncClient,
    probe_id: str,
    name: str,
    group: Any,
    url: str,
    edge_hint: str,
    on_log: LogCallback | None = None,
) -> ServiceProbe:
    started = time.perf_counter()
    try:
        resp = await client.get(url, follow_redirects=False)
        latency = int((time.perf_counter() - started) * 1000)
        ok = resp.status_code in (200, 204, 301, 302, 303, 307, 308)
        # Netflix 403/404 on title 80018499 means Originals-only / VPN blocked
        if probe_id == "netflix" and resp.status_code in (403, 404):
            ok = False
        await _emit(
            on_log,
            "ok" if ok else "warn",
            "MEDIA",
            f"{name:<18} -> HTTP {resp.status_code} [{edge_hint}] {latency}ms",
        )
        return ServiceProbe(
            id=probe_id,
            name=name,
            group=group,
            url=url,
            ok=ok,
            status_code=resp.status_code,
            ip_note="Через VPN",
            colo=edge_hint,
            latency_ms=latency,
            supported_region=ok,
            error=None if ok else f"HTTP {resp.status_code}",
        )
    except Exception as exc:
        latency = int((time.perf_counter() - started) * 1000)
        await _emit(on_log, "warn", "MEDIA", f"{name:<18} -> ERROR: {str(exc)[:75]}")
        return ServiceProbe(
            id=probe_id,
            name=name,
            group=group,
            url=url,
            ok=False,
            colo=edge_hint,
            latency_ms=latency,
            error=str(exc)[:140],
        )


async def _probe_single_ru(
    proxy: str | None,
    probe_id: str,
    name: str,
    url: str,
    verify_ssl: bool,
    ru_ip_hint: str | None,
    on_log: LogCallback | None = None,
) -> ServiceProbe:
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            proxy=proxy,
            timeout=6.0,
            verify=verify_ssl,
            headers={"User-Agent": BROWSER_UA},
        ) as ru_client:
            resp = await ru_client.get(url, follow_redirects=False)
        latency = int((time.perf_counter() - started) * 1000)
        ok = resp.status_code in (200, 301, 302, 303, 307, 308, 498)
        await _emit(on_log, "ok" if ok else "warn", "RU-DIR", f"{name:<18} -> HTTP {resp.status_code} [RU Direct] {latency}ms")
        return ServiceProbe(
            id=probe_id,
            name=name,
            group="ru_direct",
            url=url,
            ok=ok,
            status_code=resp.status_code,
            ip=ru_ip_hint,
            country="RU" if ok else None,
            colo="RU Direct",
            latency_ms=latency,
            error=None if ok else f"HTTP {resp.status_code}",
        )
    except Exception as exc:
        latency = int((time.perf_counter() - started) * 1000)
        await _emit(on_log, "warn", "RU-DIR", f"{name:<18} -> ERROR: {str(exc)[:70]}")
        return ServiceProbe(
            id=probe_id,
            name=name,
            group="ru_direct",
            url=url,
            ok=False,
            colo="RU Direct",
            latency_ms=latency,
            error=str(exc)[:140],
        )


async def probe_ru_direct(
    client: httpx.AsyncClient,
    proxy: str | None = None,
    on_log: LogCallback | None = None,
) -> list[ServiceProbe]:
    """Verify Russian resources exit directly via home RU IP (split-tunneling check)."""
    started = time.perf_counter()
    ru_ip_detected: str | None = None
    mail_probe: ServiceProbe
    try:
        resp = await client.get("https://ip.mail.ru/")
        latency = int((time.perf_counter() - started) * 1000)
        found = [
            ip for ip in IPV4_RE.findall(resp.text)
            if not ipaddress.IPv4Address(ip).is_private and not ipaddress.IPv4Address(ip).is_loopback
        ]
        ru_ip_detected = found[0] if found else None
        ok = resp.status_code == 200 and bool(ru_ip_detected)
        await _emit(
            on_log,
            "ok" if ok else "warn",
            "RU-DIR",
            f"Mail.ru (IP РФ)    -> {ru_ip_detected or 'n/a'} [RU Direct] {latency}ms",
        )
        mail_probe = ServiceProbe(
            id="ru_ip_mail",
            name="Mail.ru (IP РФ)",
            group="ru_direct",
            url="https://ip.mail.ru/",
            ok=ok,
            status_code=resp.status_code,
            ip=ru_ip_detected,
            country="RU" if ok else None,
            colo="RU Direct",
            latency_ms=latency,
            error=None if ru_ip_detected else "IP не найден в ответе",
        )
    except Exception as exc:
        await _emit(on_log, "warn", "RU-DIR", f"Mail.ru (IP РФ)    -> ERROR: {str(exc)[:70]}")
        mail_probe = ServiceProbe(
            id="ru_ip_mail",
            name="Mail.ru (IP РФ)",
            group="ru_direct",
            url="https://ip.mail.ru/",
            ok=False,
            colo="RU Direct",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error=str(exc)[:140],
        )

    other_ru = await asyncio.gather(
        *[
            _probe_single_ru(proxy, pid, name, url, verify_ssl, ru_ip_detected, on_log=on_log)
            for pid, name, url, verify_ssl in RU_DIRECT_TARGETS
        ]
    )
    return [mail_probe, *other_ru]


def _sync_dns_leak_check() -> DnsLeakResult:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 4.0
    try:
        answers = resolver.resolve("o-o.myaddr.l.google.com", "TXT")
        resolver_ip = None
        edns_subnet = None
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.startswith("edns0-client-subnet"):
                edns_subnet = txt.split(" ", 1)[-1].strip()
            else:
                try:
                    ipaddress.ip_address(txt)
                    resolver_ip = txt
                except ValueError:
                    pass
        return DnsLeakResult(checked=True, resolver_ip=resolver_ip, edns_subnet=edns_subnet)
    except Exception as exc:
        return DnsLeakResult(checked=True, error=str(exc)[:140])


async def probe_dns_leak(on_log: LogCallback | None = None) -> DnsLeakResult:
    await _emit(on_log, "info", "DNS", "Запрос TXT o-o.myaddr.l.google.com (проверка DNS-утечки и EDNS)...")
    res = await asyncio.to_thread(_sync_dns_leak_check)
    if res.resolver_ip:
        await _emit(on_log, "ok", "DNS", f"Резолвер: {res.resolver_ip} | EDNS subnet: {res.edns_subnet or 'скрыт (OK)'}")
    else:
        await _emit(on_log, "warn", "DNS", f"Не удалось определить резолвер: {res.error}")
    return res


async def probe_ipv6_leak(
    proxy: str | None = None,
    on_log: LogCallback | None = None,
) -> Ipv6LeakResult:
    await _emit(on_log, "info", "IPv6", "Проверка утечки IPv6 мимо туннеля (api6.ipify.org)...")
    try:
        async with httpx.AsyncClient(proxy=proxy, timeout=3.5) as client:
            resp = await client.get("https://api6.ipify.org?format=text")
            if resp.status_code == 200:
                val = resp.text.strip()
                ipaddress.IPv6Address(val)
                await _emit(on_log, "warn", "IPv6", f"АКТИВЕН IPv6 выход: {val}")
                return Ipv6LeakResult(
                    checked=True,
                    leaked=True,
                    ipv6_address=val,
                    note="Обнаружен рабочий выход IPv6 — убедитесь, что это IP вашего VPS, а не домашнего провайдера.",
                )
    except Exception:
        pass
    await _emit(on_log, "ok", "IPv6", "IPv6 недоступен/заблокирован — утечки мимо туннеля нет")
    return Ipv6LeakResult(
        checked=True,
        leaked=False,
        note="IPv6 недоступен/заблокирован (утечки IPv6 мимо туннеля нет).",
    )


def _sync_quic_udp443_check() -> QuicCheckResult:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.8)
    try:
        pkt = bytes([0xC0, 0xAA, 0xAA, 0xAA, 0xAA, 0x08]) + b"\x01" * 8 + bytes([0x08]) + b"\x02" * 8
        pkt = pkt.ljust(1200, b"\x00")
        sock.sendto(pkt, ("1.1.1.1", 443))
        data, _ = sock.recvfrom(2048)
        if data:
            return QuicCheckResult(
                checked=True,
                udp443_blocked=False,
                note="UDP:443 (QUIC/HTTP3) открыт напрямую — для стабильности Gemini/Antigravity в РФ рекомендуется блокировать UDP:443.",
            )
    except (socket.timeout, OSError):
        return QuicCheckResult(
            checked=True,
            udp443_blocked=True,
            note="UDP:443 (QUIC) не отвечает / заблокирован — браузеры и IDE идут по стабильному TCP/TLS.",
        )
    finally:
        sock.close()
    return QuicCheckResult(checked=True, udp443_blocked=True, note="UDP:443 заблокирован.")


async def probe_quic_udp443(on_log: LogCallback | None = None) -> QuicCheckResult:
    await _emit(on_log, "info", "QUIC", "Тест блокировки UDP:443 (HTTP/3 QUIC -> 1.1.1.1:443)...")
    res = await asyncio.to_thread(_sync_quic_udp443_check)
    await _emit(
        on_log,
        "ok" if res.udp443_blocked else "warn",
        "QUIC",
        "UDP:443 заблокирован (стабильный TCP/TLS)" if res.udp443_blocked else "UDP:443 ОТКРЫТ (возможны зависания HTTP/3)",
    )
    return res


async def fetch_online_reputation(
    ip: str,
    proxy: str | None = None,
    on_log: LogCallback | None = None,
) -> OnlineReputationResult:
    res = OnlineReputationResult(enabled=True)
    await _emit(on_log, "info", "ONLINE", f"Запрос второго мнения по {ip} (ipapi.is + ip123.in)...")
    async with httpx.AsyncClient(
        proxy=proxy,
        timeout=8.0,
        headers={"User-Agent": BROWSER_UA},
    ) as client:
        try:
            r = await client.get(f"https://api.ipapi.is/?q={ip}")
            if r.status_code == 200:
                d = r.json()
                res.sources_used.append("ipapi.is")
                res.raw_summary["ipapi.is"] = {
                    "asn": d.get("asn"),
                    "company": d.get("company"),
                    "country": d.get("country"),
                    "city": d.get("city"),
                    "timezone": d.get("timezone"),
                    "is_vpn": d.get("is_vpn"),
                    "is_proxy": d.get("is_proxy"),
                    "is_tor": d.get("is_tor"),
                    "is_datacenter": d.get("is_datacenter"),
                }
                asn_val = d.get("asn")
                if isinstance(asn_val, dict):
                    res.asn = f"AS{asn_val.get('asn')}" if asn_val.get("asn") else None
                    res.org = asn_val.get("org")
                elif isinstance(asn_val, str):
                    res.asn = asn_val.split()[0]
                    res.org = asn_val
                comp = d.get("company")
                if isinstance(comp, dict):
                    res.company_type = comp.get("type")
                    res.org = res.org or comp.get("name")
                res.country = d.get("country") or (d.get("location") or {}).get("country")
                res.city = d.get("city") or (d.get("location") or {}).get("city")
                res.timezone = d.get("timezone") or (d.get("location") or {}).get("timezone")
                if isinstance(d.get("is_vpn"), bool):
                    res.is_vpn = d.get("is_vpn")
                if isinstance(d.get("is_proxy"), bool):
                    res.is_proxy = d.get("is_proxy")
                if isinstance(d.get("is_tor"), bool):
                    res.is_tor = d.get("is_tor")
                await _emit(on_log, "ok", "ONLINE", f"ipapi.is -> {res.asn or '?'} ({res.org or '?'}) | TZ: {res.timezone or '?'}")
        except Exception as exc:
            res.errors.append(f"ipapi.is: {str(exc)[:100]}")
            await _emit(on_log, "warn", "ONLINE", f"ipapi.is недоступен: {str(exc)[:60]}")

        try:
            r2 = await client.get("https://ip123.in/ip.json")
            if r2.status_code == 200:
                d2 = r2.json()
                if d2.get("ip") == ip:
                    res.sources_used.append("ip123.in")
                    res.raw_summary["ip123.in"] = {
                        "asn": d2.get("asn"),
                        "organization": d2.get("organization"),
                        "company_type": d2.get("company_type"),
                        "fraud_score": d2.get("fraud_score"),
                        "is_vpn": d2.get("is_vpn"),
                        "is_proxy": d2.get("is_proxy"),
                        "is_tor": d2.get("is_tor"),
                        "is_native": d2.get("is_native"),
                        "human_pct": d2.get("human_pct"),
                    }
                    res.asn = res.asn or (f"AS{d2['asn']}" if d2.get("asn") else None)
                    res.org = res.org or d2.get("organization")
                    res.company_type = res.company_type or d2.get("company_type")
                    res.country = res.country or d2.get("country")
                    res.city = res.city or d2.get("city")
                    res.timezone = res.timezone or d2.get("time_zone")
                    if isinstance(d2.get("fraud_score"), (int, float)):
                        res.fraud_score = int(d2["fraud_score"])
                    if isinstance(d2.get("is_vpn"), bool):
                        res.is_vpn = bool(res.is_vpn or d2["is_vpn"])
                    if isinstance(d2.get("is_proxy"), bool):
                        res.is_proxy = bool(res.is_proxy or d2["is_proxy"])
                    if isinstance(d2.get("is_tor"), bool):
                        res.is_tor = bool(res.is_tor or d2["is_tor"])
                    if isinstance(d2.get("is_native"), bool):
                        res.is_native = d2["is_native"]
                    await _emit(
                        on_log,
                        "ok",
                        "ONLINE",
                        f"ip123.in -> type={d2.get('company_type')} | fraud={d2.get('fraud_score')}/100 | native={d2.get('is_native')}",
                    )
        except Exception as exc:
            res.errors.append(f"ip123.in: {str(exc)[:100]}")
            await _emit(on_log, "warn", "ONLINE", f"ip123.in недоступен: {str(exc)[:60]}")

    return res


async def run_all_probes(
    proxy: str | None = None,
    timeout: float = 8.0,
    target_scope: str = "full",
    on_log: LogCallback | None = None,
) -> tuple[list[ServiceProbe], DnsLeakResult, Ipv6LeakResult, QuicCheckResult]:
    """Run all 30 probes (full) or a fast targeted subset (ai / gemini / streaming / ru_compat)."""
    scope = (target_scope or "full").lower()
    if scope == "gemini":
        cf_list = [t for t in CLOUDFLARE_TRACE_TARGETS if t[0] == "cloudflare"]
        g_list = [t for t in GOOGLE_AI_TARGETS if t[0] in ("google_main", "gemini_web", "gemini_api")]
        p_list: list[tuple[str, str, str, str, str]] = []
        include_aws = False
        include_ru = False
    elif scope == "ai":
        cf_list = [t for t in CLOUDFLARE_TRACE_TARGETS if t[2] in ("anthropic", "openai", "ai_other", "cloudflare")]
        g_list = [t for t in GOOGLE_AI_TARGETS if t[0] in ("gemini_web", "gemini_api")]
        p_list = [t for t in GLOBAL_PLATFORM_TARGETS if t[0] == "github"]
        include_aws = False
        include_ru = False
    elif scope == "streaming":
        cf_list = [t for t in CLOUDFLARE_TRACE_TARGETS if t[0] == "cloudflare"]
        g_list = [t for t in GOOGLE_AI_TARGETS if t[0] == "youtube"]
        p_list = [t for t in GLOBAL_PLATFORM_TARGETS if t[2] == "media_social"]
        include_aws = False
        include_ru = False
    elif scope == "ru_compat":
        cf_list = [t for t in CLOUDFLARE_TRACE_TARGETS if t[0] == "cloudflare"]
        g_list = []
        p_list = []
        include_aws = False
        include_ru = True
    else:
        cf_list = list(CLOUDFLARE_TRACE_TARGETS)
        g_list = list(GOOGLE_AI_TARGETS)
        p_list = list(GLOBAL_PLATFORM_TARGETS)
        include_aws = True
        include_ru = True

    total_count = len(cf_list) + (1 if include_aws else 0) + len(g_list) + len(p_list) + (1 + len(RU_DIRECT_TARGETS) if include_ru else 0)
    await _emit(on_log, "info", "NET", f"Режим [{scope.upper()}]: параллельный опрос {total_count} точек...")
    async with httpx.AsyncClient(
        proxy=proxy,
        timeout=timeout,
        headers={"User-Agent": BROWSER_UA},
    ) as client:
        tasks: list[Any] = []
        for pid, name, grp, url in cf_list:
            tasks.append(probe_cf_trace(client, pid, name, grp, url, on_log=on_log))
        if include_aws:
            tasks.append(probe_aws_checkip(client, on_log=on_log))
        for pid, name, url in g_list:
            tasks.append(probe_google_service(client, pid, name, url, on_log=on_log))
        for pid, name, grp, url, edge in p_list:
            tasks.append(probe_global_platform(client, pid, name, grp, url, edge, on_log=on_log))
        if include_ru:
            tasks.append(probe_ru_direct(client, proxy=proxy, on_log=on_log))

        run_leaks = scope in ("full", "ai", "gemini")
        if run_leaks:
            tasks.append(probe_dns_leak(on_log=on_log))
            tasks.append(probe_ipv6_leak(proxy=proxy, on_log=on_log))
            tasks.append(probe_quic_udp443(on_log=on_log))

        gathered = await asyncio.gather(*tasks)

    idx = 0
    services: list[ServiceProbe] = []
    services.extend(gathered[idx : idx + len(cf_list)]); idx += len(cf_list)
    if include_aws:
        services.append(gathered[idx]); idx += 1
    services.extend(gathered[idx : idx + len(g_list)]); idx += len(g_list)
    services.extend(gathered[idx : idx + len(p_list)]); idx += len(p_list)
    if include_ru:
        services.extend(gathered[idx]); idx += 1

    if run_leaks:
        dns_res: DnsLeakResult = gathered[idx]; idx += 1
        ipv6_res: Ipv6LeakResult = gathered[idx]; idx += 1
        quic_res: QuicCheckResult = gathered[idx]
    else:
        dns_res = DnsLeakResult()
        ipv6_res = Ipv6LeakResult()
        quic_res = QuicCheckResult()

    return services, dns_res, ipv6_res, quic_res


async def probe_single_platform_live(
    platform_id: str,
    proxy: str | None = None,
) -> dict[str, Any]:
    """Run an instant 2-sample warm-up + median ping live check for one clicked platform card."""
    cf_map = {pid: (name, grp, url) for pid, name, grp, url in CLOUDFLARE_TRACE_TARGETS}
    g_map = {pid: (name, url) for pid, name, url in GOOGLE_AI_TARGETS}
    m_map = {pid: (name, grp, url, edge) for pid, name, grp, url, edge in GLOBAL_PLATFORM_TARGETS}

    platform_to_probes: dict[str, list[str]] = {
        "claude": ["claude_web", "claude_api"],
        "chatgpt": ["chatgpt_web", "openai_api"],
        "gemini": ["gemini_web", "gemini_api"],
        "github": ["github"],
        "youtube": ["youtube"],
        "netflix": ["netflix"],
        "disney": ["disney", "prime_video"],
        "spotify": ["spotify"],
        "tiktok": ["tiktok"],
        "discord": ["discord"],
        "facebook": ["cloudflare"],
        "amazon": ["aws_checkip", "prime_video"],
    }
    pids = platform_to_probes.get(platform_id, ["cloudflare"])

    async def _run_once(client: httpx.AsyncClient, pid: str) -> ServiceProbe:
        if pid in cf_map:
            n, g, u = cf_map[pid]
            return await probe_cf_trace(client, pid, n, g, u)
        if pid == "aws_checkip":
            return await probe_aws_checkip(client)
        if pid in g_map:
            n, u = g_map[pid]
            return await probe_google_service(client, pid, n, u)
        if pid in m_map:
            n, g, u, e = m_map[pid]
            return await probe_global_platform(client, pid, n, g, u, e)
        return ServiceProbe(id=pid, name=pid, group="cloudflare", url="", ok=False, error="Unknown probe")

    async with httpx.AsyncClient(proxy=proxy, timeout=7.0, headers={"User-Agent": BROWSER_UA}) as client:
        # Warm-up + second sample to avoid cold TLS handshake skew (Red-Team Fix #4)
        first = await asyncio.gather(*[_run_once(client, pid) for pid in pids])
        second = await asyncio.gather(*[_run_once(client, pid) for pid in pids])

    merged: list[ServiceProbe] = []
    for p1, p2 in zip(first, second):
        best = p2 if p2.ok else p1
        if p1.ok and p2.ok and p1.latency_ms is not None and p2.latency_ms is not None:
            best.latency_ms = min(p1.latency_ms, p2.latency_ms)
        merged.append(best)

    ok_probes = [p for p in merged if p.ok]
    lats = [p.latency_ms for p in ok_probes if p.latency_ms is not None]
    med_lat = sorted(lats)[len(lats) // 2] if lats else None
    all_ok = bool(ok_probes) and all(p.supported_region is not False for p in ok_probes)
    return {
        "platform_id": platform_id,
        "live_ok": all_ok,
        "latency_ms": med_lat,
        "probes": [p.model_dump() for p in merged],
    }

