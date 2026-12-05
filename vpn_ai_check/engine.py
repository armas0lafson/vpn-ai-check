from __future__ import annotations

import asyncio
import time
import uuid

from .models import AuditReport, OnlineReputationResult, WebRtcClientInfo
from .offline_db import OfflineReputationDB
from .probes import LogCallback, fetch_online_reputation, run_all_probes
from .scoring import evaluate_report
from .storage import AuditHistoryStore


async def _emit(cb: LogCallback | None, level: str, tag: str, msg: str) -> None:
    if cb is not None:
        await cb(level, tag, msg)


async def run_full_audit(
    *,
    label: str = "",
    provider_name: str = "",
    proxy: str | None = None,
    sandbox_mode: bool = False,
    target_scope: str = "full",
    online_reputation: bool = False,
    price_amount: float | None = None,
    price_currency: str = "RUB",
    auto_update_db: bool = True,
    webrtc: WebRtcClientInfo | None = None,
    db: OfflineReputationDB | None = None,
    store: AuditHistoryStore | None = None,
    save_history: bool = True,
    on_log: LogCallback | None = None,
) -> AuditReport:
    """Execute full hybrid VPN/AI audit with optional real-time log callback."""
    started = time.perf_counter()
    rep_db = db or OfflineReputationDB()
    history_store = store or AuditHistoryStore()

    await _emit(
        on_log,
        "info",
        "INIT",
        f"Старт приватной сессии (127.0.0.1) | Цель: {target_scope.upper()} | Прокси: {proxy or 'системный'} | Онлайн API: {'ВКЛ' if online_reputation else 'ВЫКЛ'}",
    )

    if webrtc and webrtc.checked:
        await _emit(
            on_log,
            "ok" if not webrtc.public_ips else "info",
            "BROWSER",
            f"WebRTC STUN: {len(webrtc.public_ips)} pub / {len(webrtc.local_ips)} local | TZ: {webrtc.timezone or '?'} | GPU: {(webrtc.webgl_renderer or '?')[:45]}",
        )

    if auto_update_db and rep_db.needs_update():
        await _emit(on_log, "info", "DB", "Обновление локальных баз X4BNet / SecOps Tor / FFraud...")
        await rep_db.update_lists(proxy=proxy)

    services, dns_leak, ipv6_leak, quic_check = await run_all_probes(
        proxy=proxy,
        target_scope=target_scope,
        on_log=on_log,
    )

    report = AuditReport(
        id=uuid.uuid4().hex[:12],
        label=label.strip(),
        provider_name=(provider_name or label).strip(),
        proxy_used=proxy,
        sandbox_mode=sandbox_mode,
        target_scope=target_scope,
        online_reputation_enabled=online_reputation,
        price_amount=price_amount,
        price_currency=price_currency.upper() if price_currency.upper() in ("RUB", "USD", "EUR") else "RUB",  # type: ignore[arg-type]
        services=services,
        dns_leak=dns_leak,
        ipv6_leak=ipv6_leak,
        quic_check=quic_check,
        webrtc=webrtc or WebRtcClientInfo(),
    )

    evaluate_report(report)

    if report.dns_leak.resolver_ip and report.ru_direct_ip:
        if report.dns_leak.resolver_ip == report.ru_direct_ip:
            report.dns_leak.is_ru_dns = True
            await _emit(on_log, "warn", "DNS", "ВНИМАНИЕ: DNS-резолвер совпадает с домашним РФ IP!")

    if report.webrtc.checked and report.webrtc.public_ips:
        known_vpn_ips = {s.ip for s in report.services if s.group != "ru_direct" and s.ip}
        for pub_ip in report.webrtc.public_ips:
            if report.ru_direct_ip and pub_ip == report.ru_direct_ip:
                report.webrtc.leaked_mismatch = True
            elif known_vpn_ips and pub_ip not in known_vpn_ips:
                report.webrtc.leaked_mismatch = True
        if report.webrtc.leaked_mismatch:
            await _emit(on_log, "fail", "WEBRTC", f"УТЕЧКА: браузер раскрыл IP {', '.join(report.webrtc.public_ips)}")
        else:
            await _emit(on_log, "ok", "WEBRTC", "Утечки реального IP через WebRTC не обнаружено")

    asn_for_offline: str | None = None
    if online_reputation and report.primary_ai_ip:
        report.online_reputation = await fetch_online_reputation(
            report.primary_ai_ip,
            proxy=proxy,
            on_log=on_log,
        )
        asn_for_offline = report.online_reputation.asn
        if report.dns_leak.edns_subnet and report.ru_direct_ip:
            ru_prefix = ".".join(report.ru_direct_ip.split(".")[:2]) + "."
            if report.dns_leak.edns_subnet.startswith(ru_prefix):
                report.dns_leak.is_ru_dns = True
    else:
        report.online_reputation = OnlineReputationResult(enabled=False)

    if report.primary_ai_ip:
        await _emit(
            on_log,
            "info",
            "OFFLINE",
            f"Локальный скан {report.primary_ai_ip} по базам X4BNet + Tor + FFraud + DNSBL Spamhaus ZEN...",
        )
        report.offline_reputation = await asyncio.to_thread(
            rep_db.check_ip,
            report.primary_ai_ip,
            asn_for_offline,
            True,
        )
        off = report.offline_reputation
        clean = not (off.in_x4b_vpn or off.in_tor_exits or off.in_spamhaus_zen or off.in_ffraud_asn)
        await _emit(
            on_log,
            "ok" if clean else "warn",
            "OFFLINE",
            f"VPN={off.in_x4b_vpn} | DC={off.in_x4b_datacenter} | Tor={off.in_tor_exits} | FFraud={off.in_ffraud_asn} | Spamhaus={off.in_spamhaus_zen}",
        )

    await _emit(on_log, "info", "SCORE", f"Расчёт ориентиров [цель: {target_scope.upper()}] и рекомендаций для 3 ролей...")
    evaluate_report(report)
    report.duration_ms = int((time.perf_counter() - started) * 1000)

    if save_history:
        history_store.save(report)
        await _emit(on_log, "ok", "SQLITE", f"Отчёт #{report.id} сохранён локально (data/history.sqlite)")

    await _emit(
        on_log,
        "ok" if report.score >= 70 else "warn",
        "DONE",
        f"ГОТОВО · Балл {report.score}/100 ({report.grade.upper()}) · {report.duration_ms} мс",
    )

    return report
