from __future__ import annotations

import argparse
import asyncio
import json
import sys

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from vpn_ai_check.engine import run_full_audit
from vpn_ai_check.offline_db import OfflineReputationDB
from vpn_ai_check.scoring import mask_ip, render_ai_markdown_report
from vpn_ai_check.storage import AuditHistoryStore


async def _run(args: argparse.Namespace) -> int:
    console = Console()
    db = OfflineReputationDB()
    store = AuditHistoryStore()

    if args.update_db:
        with console.status("Обновление локальных оффлайн-баз (X4BNet, SecOps Tor, FFraud)..."):
            res = await db.update_lists(proxy=args.proxy)
        for key, info in res.items():
            mark = "[green]OK[/green]" if info.get("ok") else "[red]ERR[/red]"
            detail = f"{info.get('lines', 0)} записей" if info.get("ok") else info.get("error", "")
            console.print(f"  {mark} {key}: {detail}")
        if args.only_update:
            return 0

    if args.history:
        items = store.list_recent(limit=15)
        tbl = Table(title="История локальных проверок (SQLite)")
        tbl.add_column("ID", style="dim")
        tbl.add_column("Время (UTC)")
        tbl.add_column("Метка")
        tbl.add_column("Балл", justify="right")
        tbl.add_column("AI IP")
        tbl.add_column("RU IP")
        tbl.add_column("Сплит")
        for it in items:
            ai_ip = mask_ip(it["primary_ai_ip"]) if args.mask_ip else (it["primary_ai_ip"] or "—")
            ru_ip = mask_ip(it["ru_direct_ip"]) if args.mask_ip else (it["ru_direct_ip"] or "—")
            split = "OK" if it["split_tunnel_ok"] == 1 else ("WARN" if it["split_tunnel_ok"] == 0 else "—")
            tbl.add_row(
                it["id"],
                it["created_at"][:19].replace("T", " "),
                it["label"] or "—",
                f"{it['score']}/100",
                f"{ai_ip} ({it['primary_ai_country'] or '?'})",
                ru_ip,
                split,
            )
        console.print(tbl)
        return 0

    with console.status("Выполняется локальный аудит VPN, ИИ-маршрутов, сплит-туннелинга и утечек..."):
        report = await run_full_audit(
            label=args.label,
            proxy=args.proxy,
            online_reputation=args.online,
            db=db,
            store=store,
            save_history=not args.no_save,
        )

    if args.json:
        print(report.model_dump_json(indent=2))
        return 0

    if args.ai_report:
        print(render_ai_markdown_report(report, mask_ips=args.mask_ip))
        return 0

    fmt_ip = mask_ip if args.mask_ip else (lambda x: x or "—")
    grade_color = {"excellent": "green", "good": "cyan", "warn": "yellow", "critical": "red"}[report.grade]

    summary = (
        f"[bold {grade_color}]Балл: {report.score}/100 ({report.grade.upper()})[/bold {grade_color}]  |  "
        f"Время проверки: {report.duration_ms} мс\n"
        f"AI выход: [bold]{fmt_ip(report.primary_ai_ip)}[/bold] ({report.primary_ai_country or '?'})  |  "
        f"RU выход: [bold]{fmt_ip(report.ru_direct_ip)}[/bold]  |  "
        f"Сплит .RU: {'[green]OK[/green]' if report.split_tunnel_ok else ('[yellow]Через VPN[/yellow]' if report.split_tunnel_ok is False else '—')}\n"
        f"Репутация: {'оффлайн-базы + онлайн API' if report.online_reputation_enabled else 'только локальные оффлайн-базы + DNSBL (0 сливов)'}"
    )
    console.print(Panel(summary, title="VPN · AI NetCheck (Локальный приватный аудит)", border_style=grade_color))

    tbl = Table(title="Доступность сервисов и маршруты")
    tbl.add_column("Сервис")
    tbl.add_column("Группа", style="dim")
    tbl.add_column("Статус")
    tbl.add_column("IP")
    tbl.add_column("Страна")
    tbl.add_column("Узел")
    tbl.add_column("Пинг", justify="right")

    for s in report.services:
        st = f"[green]OK ({s.status_code})[/green]" if s.ok else f"[red]FAIL ({s.error or s.status_code})[/red]"
        lat = f"{s.latency_ms} ms" if s.latency_ms is not None else "—"
        tbl.add_row(s.name, s.group, st, fmt_ip(s.ip), s.country or "—", s.colo or "—", lat)
    console.print(tbl)

    console.print("\n[bold]Утечки, сеть и репутация:[/bold]")
    console.print(f"  • DNS (`o-o.myaddr.l.google.com`): {fmt_ip(report.dns_leak.resolver_ip)} | EDNS: {report.dns_leak.edns_subnet or 'скрыт'}")
    console.print(f"  • IPv6: {'[yellow]АКТИВЕН ' + fmt_ip(report.ipv6_leak.ipv6_address) + '[/yellow]' if report.ipv6_leak.leaked else '[green]Нет утечки[/green]'}")
    console.print(f"  • QUIC UDP:443: {'[green]Заблокирован (OK)[/green]' if report.quic_check.udp443_blocked else '[yellow]Открыт[/yellow]'}")
    if report.offline_reputation:
        off = report.offline_reputation
        console.print(
            f"  • Оффлайн-базы: VPN={off.in_x4b_vpn} | DC={off.in_x4b_datacenter} | Tor={off.in_tor_exits} | "
            f"FFraud ASN={off.in_ffraud_asn} | Spamhaus ZEN={off.in_spamhaus_zen}"
        )
    if report.online_reputation.enabled:
        on = report.online_reputation
        console.print(
            f"  • Онлайн API ({', '.join(on.sources_used) or 'нет'}): {on.asn or '—'} {on.org or ''} | "
            f"тип={on.company_type or '—'} | fraud_score={on.fraud_score if on.fraud_score is not None else '—'}/100"
        )

    console.print("\n[bold]Находки:[/bold]")
    sev_style = {"ok": "green", "info": "cyan", "warn": "yellow", "fail": "red"}
    for f in report.findings:
        pen = f" (−{f.penalty})" if f.penalty else ""
        st = sev_style[f.severity]
        console.print(f"  [{st}][{f.severity.upper()}]{pen}[/{st}] {f.title} — [dim]{f.detail}[/dim]")

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Локальный гибридный чекер VPN и чистоты IP для ИИ")
    parser.add_argument("--label", default="", help="Метка профиля/узла (например, 'VLESS Reality US')")
    parser.add_argument("--proxy", default=None, help="Явный прокси (например, http://127.0.0.1:10809 или socks5://127.0.0.1:10808)")
    parser.add_argument("--online", action="store_true", help="Включить онлайн второе мнение (ipapi.is + ip123.in)")
    parser.add_argument("--ai-report", action="store_true", help="Вывести Markdown-отчёт для вставки в нейросеть")
    parser.add_argument("--mask-ip", action="store_true", help="Маскировать IP-адреса (x.x) в выводе")
    parser.add_argument("--json", action="store_true", help="Вывести полный отчёт в JSON")
    parser.add_argument("--update-db", action="store_true", help="Принудительно обновить оффлайн-базы с GitHub")
    parser.add_argument("--only-update", action="store_true", help="Только обновить оффлайн-базы и выйти")
    parser.add_argument("--history", action="store_true", help="Показать историю локальных проверок")
    parser.add_argument("--no-save", action="store_true", help="Не сохранять результат в SQLite")
    args = parser.parse_args()
    sys.exit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
