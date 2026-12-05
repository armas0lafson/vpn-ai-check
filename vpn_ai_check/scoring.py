from __future__ import annotations

from collections import Counter

from .models import AuditReport, Finding, PlatformGuidance, RoleRecommendationGroup
from .storage import compute_price_and_value

COUNTRY_TZ_PREFIXES: dict[str, tuple[str, ...]] = {
    "US": ("America/", "Pacific/Honolulu"),
    "CA": ("America/",),
    "GB": ("Europe/London",),
    "DE": ("Europe/Berlin",),
    "NL": ("Europe/Amsterdam",),
    "FR": ("Europe/Paris",),
    "PL": ("Europe/Warsaw",),
    "FI": ("Europe/Helsinki",),
    "SE": ("Europe/Stockholm",),
    "CH": ("Europe/Zurich",),
    "AT": ("Europe/Vienna",),
    "CZ": ("Europe/Prague",),
    "SG": ("Asia/Singapore",),
    "JP": ("Asia/Tokyo",),
    "KR": ("Asia/Seoul",),
    "TR": ("Europe/Istanbul",),
    "KZ": ("Asia/Almaty", "Asia/Qyzylorda", "Asia/Aqtobe"),
    "RU": ("Europe/Moscow", "Europe/Samara", "Asia/Yekaterinburg", "Asia/Novosibirsk", "Asia/Vladivostok"),
    "BY": ("Europe/Minsk",),
}

PLATFORM_PROBE_MAP: dict[str, list[str]] = {
    "claude": ["claude_web", "claude_api", "claude_platform"],
    "chatgpt": ["chatgpt_web", "openai_api", "openai_auth"],
    "gemini": ["gemini_web", "gemini_api", "google_main"],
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

SCOPE_PLATFORM_FILTER: dict[str, set[str] | None] = {
    "full": None,
    "gemini": {"gemini"},
    "ai": {"claude", "chatgpt", "gemini", "github"},
    "streaming": {"youtube", "netflix", "disney", "spotify", "tiktok", "discord"},
    "ru_compat": set(),
}


ARENA_PRESETS: dict[str, dict[str, float]] = {
    "universal": {"ai": 0.35, "purity": 0.30, "streaming": 0.15, "ru_compat": 0.10, "geo": 0.10},
    "work_ai": {"ai": 0.55, "purity": 0.30, "ru_compat": 0.15, "streaming": 0.0, "geo": 0.0},
    "streaming": {"streaming": 0.50, "purity": 0.35, "geo": 0.15, "ai": 0.0, "ru_compat": 0.0},
    "daily_ru": {"ru_compat": 0.35, "purity": 0.35, "ai": 0.15, "streaming": 0.15, "geo": 0.0},
}


def compute_preset_score(subscores: dict[str, int], preset: str = "universal") -> int:
    weights = ARENA_PRESETS.get(preset, ARENA_PRESETS["universal"])
    total = 0.0
    w_sum = 0.0
    for key, w in weights.items():
        if w <= 0:
            continue
        total += float(subscores.get(key, 50)) * w
        w_sum += w
    return max(0, min(100, round(total / w_sum))) if w_sum > 0 else 0


def compute_geo_subscore(unique_countries: int) -> int:
    if unique_countries >= 16:
        return 100
    if unique_countries >= 6:
        return 90
    if unique_countries >= 3:
        return 75
    if unique_countries >= 1:
        return 55
    return 0


def _compute_report_subscores(report: AuditReport) -> dict[str, int]:
    pmap = {p.id: p.rule_score for p in report.platforms}
    ai_vals = [pmap[k] for k in ("claude", "chatgpt", "gemini", "github") if k in pmap]
    st_vals = [pmap[k] for k in ("youtube", "netflix", "disney", "spotify") if k in pmap]
    ai_score = round(sum(ai_vals) / len(ai_vals)) if ai_vals else report.vpn_score
    st_score = round(sum(st_vals) / len(st_vals)) if st_vals else report.vpn_score

    ru_probes = [s for s in report.services if s.group == "ru_direct"]
    if report.sandbox_mode:
        ru_score = 75
    elif report.split_tunnel_ok is True:
        ru_ok_ratio = (sum(1 for s in ru_probes if s.ok) / len(ru_probes)) if ru_probes else 1.0
        ru_score = round(70 + 30 * ru_ok_ratio)
    elif report.split_tunnel_ok is False:
        ru_score = 45
    else:
        ru_score = 70

    purity_score = report.vpn_score
    geo_score = compute_geo_subscore(1 if report.primary_ai_country else 0)
    return {
        "ai": max(0, min(100, ai_score)),
        "streaming": max(0, min(100, st_score)),
        "ru_compat": max(0, min(100, ru_score)),
        "purity": max(0, min(100, purity_score)),
        "geo": geo_score,
    }


def mask_ip(ip: str | None) -> str:
    if not ip:
        return "—"
    if "." in ip:
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.x.x"
    if ":" in ip:
        parts = ip.split(":")
        return f"{parts[0]}:{parts[1]}::xxxx"
    return "***"


def _check_timezone_mismatch(browser_tz: str | None, exit_country: str | None, exit_tz: str | None) -> bool | None:
    if not browser_tz:
        return None
    if exit_tz:
        b_region = browser_tz.split("/")[0]
        e_region = exit_tz.split("/")[0]
        if b_region != e_region:
            return True
        return browser_tz != exit_tz and b_region == "Europe" and browser_tz.startswith("Europe/Moscow")
    if exit_country and exit_country.upper() in COUNTRY_TZ_PREFIXES:
        prefixes = COUNTRY_TZ_PREFIXES[exit_country.upper()]
        return not any(browser_tz.startswith(p) for p in prefixes)
    return None


def _score_to_probability(rule_score: int, live_ok: bool | None) -> tuple[int, str]:
    """Convert platform rule score + live reachability into intuitive entry probability (%)."""
    if live_ok is False:
        prob = max(5, min(28, int(rule_score * 0.45)))
        return prob, "Низкая · не отвечает / гео-блок"
    prob = max(10, min(99, int(round(12 + rule_score * 0.87))))
    if prob >= 84:
        return prob, "Высокая · стабильный вход"
    if prob >= 64:
        return prob, "Средняя · возможны капчи"
    return prob, "Низкая · высокий риск блока"


def _build_platform_guidance(report: AuditReport) -> list[PlatformGuidance]:
    """Compute Red-Team calibrated guidance for 12 platforms with live ping & entry probability (%)."""
    off = report.offline_reputation
    on = report.online_reputation
    webrtc = report.webrtc

    # Pure IP reputation baseline (0-100) — datacenter is NOT heavily penalized for general platforms
    base_ip = 98
    if (off and off.in_tor_exits) or (on.enabled and on.is_tor):
        base_ip -= 55
    if off and off.in_spamhaus_zen:
        base_ip -= 30
    if off and off.in_ffraud_asn:
        base_ip -= 20
    if (off and off.in_x4b_vpn) or (on.enabled and on.is_vpn is True):
        base_ip -= 22
    if on.enabled and on.is_proxy is True:
        base_ip -= 25
    is_dc = bool((off and off.in_x4b_datacenter) or (on.enabled and on.company_type == "hosting"))
    if on.enabled and on.fraud_score is not None:
        if on.fraud_score >= 60:
            base_ip -= 25
        elif on.fraud_score >= 35:
            base_ip -= 12
        elif on.fraud_score >= 20:
            base_ip -= 5
    base_ip = max(5, min(100, base_ip))

    by_id = {s.id: s for s in report.services}

    def _group_stats(probe_ids: list[str]) -> tuple[bool | None, int | None]:
        matched = [by_id[pid] for pid in probe_ids if pid in by_id]
        if not matched:
            return None, None
        oks = [m for m in matched if m.ok]
        lats = [m.latency_ms for m in oks if m.latency_ms is not None]
        med_lat = sorted(lats)[len(lats) // 2] if lats else None
        if not oks:
            return False, None
        if any(m.supported_region is False for m in oks):
            return False, med_lat
        return True, med_lat

    claude_ok = [s for s in report.services if s.group == "anthropic" and s.ok]
    openai_ok = [s for s in report.services if s.group == "openai" and s.ok]
    claude_split = len({s.ip for s in claude_ok if s.ip}) > 1
    openai_split = len({s.ip for s in openai_ok if s.ip}) > 1

    tz_mismatch = report.timezone_mismatch is True
    high_latency_delta = report.latency_delta_ms is not None and report.latency_delta_ms >= 350
    gpu_mismatch = webrtc.checked and webrtc.gpu_os_mismatch
    webrtc_leak = webrtc.checked and webrtc.leaked_mismatch
    dns_ru = report.dns_leak.is_ru_dns
    ipv6_leak = report.ipv6_leak.leaked
    quic_open = report.quic_check.checked and not report.quic_check.udp443_blocked

    # Platform weights: note dc=0 for Dev/YouTube/Discord/Gemini (Red-Team Fix #6!)
    specs = [
        ("claude", "Claude", "ai", claude_split, {"dc": 6, "tz": 7, "lat": 5, "gpu": 4, "quic": 4, "dns": 18, "webrtc": 22}),
        ("chatgpt", "ChatGPT / Codex", "ai", openai_split, {"dc": 5, "tz": 6, "lat": 4, "gpu": 4, "quic": 4, "dns": 16, "webrtc": 20}),
        ("gemini", "Gemini / Antigravity", "ai", False, {"dc": 0, "tz": 4, "lat": 3, "gpu": 2, "quic": 12, "dns": 22, "webrtc": 15}),
        ("github", "GitHub / Dev", "dev", False, {"dc": 0, "tz": 0, "lat": 2, "gpu": 0, "quic": 2, "dns": 4, "webrtc": 4}),
        ("youtube", "YouTube", "streaming", False, {"dc": 0, "tz": 0, "lat": 3, "gpu": 0, "quic": 6, "dns": 6, "webrtc": 4}),
        ("netflix", "Netflix", "streaming", False, {"dc": 16, "tz": 4, "lat": 5, "gpu": 2, "quic": 2, "dns": 14, "webrtc": 10}),
        ("disney", "Disney+ / Prime Video", "streaming", False, {"dc": 16, "tz": 5, "lat": 5, "gpu": 2, "quic": 2, "dns": 14, "webrtc": 10}),
        ("spotify", "Spotify", "streaming", False, {"dc": 8, "tz": 4, "lat": 4, "gpu": 0, "quic": 2, "dns": 10, "webrtc": 6}),
        ("tiktok", "TikTok", "social", False, {"dc": 20, "tz": 18, "lat": 9, "gpu": 14, "quic": 2, "dns": 12, "webrtc": 20}),
        ("discord", "Discord", "social", False, {"dc": 0, "tz": 0, "lat": 4, "gpu": 0, "quic": 4, "dns": 6, "webrtc": 6}),
        ("facebook", "Facebook / Meta", "social", False, {"dc": 18, "tz": 16, "lat": 8, "gpu": 14, "quic": 2, "dns": 12, "webrtc": 20}),
        ("amazon", "Amazon / PayPal", "commerce", False, {"dc": 22, "tz": 16, "lat": 8, "gpu": 14, "quic": 2, "dns": 14, "webrtc": 22}),
    ]

    allowed_ids = SCOPE_PLATFORM_FILTER.get(report.target_scope or "full")
    items: list[PlatformGuidance] = []

    # Dedicated RU-services card when testing ru_compat scope
    if report.target_scope == "ru_compat":
        ru_probes = [s for s in report.services if s.group == "ru_direct"]
        ru_ok = [s for s in ru_probes if s.ok]
        ru_lats = [s.latency_ms for s in ru_ok if s.latency_ms is not None]
        med_ru_lat = sorted(ru_lats)[len(ru_lats) // 2] if ru_lats else None
        ratio = (len(ru_ok) / len(ru_probes)) if ru_probes else 0.0
        ru_score = max(10, min(100, round(ratio * 100)))
        prob, prob_lbl = _score_to_probability(ru_score, bool(ru_ok))
        st = "good" if ru_score >= 80 else ("attention" if ru_score >= 50 else "caution")
        st_lbl = "Хорошо" if st == "good" else ("Требует внимания" if st == "attention" else "Ряд замечаний")
        failed_names = [s.name for s in ru_probes if not s.ok][:4]
        sigs = (
            [f"Доступно {len(ru_ok)} из {len(ru_probes)} РФ-сервисов"]
            if not failed_names
            else [f"Не ответили: {', '.join(failed_names)}"]
        )
        items.append(
            PlatformGuidance(
                id="ru_services",
                name="РФ-сервисы (Сбер / Госуслуги / WB)",
                category="ru_direct",
                status=st,
                status_label=st_lbl,
                summary=f"Целевой тест РФ-совместимости: ответили {len(ru_ok)} из {len(ru_probes)} российских сервисов.",
                rule_score=ru_score,
                ip_score=base_ip,
                connect_probability=prob,
                probability_label=prob_lbl,
                latency_ms=med_ru_lat,
                live_ok=bool(ru_ok),
                probe_ids=[s.id for s in ru_probes],
                signals=sigs,
            )
        )
        return items

    for pid, name, cat, split_issue, w in specs:
        if allowed_ids is not None and pid not in allowed_ids:
            continue
        pids = PLATFORM_PROBE_MAP.get(pid, [])
        live_ok, plat_lat = _group_stats(pids)
        rule = base_ip
        signals: list[str] = []

        if live_ok is False:
            rule -= 48
            signals.append("Сервис не ответил или регион под ограничением")
        if split_issue:
            rule -= 10
            signals.append("Разные выходные IP между web и API")
        if is_dc and w["dc"] > 0:
            rule -= w["dc"]
            signals.append("IP дата-центра / хостинга (чувствительно для этой платформы)")
        if (off and off.in_x4b_vpn) or (on.enabled and on.is_vpn is True):
            signals.append("IP найден в базах публичных VPN")
        if tz_mismatch and w["tz"] > 0:
            rule -= w["tz"]
            signals.append("Часовой пояс ПК ↔ страна выхода")
        if high_latency_delta and w["lat"] > 0:
            rule -= w["lat"]
            signals.append(f"Высокая дельта задержки (+{report.latency_delta_ms} мс)")
        if gpu_mismatch and w["gpu"] > 0:
            rule -= w["gpu"]
            signals.append("GPU (WebGL) ↔ операционная система")
        if webrtc_leak:
            rule -= w["webrtc"]
            signals.append("Утечка реального IP через WebRTC")
        if dns_ru:
            rule -= w["dns"]
            signals.append("DNS-резолвер определяется в РФ")
        if ipv6_leak:
            rule -= 10
            signals.append("Активный IPv6 мимо туннеля")
        if quic_open and w["quic"] >= 10:
            rule -= w["quic"]
            signals.append("UDP:443 (QUIC) открыт — риск подвисаний")

        rule = max(5, min(100, rule))
        ip_score = max(5, min(100, base_ip - (w["dc"] // 2 if is_dc else 0) - (12 if live_ok is False else 0)))
        prob, prob_label = _score_to_probability(rule, live_ok)

        if rule >= 78 and live_ok is not False:
            status = "good"
            status_label = "Подходит"
            summary = f"Среда и маршрут чисты для {name}."
        elif rule >= 55 and live_ok is not False:
            status = "attention"
            status_label = "Требует внимания"
            summary = f"Заход вероятен ({prob}%), но часть сигналов заметна для антифрода {name}."
        else:
            status = "caution"
            status_label = "Ряд замечаний"
            summary = f"Вероятность стабильного входа {prob}% — для {name} лучше резидентский узел или чистый профиль."

        if not signals:
            signals.append("Критичных несоответствий не найдено")

        items.append(
            PlatformGuidance(
                id=pid,
                name=name,
                category=cat,  # type: ignore[arg-type]
                status=status,  # type: ignore[arg-type]
                status_label=status_label,
                summary=summary,
                rule_score=rule,
                ip_score=ip_score,
                connect_probability=prob,
                probability_label=prob_label,
                latency_ms=plat_lat,
                live_ok=live_ok,
                probe_ids=pids,
                signals=signals[:4],
            )
        )

    return items


def _build_role_recommendations(report: AuditReport) -> list[RoleRecommendationGroup]:
    off = report.offline_reputation
    on = report.online_reputation
    webrtc = report.webrtc

    vpn_ok: list[str] = []
    vpn_todo: list[str] = []

    if report.sandbox_mode:
        vpn_ok.append("Тест выполнен в изолированной песочнице (сплит .RU не штрафуется для голого узла).")
    elif report.split_tunnel_ok is True:
        vpn_ok.append("Сплит-туннелинг зоны .RU работает: российские сайты выходят напрямую с домашнего IP.")
    elif report.split_tunnel_ok is False:
        vpn_todo.append("Зона .RU уходит в зарубежный VPN — включите режим «По правилам» и обновите подписку 3X-UI.")

    if report.quic_check.checked:
        if report.quic_check.udp443_blocked:
            vpn_ok.append("UDP:443 (QUIC) заблокирован — Gemini/Antigravity работают по стабильному TCP/TLS.")
        else:
            vpn_todo.append("UDP:443 (QUIC) открыт — добавьте правило block udp/443 в Xray Settings (3X-UI).")

    if not report.ipv6_leak.leaked:
        vpn_ok.append("Утечки IPv6 мимо туннеля нет (UseIPv4 активен).")
    else:
        vpn_todo.append("Обнаружен активный IPv6 — добавьте блокировку `::/0` или форсируйте `UseIPv4`.")

    if report.dns_leak.checked and not report.dns_leak.is_ru_dns and report.dns_leak.resolver_ip:
        vpn_ok.append(f"DNS резолвится за пределами РФ ({report.dns_leak.resolver_ip}), EDNS: {report.dns_leak.edns_subnet or 'скрыт'}.")
    elif report.dns_leak.is_ru_dns:
        vpn_todo.append("DNS-резолвер светится в РФ — заверните DNS в туннель (DoH 8.8.8.8 / 1.1.1.1).")

    if off and not (off.in_x4b_vpn or off.in_tor_exits or off.in_spamhaus_zen or off.in_ffraud_asn):
        vpn_ok.append("Выходной IP чист в оффлайн-базах (X4BNet VPN, SecOps Tor, FFraud ASN) и Spamhaus ZEN.")
    elif off:
        vpn_todo.append("Выходной IP засвечен в стоп-листах (VPN/Tor/Spamhaus/FFraud) — смените IP/узел.")

    is_dc = bool((off and off.in_x4b_datacenter) or (on.enabled and on.company_type == "hosting"))
    if is_dc:
        vpn_todo.append("Узел в дата-центре (норма для ИИ/GitHub/YouTube), но для PayPal/TikTok/Netflix/Amazon нужен резидентский/ISP узел.")

    ai_ok = [
        f"Оценка VPN: {report.vpn_score}/100 | Среда браузера: {report.env_score}/100 | Итог: {report.score}/100.",
        f"Зарубежный выход: {mask_ip(report.primary_ai_ip)} ({report.primary_ai_country or '?'}) | Медианный TTFB: {report.median_latency_ms or '—'} мс.",
    ]
    ai_todo: list[str] = []
    warn_fails = [f for f in report.findings if f.severity in ("warn", "fail")]
    if warn_fails:
        for f in warn_fails[:4]:
            ai_todo.append(f"Разобрать [{f.code}]: {f.title} ({f.detail})")
    else:
        ai_todo.append("Критичных дефектов нет — скопируйте отчёт кнопкой выше для сравнения провайдеров или подбора правил.")

    op_ok: list[str] = []
    op_todo: list[str] = []
    if webrtc.checked:
        if not webrtc.leaked_mismatch:
            op_ok.append("WebRTC в браузере не раскрывает домашний IP.")
        else:
            op_todo.append("Утечка WebRTC! Используйте вкладку «Профили» (Chrome с disable_non_proxied_udp) или Donut/Camoufox.")
        if webrtc.clock_skew_sec is not None and abs(webrtc.clock_skew_sec) <= 120:
            op_ok.append("Системные часы синхронизированы.")
        elif webrtc.clock_skew_sec is not None:
            op_todo.append(f"Часы ПК сбиты на {webrtc.clock_skew_sec} с — синхронизируйте время Windows.")
        if not webrtc.gpu_os_mismatch:
            op_ok.append(f"Связка WebGL GPU ↔ ОС консистентна ({webrtc.webgl_renderer or 'OK'}).")
        else:
            op_todo.append(f"Аномалия WebGL GPU ↔ ОС ({webrtc.gpu_os_note or 'программный рендерер'}).")
    else:
        op_todo.append("Браузерная среда (WebRTC/WebGL) оценивается в режиме «Аудит сети» — в песочнице оценивается чистый VPN-узел.")

    if report.timezone_mismatch is True:
        op_todo.append(
            f"Часовой пояс ПК ({webrtc.timezone or 'МСК'}) отличается от страны выхода ({report.primary_ai_country or '?'}): "
            "это не снижает оценку VPN-сервера, но для PayPal/TikTok/Amazon нажмите «Профиль →» на нужной карточке."
        )
    elif report.timezone_mismatch is False:
        op_ok.append("Часовой пояс браузера соответствует региону выхода.")

    if not vpn_todo:
        vpn_todo.append("VPN-инфраструктура настроена эталонно — замечаний по узлу нет.")
    if not op_todo:
        op_todo.append("Среда браузера в полном порядке.")

    return [
        RoleRecommendationGroup(role="vpn_master", title="Мастеру VPN (3X-UI / роутинг)", has_ok=vpn_ok, missing_todo=vpn_todo),
        RoleRecommendationGroup(role="operator", title="Оператору (браузер и гигиена)", has_ok=op_ok, missing_todo=op_todo),
        RoleRecommendationGroup(role="ai_assistant", title="Нейросети (контекст диагностики)", has_ok=ai_ok, missing_todo=ai_todo),
    ]


def evaluate_report(report: AuditReport) -> AuditReport:
    """Compute Red-Team calibrated VPN Score (pure network) & Env Score (browser), 12 platforms & Arena value."""
    findings: list[Finding] = []
    vpn_score = 100
    env_score = 100

    foreign_probes = [
        s for s in report.services
        if s.group in ("anthropic", "openai", "ai_other", "cloud_infra", "cloudflare") and s.ok and s.ip
    ]
    ru_probes = [s for s in report.services if s.group == "ru_direct"]

    if foreign_probes:
        ip_counts = Counter(s.ip for s in foreign_probes if s.ip)
        report.primary_ai_ip = ip_counts.most_common(1)[0][0]
        matching_countries = [s.country for s in foreign_probes if s.ip == report.primary_ai_ip and s.country]
        report.primary_ai_country = matching_countries[0] if matching_countries else None

    for s in report.services:
        if s.group in ("google", "media_social", "dev_web") and s.ok:
            if not s.ip and report.primary_ai_ip:
                s.ip = report.primary_ai_ip
                s.ip_note = "VPN выход (без CF trace)"
            if not s.country and report.primary_ai_country:
                s.country = report.primary_ai_country
        if s.id == "aws_checkip" and s.ok and not s.country and s.ip == report.primary_ai_ip:
            s.country = report.primary_ai_country

    ru_ip_probe = next((s for s in ru_probes if s.ip), None)
    report.ru_direct_ip = ru_ip_probe.ip if ru_ip_probe else None

    # Median foreign latency & delta
    all_for_lats = [
        s.latency_ms for s in report.services
        if s.group != "ru_direct" and s.ok and s.latency_ms is not None
    ]
    if all_for_lats:
        s_lats = sorted(all_for_lats)
        report.median_latency_ms = s_lats[len(s_lats) // 2]

    ru_lats = [s.latency_ms for s in ru_probes if s.ok and s.latency_ms is not None]
    if ru_lats and report.median_latency_ms is not None and not report.sandbox_mode:
        report.latency_delta_ms = max(0, report.median_latency_ms - min(ru_lats))

    report.timezone_mismatch = _check_timezone_mismatch(
        report.webrtc.timezone,
        report.primary_ai_country,
        report.online_reputation.timezone if report.online_reputation.enabled else None,
    )

    # 1. Core AI & Global Service Availability (VPN Scope — strictly respects target_scope!)
    scope = report.target_scope or "full"
    claude_probes = [s for s in report.services if s.group == "anthropic"]
    openai_probes = [s for s in report.services if s.group == "openai"]
    gemini_probes = [s for s in report.services if s.id in ("gemini_web", "gemini_api")]
    media_probes = [s for s in report.services if s.group == "media_social" or s.id == "youtube"]

    claude_ok = [s for s in claude_probes if s.ok]
    openai_ok = [s for s in openai_probes if s.ok]
    gemini_ok = [s for s in gemini_probes if s.ok]
    media_ok = [s for s in media_probes if s.ok]

    if claude_probes:
        if not claude_ok:
            vpn_score -= 35
            findings.append(Finding(code="CLAUDE_UNREACHABLE", severity="fail", penalty=35, scope="vpn", title="Claude (Anthropic) недоступен", detail="Нет ответа от claude.ai / api.anthropic.com."))
        elif any(s.supported_region is False for s in claude_ok):
            vpn_score -= 45
            countries = ", ".join(sorted({s.country or "?" for s in claude_ok}))
            findings.append(Finding(code="CLAUDE_RESTRICTED_REGION", severity="fail", penalty=45, scope="vpn", title=f"Claude видит неподдерживаемый регион ({countries})", detail="Anthropic ограничивает доступ из этой страны."))
        else:
            findings.append(Finding(code="CLAUDE_OK", severity="ok", penalty=0, scope="vpn", title=f"Claude доступен ({claude_ok[0].country or 'OK'})", detail=f"Ответили {len(claude_ok)}/{len(claude_probes)} узлов Anthropic."))

    if openai_probes:
        if not openai_ok:
            vpn_score -= 25
            findings.append(Finding(code="OPENAI_UNREACHABLE", severity="fail", penalty=25, scope="vpn", title="OpenAI / ChatGPT недоступен", detail="Нет ответа от chatgpt.com / api.openai.com."))
        elif any(s.supported_region is False for s in openai_ok):
            vpn_score -= 45
            countries = ", ".join(sorted({s.country or "?" for s in openai_ok}))
            findings.append(Finding(code="OPENAI_RESTRICTED_REGION", severity="fail", penalty=45, scope="vpn", title=f"OpenAI видит неподдерживаемый регион ({countries})", detail="OpenAI ограничивает доступ из этой страны."))
        else:
            findings.append(Finding(code="OPENAI_OK", severity="ok", penalty=0, scope="vpn", title=f"OpenAI / ChatGPT доступен ({openai_ok[0].country or 'OK'})", detail=f"Ответили {len(openai_ok)}/{len(openai_probes)} узлов OpenAI."))

    if gemini_probes and not gemini_ok:
        pen = 45 if scope == "gemini" else 15
        vpn_score -= pen
        findings.append(Finding(code="GOOGLE_AI_FAIL", severity="fail" if scope == "gemini" else "warn", penalty=pen, scope="vpn", title="Google Gemini / API не отвечает", detail="Проверьте geosite:google и блокировку UDP:443."))
    elif gemini_ok:
        findings.append(Finding(code="GOOGLE_AI_OK", severity="ok", penalty=0, scope="vpn", title="Google Gemini & API доступны", detail=f"Проверено {len(gemini_ok)}/{len(gemini_probes)} точек Google AI."))

    if scope == "streaming" and media_probes:
        ratio = len(media_ok) / len(media_probes)
        if ratio < 0.5:
            vpn_score -= 40
            findings.append(Finding(code="STREAMING_FAIL", severity="fail", penalty=40, scope="vpn", title=f"Стриминг ограничен ({len(media_ok)}/{len(media_probes)})", detail="Большинство медиа-платформ не ответили или заблокированы по IP."))
        elif ratio < 1.0:
            vpn_score -= 12
            findings.append(Finding(code="STREAMING_PARTIAL", severity="warn", penalty=12, scope="vpn", title=f"Стриминг частично доступен ({len(media_ok)}/{len(media_probes)})", detail="Часть платформ (например Netflix/Disney+) ограничивает этот IP."))
        else:
            findings.append(Finding(code="STREAMING_OK", severity="ok", penalty=0, scope="vpn", title=f"Все стриминг-сервисы доступны ({len(media_ok)}/{len(media_probes)})", detail="YouTube, Netflix, Disney+, Prime, Spotify, TikTok и Discord отвечают."))

    if scope == "ru_compat" and ru_probes:
        ru_ok_cnt = sum(1 for s in ru_probes if s.ok)
        if ru_ok_cnt < len(ru_probes) * 0.6:
            vpn_score -= 35
            findings.append(Finding(code="RU_COMPAT_FAIL", severity="fail", penalty=35, scope="vpn", title=f"Проблемы с РФ-сервисами ({ru_ok_cnt}/{len(ru_probes)})", detail="Российские банки/Госуслуги/маркетплейсы недоступны через этот маршрут."))
        else:
            findings.append(Finding(code="RU_COMPAT_OK", severity="ok", penalty=0, scope="vpn", title=f"РФ-сервисы доступны ({ru_ok_cnt}/{len(ru_probes)})", detail="Сбер, Госуслуги, Яндекс, WB и Кинопоиск отвечают корректно."))

    # 2. Split-route consistency
    for label, group_probes in (("Anthropic", claude_ok), ("OpenAI", openai_ok)):
        unique_ips = {s.ip for s in group_probes if s.ip}
        if len(unique_ips) > 1:
            vpn_score -= 8
            findings.append(Finding(code=f"SPLIT_ROUTE_{label.upper()}", severity="warn", penalty=8, scope="vpn", title=f"Разные выходные IP для {label}", detail=f"Найдено {len(unique_ips)} IP ({', '.join(sorted(unique_ips))})."))

    # 3. RU-Direct split-tunneling (Red-Team Fix #3: NO penalty in bare-node sandbox mode!)
    if report.sandbox_mode:
        report.split_tunnel_ok = None
        findings.append(Finding(code="SANDBOX_BARE_NODE", severity="info", penalty=0, scope="vpn", title="Тест голого узла в песочнице", detail="Сплит зоны .RU не штрафуется, так как тестируется один узел без клиентских правил подписки."))
    elif report.ru_direct_ip and report.primary_ai_ip:
        if report.ru_direct_ip != report.primary_ai_ip:
            report.split_tunnel_ok = True
            findings.append(Finding(code="RU_SPLIT_OK", severity="ok", penalty=0, scope="vpn", title="Сплит-туннелинг .RU работает корректно", detail="Российские сервисы выходят напрямую с домашнего IP, зарубежные — через VPN."))
        else:
            report.split_tunnel_ok = False
            vpn_score -= 5
            findings.append(Finding(code="RU_GOING_VIA_VPN", severity="warn", penalty=5, scope="vpn", title="Зона .RU идёт через VPN", detail="Включите режим «По правилам» в клиенте, чтобы Госуслуги/Сбер/WB шли напрямую."))

    # 4. IP Reputation (VPN Scope)
    off = report.offline_reputation
    on = report.online_reputation

    if (off and off.in_tor_exits) or (on.enabled and on.is_tor):
        vpn_score -= 40
        findings.append(Finding(code="TOR_EXIT", severity="fail", penalty=40, scope="vpn", title="IP числится как выходной узел Tor", detail="Почти гарантированный блок на ИИ и коммерческих платформах."))

    if off and off.in_spamhaus_zen:
        vpn_score -= 25
        findings.append(Finding(code="SPAMHAUS_LISTED", severity="fail", penalty=25, scope="vpn", title="IP в чёрном списке Spamhaus ZEN", detail=f"Коды: {', '.join(off.spamhaus_codes)}."))

    if off and off.in_ffraud_asn:
        vpn_score -= 15
        findings.append(Finding(code="FFRAUD_ABUSIVE_ASN", severity="warn", penalty=15, scope="vpn", title="ASN в списке проблемных сетей FFraud", detail="Подсеть хостера в базе high-abuse networks."))

    if (off and off.in_x4b_vpn) or (on.enabled and on.is_vpn is True):
        vpn_score -= 15
        findings.append(Finding(code="VPN_LISTED", severity="warn", penalty=15, scope="vpn", title="IP найден в базах публичных VPN", detail="Общие пулы VPN чаще ловят капчи."))

    if on.enabled and on.is_proxy is True:
        vpn_score -= 20
        findings.append(Finding(code="OPEN_PROXY", severity="fail", penalty=20, scope="vpn", title="IP отмечен как прокси-сервер", detail="Высокий риск антифрода."))

    # Red-Team Fix #6: Datacenter IP is informational (-3 max) for VPN score, never a harsh failure
    is_dc = (off and off.in_x4b_datacenter) or (on.enabled and on.company_type == "hosting")
    if is_dc:
        vpn_score -= 3
        findings.append(Finding(code="DATACENTER_IP", severity="info", penalty=3, scope="vpn", title="IP дата-центра / хостинга (норма для VPS/VPN)", detail="Ожидаемо для серверного VPN; учитывается только на чувствительных платформах (PayPal, TikTok, Netflix)."))

    if on.enabled and on.fraud_score is not None:
        if on.fraud_score >= 60:
            vpn_score -= 20
            findings.append(Finding(code="HIGH_FRAUD_SCORE", severity="fail", penalty=20, scope="vpn", title=f"Высокий Fraud Score ({on.fraud_score}/100)", detail="Репутация IP сильно испорчена."))
        elif on.fraud_score >= 35:
            vpn_score -= 8
            findings.append(Finding(code="MEDIUM_FRAUD_SCORE", severity="warn", penalty=8, scope="vpn", title=f"Умеренный Fraud Score ({on.fraud_score}/100)", detail="Средняя чистота IP."))
        else:
            findings.append(Finding(code="LOW_FRAUD_SCORE", severity="ok", penalty=0, scope="vpn", title=f"Чистый Fraud Score ({on.fraud_score}/100)", detail="Хорошая репутация IP."))

    # 5. Network leaks (VPN Scope) & Browser environment (Env Scope — never blames the VPN provider!)
    if report.dns_leak.checked:
        if report.dns_leak.is_ru_dns:
            vpn_score -= 10
            findings.append(Finding(code="DNS_LEAK_RU", severity="warn", penalty=10, scope="vpn", title="DNS-резолвер определяется в РФ", detail="При зарубежном выходе DNS в РФ выдаёт реальную страну."))
        elif report.dns_leak.resolver_ip:
            findings.append(Finding(code="DNS_OK", severity="ok", penalty=0, scope="vpn", title=f"DNS-резолвер проверен ({report.dns_leak.resolver_ip})", detail=f"EDNS: {report.dns_leak.edns_subnet or 'скрыт'}."))

    if report.ipv6_leak.checked and report.ipv6_leak.leaked:
        vpn_score -= 10
        findings.append(Finding(code="IPV6_ACTIVE", severity="warn", penalty=10, scope="vpn", title="Активный выход IPv6", detail=report.ipv6_leak.note))

    if report.quic_check.checked:
        if report.quic_check.udp443_blocked:
            findings.append(Finding(code="QUIC_BLOCKED_OK", severity="ok", penalty=0, scope="vpn", title="UDP:443 (QUIC) заблокирован", detail="Стабильный TCP/TLS для Gemini и IDE."))
        else:
            vpn_score -= 2
            findings.append(Finding(code="QUIC_OPEN", severity="info", penalty=2, scope="vpn", title="UDP:443 (QUIC) открыт", detail=report.quic_check.note))

    # Environment-only checks (deducted from env_score, NOT vpn_score! Red-Team Fix #2!)
    if report.webrtc.checked:
        if report.webrtc.leaked_mismatch:
            env_score -= 30
            findings.append(Finding(code="WEBRTC_LEAK", severity="fail", penalty=30, scope="env", title="Утечка реального IP через WebRTC (браузер)", detail=f"Браузер раскрывает публичный IP: {', '.join(report.webrtc.public_ips)}."))
        else:
            findings.append(Finding(code="WEBRTC_OK", severity="ok", penalty=0, scope="env", title="Утечки WebRTC нет", detail="Домашний IP не раскрывается через STUN."))
        if report.webrtc.gpu_os_mismatch:
            env_score -= 10
            findings.append(Finding(code="GPU_OS_MISMATCH", severity="info", penalty=10, scope="env", title="Несоответствие WebGL GPU ↔ ОС", detail=report.webrtc.gpu_os_note or "Программный рендерер."))
        if report.webrtc.clock_skew_sec is not None and abs(report.webrtc.clock_skew_sec) > 120:
            env_score -= 10
            findings.append(Finding(code="CLOCK_SKEW", severity="warn", penalty=10, scope="env", title=f"Рассинхрон часов ПК ({report.webrtc.clock_skew_sec} с)", detail="Синхронизируйте время Windows."))

    if report.timezone_mismatch is True:
        env_score -= 8
        findings.append(Finding(code="TIMEZONE_MISMATCH", severity="info", penalty=8, scope="env", title="Часовой пояс ПК отличается от страны выхода", detail=f"Браузер: {report.webrtc.timezone}, страна выхода: {report.primary_ai_country or '?'}. Не влияет на оценку VPN-сервера."))

    vpn_score = max(0, min(100, vpn_score))
    env_score = max(0, min(100, env_score))
    # Overall score prioritizes VPN quality (80%) + environment hygiene (20%) when browser tested, else pure vpn_score
    overall = round(vpn_score * 0.8 + env_score * 0.2) if report.webrtc.checked else vpn_score

    report.vpn_score = vpn_score
    report.env_score = env_score
    report.score = max(0, min(100, overall))

    if report.price_amount is not None:
        pr, vi = compute_price_and_value(report.vpn_score, report.price_amount, report.price_currency)
        report.price_rub = pr
        report.value_index = vi

    if report.score >= 85:
        report.grade = "excellent"
    elif report.score >= 70:
        report.grade = "good"
    elif report.score >= 45:
        report.grade = "warn"
    else:
        report.grade = "critical"

    report.findings = findings
    report.platforms = _build_platform_guidance(report)
    report.subscores = _compute_report_subscores(report)
    report.recommendations = _build_role_recommendations(report)
    return report


def render_ai_markdown_report(report: AuditReport, mask_ips: bool = True) -> str:
    fmt_ip = mask_ip if mask_ips else (lambda x: x or "—")
    lines = [
        f"# Отчёт проверки VPN / IP ({report.score}/100 · VPN: {report.vpn_score} · Среда: {report.env_score})",
        f"- Время (UTC): `{report.created_at}`",
        f"- Провайдер / метка: `{report.provider_name or report.label or 'текущее подключение'}`",
        f"- Зарубежный выход (VPN): `{fmt_ip(report.primary_ai_ip)}` ({report.primary_ai_country or '?'}) | Медианный TTFB: `{report.median_latency_ms or '—'} мс`",
        f"- Выход на зону .RU: `{fmt_ip(report.ru_direct_ip)}` (сплит: `{report.split_tunnel_ok}`)",
    ]
    if report.speed_mbps is not None:
        lines.append(f"- Скорость скачивания: `{report.speed_mbps} Мбит/с`")
    if report.price_amount is not None:
        lines.append(f"- Цена: `{report.price_amount} {report.price_currency}/мес` | Индекс Цена/Качество: `{report.value_index}`")

    lines.extend([
        "",
        "## Ориентиры по платформам",
        "| Платформа | Статус | Вероятность | Пинг | Правила | IP | Сигналы |",
        "|---|---|---|---|---|---|---|",
    ])
    for p in report.platforms:
        lat = f"{p.latency_ms} мс" if p.latency_ms is not None else "—"
        lines.append(f"| {p.name} | {p.status_label} | {p.connect_probability}% | {lat} | {p.rule_score} | {p.ip_score} | {'; '.join(p.signals)} |")

    lines.extend([
        "",
        "## Сервисы и маршруты",
        "| Сервис | Статус | IP | Страна | Узел | Задержка |",
        "|---|---|---|---|---|---|",
    ])
    for s in report.services:
        st = f"OK ({s.status_code})" if s.ok else f"FAIL ({s.error or s.status_code})"
        lat = f"{s.latency_ms} ms" if s.latency_ms is not None else "—"
        lines.append(f"| {s.name} | {st} | `{fmt_ip(s.ip)}` | {s.country or '—'} | {s.colo or '—'} | {lat} |")

    lines.extend(["", "## Рекомендации (что есть / чего не хватает)"])
    for rec in report.recommendations:
        lines.append(f"### {rec.title}")
        for ok_item in rec.has_ok:
            lines.append(f"- [OK] {ok_item}")
        for todo_item in rec.missing_todo:
            lines.append(f"- [TODO] {todo_item}")

    return "\n".join(lines)
