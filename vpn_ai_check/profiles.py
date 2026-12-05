from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx

PROFILES_DIR = Path(__file__).resolve().parent.parent / "data" / "browser_profiles"
DONUT_API_BASE = "http://127.0.0.1:10108"

COUNTRY_DEFAULTS: dict[str, dict[str, str]] = {
    "US": {"tz": "America/New_York", "lang": "en-US", "locale": "en-US,en;q=0.9"},
    "GB": {"tz": "Europe/London", "lang": "en-GB", "locale": "en-GB,en;q=0.9"},
    "DE": {"tz": "Europe/Berlin", "lang": "de-DE", "locale": "de-DE,de;q=0.9,en;q=0.8"},
    "NL": {"tz": "Europe/Amsterdam", "lang": "en-US", "locale": "nl-NL,en-US;q=0.9"},
    "FR": {"tz": "Europe/Paris", "lang": "fr-FR", "locale": "fr-FR,fr;q=0.9,en;q=0.8"},
    "PL": {"tz": "Europe/Warsaw", "lang": "pl-PL", "locale": "pl-PL,pl;q=0.9,en;q=0.8"},
    "FI": {"tz": "Europe/Helsinki", "lang": "en-US", "locale": "fi-FI,en-US;q=0.9"},
    "SG": {"tz": "Asia/Singapore", "lang": "en-SG", "locale": "en-SG,en;q=0.9"},
    "JP": {"tz": "Asia/Tokyo", "lang": "ja-JP", "locale": "ja-JP,ja;q=0.9,en;q=0.8"},
    "CA": {"tz": "America/Toronto", "lang": "en-CA", "locale": "en-CA,en;q=0.9"},
    "RU": {"tz": "Europe/Moscow", "lang": "ru-RU", "locale": "ru-RU,ru;q=0.9,en;q=0.8"},
}

PLATFORM_URLS: dict[str, str] = {
    "claude": "https://claude.ai/",
    "chatgpt": "https://chatgpt.com/",
    "gemini": "https://gemini.google.com/",
    "github": "https://github.com/",
    "youtube": "https://www.youtube.com/",
    "netflix": "https://www.netflix.com/",
    "disney": "https://www.disneyplus.com/",
    "prime": "https://www.primevideo.com/",
    "spotify": "https://open.spotify.com/",
    "tiktok": "https://www.tiktok.com/",
    "discord": "https://discord.com/app",
    "facebook": "https://www.facebook.com/",
    "amazon": "https://www.amazon.com/",
    "paypal": "https://www.paypal.com/",
}


def find_chromium_browser() -> tuple[str | None, str | None]:
    """Locate Chrome, Edge, or Brave on Windows/Linux/macOS."""
    candidates: list[tuple[str, str]] = []
    if os.name == "nt":
        for root in (
            os.environ.get("ProgramFiles", ""),
            os.environ.get("ProgramFiles(x86)", ""),
            os.environ.get("LOCALAPPDATA", ""),
        ):
            if not root:
                continue
            candidates.extend([
                ("Google Chrome", str(Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe")),
                ("Brave", str(Path(root) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe")),
                ("Microsoft Edge", str(Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe")),
            ])
    else:
        for name, exe in [
            ("Google Chrome", "/usr/bin/google-chrome"),
            ("Chromium", "/usr/bin/chromium"),
            ("Microsoft Edge", "/usr/bin/microsoft-edge"),
        ]:
            candidates.append((name, exe))

    for label, path in candidates:
        if Path(path).is_file():
            return label, path
    return None, None


def check_camoufox_available() -> bool:
    try:
        __import__("camoufox")
        return True
    except ImportError:
        return False


async def check_donut_status(api_base: str = DONUT_API_BASE) -> dict[str, Any]:
    """Check whether local Donut Browser REST API (127.0.0.1:10108) is running."""
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.get(f"{api_base}/v1/profiles")
            if r.status_code == 200:
                data = r.json()
                profiles = data if isinstance(data, list) else data.get("profiles", data.get("data", []))
                pr_resp = await client.get(f"{api_base}/v1/proxies")
                proxies = []
                if pr_resp.status_code == 200:
                    pdata = pr_resp.json()
                    proxies = pdata if isinstance(pdata, list) else pdata.get("proxies", pdata.get("data", []))
                return {
                    "running": True,
                    "api_base": api_base,
                    "profiles_count": len(profiles) if isinstance(profiles, list) else 0,
                    "proxies_count": len(proxies) if isinstance(proxies, list) else 0,
                    "profiles": profiles[:30] if isinstance(profiles, list) else [],
                    "proxies": proxies[:30] if isinstance(proxies, list) else [],
                }
            return {"running": False, "api_base": api_base, "error": f"HTTP {r.status_code}"}
    except Exception:
        return {"running": False, "api_base": api_base, "error": "Donut Browser не запущен на 127.0.0.1:10108"}


async def create_donut_profile(
    *,
    name: str,
    country: str = "US",
    platform_id: str = "amazon",
    proxy_url: str | None = None,
    api_base: str = DONUT_API_BASE,
) -> dict[str, Any]:
    """Create a clean configured profile in local Donut Browser via its free REST API."""
    defaults = COUNTRY_DEFAULTS.get(country.upper(), COUNTRY_DEFAULTS["US"])
    payload: dict[str, Any] = {
        "name": name,
        "notes": f"Создано VPN · AI NetCheck под {platform_id} ({country.upper()})",
        "timezone": defaults["tz"],
        "language": defaults["lang"],
        "tags": ["vpn-ai-check", platform_id.lower()],
    }
    if proxy_url:
        payload["proxy"] = proxy_url

    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(f"{api_base}/v1/profiles", json=payload)
        if resp.status_code in (200, 201):
            return {
                "ok": True,
                "engine": "donut",
                "profile": resp.json(),
                "message": (
                    f"Профиль «{name}» создан в Donut Browser ({defaults['tz']}, {defaults['lang']}). "
                    "Откройте Donut Browser и нажмите «Старт» рядом с профилем (запуск вручную полностью бесплатен)."
                ),
            }
        return {
            "ok": False,
            "engine": "donut",
            "error": f"Donut API вернул HTTP {resp.status_code}: {resp.text[:200]}",
        }


def _slugify(name: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9_-]+", "_", name.strip()).strip("_")
    return clean[:48] or "profile"


def launch_isolated_chromium(
    *,
    name: str,
    country: str = "US",
    platform_id: str = "amazon",
    target_url: str | None = None,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    """Launch a standalone isolated Chrome/Edge profile with WebRTC protection, custom lang & proxy."""
    browser_label, exe_path = find_chromium_browser()
    if not exe_path:
        return {
            "ok": False,
            "engine": "chromium",
            "error": "Не найден Google Chrome, Brave или Microsoft Edge на компьютере.",
        }

    defaults = COUNTRY_DEFAULTS.get(country.upper(), COUNTRY_DEFAULTS["US"])
    slug = _slugify(f"{platform_id}_{country}_{name}")
    prof_dir = PROFILES_DIR / slug
    default_dir = prof_dir / "Default"
    default_dir.mkdir(parents=True, exist_ok=True)

    # Pre-configure Preferences to lock WebRTC policy to disable_non_proxied_udp & set accept languages
    prefs_path = default_dir / "Preferences"
    prefs: dict[str, Any] = {}
    if prefs_path.exists():
        try:
            prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
        except Exception:
            prefs = {}
    prefs.setdefault("webrtc", {})
    prefs["webrtc"]["ip_handling_policy"] = "disable_non_proxied_udp"
    prefs["webrtc"]["multiple_routes_enabled"] = False
    prefs["webrtc"]["nonproxied_udp_enabled"] = False
    prefs.setdefault("intl", {})
    prefs["intl"]["accept_languages"] = defaults["lang"]
    prefs_path.write_text(json.dumps(prefs, indent=2, ensure_ascii=False), encoding="utf-8")

    url = target_url or PLATFORM_URLS.get(platform_id, "http://127.0.0.1:8765/")
    args = [
        exe_path,
        f"--user-data-dir={prof_dir}",
        f"--lang={defaults['lang']}",
        "--no-first-run",
        "--no-default-browser-check",
        "--enforce-webrtc-ip-permission-check",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    ]
    if proxy_url:
        args.append(f"--proxy-server={proxy_url}")
    args.append(url)

    env = os.environ.copy()
    env["TZ"] = defaults["tz"]

    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    proc = subprocess.Popen(args, env=env, creationflags=creationflags)
    return {
        "ok": True,
        "engine": "chromium",
        "browser": browser_label,
        "pid": proc.pid,
        "profile_dir": str(prof_dir),
        "url": url,
        "lang": defaults["lang"],
        "timezone": defaults["tz"],
        "proxy": proxy_url or "системный",
        "message": (
            f"Запущен изолированный {browser_label} (PID {proc.pid}): WebRTC non-proxied UDP отключён, "
            f"язык {defaults['lang']}, профиль в {prof_dir}."
        ),
    }


def launch_camoufox_profile(
    *,
    name: str,
    country: str = "US",
    platform_id: str = "amazon",
    target_url: str | None = None,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    """Launch an open-source Camoufox anti-detect browser window if installed."""
    if not check_camoufox_available():
        return {
            "ok": False,
            "engine": "camoufox",
            "installed": False,
            "install_cmd": "pip install camoufox[geoip] && python -m camoufox fetch",
            "error": "Camoufox не установлен. Установите одной командой: pip install camoufox[geoip] && python -m camoufox fetch",
        }

    defaults = COUNTRY_DEFAULTS.get(country.upper(), COUNTRY_DEFAULTS["US"])
    url = target_url or PLATFORM_URLS.get(platform_id, "http://127.0.0.1:8765/")
    slug = _slugify(f"camoufox_{platform_id}_{country}_{name}")
    prof_dir = PROFILES_DIR / slug
    prof_dir.mkdir(parents=True, exist_ok=True)

    # Spawn detached python helper running Camoufox persistent context so browser stays open
    helper_code = (
        "import sys; from camoufox.sync_api import Camoufox; "
        f"kw = {{'headless': False, 'persistent_context': True, 'user_data_dir': {str(prof_dir)!r}, 'locale': {defaults['lang']!r}}}; "
        + (f"kw['proxy'] = {{'server': {proxy_url!r}}}; " if proxy_url else "")
        + f"ctx = Camoufox(**kw).__enter__(); p = ctx.pages[0] if ctx.pages else ctx.new_page(); p.goto({url!r}); "
        "import time\n"
        "while ctx.pages:\n"
        "    time.sleep(1)\n"
    )
    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen([sys.executable, "-c", helper_code], creationflags=creationflags)
    return {
        "ok": True,
        "engine": "camoufox",
        "pid": proc.pid,
        "profile_dir": str(prof_dir),
        "url": url,
        "message": f"Запущен открытый антидетект Camoufox (PID {proc.pid}) под {platform_id} ({country.upper()}).",
    }


def list_local_profiles() -> list[dict[str, Any]]:
    if not PROFILES_DIR.exists():
        return []
    out = []
    for p in sorted(PROFILES_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.is_dir():
            out.append({"name": p.name, "path": str(p)})
    return out[:30]


async def get_profile_engines_status() -> dict[str, Any]:
    browser_label, exe_path = find_chromium_browser()
    donut = await check_donut_status()
    return {
        "chromium": {"available": bool(exe_path), "name": browser_label, "path": exe_path},
        "donut": donut,
        "camoufox": {
            "available": check_camoufox_available(),
            "install_cmd": "pip install camoufox[geoip] && python -m camoufox fetch",
        },
        "local_profiles": list_local_profiles(),
    }
