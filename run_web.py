from __future__ import annotations

import argparse
import os
import threading
import time
import webbrowser

import uvicorn

from vpn_ai_check.web import app


def _open_browser_delayed(url: str, delay: float = 1.1) -> None:
    time.sleep(delay)
    webbrowser.open(url)


def main() -> None:
    parser = argparse.ArgumentParser(description="Запуск локального веб-интерфейса VPN · AI NetCheck")
    parser.add_argument("--host", default="127.0.0.1", help="Хост (по умолчанию 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Порт (по умолчанию 8765)")
    parser.add_argument(
        "--open",
        action="store_true",
        help="Открыть страницу в браузере по умолчанию (отключено по умолчанию для безопасности фоновых сессий)",
    )
    parser.add_argument("--no-browser", action="store_true", help="Не открывать браузер автоматически (поведение по умолчанию)")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}/"
    print(f"VPN · AI NetCheck запущен локально: {url}")
    print("Все данные и история хранятся только на вашем ПК (data/history.sqlite). Ctrl+C для выхода.")

    should_open = args.open and not args.no_browser and os.environ.get("VPN_CHECK_NO_BROWSER") != "1"
    if should_open:
        threading.Thread(target=_open_browser_delayed, args=(url,), daemon=True).start()

    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
