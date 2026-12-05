# VPN · AI NetCheck (`vpn-ai-check`)

[![CI](https://github.com/armas0lafson/vpn-ai-check/actions/workflows/ci.yml/badge.svg)](https://github.com/armas0lafson/vpn-ai-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](requirements.txt)

**Local, zero-retention network & IP cleanliness auditor for AI platforms** — tests connectivity, TLS/HTTP reachability, split-tunneling, WebRTC leaks, and exit-IP reputation across **Grok (xAI), Claude, OpenAI/ChatGPT, Google Gemini, Perplexity, and Mistral** without ever sending your VPS IP to third-party public checker logs.

---

## Why `vpn-ai-check`?

Public web IP checkers log your private server IP on third-party servers. `vpn-ai-check` runs **100% locally (`127.0.0.1:8765` + CLI)** using offline reputation datasets (X4BNet datacenter/VPN lists, Tor exit lists, FFraud ASN lists) + live endpoint probes + optional isolated browser checks:

- **30-Endpoint AI & Network Probe Engine (`vpn_ai_check/probes.py`):** Verifies live reachability, latency, HTTP status, and geo/ASN routing for **Grok/xAI, OpenAI, Anthropic Claude, Google Gemini, Perplexity, Mistral**, and split-tunnel rules.
- **Zero-Key & Zero-Retention Trust Architecture:**
  - *Zero-Key Series Mode (`POST /api/series/aggregate`):* Compare multiple nodes/locations by switching profiles locally without ever pasting credentials or subscription keys.
  - *Zero-Retention Local Sandbox:* All audit history stays strictly on disk in local SQLite (`data/history.sqlite`, excluded from git), with `--mask-ip` redaction for safe report sharing.
- **Offline IP/ASN Reputation DB (`vpn_ai_check/offline_db.py`):** Checks exit IPs locally against datacenter, VPN, Tor, and ASN reputation feeds.
- **Zero-Build Web UI + Rich CLI:** FastAPI backend + lightweight zero-CDN Vanilla JS dashboard (`static/`) + browser WebRTC STUN & timezone leak checks + one-click Markdown report generator (`--ai-report`).

---

## Quick Start

```bash
pip install -r requirements.txt
```

### 1. Local Web Dashboard (`http://127.0.0.1:8765`)
Includes full endpoint probes, browser WebRTC STUN & timezone diagnostics, audit history, multi-node series comparison, and Markdown report export:

```bash
python run_web.py
# Open http://127.0.0.1:8765 in your browser (or pass --open)
```

### 2. CLI Mode

```bash
# Private offline-DB + DNSBL audit
python run_cli.py --label "US VPS · Reality"

# Include optional online second-opinion reputation checks
python run_cli.py --online --label "New VPS Check"

# Generate masked Markdown report for AI/support debugging
python run_cli.py --ai-report --mask-ip

# Test via explicit local SOCKS5/HTTP proxy
python run_cli.py --proxy http://127.0.0.1:10809

# Refresh local offline X4BNet / Tor / FFraud lists
python run_cli.py --update-db --only-update

# View local audit history
python run_cli.py --history
```

---

## Testing & Verification

```bash
pytest -v
node --check static/app.js
```

All 17 unit & integration tests (offline DB parsing, scoring engine, storage, sandbox/profiles, and FastAPI web routes) run offline in CI via GitHub Actions.

---

## License

MIT — see [LICENSE](LICENSE).
