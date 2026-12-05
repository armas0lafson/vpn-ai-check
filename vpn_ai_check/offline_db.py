from __future__ import annotations

import csv
import ipaddress
import json
import logging
import socket
import time
from pathlib import Path
from typing import Any

import dns.resolver
import httpx

from .models import OfflineReputationResult

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "lists"

LIST_SOURCES: dict[str, str] = {
    "x4b_vpn": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
    "x4b_datacenter": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
    "secops_tor": "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst",
    "ffraud_asn": "https://raw.githubusercontent.com/FFraud-com/ip-fraud-database/main/asn-reputation/high-abuse-networks.csv",
}

DEFAULT_MAX_AGE_SECONDS = 24 * 3600


class OfflineReputationDB:
    """Caches open-source IP/ASN reputation lists locally for 100% private checks."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = data_dir or DATA_DIR
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._vpn_nets: list[ipaddress.IPv4Network] = []
        self._dc_nets: list[ipaddress.IPv4Network] = []
        self._tor_ips: set[str] = set()
        self._ffraud_asns: set[str] = set()
        self._loaded = False

    def meta_path(self) -> Path:
        return self.data_dir / "meta.json"

    def get_status(self) -> dict[str, Any]:
        meta: dict[str, Any] = {}
        if self.meta_path().exists():
            try:
                meta = json.loads(self.meta_path().read_text(encoding="utf-8"))
            except Exception:
                meta = {}
        counts = {}
        for key in LIST_SOURCES:
            p = self.data_dir / f"{key}.txt"
            counts[key] = p.stat().st_size if p.exists() else 0
        return {
            "updated_at": meta.get("updated_at"),
            "file_sizes": counts,
            "loaded": self._loaded,
            "entries": {
                "x4b_vpn": len(self._vpn_nets),
                "x4b_datacenter": len(self._dc_nets),
                "secops_tor": len(self._tor_ips),
                "ffraud_asn": len(self._ffraud_asns),
            },
        }

    def needs_update(self, max_age_sec: int = DEFAULT_MAX_AGE_SECONDS) -> bool:
        for key in LIST_SOURCES:
            p = self.data_dir / f"{key}.txt"
            if not p.exists() or p.stat().st_size == 0:
                return True
            if time.time() - p.stat().st_mtime > max_age_sec:
                return True
        return False

    async def update_lists(self, proxy: str | None = None, timeout: float = 20.0) -> dict[str, Any]:
        """Download fresh copies of open-source reputation databases."""
        results: dict[str, Any] = {}
        async with httpx.AsyncClient(
            proxy=proxy,
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "vpn-ai-check/1.0"},
        ) as client:
            for key, url in LIST_SOURCES.items():
                try:
                    resp = await client.get(url)
                    resp.raise_for_status()
                    target = self.data_dir / f"{key}.txt"
                    target.write_text(resp.text, encoding="utf-8")
                    lines = sum(1 for ln in resp.text.splitlines() if ln.strip() and not ln.startswith("#"))
                    results[key] = {"ok": True, "lines": lines, "bytes": len(resp.content)}
                except Exception as exc:
                    logger.warning("Failed to update %s: %s", key, exc)
                    results[key] = {"ok": False, "error": str(exc)}

        meta = {"updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": results}
        self.meta_path().write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        self._loaded = False
        self.load()
        return results

    def load(self) -> None:
        self._vpn_nets = self._load_cidrs(self.data_dir / "x4b_vpn.txt")
        self._dc_nets = self._load_cidrs(self.data_dir / "x4b_datacenter.txt")
        self._tor_ips = self._load_ip_set(self.data_dir / "secops_tor.txt")
        self._ffraud_asns = self._load_ffraud_asns(self.data_dir / "ffraud_asn.txt")
        self._loaded = True

    @staticmethod
    def _load_cidrs(path: Path) -> list[ipaddress.IPv4Network]:
        if not path.exists():
            return []
        nets: list[ipaddress.IPv4Network] = []
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                nets.append(ipaddress.IPv4Network(line, strict=False))
            except ValueError:
                continue
        return nets

    @staticmethod
    def _load_ip_set(path: Path) -> set[str]:
        if not path.exists():
            return set()
        ips: set[str] = set()
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            ips.add(line)
        return ips

    @staticmethod
    def _load_ffraud_asns(path: Path) -> set[str]:
        if not path.exists():
            return set()
        asns: set[str] = set()
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as f:
                reader = csv.reader(f)
                for row in reader:
                    if not row:
                        continue
                    cell = row[0].strip().upper()
                    if cell.startswith("AS"):
                        asns.add(cell[2:])
                    elif cell.isdigit():
                        asns.add(cell)
        except Exception:
            pass
        return asns

    @staticmethod
    def _ip_in_nets(addr: ipaddress.IPv4Address, nets: list[ipaddress.IPv4Network]) -> bool:
        return any(addr in net for net in nets)

    @staticmethod
    def check_spamhaus_zen(ip: str, timeout: float = 3.0) -> tuple[bool, list[str]]:
        """Query Spamhaus ZEN via standard DNSBL (reversed IPv4). Ignores Spamhaus 127.255.255.x resolver errors."""
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            return False, []
        reversed_ip = ".".join(reversed(str(addr).split(".")))
        query_name = f"{reversed_ip}.zen.spamhaus.org"
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = timeout
        try:
            answers = resolver.resolve(query_name, "A")
            codes = [str(r) for r in answers]
            # 127.255.255.252/254/255 mean open public resolver query blocked by Spamhaus, NOT a listing
            real_listings = [c for c in codes if c.startswith("127.0.0.")]
            return bool(real_listings), real_listings
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.LifetimeTimeout, dns.resolver.NoNameservers):
            return False, []
        except Exception:
            return False, []

    def check_ip(self, ip: str, asn: str | None = None, run_dnsbl: bool = True) -> OfflineReputationResult:
        if not self._loaded:
            self.load()

        res = OfflineReputationResult(
            ip=ip,
            db_loaded={
                "x4b_vpn": len(self._vpn_nets),
                "x4b_datacenter": len(self._dc_nets),
                "secops_tor": len(self._tor_ips),
                "ffraud_asn": len(self._ffraud_asns),
            },
        )

        try:
            addr = ipaddress.IPv4Address(ip)
            res.in_x4b_vpn = self._ip_in_nets(addr, self._vpn_nets)
            res.in_x4b_datacenter = self._ip_in_nets(addr, self._dc_nets)
        except ValueError:
            pass

        res.in_tor_exits = ip in self._tor_ips

        if asn:
            digits = "".join(ch for ch in str(asn) if ch.isdigit())
            if digits and digits in self._ffraud_asns:
                res.in_ffraud_asn = True

        if run_dnsbl:
            listed, codes = self.check_spamhaus_zen(ip)
            res.in_spamhaus_zen = listed
            res.spamhaus_codes = codes

        return res
