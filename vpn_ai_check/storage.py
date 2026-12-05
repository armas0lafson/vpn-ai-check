from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .models import AuditReport

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "history.sqlite"

CURRENCY_TO_RUB: dict[str, float] = {
    "RUB": 1.0,
    "USD": 95.0,
    "EUR": 103.0,
}


def compute_price_and_value(
    vpn_score: int,
    price_amount: float | None,
    price_currency: str = "RUB",
) -> tuple[float | None, float | None]:
    """Convert price to RUB and calculate sublinear Value Index (Quality / Price^0.55)."""
    if price_amount is None or price_amount < 0:
        return None, None
    rate = CURRENCY_TO_RUB.get(price_currency.upper(), 1.0)
    price_rub = round(price_amount * rate, 2)
    if price_rub == 0:
        return 0.0, round(float(vpn_score) * 1.5, 1)
    value_index = round(vpn_score / ((price_rub / 100.0) ** 0.55), 1)
    return price_rub, value_index


class AuditHistoryStore:
    """Strictly local SQLite store for Arena comparison and audit history."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audits (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    provider_name TEXT NOT NULL DEFAULT '',
                    score INTEGER NOT NULL,
                    vpn_score INTEGER NOT NULL DEFAULT 0,
                    env_score INTEGER NOT NULL DEFAULT 100,
                    grade TEXT NOT NULL,
                    primary_ai_ip TEXT,
                    primary_ai_country TEXT,
                    ru_direct_ip TEXT,
                    split_tunnel_ok INTEGER,
                    online_reputation_enabled INTEGER NOT NULL DEFAULT 0,
                    speed_mbps REAL,
                    median_latency_ms INTEGER,
                    price_amount REAL,
                    price_currency TEXT DEFAULT 'RUB',
                    price_rub REAL,
                    value_index REAL,
                    services_ok INTEGER DEFAULT 0,
                    services_total INTEGER DEFAULT 0,
                    sandbox_mode INTEGER NOT NULL DEFAULT 0,
                    report_json TEXT NOT NULL
                )
                """
            )
            # Safe schema migration for existing v1–v3 SQLite databases
            existing_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(audits)").fetchall()
            }
            migrations = [
                ("provider_name", "TEXT NOT NULL DEFAULT ''"),
                ("vpn_score", "INTEGER NOT NULL DEFAULT 0"),
                ("env_score", "INTEGER NOT NULL DEFAULT 100"),
                ("speed_mbps", "REAL"),
                ("median_latency_ms", "INTEGER"),
                ("price_amount", "REAL"),
                ("price_currency", "TEXT DEFAULT 'RUB'"),
                ("price_rub", "REAL"),
                ("value_index", "REAL"),
                ("services_ok", "INTEGER DEFAULT 0"),
                ("services_total", "INTEGER DEFAULT 0"),
                ("sandbox_mode", "INTEGER NOT NULL DEFAULT 0"),
                ("subscores_json", "TEXT NOT NULL DEFAULT '{}'"),
            ]
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE audits ADD COLUMN {col_name} {col_def}")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audits_created_at ON audits(created_at DESC)"
            )

    def save(self, report: AuditReport) -> None:
        if report.price_amount is not None:
            pr, vi = compute_price_and_value(report.vpn_score, report.price_amount, report.price_currency)
            report.price_rub = pr
            report.value_index = vi

        ok_cnt = sum(1 for s in report.services if s.ok)
        tot_cnt = len(report.services)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audits (
                    id, created_at, label, provider_name, score, vpn_score, env_score, grade,
                    primary_ai_ip, primary_ai_country, ru_direct_ip,
                    split_tunnel_ok, online_reputation_enabled,
                    speed_mbps, median_latency_ms,
                    price_amount, price_currency, price_rub, value_index,
                    services_ok, services_total, sandbox_mode, subscores_json, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.id,
                    report.created_at,
                    report.label,
                    report.provider_name or report.label,
                    report.score,
                    report.vpn_score,
                    report.env_score,
                    report.grade,
                    report.primary_ai_ip,
                    report.primary_ai_country,
                    report.ru_direct_ip,
                    None if report.split_tunnel_ok is None else int(report.split_tunnel_ok),
                    int(report.online_reputation_enabled),
                    report.speed_mbps,
                    report.median_latency_ms,
                    report.price_amount,
                    report.price_currency,
                    report.price_rub,
                    report.value_index,
                    ok_cnt,
                    tot_cnt,
                    int(report.sandbox_mode),
                    json.dumps(report.subscores, ensure_ascii=False),
                    report.model_dump_json(),
                ),
            )

    def update_price_and_label(
        self,
        audit_id: str,
        *,
        label: str | None = None,
        price_amount: float | None = None,
        price_currency: str = "RUB",
    ) -> dict[str, Any] | None:
        report = self.get(audit_id)
        if not report:
            return None
        if label is not None:
            report.label = label.strip()
            if not report.provider_name:
                report.provider_name = report.label
        report.price_amount = price_amount
        report.price_currency = price_currency.upper() if price_currency.upper() in ("RUB", "USD", "EUR") else "RUB"  # type: ignore[assignment]
        pr, vi = compute_price_and_value(report.vpn_score or report.score, report.price_amount, report.price_currency)
        report.price_rub = pr
        report.value_index = vi
        self.save(report)
        return {
            "id": report.id,
            "label": report.label,
            "price_amount": report.price_amount,
            "price_currency": report.price_currency,
            "price_rub": report.price_rub,
            "value_index": report.value_index,
        }

    def list_recent(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, label, provider_name, score, vpn_score, env_score, grade,
                       primary_ai_ip, primary_ai_country, ru_direct_ip,
                       split_tunnel_ok, online_reputation_enabled,
                       speed_mbps, median_latency_ms,
                       price_amount, price_currency, price_rub, value_index,
                       services_ok, services_total, sandbox_mode, subscores_json
                FROM audits
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            if not d.get("vpn_score"):
                d["vpn_score"] = d["score"]
            try:
                d["subscores"] = json.loads(d.pop("subscores_json", "{}") or "{}")
            except Exception:
                d["subscores"] = {}
            if not d["subscores"]:
                base = d["vpn_score"]
                d["subscores"] = {"ai": base, "streaming": base, "ru_compat": 75, "purity": base, "geo": 55}
            result.append(d)
        return result

    def get(self, audit_id: str) -> AuditReport | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM audits WHERE id = ?",
                (audit_id,),
            ).fetchone()
        if not row:
            return None
        return AuditReport.model_validate_json(row["report_json"])

    def delete(self, audit_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
            return cur.rowcount > 0
