from __future__ import annotations

import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Any, AsyncGenerator

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .engine import run_full_audit
from .models import WebRtcClientInfo
from .offline_db import OfflineReputationDB
from .probes import probe_single_platform_live
from .profiles import (
    create_donut_profile,
    get_profile_engines_status,
    launch_camoufox_profile,
    launch_isolated_chromium,
)
from .sandbox import (
    discover_cores,
    download_official_xray_core,
    parse_subscription_with_meta,
    run_batch_sandbox_audit,
    run_sandbox_audit,
)
from .scoring import compute_geo_subscore, compute_preset_score, render_ai_markdown_report
from .storage import AuditHistoryStore

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

app = FastAPI(title="VPN · AI NetCheck (Local)", version=__version__)

_db = OfflineReputationDB()
_store = AuditHistoryStore()


class AuditRequest(BaseModel):
    label: str = ""
    provider_name: str = ""
    proxy: str | None = None
    online_reputation: bool = False
    price_amount: float | None = None
    price_currency: str = "RUB"
    webrtc: WebRtcClientInfo | None = None
    client_epoch_ms: int | None = None


class SandboxParseRequest(BaseModel):
    input_text: str
    proxy: str | None = None


class SandboxTestRequest(BaseModel):
    key_or_json: str
    label: str = ""
    provider_name: str = ""
    target_scope: str = "full"
    online_reputation: bool = False
    run_speed_test: bool = True
    price_amount: float | None = None
    price_currency: str = "RUB"


class SandboxBatchRequest(BaseModel):
    raw_keys: list[str]
    provider_name: str = "Demo VPN"
    target_scope: str = "full"
    has_routing_rules: bool = False
    online_reputation: bool = False
    run_speed_test: bool = True
    price_amount: float | None = None
    price_currency: str = "RUB"


class PlatformProbeRequest(BaseModel):
    proxy: str | None = None


class ArenaUpdateRequest(BaseModel):
    label: str | None = None
    price_amount: float | None = None
    price_currency: str = "RUB"


class SeriesAggregateRequest(BaseModel):
    provider_name: str = "Мой VPN (без ключа)"
    audit_ids: list[str]
    price_amount: float | None = None
    price_currency: str = "RUB"


class ProfileLaunchRequest(BaseModel):
    engine: str = "chromium"
    name: str = "CleanProfile"
    country: str = "US"
    platform_id: str = "amazon"
    target_url: str | None = None
    proxy_url: str | None = None


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/status")
async def get_status() -> dict[str, Any]:
    return {
        "version": __version__,
        "server_epoch_ms": int(time.time() * 1000),
        "offline_db": _db.get_status(),
        "sandbox_cores": discover_cores(),
    }


@app.post("/api/db/update")
async def update_offline_db(proxy: str | None = Query(default=None)) -> dict[str, Any]:
    results = await _db.update_lists(proxy=proxy or None)
    return {"status": _db.get_status(), "results": results}


@app.post("/api/audit")
async def run_audit(req: AuditRequest) -> dict[str, Any]:
    webrtc = req.webrtc or WebRtcClientInfo()
    if req.client_epoch_ms is not None:
        server_ms = int(time.time() * 1000)
        webrtc.clock_skew_sec = int((req.client_epoch_ms - server_ms) / 1000)

    report = await run_full_audit(
        label=req.label,
        provider_name=req.provider_name or req.label,
        proxy=req.proxy or None,
        online_reputation=req.online_reputation,
        price_amount=req.price_amount,
        price_currency=req.price_currency,
        webrtc=webrtc,
        db=_db,
        store=_store,
        save_history=True,
    )
    return {
        "report": report.model_dump(),
        "ai_markdown_masked": render_ai_markdown_report(report, mask_ips=True),
        "ai_markdown_full": render_ai_markdown_report(report, mask_ips=False),
    }


@app.post("/api/audit/stream")
async def run_audit_stream(req: AuditRequest) -> StreamingResponse:
    webrtc = req.webrtc or WebRtcClientInfo()
    if req.client_epoch_ms is not None:
        server_ms = int(time.time() * 1000)
        webrtc.clock_skew_sec = int((req.client_epoch_ms - server_ms) / 1000)

    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    started = time.perf_counter()

    async def on_log(level: str, tag: str, msg: str) -> None:
        elapsed = round(time.perf_counter() - started, 2)
        await queue.put({"type": "log", "t": elapsed, "level": level, "tag": tag, "msg": msg})

    async def producer() -> None:
        try:
            report = await run_full_audit(
                label=req.label,
                provider_name=req.provider_name or req.label,
                proxy=req.proxy or None,
                online_reputation=req.online_reputation,
                price_amount=req.price_amount,
                price_currency=req.price_currency,
                webrtc=webrtc,
                db=_db,
                store=_store,
                save_history=True,
                on_log=on_log,
            )
            await queue.put({
                "type": "result",
                "payload": {
                    "report": report.model_dump(),
                    "ai_markdown_masked": render_ai_markdown_report(report, mask_ips=True),
                    "ai_markdown_full": render_ai_markdown_report(report, mask_ips=False),
                },
            })
        except Exception as exc:
            await queue.put({"type": "error", "msg": str(exc)})
        finally:
            await queue.put(None)

    async def event_stream() -> AsyncGenerator[str, None]:
        task = asyncio.create_task(producer())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- Instant single-platform live retest (clicking a platform card!) ---
@app.post("/api/probe/platform/{platform_id}")
async def probe_platform(platform_id: str, req: PlatformProbeRequest) -> dict[str, Any]:
    return await probe_single_platform_live(platform_id, proxy=req.proxy or None)


# --- Sandbox (Demo VPN Key & Subscription Tester + Batch Multi-Node Audit) ---
@app.get("/api/sandbox/cores")
async def sandbox_cores() -> dict[str, Any]:
    return {"cores": discover_cores()}


@app.post("/api/sandbox/download-xray")
async def sandbox_download_xray(proxy: str | None = Query(default=None)) -> dict[str, Any]:
    return await download_official_xray_core(proxy=proxy or None)


@app.post("/api/sandbox/parse")
async def sandbox_parse(req: SandboxParseRequest) -> dict[str, Any]:
    try:
        res = await parse_subscription_with_meta(req.input_text, proxy=req.proxy or None)
        return {
            "ok": True,
            "provider_name": res["provider_name"],
            "announce": res.get("announce"),
            "support_url": res.get("support_url"),
            "web_page_url": res.get("web_page_url"),
            "update_interval_hours": res.get("update_interval_hours"),
            "hwid_required": res.get("hwid_required", False),
            "userinfo": res["userinfo"],
            "has_routing_rules": res["has_routing_rules"],
            "hwid_warning": res.get("hwid_warning"),
            "info_notices": res.get("info_notices", []),
            "count": len(res["nodes"]),
            "default_selected": res["default_selected"],
            "nodes": [n.to_dict() for n in res["nodes"]],
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/sandbox/test/stream")
async def sandbox_test_stream(req: SandboxTestRequest) -> StreamingResponse:
    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    started = time.perf_counter()

    async def on_log(level: str, tag: str, msg: str) -> None:
        elapsed = round(time.perf_counter() - started, 2)
        await queue.put({"type": "log", "t": elapsed, "level": level, "tag": tag, "msg": msg})

    async def audit_runner(**kwargs: Any) -> Any:
        return await run_full_audit(db=_db, store=_store, **kwargs)

    async def producer() -> None:
        try:
            res = await run_sandbox_audit(
                key_or_json=req.key_or_json,
                label=req.label,
                provider_name=req.provider_name,
                target_scope=req.target_scope,
                online_reputation=req.online_reputation,
                run_speed_test=req.run_speed_test,
                price_amount=req.price_amount,
                price_currency=req.price_currency,
                on_log=on_log,
                audit_fn=audit_runner,
            )
            rep = res["report"]
            _store.save(rep)
            await queue.put({
                "type": "result",
                "payload": {
                    "sandbox": {
                        "node": res["node"],
                        "core_used": res["core_used"],
                        "speed": res["speed"],
                    },
                    "report": rep.model_dump(),
                    "ai_markdown_masked": render_ai_markdown_report(rep, mask_ips=True),
                    "ai_markdown_full": render_ai_markdown_report(rep, mask_ips=False),
                },
            })
        except Exception as exc:
            await queue.put({"type": "error", "msg": str(exc)})
        finally:
            await queue.put(None)

    async def event_stream() -> AsyncGenerator[str, None]:
        task = asyncio.create_task(producer())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/sandbox/batch/stream")
async def sandbox_batch_stream(req: SandboxBatchRequest) -> StreamingResponse:
    """Multi-node provider batch audit across selected locations with Best-Node Matrix."""
    if not req.raw_keys:
        raise HTTPException(status_code=400, detail="Выберите хотя бы 1 узел для мульти-аудита.")

    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    started = time.perf_counter()

    async def on_log(level: str, tag: str, msg: str) -> None:
        elapsed = round(time.perf_counter() - started, 2)
        await queue.put({"type": "log", "t": elapsed, "level": level, "tag": tag, "msg": msg})

    async def audit_runner(**kwargs: Any) -> Any:
        return await run_full_audit(db=_db, store=_store, **kwargs)

    async def producer() -> None:
        try:
            res = await run_batch_sandbox_audit(
                raw_keys=req.raw_keys,
                provider_name=req.provider_name or "Demo VPN",
                target_scope=req.target_scope,
                has_routing_rules=req.has_routing_rules,
                online_reputation=req.online_reputation,
                run_speed_test=req.run_speed_test,
                price_amount=req.price_amount,
                price_currency=req.price_currency,
                on_log=on_log,
                audit_fn=audit_runner,
                store=_store,
            )
            payload: dict[str, Any] = {"batch_matrix": res["matrix"]}
            if res["summary_report"] is not None:
                rep = res["summary_report"]
                payload["report"] = rep.model_dump()
                payload["ai_markdown_masked"] = render_ai_markdown_report(rep, mask_ips=True)
                payload["ai_markdown_full"] = render_ai_markdown_report(rep, mask_ips=False)
            await queue.put({"type": "batch_result", "payload": payload})
        except Exception as exc:
            await queue.put({"type": "error", "msg": str(exc)})
        finally:
            await queue.put(None)

    async def event_stream() -> AsyncGenerator[str, None]:
        task = asyncio.create_task(producer())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- VPN Arena (Price/Quality Comparison & Leaderboard) ---
@app.get("/api/arena")
async def get_arena(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    items = _store.list_recent(limit=limit)
    best_quality_id = max(items, key=lambda x: x["vpn_score"], default={}).get("id") if items else None
    priced = [x for x in items if x.get("value_index") is not None]
    best_value_id = max(priced, key=lambda x: x["value_index"], default={}).get("id") if priced else None
    with_speed = [x for x in items if x.get("speed_mbps") is not None]
    fastest_speed_id = max(with_speed, key=lambda x: x["speed_mbps"], default={}).get("id") if with_speed else None
    with_ping = [x for x in items if x.get("median_latency_ms") is not None]
    lowest_ping_id = min(with_ping, key=lambda x: x["median_latency_ms"], default={}).get("id") if with_ping else None

    return {
        "items": items,
        "leaders": {
            "best_quality_id": best_quality_id,
            "best_value_id": best_value_id,
            "fastest_speed_id": fastest_speed_id,
            "lowest_ping_id": lowest_ping_id,
        },
    }


@app.patch("/api/arena/{audit_id}")
async def patch_arena_item(audit_id: str, req: ArenaUpdateRequest) -> dict[str, Any]:
    updated = _store.update_price_and_label(
        audit_id,
        label=req.label,
        price_amount=req.price_amount,
        price_currency=req.price_currency,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Запись на Арене не найдена")
    return updated


@app.post("/api/series/aggregate")
async def aggregate_zero_key_series(req: SeriesAggregateRequest) -> dict[str, Any]:
    """Aggregate multiple active-connection audits (Zero-Key mode) into a single provider summary on Arena."""
    reports = []
    seen_ids: set[str] = set()
    for aid in req.audit_ids:
        if aid in seen_ids:
            continue
        seen_ids.add(aid)
        rep = _store.get(aid)
        if rep is not None:
            reports.append(rep)

    if not reports:
        raise HTTPException(status_code=400, detail="Нет сохранённых замеров для сведения в серию.")

    prov_name = (req.provider_name or "").strip() or reports[0].provider_name or reports[0].label or "Мой VPN"
    unique_countries = {r.primary_ai_country for r in reports if r.primary_ai_country}
    subscores = {
        "ai": max((r.subscores.get("ai", r.vpn_score) for r in reports), default=0),
        "streaming": max((r.subscores.get("streaming", r.vpn_score) for r in reports), default=0),
        "ru_compat": max((r.subscores.get("ru_compat", 75) for r in reports), default=75),
        "purity": max((r.subscores.get("purity", r.vpn_score) for r in reports), default=0),
        "geo": compute_geo_subscore(max(1, len(unique_countries)) if reports else 0),
    }
    provider_score = compute_preset_score(subscores, "universal")

    node_rows = []
    for idx, r in enumerate(reports, start=1):
        loc_name = r.label or f"Локация #{idx} ({r.primary_ai_country or '?'})"
        node_rows.append({
            "name": loc_name,
            "audit_id": r.id,
            "vpn_score": r.vpn_score,
            "ai_score": r.subscores.get("ai", r.vpn_score),
            "streaming_score": r.subscores.get("streaming", r.vpn_score),
            "country": r.primary_ai_country,
            "ip": r.primary_ai_ip,
            "median_latency_ms": r.median_latency_ms,
            "speed_mbps": r.speed_mbps,
        })

    best_ai = max(node_rows, key=lambda x: (x["ai_score"], -(x["median_latency_ms"] or 9999)))
    best_stream = max(node_rows, key=lambda x: (x["streaming_score"], -(x["median_latency_ms"] or 9999)))
    with_ping = [x for x in node_rows if x["median_latency_ms"] is not None]
    fastest_ping = min(with_ping, key=lambda x: x["median_latency_ms"]) if with_ping else None
    with_speed = [x for x in node_rows if x["speed_mbps"] is not None]
    fastest_speed = max(with_speed, key=lambda x: x["speed_mbps"]) if with_speed else None

    matrix: dict[str, Any] = {
        "provider_name": f"{prov_name} (Zero-Key)",
        "provider_score": provider_score,
        "subscores": subscores,
        "total_tested": len(reports),
        "alive_count": len(reports),
        "best_ai": best_ai,
        "best_streaming": best_stream,
        "fastest_ping": fastest_ping,
        "fastest_speed": fastest_speed,
        "nodes": node_rows,
    }

    best_rep = max(reports, key=lambda r: r.vpn_score)
    summary = best_rep.model_copy(deep=True)
    summary.id = uuid.uuid4().hex[:12]
    summary.label = f"{prov_name} (Zero-Key · {len(reports)} лок.)"
    summary.provider_name = prov_name
    summary.vpn_score = provider_score
    summary.score = provider_score
    summary.subscores = subscores
    summary.price_amount = req.price_amount
    summary.price_currency = req.price_currency.upper() if req.price_currency.upper() in ("RUB", "USD", "EUR") else "RUB"  # type: ignore[assignment]
    if fastest_ping:
        summary.median_latency_ms = fastest_ping["median_latency_ms"]
    if fastest_speed:
        summary.speed_mbps = fastest_speed["speed_mbps"]
    summary.nodes_summary = matrix
    _store.save(summary)

    return {
        "report": summary.model_dump(),
        "batch_matrix": matrix,
        "ai_markdown_masked": render_ai_markdown_report(summary, mask_ips=True),
        "ai_markdown_full": render_ai_markdown_report(summary, mask_ips=False),
    }


# --- Browser Profile Launcher ---
@app.get("/api/profiles/status")
async def profiles_status() -> dict[str, Any]:
    return await get_profile_engines_status()


@app.post("/api/profiles/launch")
async def profiles_launch(req: ProfileLaunchRequest) -> dict[str, Any]:
    eng = req.engine.lower()
    if eng == "donut":
        return await create_donut_profile(
            name=req.name,
            country=req.country,
            platform_id=req.platform_id,
            proxy_url=req.proxy_url,
        )
    if eng == "camoufox":
        return launch_camoufox_profile(
            name=req.name,
            country=req.country,
            platform_id=req.platform_id,
            target_url=req.target_url,
            proxy_url=req.proxy_url,
        )
    return launch_isolated_chromium(
        name=req.name,
        country=req.country,
        platform_id=req.platform_id,
        target_url=req.target_url,
        proxy_url=req.proxy_url,
    )


# --- History ---
@app.get("/api/history")
async def list_history(limit: int = Query(default=25, ge=1, le=100)) -> dict[str, Any]:
    return {"items": _store.list_recent(limit=limit)}


@app.get("/api/history/{audit_id}")
async def get_history_item(audit_id: str) -> dict[str, Any]:
    report = _store.get(audit_id)
    if not report:
        raise HTTPException(status_code=404, detail="Проверка не найдена")
    return {
        "report": report.model_dump(),
        "ai_markdown_masked": render_ai_markdown_report(report, mask_ips=True),
        "ai_markdown_full": render_ai_markdown_report(report, mask_ips=False),
    }


@app.delete("/api/history/{audit_id}")
async def delete_history_item(audit_id: str) -> dict[str, Any]:
    deleted = _store.delete(audit_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Проверка не найдена")
    return {"deleted": True, "id": audit_id}


@app.get("/api/history/{audit_id}/markdown", response_class=PlainTextResponse)
async def export_markdown(audit_id: str, mask: bool = Query(default=True)) -> str:
    report = _store.get(audit_id)
    if not report:
        raise HTTPException(status_code=404, detail="Проверка не найдена")
    return render_ai_markdown_report(report, mask_ips=mask)


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
