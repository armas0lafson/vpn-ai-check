from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from pydantic import BaseModel, Field


class ServiceProbe(BaseModel):
    id: str
    name: str
    group: Literal["openai", "anthropic", "google", "ai_other", "media_social", "dev_web", "cloud_infra", "cloudflare", "ru_direct"]
    url: str
    ok: bool = False
    status_code: int | None = None
    ip: str | None = None
    ip_note: str | None = None
    country: str | None = None
    colo: str | None = None
    http_version: str | None = None
    latency_ms: int | None = None
    supported_region: bool | None = None
    error: str | None = None


class DnsLeakResult(BaseModel):
    checked: bool = False
    resolver_ip: str | None = None
    edns_subnet: str | None = None
    resolver_country: str | None = None
    is_ru_dns: bool = False
    error: str | None = None


class Ipv6LeakResult(BaseModel):
    checked: bool = False
    leaked: bool = False
    ipv6_address: str | None = None
    note: str = ""


class QuicCheckResult(BaseModel):
    checked: bool = False
    udp443_blocked: bool = False
    note: str = ""


class WebRtcClientInfo(BaseModel):
    checked: bool = False
    public_ips: list[str] = Field(default_factory=list)
    local_ips: list[str] = Field(default_factory=list)
    leaked_mismatch: bool = False
    timezone: str | None = None
    languages: list[str] = Field(default_factory=list)
    user_agent: str | None = None
    platform_os: str | None = None
    webgl_vendor: str | None = None
    webgl_renderer: str | None = None
    gpu_os_mismatch: bool = False
    gpu_os_note: str | None = None
    clock_skew_sec: int | None = None


class OfflineReputationResult(BaseModel):
    ip: str
    in_x4b_vpn: bool = False
    in_x4b_datacenter: bool = False
    in_tor_exits: bool = False
    in_ffraud_asn: bool = False
    in_spamhaus_zen: bool = False
    spamhaus_codes: list[str] = Field(default_factory=list)
    db_loaded: dict[str, int] = Field(default_factory=dict)


class OnlineReputationResult(BaseModel):
    enabled: bool = False
    sources_used: list[str] = Field(default_factory=list)
    asn: str | None = None
    org: str | None = None
    company_type: str | None = None
    country: str | None = None
    city: str | None = None
    timezone: str | None = None
    is_vpn: bool | None = None
    is_proxy: bool | None = None
    is_tor: bool | None = None
    is_native: bool | None = None
    fraud_score: int | None = None
    raw_summary: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    code: str
    severity: Literal["ok", "info", "warn", "fail"]
    penalty: int = 0
    scope: Literal["vpn", "env"] = "vpn"
    title: str
    detail: str


class PlatformGuidance(BaseModel):
    id: str
    name: str
    category: Literal["ai", "dev", "social", "commerce", "streaming", "ru_direct"]
    status: Literal["good", "attention", "caution"]
    status_label: str
    summary: str
    rule_score: int
    ip_score: int
    connect_probability: int = 85
    probability_label: str = "Высокая"
    latency_ms: int | None = None
    live_ok: bool | None = None
    probe_ids: list[str] = Field(default_factory=list)
    signals: list[str] = Field(default_factory=list)


class RoleRecommendationGroup(BaseModel):
    role: Literal["vpn_master", "ai_assistant", "operator"]
    title: str
    has_ok: list[str] = Field(default_factory=list)
    missing_todo: list[str] = Field(default_factory=list)


class AuditReport(BaseModel):
    id: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    label: str = ""
    provider_name: str = ""
    proxy_used: str | None = None
    sandbox_mode: bool = False
    target_scope: str = "full"
    online_reputation_enabled: bool = False

    # Red-Team calibrated split scores: VPN quality vs Browser/OS environment
    score: int = 100
    vpn_score: int = 100
    env_score: int = 100
    grade: Literal["excellent", "good", "warn", "critical"] = "excellent"

    # Arena pricing & value metrics
    price_amount: float | None = None
    price_currency: Literal["RUB", "USD", "EUR"] = "RUB"
    price_rub: float | None = None
    value_index: float | None = None

    primary_ai_ip: str | None = None
    primary_ai_country: str | None = None
    ru_direct_ip: str | None = None
    split_tunnel_ok: bool | None = None
    median_latency_ms: int | None = None
    latency_delta_ms: int | None = None
    timezone_mismatch: bool | None = None

    services: list[ServiceProbe] = Field(default_factory=list)
    dns_leak: DnsLeakResult = Field(default_factory=DnsLeakResult)
    ipv6_leak: Ipv6LeakResult = Field(default_factory=Ipv6LeakResult)
    quic_check: QuicCheckResult = Field(default_factory=QuicCheckResult)
    webrtc: WebRtcClientInfo = Field(default_factory=WebRtcClientInfo)
    offline_reputation: OfflineReputationResult | None = None
    online_reputation: OnlineReputationResult = Field(default_factory=OnlineReputationResult)
    findings: list[Finding] = Field(default_factory=list)
    platforms: list[PlatformGuidance] = Field(default_factory=list)
    recommendations: list[RoleRecommendationGroup] = Field(default_factory=list)
    speed_mbps: float | None = None
    speed_note: str | None = None
    subscores: dict[str, int] = Field(default_factory=dict)
    nodes_summary: dict[str, Any] | None = None
    duration_ms: int = 0
