"""Configuration: one YAML file plus ``ALA__SECTION__KEY=value`` environment overrides.

Secrets are never written in the file: fields that hold credentials take a *reference*
(``env:NAME``, ``file:/run/secrets/x``, ``vault:kv/path#field``) resolved at runtime by
:mod:`ala.security.secrets`.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError


class ConfigError(ValueError):
    """ALA cannot start with this configuration. The message says what to change, so the command line shows only that."""


def need_file(setting: str, path: str) -> None:
    """Stop with a clear message if a file named in the configuration cannot be read."""
    try:
        with open(path, "rb"):
            pass
    except OSError as exc:
        if Path(path).is_dir():
            why = "is a folder, not a file"
        else:
            why = "does not exist" if isinstance(exc, FileNotFoundError) else f"cannot be read ({exc.strerror or exc})"
        raise ConfigError(f"{setting}: {path} {why}") from exc


class StoreConfig(BaseModel):
    url: str = "sqlite:///{data_dir}/ala.db"
    password: str | None = None                # secret reference, injected into the URL (never write it inline)
    echo: bool = False


class SecurityConfig(BaseModel):
    master_key: str = "env:ALA_MASTER_KEY"
    allow_generated_key: bool = False          # pilot/dev only: create {data_dir}/master.key
    session_ttl_minutes: int = 480
    idle_timeout_minutes: int = 60
    # built-in roles that must use two-factor sign-in; a custom role has its own switch
    require_mfa_roles: list[str] = Field(default_factory=lambda: [
        "platform_admin", "admin", "incident_responder", "soc_l3", "detection_engineer", "soc_manager"])
    login_max_attempts: int = 5
    lockout_minutes: int = 15
    password_min_length: int = 12
    cookie_secure: bool = True
    max_request_bytes: int = 10 * 1024 * 1024
    max_decompressed_bytes: int = 64 * 1024 * 1024
    cors_origins: list[str] = Field(default_factory=list)
    api_rate_per_minute: int = 1200
    login_rate_per_minute: int = 10
    max_custom_roles: int = 50                 # per organisation
    temp_password_days: int = 7                # how long the password an administrator hands out can be used
    # Only administrators create accounts. "approval" also lets people who can reach the sign-in page ask for one;
    # an administrator still has to create it by approving the request.
    signup: Literal["approval", "off"] = "off"
    signup_rate_per_hour: int = 10             # per client address
    max_pending_signups: int = 100             # per organisation
    signup_expire_days: int = 14               # undecided requests are deleted
    allow_private_webhooks: bool = False
    sign_alerts: bool = True
    # Offline licence verification (see security/license.py). Off by default so source and test runs are
    # never gated; shipped builds (packaging/) turn enforcement on and bundle the vendor public key.
    license_file: str | None = None           # defaults to {data_dir}/license/license.lic
    license_keys: list[str] = Field(default_factory=list)   # extra vendor public keys (PEM), beyond the bundled one
    license_enforcement: bool = False         # gate enterprise features and tenant limits on a valid licence
    require_license: bool = False             # refuse to start at all without a valid licence


class PipelineConfig(BaseModel):
    detect_partitions: int = 4
    correlate_partitions: int = 1
    alert_threshold: int = 40
    dedupe_window_minutes: int = 60
    incident_window_hours: int = 24
    late_tolerance_minutes: int = 15
    baseline_warmup: int = 5
    w_stage: float = 5.0
    w_unordered_stage: float = 2.0
    w_asset: float = 10.0
    hub_incident_threshold: int = 5
    max_evidence_per_detection: int = 50
    batch_size: int = 256
    rule_packs: list[str] = Field(default_factory=lambda: ["sigmahq"])   # community packs next to ALA's own rules
    rules_dirs: list[str] = Field(default_factory=list)
    disabled_rules: list[str] = Field(default_factory=list)
    store_all_events: bool = True


class EnrichConfig(BaseModel):
    geoip_csv: str | None = None
    maxmind_city_db: str | None = None
    assets_file: str | None = None
    identities_file: str | None = None
    threat_intel_dir: str | None = None
    known_vpn_ranges: list[str] = Field(default_factory=list)
    trusted_dns_resolvers: list[str] = Field(default_factory=list)
    business_hours: tuple[int, int] = (7, 20)


class LLMConfig(BaseModel):
    enabled: bool = False
    provider: Literal["ollama", "openai", "anthropic"] = "ollama"   # local Ollama, OpenAI-compatible, or Claude API
    endpoint: str = "http://127.0.0.1:11434"
    model: str | None = None                   # None: local -> best installed fit; anthropic -> claude-opus-5-5
    allow_remote: bool = False                 # never send logs off the network unless an admin opts in
    mask_remote: bool = True                   # pseudonymise users/IPs before sending to a remote model
    api_key: str | None = None                 # secret reference (env:/file:/vault:); Claude also reads `ant auth login`
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"   # Claude only
    timeout_seconds: float = 180.0
    num_ctx: int = 8192
    max_evidence_events: int = 40
    # Tenant admins may connect a remote LLM for their own organisation from the GUI (explicit opt-in in the
    # integration, users/IPs always pseudonymised). A platform that must keep all data on-premises sets false.
    tenants_may_use_remote: bool = True


class SMTPConfig(BaseModel):
    host: str = "localhost"
    port: int = 587
    starttls: bool = True
    ssl: bool = False
    username: str | None = None                # secret reference
    password: str | None = None                # secret reference
    sender: str = "ala-alerts@localhost"
    timeout_seconds: float = 15.0
    verify_tls: bool = True


class NotifyConfig(BaseModel):
    smtp: SMTPConfig | None = None
    email_min_severity: str = "high"
    rate_limit_per_10min: int = 20
    public_base_url: str = "https://ala.local"


class OutputConfig(BaseModel):
    name: str
    type: Literal["splunk_hec", "elastic", "opensearch", "wazuh", "webhook", "file"]
    url: str | None = None
    token: str | None = None                   # secret reference
    username: str | None = None
    password: str | None = None                # secret reference
    index: str | None = None
    verify_tls: bool = True
    ca_file: str | None = None
    tenants: list[str] | None = None           # None: all tenants
    options: dict[str, Any] = Field(default_factory=dict)


class ConnectorConfig(BaseModel):
    id: str
    type: str                                  # file | syslog | splunk | elastic | opensearch | wazuh | kafka | pcap | aws |
                                               # azure | gcp | google_workspace | oci | alibaba | ibm | okta | github
    tenant: str = "default"
    source_type: str | None = None
    mode: Literal["stream", "batch"] = "stream"
    enabled: bool = True
    params: dict[str, Any] = Field(default_factory=dict)


class APIConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8443
    tls_cert: str | None = None
    tls_key: str | None = None
    # reverse proxies / ingress controllers whose X-Forwarded-For is believed (CIDRs). Without this,
    # every user behind a proxy shares the proxy's address for rate limits, lockouts and the audit trail.
    trusted_proxies: list[str] = Field(default_factory=list)


class BusConfig(BaseModel):
    """Message bus for scale-out. ``none``: one process runs every stage (single node).
    ``kafka``: ingest, detect and correlate run as separate worker pools (Kafka or Redpanda)."""
    type: Literal["none", "kafka"] = "none"
    bootstrap_servers: str = "localhost:9092"
    security_protocol: Literal["PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL"] = "SASL_SSL"
    allow_plaintext: bool = False              # prod refuses an unencrypted, unauthenticated bus unless set
    sasl_mechanism: str = "SCRAM-SHA-512"
    username: str | None = None
    password: str | None = None                # secret reference
    ca_file: str | None = None
    cert_file: str | None = None
    key_file: str | None = None
    topic_prefix: str = "ala"
    candidate_partitions: int = 6              # correlate tier: partitions keyed by tenant
    replication_factor: int = 3
    encrypt_payloads: bool = True              # AES-GCM with the tenant key; also rejects forged messages
    batch_size: int = 500
    snapshot_seconds: float = 30.0             # detect state checkpoint interval
    compression: str = "zstd"


class IntegrationsConfig(BaseModel):
    """GUI-managed integrations (LLMs, SIEMs, webhooks)."""
    # Private/loopback targets (an on-premises Splunk, a local Ollama). None: allowed in single-organisation
    # mode, refused in multi-tenant mode where a tenant must not reach the platform's own network.
    allow_private_targets: bool | None = None
    connector_refresh_seconds: float = 30.0


class AssistantConfig(BaseModel):
    """The orchestrator assistant in the GUI."""
    max_tool_rounds: int = 4
    suggestion_ttl_hours: int = 24
    max_rows_per_tool: int = 25


class ComplianceConfig(BaseModel):
    frameworks: list[str] = Field(default_factory=lambda: [
        "iso27001_2022", "soc2_tsc", "pci_dss_4_0_1", "dpdp_2023", "cert_in_2022"])
    retention_purge: bool = True               # daily purge past retention (never below framework floors)


class Settings(BaseModel):
    data_dir: str = "./var"
    mode: Literal["single", "multi"] = "single"
    default_tenant: str = "default"
    environment: Literal["dev", "prod"] = "prod"
    store: StoreConfig = Field(default_factory=StoreConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    pipeline: PipelineConfig = Field(default_factory=PipelineConfig)
    enrich: EnrichConfig = Field(default_factory=EnrichConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    notify: NotifyConfig = Field(default_factory=NotifyConfig)
    compliance: ComplianceConfig = Field(default_factory=ComplianceConfig)
    api: APIConfig = Field(default_factory=APIConfig)
    bus: BusConfig = Field(default_factory=BusConfig)
    integrations: IntegrationsConfig = Field(default_factory=IntegrationsConfig)
    assistant: AssistantConfig = Field(default_factory=AssistantConfig)
    outputs: list[OutputConfig] = Field(default_factory=list)
    connectors: list[ConnectorConfig] = Field(default_factory=list)

    @property
    def data_path(self) -> Path:
        return Path(self.data_dir)

    def store_url(self) -> str:
        return self.store.url.replace("{data_dir}", Path(self.data_dir).resolve().as_posix())


def _coerce(value: str) -> Any:
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return value


def _apply_env(data: dict[str, Any], environ: dict[str, str]) -> None:
    for key, raw in environ.items():
        if not key.startswith("ALA__"):
            continue
        parts = [p.lower() for p in key[5:].split("__") if p]
        cur = data
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
            if not isinstance(cur, dict):
                break
        else:
            cur[parts[-1]] = _coerce(raw)


def load_settings(path: str | os.PathLike | None = None, *, overrides: dict[str, Any] | None = None,
                  environ: dict[str, str] | None = None) -> Settings:
    """``path`` must exist. ALA_CONFIG may name a file that is not there: the Docker image always sets it."""
    data: dict[str, Any] = {}
    cfg_path = Path(path) if path else (Path(os.environ["ALA_CONFIG"]) if os.environ.get("ALA_CONFIG") else None)
    if cfg_path and cfg_path.is_dir():
        raise ConfigError(f"the configuration {cfg_path} is a folder, not a file. With Docker this happens if the file "
                          "did not exist on the host when the container was created")
    if path or (cfg_path and cfg_path.exists()):
        need_file("the configuration", str(cfg_path))
        try:
            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            raise ConfigError(f"the configuration {cfg_path} is not valid YAML: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"the configuration {cfg_path} must consist of settings (name: value)")
        if "data_dir" in data and not Path(data["data_dir"]).is_absolute():
            data["data_dir"] = str((cfg_path.parent / data["data_dir"]).resolve())
    _apply_env(data, dict(os.environ) if environ is None else environ)
    for k, v in (overrides or {}).items():
        data[k] = v
    try:
        return Settings.model_validate(data)
    except ValidationError as exc:
        wrong = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:10])
        raise ConfigError(f"the configuration{f' {cfg_path}' if cfg_path else ''} has wrong values. {wrong}") from exc
