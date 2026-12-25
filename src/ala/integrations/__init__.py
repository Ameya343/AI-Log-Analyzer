"""Integrations configured from the GUI: LLMs, SIEM outputs (alert write-back), SIEM inputs (pull) and webhooks.

Each tenant manages its own. The catalog below describes every kind with typed fields so the GUI can
render forms without kind-specific code.

Security model:

* credentials are write-only: AES-GCM under the tenant key (bound to the integration ID), never
  returned by the API, never written to the change log (only the names of fields that were set);
* every outbound connection goes through the SSRF guard with connect-time pinning. Cloud metadata
  addresses are always refused; private addresses (an on-premises Splunk, a local Ollama) are allowed
  in single-organisation mode and refused in multi-tenant mode unless the platform allows them;
* plain ``http://`` is accepted only for private addresses; anything public must use https;
* "Test connection" reports status codes and short reasons, never response bodies, so it cannot be
  used to read internal services;
* a remote LLM (data leaves the network) needs the tenant admin's explicit acknowledgement in the
  integration, the platform must not forbid it, and users/IPs are always pseudonymised before sending.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..security.netguard import UnsafeURL, _resolve, check_address, pinned_transport, validate_outbound_url
from ..util.net import is_internal
from ..util.timeutil import to_iso, utcnow
from ..util.forms import FieldSpec, KindSpec

log = logging.getLogger("ala.integrations")


_VERIFY = FieldSpec("verify_tls", "Verify TLS certificate", "bool", default=True,
                    help="Turn off only for a lab system with a self-signed certificate.")
_REMOTE_ACK = FieldSpec("allow_remote", "I allow sending pseudonymised log data to this provider", "bool",
                        default=False, help="Needed when the model runs outside your network. User names and IP "
                                            "addresses are replaced by pseudonyms before anything is sent.")
_INDEXER_AUTH = (FieldSpec("api_key", "API key", "secret", help="Or use a user name and password."),
                 FieldSpec("username", "User name", max_length=200),
                 FieldSpec("password", "Password", "secret"))

KINDS: dict[str, KindSpec] = {k.kind: k for k in (
    KindSpec("llm.ollama", "llm", "Ollama (local LLM)",
             "A model served by Ollama on this machine or your network. Nothing leaves your network.",
             (FieldSpec("endpoint", "Endpoint", "url", True, "http://127.0.0.1:11434"),
              FieldSpec("model", "Model", help="Leave empty to use the best installed model for this hardware."),
              FieldSpec("num_ctx", "Context window (tokens)", "int", default=8192), _REMOTE_ACK)),
    KindSpec("llm.openai", "llm", "OpenAI-compatible API",
             "llama.cpp, LM Studio, vLLM, LocalAI or a hosted OpenAI-compatible service.",
             (FieldSpec("endpoint", "Endpoint", "url", True, "http://127.0.0.1:8080"),
              FieldSpec("model", "Model", required=True), FieldSpec("api_key", "API key", "secret"), _REMOTE_ACK)),
    KindSpec("llm.anthropic", "llm", "Claude (Anthropic API)",
             "Claude through the official SDK. Data leaves your network (pseudonymised).",
             (FieldSpec("model", "Model", "select", True, "claude-opus-5-5",
                        options=("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2")),
              FieldSpec("effort", "Effort", "select", default="medium",
                        options=("low", "medium", "high", "xhigh", "max")),
              FieldSpec("api_key", "API key", "secret",
                        help="Leave empty to use `ant auth login` or ANTHROPIC_API_KEY on the ALA server."),
              _REMOTE_ACK)),
    KindSpec("out.splunk_hec", "output", "Splunk (HTTP Event Collector)",
             "Writes signed ALA alerts to Splunk as sourcetype ala:alert.",
             (FieldSpec("url", "HEC URL", "url", True, help="For example https://splunk.example:8088"),
              FieldSpec("token", "HEC token", "secret", True), FieldSpec("index", "Index", default="ala"), _VERIFY)),
    KindSpec("out.elastic", "output", "Elasticsearch",
             "Writes alerts with the _bulk API into ala-alerts-<tenant>-<month>.",
             (FieldSpec("url", "URL", "url", True), FieldSpec("index", "Index prefix", default="ala-alerts"),
              *_INDEXER_AUTH, _VERIFY)),
    KindSpec("out.opensearch", "output", "OpenSearch", "Writes alerts with the _bulk API.",
             (FieldSpec("url", "URL", "url", True), FieldSpec("index", "Index prefix", default="ala-alerts"),
              *_INDEXER_AUTH, _VERIFY)),
    KindSpec("out.wazuh", "output", "Wazuh",
             "Writes alerts to the Wazuh indexer and/or the manager's syslog listener (decoder shipped in "
             "integrations/wazuh).",
             (FieldSpec("url", "Indexer URL", "url"), FieldSpec("username", "User name", max_length=200),
              FieldSpec("password", "Password", "secret"), FieldSpec("syslog_host", "Manager syslog host"),
              FieldSpec("syslog_port", "Syslog port", "int", default=514),
              FieldSpec("syslog_protocol", "Syslog protocol", "select", default="udp", options=("udp", "tcp")),
              _VERIFY)),
    KindSpec("out.webhook", "output", "Webhook (any API)",
             "POSTs alerts as JSON, signed with HMAC-SHA256 (X-ALA-Signature) when a secret is set. Use it "
             "for SOAR, ticketing, chat or your own API.",
             (FieldSpec("url", "URL", "url", True, help="https only"),
              FieldSpec("secret", "Signing secret", "secret"), _VERIFY)),
    KindSpec("in.splunk", "input", "Splunk search (pull)",
             "Pulls events from Splunk with the REST export API and analyses them.",
             (FieldSpec("url", "Management URL", "url", True, help="For example https://splunk.example:8089"),
              FieldSpec("token", "Bearer token", "secret", True),
              FieldSpec("search", "Search", default="index=*", max_length=2000),
              FieldSpec("source_type", "Source type", default="splunk"),
              FieldSpec("initial_lookback_s", "First pull looks back (seconds)", "int", default=3600), _VERIFY)),
    KindSpec("in.elastic", "input", "Elasticsearch (pull)", "Pulls ECS documents with search_after paging.",
             (FieldSpec("url", "URL", "url", True), FieldSpec("index", "Index pattern", default="logs-*"),
              FieldSpec("time_field", "Time field", default="@timestamp"), *_INDEXER_AUTH,
              FieldSpec("source_type", "Source type", default="ecs"), _VERIFY)),
    KindSpec("in.opensearch", "input", "OpenSearch (pull)", "Pulls documents with search_after paging.",
             (FieldSpec("url", "URL", "url", True), FieldSpec("index", "Index pattern", default="logs-*"),
              FieldSpec("time_field", "Time field", default="@timestamp"), *_INDEXER_AUTH,
              FieldSpec("source_type", "Source type", default="ecs"), _VERIFY)),
    KindSpec("in.wazuh", "input", "Wazuh alerts (pull)", "Pulls Wazuh alerts from the Wazuh indexer.",
             (FieldSpec("url", "Indexer URL", "url", True), FieldSpec("username", "User name", max_length=200),
              FieldSpec("password", "Password", "secret"), FieldSpec("index", "Index", default="wazuh-alerts-*"),
              _VERIFY)),
)}


from ..cloud.kinds import CLOUD_KINDS  # noqa: E402 - needs only the form description above

from ..siem.kinds import SIEM_KINDS, check_config as check_siem  # noqa: E402

KINDS.update({k.kind: k for k in (*CLOUD_KINDS, *SIEM_KINDS)})


class IntegrationError(ValueError):
    pass


class ProbeFailed(IntegrationError):
    def __init__(self, message: str, details: dict[str, Any]) -> None:
        super().__init__(message)
        self.details = details


_TARGET_FIELDS = ("url", "endpoint", "indexer_url", "manager_url")    # where credentials are sent (syslog carries none)


def _target(value: Any) -> tuple[str, str, int | None] | None:
    """Scheme, host and port: a new path on the same server is not a new recipient."""
    if not value:
        return None
    parts = urlsplit(str(value) if "://" in str(value) else f"//{value}")
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").rstrip("."), parts.port or {"https": 443, "http": 80}.get(scheme)


def _aad(row_id: str) -> bytes:
    return f"integration:{row_id}".encode()


class IntegrationManager:
    def __init__(self, ctx: Any) -> None:
        self.ctx = ctx
        self._lock = threading.Lock()
        self._providers: dict[str, tuple[str, Any]] = {}
        self._pools: dict[str, tuple[str, Any]] = {}

    # ------------------------------------------------------------------ policy
    @property
    def allow_private(self) -> bool:
        s = self.ctx.settings
        v = s.integrations.allow_private_targets
        return (s.mode == "single") if v is None else bool(v)

    def transport(self, verify: Any = True) -> httpx.BaseTransport:
        if self.ctx.transport is not None:          # tests inject a mock transport
            return self.ctx.transport
        return pinned_transport(allow_private=self.allow_private, verify=verify)

    def check_url(self, url: str) -> str:
        """https anywhere; http only to private addresses; SSRF rules as for every outbound call."""
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise IntegrationError("URL must start with https:// (or http:// for a private address)")
        if parts.username or parts.password:
            raise IntegrationError("put credentials in the credential fields, not in the URL")
        try:
            addrs = _resolve(parts.hostname or "") if parts.hostname else []
        except UnsafeURL as exc:
            raise IntegrationError(str(exc)) from exc
        if not addrs:
            raise IntegrationError("URL has no host" if not parts.hostname else f"cannot resolve {parts.hostname}")
        for ip in addrs:
            reason = check_address(ip, allow_private=self.allow_private)
            if reason:
                raise IntegrationError(f"{parts.hostname}: {reason}")
        if scheme == "http" and not all(is_internal(ip) for ip in addrs):
            raise IntegrationError("use https:// for an endpoint outside your network")
        return url.rstrip("/")

    def check_host(self, host: str) -> str:
        """A bare host name or address (syslog targets): the same address rules as URLs."""
        if not host or any(c in host for c in "/@:?# ") and not _is_ipv6(host):
            raise IntegrationError("give a host name or IP address only")
        try:
            addrs = _resolve(host.strip("[]"))
        except UnsafeURL as exc:
            raise IntegrationError(str(exc)) from exc
        if not addrs:
            raise IntegrationError(f"cannot resolve {host}")
        for ip in addrs:
            reason = check_address(ip, allow_private=self.allow_private)
            if reason:
                raise IntegrationError(f"{host}: {reason}")
        return host

    # --------------------------------------------------------------- catalog
    @staticmethod
    def catalog() -> list[dict[str, Any]]:
        return [k.to_dict() for k in KINDS.values()]

    def public(self, row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        spec = KINDS.get(row["kind"])
        names = self.secret_names(row)
        out = {k: v for k, v in row.items() if k != "secrets"}
        out["secrets_set"] = {f.name: f.name in names for f in (spec.fields if spec else ()) if f.type == "secret"}
        out["label"] = spec.label if spec else row["kind"]
        out["group"] = spec.group if spec else "unknown"
        return out

    def list(self, tenant: str) -> list[dict[str, Any]]:
        return [self.public(r) for r in self.ctx.store.list_integrations(tenant)]

    # --------------------------------------------------------------- secrets
    def secrets(self, row: dict[str, Any]) -> dict[str, str]:
        blob = row.get("secrets")
        if not blob:
            return {}
        try:
            data = json.loads(self.ctx.keys.decrypt(row["tenant_id"], blob, _aad(row["id"])))
        except Exception:  # noqa: BLE001 - a corrupt or moved blob must not break the whole list
            log.warning("integration %s: stored credentials cannot be decrypted", row.get("id"))
            return {}
        return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}

    def secret_names(self, row: dict[str, Any]) -> set[str]:
        return {k for k, v in self.secrets(row).items() if v}

    # ------------------------------------------------------------------ save
    def _clean_config(self, spec: KindSpec, config: dict[str, Any]) -> dict[str, Any]:
        known = {f.name: f for f in spec.fields if f.type != "secret"}
        bad = sorted(set(config) - set(known))
        if bad:
            raise IntegrationError(f"unknown fields for {spec.kind}: {', '.join(bad)}")
        out: dict[str, Any] = {}
        for name, f in known.items():
            v = config.get(name, f.default)
            if v in (None, ""):
                if f.required:
                    raise IntegrationError(f"{f.label} is required")
                continue
            if f.type == "bool":
                if not isinstance(v, bool):
                    raise IntegrationError(f"{f.label} must be true or false")
            elif f.type == "int":
                if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 10_000_000:
                    raise IntegrationError(f"{f.label} must be a whole number")
            else:
                if not isinstance(v, str) or len(v) > f.max_length or any(
                        ord(c) < 32 and not (f.multiline and c in "\r\n\t") for c in v):
                    raise IntegrationError(f"{f.label} must be text of at most {f.max_length} characters")
                v = v.strip()
                if f.type == "url":
                    v = self.check_url(v)
                    if spec.kind == "out.webhook" and not v.lower().startswith("https://"):
                        raise IntegrationError("a webhook URL must start with https://")
                elif f.type == "select" and v not in f.options:
                    raise IntegrationError(f"{f.label} must be one of {', '.join(f.options)}")
                elif spec.group == "input":
                    v = _check_input(name, f.label, v)
            out[name] = v
        return out

    def save(self, tenant: str, actor: str, *, kind: str, name: str, config: dict[str, Any],
             secrets: dict[str, str], enabled: bool, row_id: str | None = None) -> tuple[dict[str, Any], bool]:
        spec = KINDS.get(kind)
        if spec is None:
            raise IntegrationError(f"unknown integration kind {kind!r}")
        existing = self.ctx.store.get_integration(tenant, row_id) if row_id else None
        if row_id and existing is None:
            raise IntegrationError("integration not found")
        if existing and existing["kind"] != kind:
            raise IntegrationError("the kind of an integration cannot change; create a new one")
        if not name.strip() or len(name) > 120 or any(ord(c) < 32 for c in name):
            raise IntegrationError("name must be 1-120 printable characters")
        cfg = self._clean_config(spec, config)
        if cfg.get("syslog_host"):
            self.check_host(cfg["syslog_host"])
        secret_fields = {f.name: f for f in spec.fields if f.type == "secret"}
        bad = sorted(set(secrets) - set(secret_fields))
        if bad:
            raise IntegrationError(f"unknown credential fields: {', '.join(bad)}")
        merged = self.secrets(existing) if existing else {}
        if merged and any(_target(existing["config"].get(f)) != _target(cfg.get(f)) for f in _TARGET_FIELDS):
            # Otherwise anyone who may edit an integration could point it at their own server and have ALA send
            # them a credential that the API never shows.
            missing = sorted(secret_fields[k].label for k in merged if k in secret_fields and not secrets.get(k))
            if missing:
                raise IntegrationError(f"the address changed, so enter the credentials again: {', '.join(missing)}. "
                                       "Stored credentials are only ever sent to the address they were entered for")
        for k, v in secrets.items():
            if not isinstance(v, str) or len(v) > 8192:
                raise IntegrationError("credentials must be text of at most 8192 characters")
            if v:
                merged[k] = v
        for f in secret_fields.values():
            if f.required and not merged.get(f.name):
                raise IntegrationError(f"{f.label} is required")
        if spec.group == "cloud":
            self.ctx.license.require_feature("cloud", "cloud log connectors")
            self._check_cloud(spec, cfg, merged)
        if spec.group == "siem":
            try:
                check_siem(kind, cfg, set(merged))
            except ValueError as exc:
                raise IntegrationError(str(exc)) from exc
        if spec.group == "llm":
            self._check_llm_policy(spec, cfg)
            if enabled:
                self.check_single_llm(tenant, kind, row_id)
        from ..util.ids import random_id
        rid = row_id or random_id("int-")
        now = to_iso(utcnow())
        row = {"id": rid, "tenant_id": tenant, "kind": kind, "name": name.strip(), "enabled": bool(enabled),
               "config": cfg, "secrets": self.ctx.keys.encrypt(tenant, json.dumps(merged), _aad(rid)) if merged else None,
               "created_by": existing["created_by"] if existing else actor,
               "created_at": existing["created_at"] if existing else now, "updated_at": now,
               "last_test": existing.get("last_test") if existing else None}
        self.ctx.store.put_integration(row)
        self.ctx.integrations_changed(tenant)
        return row, existing is None

    def check_single_llm(self, tenant: str, kind: str, row_id: str | None) -> None:
        if not kind.startswith("llm."):
            return
        others = [r for r in self.ctx.store.list_integrations(tenant, "llm.")
                  if r["enabled"] and r["id"] != (row_id or "")]
        if others:
            raise IntegrationError(f"only one LLM can be active; disable '{others[0]['name']}' first")

    def switch(self, tenant: str, row_id: str, enabled: bool) -> None:
        row = self.ctx.store.get_integration(tenant, row_id)
        if row is None:
            raise IntegrationError("integration not found")
        if enabled:
            self.check_single_llm(tenant, row["kind"], row_id)
            if row["kind"] in KINDS and row["kind"].startswith("llm."):
                self._check_llm_policy(KINDS[row["kind"]], row["config"])     # the platform policy may have changed
        self.ctx.store.update_integration(tenant, row_id, enabled=enabled)
        self.ctx.integrations_changed(tenant)

    @staticmethod
    def _check_cloud(spec: KindSpec, cfg: dict[str, Any], secrets: dict[str, str]) -> None:
        """Wrong regions, keys and names are reported while the form is open, not later in a log."""
        from ..cloud.auth import CloudAuthError
        from ..cloud.kinds import build
        from ..ingest.gate import NotALog
        try:
            build(spec.kind, cfg, secrets).close()
        except (NotALog, CloudAuthError) as exc:
            raise IntegrationError(str(exc)) from exc

    def _check_llm_policy(self, spec: KindSpec, cfg: dict[str, Any]) -> None:
        remote = spec.kind == "llm.anthropic" or not self._is_local(cfg.get("endpoint", ""))
        if remote:
            if not self.ctx.settings.llm.tenants_may_use_remote:
                raise IntegrationError("this ALA platform does not allow remote LLMs (llm.tenants_may_use_remote)")
            if not cfg.get("allow_remote"):
                raise IntegrationError("this model runs outside your network: tick 'I allow sending pseudonymised "
                                       "log data to this provider' to use it")

    @staticmethod
    def _is_local(url: str) -> bool:
        host = urlsplit(url).hostname or ""
        if not host:
            return False
        try:
            return all(is_internal(ip) for ip in _resolve(host))
        except UnsafeURL:
            return False

    # ------------------------------------------------------------------ test
    def test(self, tenant: str, row_id: str) -> dict[str, Any]:
        row = self.ctx.store.get_integration(tenant, row_id)
        if row is None:
            raise IntegrationError("integration not found")
        t0 = time.perf_counter()
        try:
            msg, details = self._probe(row)
            result = {"ok": True, "message": msg, "details": details}
        except Exception as exc:  # noqa: BLE001 - shown to the admin as a reason, never as a body
            result = {"ok": False, "message": _reason(exc), "details": getattr(exc, "details", None) or {}}
        result.update({"at": to_iso(utcnow()), "ms": round((time.perf_counter() - t0) * 1000)})
        self.ctx.store.update_integration(tenant, row_id, last_test=result, updated_at=row["updated_at"])
        self.ctx.audit.record(tenant, "system", "integration.tested", row_id, {"ok": result["ok"]})
        return result

    def _client(self, cfg: dict[str, Any], headers: dict[str, str] | None = None,
                auth: tuple[str, str] | None = None) -> httpx.Client:
        from ..output.writers import tls_context
        verify = tls_context(None, cfg.get("verify_tls", True))
        kw: dict[str, Any] = {"timeout": 15.0, "headers": headers or {}, "transport": self.transport(verify)}
        if auth:
            kw["auth"] = auth
        return httpx.Client(**kw)

    def _indexer_client(self, row: dict[str, Any]) -> httpx.Client:
        cfg, sec = row["config"], self.secrets(row)
        if sec.get("api_key"):
            return self._client(cfg, {"Authorization": f"ApiKey {sec['api_key']}"})
        if cfg.get("username"):
            return self._client(cfg, auth=(cfg["username"], sec.get("password", "")))
        return self._client(cfg)

    def _probe(self, row: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        kind, cfg, sec = row["kind"], row["config"], self.secrets(row)
        if kind.startswith("llm."):
            p = self.build_provider(row)
            if kind == "llm.anthropic":
                p.client.models.retrieve(p.model)
                return f"Claude model {p.model} is available", {"remote": True}
            models = p.list_models()
            names = [m["name"] for m in models]
            if p.model and p.model not in names and f"{p.model}:latest" not in names:
                return (f"connected, but model {p.model} is not installed ({len(names)} models available)",
                        {"models": names[:30], "remote": p.remote})
            return f"connected; {len(names)} models available", {"models": names[:30], "remote": p.remote}
        if kind in KINDS and KINDS[kind].group == "cloud":
            return self._probe_cloud(kind, cfg, sec)
        if kind in KINDS and KINDS[kind].group == "siem":
            a = self.ctx.siem.build(kind, cfg, sec, row["tenant_id"])
            try:
                return a.check()
            finally:
                a.close()
        if kind == "out.splunk_hec":
            with self._client(cfg, {"Authorization": f"Splunk {sec.get('token', '')}"}) as c:
                r = c.post(f"{cfg['url']}/services/collector/event", content=b"")
            if r.status_code in (401, 403):
                raise IntegrationError(f"HTTP {r.status_code}: the HEC token was rejected")
            if r.status_code in (200, 400):        # 400 "No data" means the token was accepted
                return "Splunk HEC accepted the token", {"status": r.status_code}
            raise IntegrationError(f"HTTP {r.status_code}")
        if kind in ("out.elastic", "out.opensearch", "in.elastic", "in.opensearch", "in.wazuh") or \
                (kind == "out.wazuh" and cfg.get("url")):
            with self._indexer_client(row) as c:
                r = c.get(f"{cfg['url']}/")
            if r.status_code in (401, 403):
                raise IntegrationError(f"HTTP {r.status_code}: credentials rejected")
            if r.status_code >= 300:
                raise IntegrationError(f"HTTP {r.status_code}")
            version = ((r.json() or {}).get("version") or {}).get("number") if "json" in r.headers.get(
                "content-type", "") else None
            return f"connected{f' (version {version})' if version else ''}", {"version": version}
        if kind == "out.wazuh":
            if not cfg.get("syslog_host"):
                raise IntegrationError("set an indexer URL or a syslog host")
            return "syslog target configured (UDP cannot be tested without sending an alert)", {}
        if kind == "out.webhook":
            from ..output.writers import WebhookWriter, tls_context
            w = WebhookWriter(row["name"], cfg["url"], sec.get("secret"), allow_private=self.allow_private,
                              verify=cfg.get("verify_tls", True), transport=self.ctx.transport)
            w.write([])
            return "the webhook accepted a signed test delivery (empty alert list)", {}
        if kind == "in.splunk":
            with self._client(cfg, {"Authorization": f"Bearer {sec.get('token', '')}"}) as c:
                r = c.get(f"{cfg['url']}/services/server/info", params={"output_mode": "json"})
            if r.status_code in (401, 403):
                raise IntegrationError(f"HTTP {r.status_code}: token rejected")
            if r.status_code >= 300:
                raise IntegrationError(f"HTTP {r.status_code}")
            return "connected to the Splunk management API", {}
        raise IntegrationError(f"no test for {kind}")

    def _probe_cloud(self, kind: str, cfg: dict[str, Any], sec: dict[str, str]) -> tuple[str, dict[str, Any]]:
        from ..cloud.kinds import build
        conn = build(kind, cfg, sec, self.transport())
        try:
            feeds = conn.check()
        finally:
            conn.close()
        bad = [f for f in feeds if not f["ok"]]
        if bad:
            raise ProbeFailed(f"{len(feeds) - len(bad)} of {len(feeds)} logs can be read. " + "; ".join(
                f"{f['feed']}: {f['message']}" for f in bad[:4]), {"feeds": feeds})
        return f"all {len(feeds)} log{'s' if len(feeds) != 1 else ''} can be read", {"feeds": feeds}

    # ---------------------------------------------------------------- runtime
    def active_llm(self, tenant: str) -> dict[str, Any] | None:
        return next((r for r in self.ctx.store.list_integrations(tenant, "llm.") if r["enabled"]), None)

    def build_provider(self, row: dict[str, Any]) -> Any:
        from ..llm.providers import AnthropicProvider, LLMError, LLMPolicyError, OllamaProvider, OpenAICompatProvider
        cfg, sec, kind = row["config"], self.secrets(row), row["kind"]
        timeout = self.ctx.settings.llm.timeout_seconds
        if kind == "llm.anthropic":
            p: Any = AnthropicProvider(cfg.get("model") or "claude-opus-5-5", api_key=sec.get("api_key") or None,
                                       effort=cfg.get("effort", "medium"), timeout=timeout)
        elif kind == "llm.openai":
            self.check_url(cfg["endpoint"])
            p = OpenAICompatProvider(cfg["model"], cfg["endpoint"], api_key=sec.get("api_key") or None,
                                     timeout=timeout, transport=self.transport())
        elif kind == "llm.ollama":
            self.check_url(cfg["endpoint"])
            p = OllamaProvider(cfg.get("model") or "", cfg["endpoint"], num_ctx=int(cfg.get("num_ctx", 8192)),
                               timeout=timeout, transport=self.transport())
            if p.model and p.model_is_remote():
                p.remote = True
        else:
            raise LLMError(f"{kind} is not an LLM integration")
        if p.remote and (not cfg.get("allow_remote") or not self.ctx.settings.llm.tenants_may_use_remote):
            raise LLMPolicyError(f"{p.name} model {p.model!r} runs outside your network; tick the remote "
                                 "acknowledgement in the integration to use it")
        return p

    def provider_for(self, tenant: str) -> Any | None:
        """The tenant's active LLM integration as a provider, or ``None`` (use the platform default)."""
        row = self.active_llm(tenant)
        if row is None:
            return None
        stamp = f"{row['id']}:{row['updated_at']}"
        with self._lock:
            cached = self._providers.get(tenant)
            if cached and cached[0] == stamp:
                return cached[1]
        p = self.build_provider(row)
        if row["kind"] == "llm.ollama" and not p.model:
            p.model = self._best_local(p)
        with self._lock:
            self._providers[tenant] = (stamp, p)
        return p

    def _best_local(self, probe: Any) -> str:
        from ..llm.hardware import detect
        from ..llm.providers import LLMError
        from ..llm.selector import recommend
        local = {m["name"] for m in probe.list_models() if m["local"]}
        if not local:
            raise LLMError("no local models installed in Ollama; run `ollama pull <model>` (see AI assistant page)")
        for rec in recommend(detect(), installed=local):
            if rec.fit != "no" and (rec.pull in local or f"{rec.pull}:latest" in local):
                return rec.pull
        return sorted(local)[0]

    def writer_pool(self, tenant: str) -> Any | None:
        """Background writers for the tenant's enabled output integrations (rebuilt when they change)."""
        rows = [r for r in self.ctx.store.list_integrations(tenant, "out.") if r["enabled"]]
        if not rows:
            with self._lock:
                old = self._pools.pop(tenant, None)
            if old:                                  # the last output was switched off: stop its writer threads
                old[1].close()
            return None
        stamp = ",".join(f"{r['id']}:{r['updated_at']}" for r in rows)
        with self._lock:
            cached = self._pools.get(tenant)
            if cached and cached[0] == stamp:
                return cached[1]
        from ..config import OutputConfig
        from ..output.writers import WriterPool, build_writers
        outputs, secrets = [], {}
        for r in rows:
            cfg, sec = r["config"], self.secrets(r)
            t = r["kind"].split(".", 1)[1]
            ref = lambda name, rid=r["id"]: f"integration:{rid}:{name}"  # noqa: E731
            for k, v in sec.items():
                secrets[ref(k)] = v
            opts = {k: cfg[k] for k in ("syslog_host", "syslog_port", "syslog_protocol") if k in cfg}
            outputs.append(OutputConfig(
                name=f"{t}-{r['id']}", type=t, url=cfg.get("url"),
                token=ref("token") if sec.get("token") else (ref("secret") if sec.get("secret") else
                                                             (ref("api_key") if sec.get("api_key") else None)),
                username=cfg.get("username"), password=ref("password") if sec.get("password") else None,
                index=cfg.get("index"), verify_tls=cfg.get("verify_tls", True), tenants=[tenant], options=opts))
        writers = build_writers(outputs, lambda refv: secrets.get(refv), self.ctx.data_dir,
                                allow_private_webhooks=self.allow_private,
                                transport=self.ctx.transport)
        if self.ctx.transport is None:
            from ..output.writers import tls_context
            for w, o in zip(writers, outputs):
                if hasattr(w, "client") and o.type != "webhook":
                    w.client = httpx.Client(timeout=15.0, headers=dict(w.client.headers), auth=w.client.auth,
                                            transport=self.transport(tls_context(None, o.verify_tls)))
        pool = WriterPool(writers, self.ctx.data_dir / "spool" / tenant, synchronous=self.ctx.synchronous_writers)
        with self._lock:
            old = self._pools.get(tenant)
            self._pools[tenant] = (stamp, pool)
        if old:
            old[1].close()
        return pool

    def stats(self, tenant: str) -> dict[str, Any]:
        cached = self._pools.get(tenant)
        return dict(cached[1].stats) if cached else {}

    def connector_configs(self) -> list[tuple[Any, dict[str, str]]]:
        """(ConnectorConfig, secrets) for every tenant's enabled input integration."""
        from ..config import ConnectorConfig
        out = []
        for r in self.ctx.store.list_integrations(None, "in."):
            if not r["enabled"]:
                continue
            cfg, sec = dict(r["config"]), self.secrets(r)
            t = r["kind"].split(".", 1)[1]
            params = {k: v for k, v in cfg.items() if k != "source_type"}
            for k in sec:
                params[k] = f"integration:{r['id']}:{k}"
            out.append((ConnectorConfig(id=f"int:{r['id']}", type=t, tenant=r["tenant_id"],
                                        source_type=cfg.get("source_type"), params=params),
                        {f"integration:{r['id']}:{k}": v for k, v in sec.items()}))
        return out

    def close(self) -> None:
        with self._lock:
            pools = [p for _, p in self._pools.values()]
            self._pools.clear()
        for p in pools:
            p.close()


def _check_input(name: str, label: str, value: str) -> str:
    """A pull integration may only be pointed at logs (see ``ingest.gate``)."""
    from ..ingest import gate
    from ..parsers import known_source_types
    try:
        if name == "search":
            return gate.check_spl(value)
        if name == "index":
            return gate.check_index(value)
        if name == "time_field":
            return gate.check_field(value)
    except gate.NotALog as exc:
        raise IntegrationError(f"{label}: {exc}") from exc
    if name == "source_type" and value.lower() not in known_source_types():
        raise IntegrationError(f"{label} must be one of {', '.join(known_source_types())}")
    return value


def _is_ipv6(host: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(host.strip("[]")).version == 6
    except ValueError:
        return False


def _reason(exc: Exception) -> str:
    from ..siem.base import SiemError
    if isinstance(exc, (IntegrationError, UnsafeURL, SiemError)):
        return str(exc)[:900 if isinstance(exc, ProbeFailed) else 300]
    if isinstance(exc, httpx.ConnectTimeout):
        return "connection timed out"
    if isinstance(exc, httpx.ConnectError):
        text = str(exc)
        return ("blocked: " + text.split("blocked:", 1)[1].strip()[:200]) if "blocked:" in text else \
            "cannot connect (refused, unreachable or DNS failure)"
    if isinstance(exc, httpx.TimeoutException):
        return "the server did not answer in time"
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    name = type(exc).__name__
    if name in ("LLMError", "LLMPolicyError", "LLMRefusal", "WriteError"):
        return str(exc)[:300]
    if name == "AuthenticationError":
        return "authentication failed"
    return f"{name}"
