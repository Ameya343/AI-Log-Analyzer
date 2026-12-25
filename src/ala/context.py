"""Application context: builds every component from :class:`ala.config.Settings`."""
from __future__ import annotations

import logging
import threading
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx

from .config import Settings
from .detect.ml import ModelSet
from .detect.sigma import load_rules
from .detect.sigma.pack import load_packs, silence_referenced
from .enrich import Enricher
from .enrich.assets import AssetInventory
from .enrich.geoip import GeoIP
from .enrich.identity import IdentityResolver
from .enrich.threatintel import ThreatIntel
from .feedback.registry import ModelRegistry
from .mitre.attack import AttackDB
from .output.writers import WriterPool, build_writers
from .security.audit import AuditLog
from .security.crypto import KeyManager
from .security.secrets import SecretRedactor, resolve_secret
from .store import Store

log = logging.getLogger("ala")
BUILTIN_RULES = Path(__file__).resolve().parent / "rules"


@lru_cache(maxsize=4)
def _attack_file(path: str, mtime: int) -> AttackDB:
    return AttackDB.load(path=path)             # read-only, so every context of the process can share it


def load_attack(data_dir: Path) -> AttackDB:
    """The newest ATT&CK release among the packaged data and releases imported into ``data_dir/attack``."""
    import re as _re
    from .mitre.attack import DATA_DIR
    files = list(DATA_DIR.glob("enterprise-attack-*.json")) + list((data_dir / "attack").glob("enterprise-attack-*.json"))
    if not files:
        return AttackDB.load()

    def version(p: Path) -> list[int]:
        return [int(x) for x in _re.findall(r"\d+", p.stem)]
    best = max(files, key=version)
    try:
        return _attack_file(str(best), best.stat().st_mtime_ns)
    except (OSError, ValueError, KeyError) as exc:
        log.warning("cannot load ATT&CK data %s (%s); using the packaged release", best, exc)
        return AttackDB.load()


def _geo(settings: Settings) -> GeoIP:
    e = settings.enrich
    if e.maxmind_city_db and Path(e.maxmind_city_db).exists():
        try:
            return GeoIP.from_maxmind(e.maxmind_city_db)
        except ImportError:
            log.warning("maxminddb not installed; falling back to CSV GeoIP")
    if e.geoip_csv and Path(e.geoip_csv).exists():
        return GeoIP.from_csv(e.geoip_csv)
    return GeoIP()


class AppContext:
    def __init__(self, settings: Settings, *, store: Store | None = None, keys: KeyManager | None = None,
                 transport: httpx.BaseTransport | None = None, start_writers: bool = True,
                 bus: Any = None) -> None:
        self.settings = settings
        self._bus = bus
        self.data_dir = Path(settings.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        logging.getLogger().addFilter(SecretRedactor())
        self.keys = keys or KeyManager.from_reference(
            settings.security.master_key, data_dir=self.data_dir,
            allow_generated=settings.security.allow_generated_key or settings.environment == "dev")
        from .security.license import LicenseManager
        self.license = LicenseManager(
            data_dir=self.data_dir, enforced=settings.security.license_enforcement,
            require=settings.security.require_license, license_path=settings.security.license_file,
            extra_keys=settings.security.license_keys, development=settings.environment == "dev")
        _lic_err = self.license.startup_error()
        if _lic_err:
            raise RuntimeError(_lic_err)
        if self.license.enforced:
            log.info("licence: %s edition (%s)", self.license.edition,
                     "valid licence" if self.license.licensed else self.license.reason or "no licence")
        self.store = store or Store(self._store_url(settings), echo=settings.store.echo, keys=self.keys)
        self.audit = AuditLog(self.store, self.keys)
        self.attack = load_attack(self.data_dir)
        self.synchronous_writers = not start_writers
        self._engine = None
        self.reload_rules(bump=False)
        e = settings.enrich
        for name in ("assets_file", "identities_file", "threat_intel_dir", "maxmind_city_db", "geoip_csv"):
            path = getattr(e, name)
            if path and not Path(path).exists():
                log.warning("enrich.%s: %s does not exist; ALA goes on without it", name, path)
        self.enricher = Enricher(geo=_geo(settings), assets=AssetInventory.load(e.assets_file),
                                 identities=IdentityResolver.load(e.identities_file),
                                 ti=ThreatIntel.load_dir(e.threat_intel_dir), vpn_ranges=e.known_vpn_ranges,
                                 business_hours=tuple(e.business_hours))
        self.registry = ModelRegistry(self.store, self.keys, self.data_dir / "models", self.audit)
        self._models: dict[str | None, tuple[int, ModelSet]] = {}
        self._models_lock = threading.Lock()
        self.transport = transport
        self.writer_pool: WriterPool | None = None
        if settings.outputs:
            writers = build_writers(settings.outputs, self.resolve_secret, self.data_dir,
                                    allow_private_webhooks=settings.security.allow_private_webhooks,
                                    transport=transport)
            self.writer_pool = WriterPool(writers, self.data_dir / "spool", synchronous=not start_writers)
        self._extras: dict[str, Any] = {}
        from .integrations import IntegrationManager
        from .notify import Notifier
        from .siem import SiemManager
        self.integrations = IntegrationManager(self)
        self.siem = SiemManager(self)
        self.notifier = Notifier(self, transport=transport)
        self.ensure_default_tenant()

    # ---------------------------------------------------------------- helpers
    @classmethod
    def _store_url(cls, settings: Settings) -> str:
        url = settings.store_url()
        if settings.store.password:
            from sqlalchemy.engine import make_url
            url = make_url(url).set(password=cls.resolve_secret(settings.store.password)).render_as_string(
                hide_password=False)
        return url

    @staticmethod
    def resolve_secret(ref: str | None) -> str | None:
        return resolve_secret(ref)

    def reload_rules(self, bump: bool = True) -> list[str]:
        """Built-in pack + rules_dirs + every tenant's enabled attack patterns + per-tenant rule switches."""
        from .detect.patterns import load_enabled
        paths = [BUILTIN_RULES] + [Path(p) for p in self.settings.pipeline.rules_dirs]
        rules, correlations, errors = load_rules(paths, self.attack, self.settings.pipeline.disabled_rules)
        p_rules, p_corrs, p_errors = load_packs(self.settings.pipeline.rule_packs, self.attack,
                                                self.settings.pipeline.disabled_rules, self.data_dir / "sigma")
        own = {r.id for r in rules}
        rules += silence_referenced([r for r in p_rules if r.id not in own], correlations + p_corrs)
        correlations, errors = correlations + p_corrs, errors + p_errors
        self.rules, self.correlations = rules, correlations   # patterns compile against the built-in pack
        c_rules, c_corrs, c_errors = load_enabled(self)
        self.rules, self.correlations, self.rule_errors = rules + c_rules, correlations + c_corrs, errors + c_errors
        self.rule_disabled = {t["id"]: set((t.get("settings") or {}).get("disabled_rules") or [])
                              for t in self.store.list_tenants() if (t.get("settings") or {}).get("disabled_rules")}
        for err in self.rule_errors:
            log.warning("rule load error: %s", err)
        if bump:
            self.store.kv_bump("_platform", "rules_generation")
        return self.rule_errors

    def visible_rules(self, tenant: str) -> tuple[list[Any], list[Any]]:
        """Built-in rules plus this tenant's own patterns (never another tenant's), disabled ones included."""
        return ([r for r in self.rules if r.tenants is None or tenant in r.tenants],
                [c for c in self.correlations if c.tenants is None or tenant in c.tenants])

    def rule_is_disabled(self, tenant: str, rule: Any) -> bool:
        off = self.rule_disabled.get(tenant) or set()
        return rule.id in off or (rule.local_id or "") in off

    def active_rules(self, tenant: str) -> tuple[list[Any], list[Any]]:
        rules, corrs = self.visible_rules(tenant)
        return ([r for r in rules if not self.rule_is_disabled(tenant, r)],
                [c for c in corrs if not self.rule_is_disabled(tenant, c)])

    def rules_changed(self) -> None:
        """Attack patterns or rule switches changed: reload here, and tell other processes."""
        self.reload_rules(bump=True)
        if self._engine is not None and hasattr(self._engine, "swap_rules"):
            self._engine.swap_rules()

    def integrations_changed(self, tenant: str) -> None:
        self.store.kv_bump("_platform", "integrations_generation")

    def set_attack(self, attack: AttackDB) -> None:
        """Switch to another ATT&CK release (imported from the GUI) and re-map every rule to it."""
        self.attack = attack
        self.rules_changed()

    def ensure_default_tenant(self) -> None:
        tid = self.settings.default_tenant
        if self.store.get_tenant(tid) is None:
            self.store.create_tenant(tid, "Default organisation" if self.settings.mode == "single" else tid)

    def check_new_tenant(self) -> None:
        """Refuse a new organisation when a licence-enforced build is already at its limit.

        A no-op unless the build turns enforcement on, so source and test runs create tenants freely.
        Internal tenants (ids starting with ``_``, such as the platform chain) do not count.
        """
        if not self.license.enforced or self.license.development:
            return
        existing = [t for t in self.store.list_tenants() if not str(t.get("id", "")).startswith("_")]
        self.license.require_tenants(len(existing) + 1)

    def models_for(self, tenant: str | None) -> ModelSet:
        gen = self.registry.generation
        with self._models_lock:
            cached = self._models.get(tenant)
            if cached and cached[0] == gen:
                return cached[1]
            ms = self.registry.active_set(tenant)
            self._models[tenant] = (gen, ms)
            return ms

    def tenant_settings(self, tenant: str) -> dict[str, Any]:
        row = self.store.get_tenant(tenant)
        return dict((row or {}).get("settings") or {})

    @property
    def distributed(self) -> bool:
        return self._bus is not None or self.settings.bus.type == "kafka"

    @property
    def bus(self) -> Any:
        if self._bus is None:
            from .pipeline.distributed import build_bus
            self._bus = build_bus(self)
        return self._bus

    @property
    def engine(self):  # noqa: ANN201
        if self._engine is None:
            if self.distributed:
                from .pipeline.distributed import BusEngine
                self._engine = BusEngine(self, self.bus)
            else:
                from .pipeline.dispatch import AlertDispatcher
                from .pipeline.engine import Engine

                self._engine = Engine(self)
                self._engine.listeners.append(AlertDispatcher(self))
        return self._engine

    def extra(self, name: str, factory) -> Any:  # noqa: ANN001
        if name not in self._extras:
            self._extras[name] = factory()
        return self._extras[name]

    def close(self) -> None:
        if self.writer_pool:
            self.writer_pool.close()
        self.integrations.close()
        self.siem.close()
        if self._engine is not None:
            self._engine.graph.flush()
        self.store.close()
