"""`ala` command line: run the service, onboard tenants and users, replay logs, train models, pick an LLM,
analyse captures and produce compliance evidence.

Every command takes --config (or ALA_CONFIG). Secrets are never accepted as plain arguments: passwords
come from an interactive prompt or a named environment variable.
"""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import sys
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

from . import ATTACK_RELEASE, __version__

log = logging.getLogger("ala")


# --------------------------------------------------------------------------- helpers
def _utf8_stdout() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def _settings(args: argparse.Namespace):  # noqa: ANN202
    from .config import load_settings
    overrides: dict[str, Any] = {}
    if getattr(args, "data_dir", None):
        overrides["data_dir"] = args.data_dir
    if getattr(args, "dev", False):
        overrides["environment"] = "dev"
    return load_settings(args.config, overrides=overrides or None)


def _ctx(args: argparse.Namespace, **kw: Any):  # noqa: ANN202
    from .config import ConfigError
    from .context import AppContext
    from .security.crypto import CryptoError
    from .security.secrets import SecretError
    try:
        return AppContext(_settings(args), **kw)
    except (SecretError, CryptoError) as exc:           # a secret or the master key is missing or wrong
        raise ConfigError(str(exc)) from exc


def _print(obj: Any) -> None:
    if isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2, default=str, ensure_ascii=False))


def _password(args: argparse.Namespace, username: str, min_length: int) -> str:
    from .security.passwords import policy_problems
    if args.password_env:
        pw = os.environ.get(args.password_env)
        if not pw:
            raise SystemExit(f"environment variable {args.password_env} is empty")
    else:
        pw = getpass.getpass(f"Password for {username}: ")
        if getpass.getpass("Repeat: ") != pw:
            raise SystemExit("passwords do not match")
    problems = policy_problems(pw, username=username, min_length=min_length)
    if problems:
        raise SystemExit("password rejected: " + "; ".join(problems))
    return pw


def _incident_line(inc: Any) -> str:
    d = inc.to_dict() if hasattr(inc, "to_dict") else inc
    stages = " → ".join(s.get("tactic", "") for s in (d.get("stage_order") or []) if isinstance(s, dict)) \
        or ", ".join(d.get("tactics") or [])
    return f"[{d.get('score', 0):>3}] {d.get('severity', ''):<8} {d.get('title', '')}  ({stages})"


def _lease(ctx: Any, purpose: str, wait: float = 0.0):  # noqa: ANN202
    """Single-node guard; with a bus the workers coordinate through it instead. Services wait for a
    crashed predecessor's lease to expire; interactive commands fail fast."""
    if ctx.distributed:
        return None
    from .pipeline.lease import EngineLease, LeaseHeld
    try:
        return EngineLease(ctx.store, purpose=purpose).acquire(wait=wait)
    except LeaseHeld as exc:
        raise SystemExit(str(exc)) from None


def _checkpointer(ctx: Any, stop: Any, graph_seconds: float = 10.0, snapshot_seconds: float = 300.0,
                  maint: Any = None) -> None:
    """serve's background loop: graph and state checkpoints, plus housekeeping (see pipeline.maintenance)."""
    import time
    last_snap = time.monotonic()
    while not stop.wait(graph_seconds):
        try:
            snap = time.monotonic() - last_snap >= snapshot_seconds
            ctx.engine.checkpoint(snapshot=snap)
            if snap:
                last_snap = time.monotonic()
        except Exception:  # noqa: BLE001
            log.exception("checkpoint failed")
        if maint is not None:
            maint.tick()


# --------------------------------------------------------------------------- service
def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api.app import create_app
    from .config import need_file
    from .ingest.connectors import Runner, build_connector

    import threading

    ctx = _ctx(args)
    s = ctx.settings
    conns = []                    # what the configuration gets wrong must show before the lease is taken
    for name in ("tls_cert", "tls_key"):
        if getattr(s.api, name):
            need_file(f"api.{name}", getattr(s.api, name))
    if args.with_connectors:
        conns = [build_connector(c, ctx.store, ctx.resolve_secret, ctx.transport, s.outputs)
                 for c in s.connectors if c.enabled]
    lease = _lease(ctx, "serve", wait=75)
    restored = ctx.engine.restore()
    if restored:
        log.info("restored detection state for %d partitions", restored)
    from .pipeline.maintenance import Maintenance

    stop = threading.Event()
    maint = Maintenance(ctx)
    threading.Thread(target=_checkpointer, args=(ctx, stop), kwargs={"maint": maint}, name="ala-checkpoint",
                     daemon=True).start()
    host, port = args.host or s.api.host, args.port or s.api.port
    if not s.api.tls_cert and host not in ("127.0.0.1", "::1", "localhost"):
        log.warning("serving without TLS on %s; terminate TLS in front of ALA or set api.tls_cert/tls_key", host)
    runner = None
    if args.with_connectors:      # configured connectors plus the pull integrations set up in the GUI
        runner = Runner(ctx, conns, checkpoint=False, integrations=True)
        threading.Thread(target=runner.run_forever, name="ala-connectors", daemon=True).start()
    app = create_app(ctx)
    from .accounts import Accounts
    code = Accounts(ctx).setup_code()
    if code:
        url = f"{'https' if s.api.tls_cert else 'http'}://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}"  # nosec B104
        print(f"\n  No accounts exist yet. Open {url} and create the administrator with this setup code:\n\n"
              f"      {code}\n\n  Anyone with this code can take over this server until you have done so.\n",
              file=sys.stderr, flush=True)
    try:
        uvicorn.run(app, host=host, port=port, ssl_certfile=s.api.tls_cert, ssl_keyfile=s.api.tls_key,
                    server_header=False, proxy_headers=False, log_level=args.log_level.lower())
    finally:
        stop.set()
        maint.close()
        if runner:
            runner.stop()
        ctx.engine.flush()
        ctx.engine.snapshot()
        if lease:
            lease.release()
    return 0


def cmd_worker(args: argparse.Namespace) -> int:
    from .ingest.connectors import Runner, build_connector

    ctx = _ctx(args)
    if args.role in ("detect", "correlate"):
        return _bus_worker(ctx, args)
    conns = [build_connector(c, ctx.store, ctx.resolve_secret, ctx.transport, ctx.settings.outputs)
             for c in ctx.settings.connectors if c.enabled]
    if not conns and not ctx.integrations.connector_configs():
        raise SystemExit("no enabled connectors in the configuration or under Integrations")
    import threading

    from .pipeline.maintenance import Maintenance, run_maintenance

    lease = _lease(ctx, "worker", wait=75)
    maint = Maintenance(ctx)
    stop = threading.Event()
    try:
        restored = ctx.engine.restore()
        log.info("worker starting with %d connectors (%d state entries restored)", len(conns), restored)
        runner = Runner(ctx, conns, integrations=True)
        signal.signal(signal.SIGINT, lambda *_: runner.stop())
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, lambda *_: runner.stop())
        if args.once:
            n = runner.run_once()
            ctx.engine.flush()
            print(f"processed {n} records")
        else:
            housekeeping = threading.Thread(target=run_maintenance, args=(maint, stop), name="ala-maintenance",
                                            daemon=True)
            housekeeping.start()
            runner.run_forever(args.interval)
        ctx.engine.snapshot()
    finally:
        stop.set()
        maint.close()
        if lease:
            lease.release()
    return 0


def _bus_worker(ctx: Any, args: argparse.Namespace) -> int:
    import threading

    from .pipeline.distributed import CorrelateWorker, DetectWorker, run_worker

    if not ctx.distributed:
        raise SystemExit(f"--role {args.role} needs bus.type: kafka; without a bus `ala worker` runs every stage")
    worker = DetectWorker(ctx, ctx.bus) if args.role == "detect" else CorrelateWorker(ctx, ctx.bus)
    log.info("%s worker started", args.role)
    if args.once:
        n = 0
        while (k := worker.run_once(timeout=2.0)):
            n += k
        worker.close()
        print(f"processed {n} bus messages")
        return 0
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
    if args.role == "correlate":   # correlate workers deliver alerts and e-mails, so they own spool and digests
        from .pipeline.maintenance import Maintenance, run_maintenance
        threading.Thread(target=run_maintenance, args=(Maintenance(ctx), stop), name="ala-maintenance",
                         daemon=True).start()
    run_worker(worker, stop, idle_wait=min(args.interval, 1.0))
    return 0


def cmd_bus(args: argparse.Namespace) -> int:
    from .pipeline.bus import topics
    from .pipeline.distributed import build_bus

    ctx = _ctx(args)
    s = ctx.settings
    items, cands = topics(s.bus.topic_prefix)
    created = build_bus(ctx).create_topics({items: s.pipeline.detect_partitions, cands: s.bus.candidate_partitions},
                                           s.bus.replication_factor)
    print(f"created: {', '.join(created) or 'nothing (topics already exist)'}")
    print(f"{items}: {s.pipeline.detect_partitions} partitions (max useful detect workers); "
          f"{cands}: {s.bus.candidate_partitions} partitions (max useful correlate workers)")
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    ctx = _ctx(args)
    lease = _lease(ctx, "replay")
    try:
        return _replay(ctx, args)
    finally:
        if lease:
            lease.release()


def _replay(ctx: Any, args: argparse.Namespace) -> int:
    from .parsers import RawRecord

    tenant = args.tenant or ctx.settings.default_tenant
    total = 0
    for path in args.files:
        p = Path(path)
        batch: list[RawRecord] = []
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                line = line.rstrip("\r\n")
                if not line.strip():
                    continue
                batch.append(RawRecord(tenant, args.source_id or p.name, args.source_type, line,
                                       raw_event_id=f"{p.name}:{i}"))
                if len(batch) >= ctx.settings.pipeline.batch_size * 4:
                    ctx.engine.process(batch)
                    total += len(batch)
                    batch = []
        if batch:
            ctx.engine.process(batch)
            total += len(batch)
    ctx.engine.flush()
    failed = int(ctx.engine.metrics.counters.get("ala_parse_failures_total", 0))
    print(f"replayed {total} records; {failed} quarantined (see /api/v1/health/sources)")
    for inc in [i for i in ctx.store.list_incidents(tenant, status=None, limit=200) if i.status != "merged"]:
        print(_incident_line(inc))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """Generate a synthetic organisation with seeded attacks, run the full pipeline and show the incidents."""
    import tempfile

    from .config import Settings
    from .context import AppContext
    from .sim import Simulator

    data_dir = Path(args.data_dir or tempfile.mkdtemp(prefix="ala-demo-"))
    sim = Simulator(seed=args.seed, days=args.days)
    env = sim.environment_files(data_dir / "env")
    settings = Settings.model_validate({"data_dir": str(data_dir), "environment": "dev", "enrich": env})
    ctx = AppContext(settings)
    lease = _lease(ctx, "demo")
    try:
        return _demo(ctx, args, sim, settings, data_dir)
    finally:
        if lease:
            lease.release()


def _demo(ctx: Any, args: argparse.Namespace, sim: Any, settings: Any, data_dir: Path) -> int:
    import time

    if args.train:
        from .feedback.training import bootstrap
        print("training starter models on separate simulated organisations…")
        for r in bootstrap(ctx, approve=True, actor="demo"):
            m = r["metrics"]
            print(f"  {r['id']:<40} recall={m.get('recall')} fpr={m.get('fpr')} "
                  f"explanation_agreement={m.get('explanation_agreement')}")
    records = sim.raw_records()
    t0 = time.perf_counter()
    for i in range(0, len(records), 1000):
        ctx.engine.process(records[i:i + 1000])
    ctx.engine.flush()
    if args.pcap:
        from .pcap.analyzer import PcapAnalyzer
        from .sim.pcapgen import write_scenario
        pcap = write_scenario(data_dir / "scenario.pcap")
        an = PcapAnalyzer()
        ctx.engine.process(an.records(an.analyze_file(pcap), settings.default_tenant, "demo-pcap"))
        ctx.engine.flush()
    dt = time.perf_counter() - t0
    incs = [i for i in ctx.store.list_incidents(settings.default_tenant, status=None, limit=500) if i.status != "merged"]
    print(f"\n{len(records)} events in {dt:.1f}s ({len(records) / dt:,.0f} ev/s); {len(incs)} incidents\n")
    for inc in sorted(incs, key=lambda i: -i.score):
        print(_incident_line(inc))
    print(f"\ndata directory: {data_dir}")
    print("start the analyst UI on this data with:\n"
          f"  ala --data-dir \"{data_dir}\" --dev user create --username admin --roles admin\n"
          f"  ala --data-dir \"{data_dir}\" --dev serve")
    return 0


# --------------------------------------------------------------------------- identity
def cmd_keygen(args: argparse.Namespace) -> int:
    from .security.crypto import KeyManager
    print(KeyManager.generate_master_key())
    print("Store this in your secret manager and reference it as security.master_key "
          "(for example env:ALA_MASTER_KEY). Losing it makes encrypted raw logs unreadable.", file=sys.stderr)
    return 0


def cmd_tenant_create(args: argparse.Namespace) -> int:
    ctx = _ctx(args)
    if ctx.store.get_tenant(args.id):
        raise SystemExit(f"tenant {args.id} already exists")
    try:
        ctx.check_new_tenant()
    except Exception as exc:                      # LicenseError: at the organisation limit for this edition
        raise SystemExit(str(exc)) from exc
    row = ctx.store.create_tenant(args.id, args.name or args.id)
    ctx.audit.record(None, "cli", "tenant.created", args.id, {"name": row["name"]})
    _print(row)
    return 0


def cmd_setup_code(args: argparse.Namespace) -> int:
    from .accounts import Accounts
    code = Accounts(_ctx(args)).setup_code()
    if code is None:
        raise SystemExit("accounts exist already, so the setup code is switched off. An administrator can add users "
                         "in the console, or use `ala user create`")
    print(code)
    return 0


def cmd_user_create(args: argparse.Namespace) -> int:
    import re

    from .accounts import USERNAME, Accounts, AdminLimitError
    from .security.passwords import hash_password
    from .security.rbac import access_for

    ctx = _ctx(args)
    tenant = args.tenant or ctx.settings.default_tenant
    try:
        roles = Accounts(ctx).check_roles(tenant, [r.strip() for r in args.roles.split(",") if r.strip()], platform=True)
    except ValueError as exc:
        raise SystemExit(f"{exc}; see `ala user roles`") from exc
    if "platform_admin" in roles and tenant != ctx.settings.default_tenant:
        raise SystemExit("platform_admin users live in the default (platform) tenant")
    if not re.fullmatch(USERNAME, args.username):
        raise SystemExit("usernames are 2 to 64 letters, digits, dots, dashes, underscores or @")
    other = ctx.store.find_user(tenant, args.username)
    if other:
        raise SystemExit(f"user {args.username} already exists in {tenant}"
                         + ("" if other["status"] == "active" else " as a sign-up request; decide on it in the console"))
    mfa = access_for(ctx, tenant, roles).rules.require_mfa
    done = f"created {args.username} ({', '.join(roles)}) in tenant {tenant}" \
        + ("; MFA enrolment will be required at first login" if mfa else "")
    try:
        if args.temporary:
            out = Accounts(ctx).create(tenant, "cli", args.username, args.email, roles, platform=True)
            print(f"{done}\ntemporary password (shown once, until {out['valid_until'][:10]}): {out['temporary_password']}")
            return 0
        pw = _password(args, args.username, ctx.settings.security.password_min_length)
        ctx.store.create_user(tenant_id=tenant, username=args.username, password_hash=hash_password(pw), roles=roles,
                              email=args.email)
    except AdminLimitError as exc:
        raise SystemExit(str(exc)) from exc
    ctx.audit.record(tenant, "cli", "user.created", args.username, {"roles": roles})
    print(done)
    return 0


def _named_user(ctx: Any, tenant: str, username: str) -> dict[str, Any]:
    u = ctx.store.find_user(tenant, username)
    if u is None or u["status"] != "active":
        raise SystemExit(f"there is no user {username} in {tenant}")
    return u


def cmd_user_list(args: argparse.Namespace) -> int:
    ctx = _ctx(args)
    for u in ctx.store.list_users(args.tenant or ctx.settings.default_tenant):
        state = "disabled" if u["disabled"] else "temporary password" if u["temp_password_until"] else "active"
        print(f"{u['username']:<32} {', '.join(u['roles']):<32} {state:<20} two-factor {'on' if u['mfa_enabled'] else 'off'}")
    return 0


def cmd_user_roles(args: argparse.Namespace) -> int:
    from .accounts import Accounts
    ctx = _ctx(args)
    for r in Accounts(ctx).roles(args.tenant or ctx.settings.default_tenant)["roles"]:
        print(f"{r['name']:<24} {r['label']:<24} {'' if r['people'] else '(API tokens only) '}{r['description']}")
    return 0


def cmd_user_reset(args: argparse.Namespace) -> int:
    """The way back in when no administrator can sign in: whoever controls the server can do this."""
    from .accounts import Accounts
    ctx = _ctx(args)
    tenant = args.tenant or ctx.settings.default_tenant
    u = _named_user(ctx, tenant, args.username)
    out = Accounts(ctx).reset(tenant, "cli", u, password=not args.two_factor_only, mfa=args.two_factor or args.two_factor_only)
    if "temporary_password" in out:
        print(f"temporary password (shown once, until {out['valid_until'][:10]}): {out['temporary_password']}")
    if args.two_factor or args.two_factor_only:
        print("two-factor sign-in was switched off; it is set up again at the next sign-in if the role needs it")
    return 0


def cmd_user_switch(args: argparse.Namespace) -> int:
    from .accounts import AdminLimitError
    ctx = _ctx(args)
    tenant = args.tenant or ctx.settings.default_tenant
    u, off = _named_user(ctx, tenant, args.username), args.action == "disable"
    try:
        ctx.store.change_access(tenant, u["id"], disabled=off)
    except AdminLimitError as exc:
        raise SystemExit(str(exc)) from exc
    if off:
        ctx.store.revoke_user_sessions(u["id"])
    ctx.audit.record(tenant, "cli", "user.updated", u["username"], {"disabled": off})
    print(f"{u['username']} is {'disabled' if off else 'enabled'}")
    return 0


def cmd_token_create(args: argparse.Namespace) -> int:
    from .api.auth import new_token, token_hash
    from .security.rbac import is_admin, validate_roles
    from .util.timeutil import to_iso, utcnow

    ctx = _ctx(args)
    tenant = args.tenant or ctx.settings.default_tenant
    try:
        roles = validate_roles([r.strip() for r in args.roles.split(",") if r.strip()], ctx, tenant)
    except ValueError as exc:
        raise SystemExit(f"{exc}; see `ala user roles`") from exc
    if not roles or is_admin(roles):
        raise SystemExit("API tokens cannot be administrators: choose the narrowest role that fits, or make one")
    tok = new_token()
    row = ctx.store.create_token(tenant_id=tenant, name=args.name, token_hash=token_hash(ctx, tok), roles=roles,
                                 created_by="cli", expires_at=to_iso(utcnow() + timedelta(days=args.days)))
    ctx.audit.record(tenant, "cli", "token.created", args.name, {"roles": roles, "days": args.days})
    print(tok)
    print(f"token id {row['id']} expires {row['expires_at']}; shown once", file=sys.stderr)
    return 0


# --------------------------------------------------------------------------- models
def cmd_models(args: argparse.Namespace) -> int:
    ctx = _ctx(args)
    if args.action == "list":
        rows = ctx.store.list_models()
        for r in sorted(rows, key=lambda r: (r["family"], r["kind"], r["version"])):
            m = r.get("metrics") or {}
            print(f"{r['id']:<44} {r['status']:<10} recall={m.get('recall')} fpr={m.get('fpr')} "
                  f"agreement={m.get('explanation_agreement')}")
    elif args.action == "bootstrap":
        from .feedback.training import bootstrap
        regs = bootstrap(ctx, approve=args.approve, actor="cli")
        for r in regs:
            problems = ctx.registry.gate_check(r)
            print(f"{r['id']:<44} " + ("gates OK" if not problems else "gates: " + "; ".join(problems)))
        if not args.approve:
            print("models are candidates; approve with `ala models approve <id>`")
    elif args.action == "approve":
        if not args.id:
            raise SystemExit("model id required")
        _print(ctx.registry.approve(args.id, args.actor, override_reason=args.reason))
    elif args.action == "rollback":
        if not (args.family and args.kind):
            raise SystemExit("--family and --kind required")
        _print(ctx.registry.rollback(args.family, args.kind, args.tenant, args.actor))
    return 0


# --------------------------------------------------------------------------- pcap / wireshark
def cmd_pcap(args: argparse.Namespace) -> int:
    from .pcap import wireshark

    if args.action == "interfaces":
        _print(wireshark.interfaces())
        return 0
    if args.action == "capture":
        if not (args.interface and args.out):
            raise SystemExit("--interface and --out required")
        proc = wireshark.start_capture(wireshark.validate_interface(args.interface), args.out,
                                       capture_filter=args.filter)
        print(f"dumpcap running as pid {proc.pid}; ring buffer in {args.out}. Ctrl+C to stop.")
        try:
            proc.wait()
        except KeyboardInterrupt:
            proc.terminate()
        return 0
    # analyze
    from .pcap.analyzer import PcapAnalyzer
    if not args.file:
        raise SystemExit("pcap file required")
    an = PcapAnalyzer()
    events = an.analyze_file(args.file)
    alerts = [e for e in events if (e.get("event") or {}).get("kind") == "alert"]
    print(f"{len(events)} events, {len(alerts)} alerts")
    for a in alerts:
        rule = a.get("rule") or {}
        print(f"  {a.get('@timestamp')}  {rule.get('name')}  {(a.get('message') or '')[:140]}")
    if args.ingest:
        ctx = _ctx(args)
        tenant = args.tenant or ctx.settings.default_tenant
        ctx.engine.process(an.records(events, tenant, Path(args.file).name))
        ctx.engine.flush()
        print(f"ingested into tenant {tenant}")
    return 0


# --------------------------------------------------------------------------- LLM
def cmd_llm(args: argparse.Namespace) -> int:
    from .llm.hardware import detect
    from .llm.selector import advice, recommend

    settings = _settings(args)
    if args.action == "recommend":
        hw = detect()
        installed: set[str] = set()
        if settings.llm.provider == "ollama":
            from .llm.providers import OllamaProvider
            try:
                installed = {m["name"] for m in OllamaProvider("probe", settings.llm.endpoint, timeout=5).list_models()
                             if m["local"]}
            except Exception:  # noqa: BLE001
                pass
        recs = recommend(hw, num_ctx=settings.llm.num_ctx, installed=installed)
        print(advice(hw, recs))
        print()
        for r in recs[: args.top]:
            print(f"{r.name:<46} {r.fit:<6} ~{r.memory_needed_gb:4.1f} GB  ~{r.est_tokens_per_s:4.0f} tok/s  "
                  f"score {r.score:.2f}   ollama pull {r.pull}")
        return 0
    if args.action == "benchmark":
        from .llm import benchmark
        from .llm.providers import build_provider
        from .security.secrets import resolve_secret
        provider = build_provider(settings.llm, resolve_secret, model=args.model)
        res = benchmark.run(provider)
        _print(res)
        if args.save:
            from .context import AppContext
            ctx = AppContext(settings)
            stored = ctx.store.kv_get("_platform", "llm_benchmark", {}) or {}
            stored[provider.model] = res
            ctx.store.kv_set("_platform", "llm_benchmark", stored)
        return 0
    # status
    from .llm.providers import build_provider
    from .security.secrets import resolve_secret
    cfg = settings.llm
    out: dict[str, Any] = {"enabled": cfg.enabled, "provider": cfg.provider, "endpoint": cfg.endpoint,
                           "model": cfg.model, "allow_remote": cfg.allow_remote}
    try:
        p = build_provider(cfg, resolve_secret)
        out.update(p.describe())
        try:
            out["models_available"] = [m["name"] for m in p.list_models()][:20]
            out["reachable"] = True
        except Exception as exc:  # noqa: BLE001
            out["reachable"] = False
            out["reachable_error"] = str(exc)[:200]
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)
    _print(out)
    return 0


# --------------------------------------------------------------------------- rules / MITRE
def cmd_rules(args: argparse.Namespace) -> int:
    from .detect.sigma.convert import convert
    from .detect.sigma.rule import load_rules
    from .mitre.attack import AttackDB

    if args.action == "import-sigma":
        return _import_sigma(args)
    paths = [Path(p) for p in (args.paths or [])] or [Path(__file__).parent / "rules"]
    rules, corrs, errors = load_rules(paths, AttackDB.load())
    if args.action == "validate":
        print(f"{len(rules)} rules, {len(corrs)} correlations, {len(errors)} errors (ATT&CK {ATTACK_RELEASE})")
        for e in errors:
            print("  " + e)
        return 1 if errors else 0
    out = []
    for r in rules:
        if r.generate or args.all:
            try:
                out.append(f"# {r.id} {r.title}\n{convert(r, args.target)}\n")
            except (ValueError, NotImplementedError) as exc:
                out.append(f"# {r.id} {r.title}\n# not convertible to {args.target}: {exc}\n")
    text = "\n".join(out)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {len(out)} queries to {args.out}")
    else:
        print(text)
    return 0


def _import_sigma(args: argparse.Namespace) -> int:
    """A newer SigmaHQ release into the data folder; the bundled one stays as it is."""
    from .detect.sigma.pack import convert_zip, load_packs, write_pack
    from .mitre.attack import AttackDB
    if len(args.paths or []) != 1:
        print("name one SigmaHQ release archive, for example: ala rules import-sigma sigma_all_rules.zip", file=sys.stderr)
        return 2
    ctx = _ctx(args)
    try:
        pack = convert_zip(Path(args.paths[0]).read_bytes(), args.release or "")
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"cannot import: {exc}", file=sys.stderr)
        return 2
    dest = write_pack(pack, ctx.data_dir / "sigma")
    rules, corrs, errors = load_packs(["sigmahq"], AttackDB.load(), (), ctx.data_dir / "sigma")
    ctx.audit.record("_platform", "cli", "rules.imported", pack["release"], {"rules": len(pack["rules"])})
    ctx.store.kv_bump("_platform", "rules_generation")
    print(f"SigmaHQ {pack['release']}: {len(rules)} rules and {len(corrs)} correlations ({pack['license']}) in {dest}")
    for e in [*pack["skipped"], *errors][:20]:
        print("  left out: " + e)
    return 0


def cmd_mitre(args: argparse.Namespace) -> int:
    from .mitre.importer import import_bundle
    dest = Path(args.dest) if args.dest else Path(__file__).parent / "data" / "attack"
    path = import_bundle(args.bundle, dest)
    print(f"imported ATT&CK bundle to {path}")
    return 0


# --------------------------------------------------------------------------- compliance
def cmd_compliance(args: argparse.Namespace) -> int:
    from .compliance import reports
    from .util.timeutil import to_iso, utcnow

    ctx = _ctx(args)
    tenant = args.tenant or ctx.settings.default_tenant
    if args.action == "frameworks":
        from .compliance.frameworks import load_all
        for fid, fw in load_all().items():
            print(f"{fid:<16} {fw.get('name')}")
        return 0
    if args.action == "verify":
        ok = reports.verify(ctx, tenant, args.report_id)
        print("report verified: hash, signature and audit anchor match" if ok else "REPORT VERIFICATION FAILED")
        return 0 if ok else 2
    end = args.end or to_iso(utcnow())
    start = args.start or to_iso(utcnow() - timedelta(days=90))
    rep = reports.build(ctx, tenant, args.framework, start, end, "cli")
    if args.format == "json":
        text = json.dumps(rep, indent=2, default=str)
    elif args.format == "csv":
        text = reports.to_csv(rep)
    else:
        text = reports.to_html(rep, rep.get("sha256", ""), rep.get("signature", ""))
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"report {rep['id']} written to {args.out} (sha256 {rep.get('sha256')})")
    else:
        print(text)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    ctx = _ctx(args)
    res = ctx.audit.verify(args.tenant)
    _print(res)
    return 0 if res.get("valid") else 2


def cmd_license(args: argparse.Namespace) -> int:
    from pathlib import Path as _Path

    from .security import license as L
    action = args.action

    if action == "keygen":                        # vendor: make a signing keypair
        priv, pub = L.new_vendor_key()
        out = _Path(args.out or "vendor-keys")
        out.mkdir(parents=True, exist_ok=True)
        (out / "vendor-private.key").write_text(priv, encoding="utf-8")
        (out / "vendor-public.pem").write_text(pub, encoding="utf-8")
        _print({"key_id": L.key_id(L.load_public_key(pub)),
                "private_key": str(out / "vendor-private.key"), "public_key": str(out / "vendor-public.pem"),
                "next": "Keep the private key secret and offline. Ship the public key in "
                        "src/ala/data/license/vendor_pubkeys.json (or security.license_keys)."})
        return 0

    if action == "issue":                         # vendor: sign a licence with the private key
        if not args.key or not args.licensee:
            raise SystemExit("license issue needs --key <vendor-private.key> and --licensee <name>")
        priv = _Path(args.key).read_text(encoding="utf-8")
        try:
            doc = L.issue_license(args.licensee, edition=args.edition,
                                  days=None if args.days == 0 else args.days,
                                  features=args.feature or None, max_tenants=args.max_tenants,
                                  host_ids=args.host_id or None, notes=args.notes or "")
            signed = L.sign_license(doc, priv)
        except L.LicenseError as exc:
            raise SystemExit(str(exc)) from exc
        text = json.dumps(signed, indent=2, ensure_ascii=False) + "\n"
        if args.out:
            _Path(args.out).write_text(text, encoding="utf-8")
            _print({"written": args.out, "license_id": signed["license_id"], "edition": signed["edition"],
                    "expires": signed.get("expires", "never")})
        else:
            print(text)
        return 0

    settings = _settings(args)                    # runtime-side actions
    data_dir = _Path(settings.data_dir)
    if action == "fingerprint":
        print(L.machine_fingerprint(data_dir))
        return 0

    keys = L.vendor_keys(settings.security.license_keys)
    if action in ("verify", "install"):
        if not args.path:
            raise SystemExit(f"license {action} needs a path to the licence file")
        try:
            doc = L.read_license_file(args.path)
            lic = L.License.parse(doc, keys)
        except (L.LicenseError, OSError) as exc:
            raise SystemExit(f"invalid licence: {exc}") from exc
        fp = L.machine_fingerprint(data_dir)
        info = {"license_id": lic.license_id, "licensee": lic.licensee, "edition": lic.edition,
                "issued": lic.issued.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expires": lic.expires.strftime("%Y-%m-%dT%H:%M:%SZ") if lic.expires else None,
                "features": sorted(lic.features), "max_tenants": lic.max_tenants, "host_ids": list(lic.host_ids),
                "key_id": lic.key_id, "machine_fingerprint": fp, "bound_to_this_machine": lic.bound_ok(fp)}
        if action == "verify":
            _print(info)
            return 0
        dest = data_dir / "license" / "license.lic"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        _print({"installed": str(dest), **info})
        return 0

    # show: what an enforcing build would see with the current configuration
    mgr = L.LicenseManager(data_dir=data_dir, enforced=settings.security.license_enforcement,
                           require=settings.security.require_license, license_path=settings.security.license_file,
                           extra_keys=settings.security.license_keys, development=settings.environment == "dev")
    _print(mgr.status().as_dict())
    return 0


# --------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ala", description="AI Log Analyzer: explainable, ATT&CK-aware log analysis")
    p.add_argument("--version", action="version", version=f"ala {__version__} (ATT&CK {ATTACK_RELEASE})")
    p.add_argument("--config", help="path to ala.yaml (default: $ALA_CONFIG)")
    p.add_argument("--data-dir", help="override data_dir")
    p.add_argument("--dev", action="store_true", help="development mode (auto-generated master key)")
    p.add_argument("--log-level", default=os.environ.get("ALA_LOG_LEVEL", "INFO"))
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the REST API and analyst UI")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.add_argument("--with-connectors", action="store_true", help="also run configured connectors in-process")
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("worker", help="run connectors (ingest) or a scale-out detect/correlate worker")
    s.add_argument("--role", choices=["ingest", "detect", "correlate"], default="ingest",
                   help="ingest: connectors -> pipeline (every stage when bus.type is none); "
                        "detect/correlate: bus workers (bus.type kafka)")
    s.add_argument("--once", action="store_true")
    s.add_argument("--interval", type=float, default=2.0)
    s.set_defaults(func=cmd_worker)

    s = sub.add_parser("bus", help="message bus for scale-out deployments")
    s.add_argument("action", choices=["create-topics"])
    s.set_defaults(func=cmd_bus)

    s = sub.add_parser("replay", help="replay log files through the pipeline")
    s.add_argument("files", nargs="+")
    s.add_argument("--source-type", required=True, help="e.g. linux, windows, zeek, suricata, cloudtrail, ecs")
    s.add_argument("--source-id")
    s.add_argument("--tenant")
    s.set_defaults(func=cmd_replay)

    s = sub.add_parser("demo", help="simulate an organisation with seeded attacks and analyse it")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--days", type=int, default=3)
    s.add_argument("--train", action="store_true", help="train starter ML models first")
    s.add_argument("--pcap", action="store_true", help="also generate and analyse a packet capture")
    s.set_defaults(func=cmd_demo)

    sub.add_parser("keygen", help="generate a master key").set_defaults(func=cmd_keygen)

    s = sub.add_parser("tenant", help="tenant administration")
    ts = s.add_subparsers(dest="action", required=True)
    t = ts.add_parser("create")
    t.add_argument("id")
    t.add_argument("--name")
    t.set_defaults(func=cmd_tenant_create)

    s = sub.add_parser("user", help="user administration")
    us = s.add_subparsers(dest="action", required=True)
    u = us.add_parser("create")
    u.add_argument("--username", required=True)
    u.add_argument("--roles", required=True, help="comma separated, for example soc_l1; see `ala user roles`")
    u.add_argument("--tenant")
    u.add_argument("--email")
    u.add_argument("--password-env", help="read the password from this environment variable")
    u.add_argument("--temporary", action="store_true", help="print a temporary password instead of asking for one")
    u.set_defaults(func=cmd_user_create)
    for name, fn, text in (("list", cmd_user_list, "show accounts"), ("roles", cmd_user_roles, "show the roles"),
                           ("reset", cmd_user_reset, "print a new temporary password for somebody who is locked out"),
                           ("disable", cmd_user_switch, "switch an account off"),
                           ("enable", cmd_user_switch, "switch an account on again")):
        u = us.add_parser(name, help=text)
        u.add_argument("--tenant")
        if fn in (cmd_user_reset, cmd_user_switch):
            u.add_argument("--username", required=True)
        if fn is cmd_user_reset:
            u.add_argument("--two-factor", action="store_true", help="also switch two-factor sign-in off (lost phone)")
            u.add_argument("--two-factor-only", action="store_true", help="keep the password")
        u.set_defaults(func=fn)

    u = us.add_parser("setup-code", help="show the code that creates the first administrator in the console")
    u.set_defaults(func=cmd_setup_code)

    s = sub.add_parser("token", help="API tokens for collectors and automation")
    tks = s.add_subparsers(dest="action", required=True)
    t = tks.add_parser("create")
    t.add_argument("--name", required=True)
    t.add_argument("--roles", default="ingest")
    t.add_argument("--tenant")
    t.add_argument("--days", type=int, default=90)
    t.set_defaults(func=cmd_token_create)

    s = sub.add_parser("models", help="train, list, approve and roll back ML models")
    s.add_argument("action", choices=["list", "bootstrap", "approve", "rollback"])
    s.add_argument("id", nargs="?")
    s.add_argument("--approve", action="store_true", help="bootstrap: approve straight away (synthetic data)")
    s.add_argument("--reason", help="override reason when release gates fail")
    s.add_argument("--actor", default="cli")
    s.add_argument("--family")
    s.add_argument("--kind", choices=["anomaly", "classifier"])
    s.add_argument("--tenant")
    s.set_defaults(func=cmd_models)

    s = sub.add_parser("pcap", help="packet captures and Wireshark")
    s.add_argument("action", choices=["analyze", "interfaces", "capture"])
    s.add_argument("file", nargs="?")
    s.add_argument("--ingest", action="store_true", help="analyze: also feed results into the pipeline")
    s.add_argument("--tenant")
    s.add_argument("--interface")
    s.add_argument("--out")
    s.add_argument("--filter", help="capture filter (BPF)")
    s.set_defaults(func=cmd_pcap)

    s = sub.add_parser("llm", help="choose and check the AI assistant model")
    s.add_argument("action", choices=["recommend", "benchmark", "status"])
    s.add_argument("--model")
    s.add_argument("--top", type=int, default=10)
    s.add_argument("--save", action="store_true", help="benchmark: store the score for recommendations")
    s.set_defaults(func=cmd_llm)

    s = sub.add_parser("rules", help="validate or convert Sigma rules, or import a newer SigmaHQ release")
    s.add_argument("action", choices=["validate", "convert", "import-sigma"])
    s.add_argument("paths", nargs="*")
    s.add_argument("--target", choices=["splunk", "eql", "esql", "opensearch", "wazuh"], default="splunk")
    s.add_argument("--all", action="store_true", help="include non-generating base rules")
    s.add_argument("--release", help="import-sigma: release name, if the archive does not say it")
    s.add_argument("--out")
    s.set_defaults(func=cmd_rules)

    s = sub.add_parser("mitre", help="import a newer ATT&CK STIX bundle")
    s.add_argument("bundle")
    s.add_argument("--dest")
    s.set_defaults(func=cmd_mitre)

    s = sub.add_parser("compliance", help="auditor reports")
    s.add_argument("action", choices=["report", "verify", "frameworks"])
    s.add_argument("report_id", nargs="?")
    s.add_argument("--framework", default="iso27001_2022")
    s.add_argument("--tenant")
    s.add_argument("--start")
    s.add_argument("--end")
    s.add_argument("--format", choices=["html", "csv", "json"], default="html")
    s.add_argument("--out")
    s.set_defaults(func=cmd_compliance)

    s = sub.add_parser("audit", help="verify the tamper-evident audit log")
    s.add_argument("action", choices=["verify"])
    s.add_argument("--tenant", help="tenant chain (default: platform chain)")
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("license", help="show, verify or install a licence; vendor: make a key and issue licences")
    s.add_argument("action", choices=["show", "fingerprint", "verify", "install", "keygen", "issue"])
    s.add_argument("path", nargs="?", help="licence file (verify, install)")
    s.add_argument("--out", help="output path: a directory for keygen, a file for issue")
    s.add_argument("--key", help="vendor private key PEM file (issue)")
    s.add_argument("--licensee", help="who the licence is for (issue)")
    s.add_argument("--edition", choices=["community", "trial", "enterprise", "oem"], default="enterprise")
    s.add_argument("--days", type=int, default=365, help="validity in days; 0 = perpetual (issue)")
    s.add_argument("--feature", action="append", help="grant a feature, repeatable; default: the edition's set")
    s.add_argument("--max-tenants", type=int, dest="max_tenants", help="organisation limit; 0 = unlimited (issue)")
    s.add_argument("--host-id", action="append", dest="host_id",
                   help="bind to a machine fingerprint, repeatable (issue)")
    s.add_argument("--notes", default="", help="free text stored in the licence (issue)")
    s.set_defaults(func=cmd_license)
    return p


def main(argv: list[str] | None = None) -> int:
    from .config import ConfigError
    _utf8_stdout()
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=getattr(logging, str(args.log_level).upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        return 130
    except ConfigError as exc:
        print(f"ala: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
