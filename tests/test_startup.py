"""Starting with a configuration that cannot work: one line that says what to change, not a traceback."""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path

import pytest
import yaml

from ala.cli import main
from ala.config import ConfigError, load_settings
from ala.security.crypto import KeyManager

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = "outputs: [{name: splunk, type: splunk_hec, url: 'https://splunk.example.org:8088', ca_file: '%s'}]\n"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    monkeypatch.setenv("ALA_MASTER_KEY", KeyManager.generate_master_key())
    monkeypatch.delenv("ALA_CONFIG", raising=False)


@pytest.mark.parametrize("command,text,words", [
    (["user", "list"], None, ["configuration", "ala.yaml", "does not exist"]),
    (["user", "list"], "folder", ["ala.yaml", "is a folder, not a file", "Docker"]),
    (["user", "list"], "a: [", ["ala.yaml", "not valid YAML"]),
    (["user", "list"], "- a\n- b\n", ["must consist of settings"]),
    (["user", "list"], "pipeline: {alert_threshold: high}\nmode: both\n", ["pipeline.alert_threshold", "mode"]),
    (["user", "list"], "security: {master_key: 'env:NOT_SET'}\n", ["no master key"]),
    (["user", "list"], "security: {master_key: 'file:/no/such/key'}\n", ["secret file not found", "key"]),
    (["user", "list"], OUTPUT % "/no/such/ca.pem", ["ca_file", "ca.pem", "does not exist"]),
    (["user", "list"], OUTPUT % "{here}/ala.yaml", ["ca_file", "holds no certificate"]),
    (["user", "list"], "store: {url: 'postgresql+psycopg://ala@127.0.0.1:1/ala'}\n", ["store.url", "cannot open the database"]),
    (["serve"], "store: {url: 'postgres://ala@127.0.0.1/ala'}\n", ["store.url", "cannot open the database"]),
    (["serve"], "api: {tls_cert: /no/such/tls.crt}\n", ["api.tls_cert", "tls.crt", "does not exist"]),
    (["serve", "--with-connectors"],
     "connectors: [{id: es, type: elastic, source_type: ecs, params: {url: 'https://es.example.org', index: 'logs-*', ca_file: /no/such/es.pem}}]\n",
     ["ca_file", "es.pem", "does not exist"]),
])
def test_a_wrong_configuration_is_explained_in_one_line(tmp_path, capsys, command, text, words):
    path = tmp_path / "ala.yaml"
    if text == "folder":
        path.mkdir()
    elif text is not None:
        path.write_text(text.replace("{here}", tmp_path.as_posix()), encoding="utf-8")
    assert main(["--config", str(path), "--data-dir", str(tmp_path / "data"), *command]) == 2
    err = [ln for ln in capsys.readouterr().err.splitlines() if ln.startswith("ala: ")]
    assert len(err) == 1 and all(w in err[0] for w in words), err


def test_a_failed_start_does_not_block_the_next_one(tmp_path, capsys):
    """The engine lease is taken only after the configuration was read, or the next start would wait a minute for it."""
    from ala.context import AppContext
    from ala.pipeline.lease import EngineLease
    path = tmp_path / "ala.yaml"
    path.write_text("api: {tls_cert: /no/such/tls.crt}\n", encoding="utf-8")
    assert main(["--config", str(path), "--data-dir", str(tmp_path / "data"), "serve"]) == 2
    ctx = AppContext(load_settings(None, overrides={"data_dir": str(tmp_path / "data")}, environ={}))
    EngineLease(ctx.store, purpose="test").acquire(wait=0).release()
    ctx.store.close()


def test_the_image_starts_without_a_configuration_file(monkeypatch, tmp_path):
    """The Docker image always sets ALA_CONFIG, and `docker run ala keygen` works without a file."""
    monkeypatch.setenv("ALA_CONFIG", str(tmp_path / "not-there.yaml"))
    assert load_settings(environ={}).pipeline.alert_threshold == 40
    with pytest.raises(ConfigError, match="does not exist"):
        load_settings(tmp_path / "not-there.yaml", environ={})


def test_a_missing_list_of_assets_is_reported(tmp_path, caplog):
    from ala.context import AppContext
    s = load_settings(environ={}, overrides={"data_dir": str(tmp_path), "enrich": {"assets_file": "/no/such/assets.yaml"}})
    with caplog.at_level(logging.WARNING, logger="ala"):
        AppContext(s).store.close()
    assert "enrich.assets_file: /no/such/assets.yaml does not exist" in caplog.text


def test_the_documented_docker_steps_fit_together(tmp_path):
    """The commands in the guide and in the Compose file name files that exist, and the small configuration starts as it is."""
    from ala.context import AppContext
    guide = (ROOT / "docs/operations.md").read_text(encoding="utf-8").split("### b) Docker")[1].split("###")[0]
    compose_text = (ROOT / "deploy/docker-compose.yml").read_text(encoding="utf-8")
    for text in (guide, compose_text):
        copied = re.findall(r"cp (deploy/\S+) deploy/ala\.yaml", text)
        assert copied == ["deploy/ala.small.yaml"] and (ROOT / copied[0]).is_file()
    ala = yaml.safe_load(compose_text)["services"]["ala"]
    assert ala["read_only"] is True and ala["ports"] == ["127.0.0.1:8443:8443"]
    key = tmp_path / "ala_master_key"
    key.write_text(KeyManager.generate_master_key(), encoding="utf-8")
    environ = {**ala["environment"], "ALA__SECURITY__MASTER_KEY": f"file:{key}", "ALA__DATA_DIR": str(tmp_path / "data")}
    s = load_settings(ROOT / "deploy/ala.small.yaml", environ=environ)
    ctx = AppContext(s)
    assert (s.mode, s.environment, s.pipeline.alert_threshold) == ("single", "prod", 40)
    assert len(ctx.rules) > 3000 and not ctx.rule_errors
    ctx.store.close()


def test_the_health_check_leaves_no_warnings():
    """Asked for https first, a server without TLS wrote a warning into its log every 30 seconds."""
    check = next(line for line in (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines() if line.startswith("HEALTHCHECK"))
    assert 0 < check.index("'http://127.0.0.1:8443/api/v1/health'") < check.index("'https://127.0.0.1:8443/api/v1/health'")
    code = json.loads(check[check.index("["):])
    assert code[:2] == ["python", "-c"]
    compile(code[2], "health check", "exec")


# ---------------------------------------------------------------------- stopping
STOPPED_BY_A_SERVICE_MANAGER = r'''
import contextlib, io, re, signal, sys, threading, time
import httpx
from ala.cli import main
data, port = sys.argv[1], sys.argv[2]
base = ["--dev", "--data-dir", data, "--log-level", "WARNING"]
out = io.StringIO()
with contextlib.redirect_stdout(out):
    main([*base, "token", "create", "--name", "t", "--roles", "soc_l1"])
token = re.search(r"ala_[\w-]{30,}", out.getvalue())[0]

def stop_with_an_open_page():
    url = f"http://127.0.0.1:{port}/api/v1"
    for _ in range(300):
        try:
            if httpx.get(url + "/health").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    with contextlib.suppress(httpx.HTTPError), httpx.stream("GET", url + "/stream", timeout=60,
                                                            headers={"Authorization": f"Bearer {token}"}) as r:
        assert r.status_code == 200, r.status_code
        print("OPEN", flush=True)
        signal.raise_signal(signal.SIGTERM)          # what systemd, Docker and Kubernetes send
        for _ in r.iter_raw():
            pass

threading.Thread(target=stop_with_an_open_page, daemon=True).start()
print("RETURNED", main([*base, "serve", "--port", port]), flush=True)
'''


def test_a_failure_while_stopping_still_releases_the_lease(tmp_path, monkeypatch):
    """Otherwise the next start waits a minute for a lease that nobody holds."""
    import signal

    import uvicorn

    from ala.pipeline.engine import Engine
    from ala.pipeline.lease import LEASE_KEY
    from ala.store import Store
    held = []

    def run(*_, **__):
        held.append(store.kv_get("_engine", LEASE_KEY)["owner"])

    def broken(self):
        raise RuntimeError("the database is gone")
    monkeypatch.setattr(uvicorn, "run", run)
    monkeypatch.setattr(Engine, "snapshot", broken)
    before = signal.getsignal(signal.SIGTERM)
    store = Store(f"sqlite:///{tmp_path / 'd' / 'ala.db'}")
    try:
        with pytest.raises(RuntimeError, match="the database is gone"):
            main(["--dev", "--data-dir", str(tmp_path / "d"), "serve"])
        assert held[0] and store.kv_get("_engine", LEASE_KEY)["owner"] is None
    finally:
        signal.signal(signal.SIGTERM, before)
        store.close()


def test_a_command_next_to_the_first_start_does_not_collide(tmp_path, monkeypatch):
    """`ala user setup-code` right after the first `systemctl start ala`: both create the first organisation."""
    from ala.context import AppContext
    from ala.store import Store
    s = load_settings(environ={}, overrides={"data_dir": str(tmp_path)})
    look, looked = Store.get_tenant, []

    def too_early(self, tenant):
        looked.append(tenant)
        if len(looked) > 1:
            return look(self, tenant)
        self.create_tenant(tenant, "made by the other process")        # between our look and our insert
        return None
    monkeypatch.setattr(Store, "get_tenant", too_early)
    ctx = AppContext(s)
    try:
        assert [t["name"] for t in ctx.store.list_tenants()] == ["made by the other process"]
    finally:
        ctx.close()


def test_serve_tidies_up_when_a_service_manager_stops_it(tmp_path):
    """uvicorn repeats the signal after its own shutdown. That ended the process before the detection state was saved
    and the lease released, so every restart waited up to a minute. An open console page kept it from stopping for up to an hour."""
    import os
    import socket
    import subprocess
    import sys

    from ala.pipeline.lease import LEASE_KEY
    from ala.store import Store
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8"}
    p = subprocess.run([sys.executable, "-c", STOPPED_BY_A_SERVICE_MANAGER, str(tmp_path / "d"), str(port)],
                       capture_output=True, text=True, env=env, timeout=60)
    assert "OPEN" in p.stdout, p.stderr[-2000:]
    assert "RETURNED 0" in p.stdout and p.returncode == 0, (p.returncode, p.stderr[-2000:])
    store = Store(f"sqlite:///{tmp_path / 'd' / 'ala.db'}")
    try:
        assert store.kv_get("_engine", LEASE_KEY)["owner"] is None
    finally:
        store.close()
