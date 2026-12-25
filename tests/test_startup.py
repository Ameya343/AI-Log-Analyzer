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
