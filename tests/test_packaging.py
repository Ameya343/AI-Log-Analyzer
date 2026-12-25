"""Checks the packaging tooling is present and internally consistent.

These run on any OS (they do not build anything): they prove the PyInstaller spec, the per-OS build
scripts, the installer script and the release config agree with each other and with the project - the
entry point exists, the bundled data globs match pyproject's package-data, the MIT licence travels with
every build, no private key does, and the release config validates as Settings. The Windows .exe itself is built and smoke-tested separately (see packaging/README.md)."""
from __future__ import annotations

import json
import re
import tomllib
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "packaging"


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- files exist
@pytest.mark.parametrize("rel", [
    "pyi/entry.py", "pyi/ala.spec", "common/ala.release.yaml", "README.md",
    "windows/build.ps1", "windows/ala.iss", "windows/ala.yaml",
    "macos/build.sh",
    "linux/build.sh", "linux/ala.service", "linux/ala-command.sh", "linux/postinst.sh", "linux/prerm.sh",
    "docker/compose.yaml",
])
def test_packaging_file_present(rel):
    assert (PKG / rel).is_file(), f"missing packaging file: {rel}"


# --------------------------------------------------------------------------- entry point
def test_entry_calls_cli_main():
    src = read(PKG / "pyi" / "entry.py")
    assert "from ala.cli import main" in src and "freeze_support" in src


# --------------------------------------------------------------------------- PyInstaller spec
def test_spec_uses_entry_and_collects_package():
    spec = read(PKG / "pyi" / "ala.spec")
    assert 'join("packaging", "pyi", "entry.py")' in spec or "entry.py" in spec
    assert 'collect_submodules("ala")' in spec and 'collect_data_files("ala"' in spec
    assert "optimize=2" in spec                  # ship -OO bytecode
    assert "upx=False" in spec                   # UPX off (AV + signing)


def test_spec_data_globs_match_pyproject_package_data():
    """Every data glob the wheel ships must also be collected into the frozen build, or a packaged
    install would be missing rules / UI."""
    spec = read(PKG / "pyi" / "ala.spec")
    pyproject = read(ROOT / "pyproject.toml")
    line = next(l for l in pyproject.splitlines() if l.strip().startswith("ala = ["))
    globs = re.findall(r'"([^"]+)"', line)
    assert globs
    for g in globs:
        assert g in spec, f"data glob {g!r} from pyproject is not collected in ala.spec"


def test_spec_macos_bundle_guarded():
    spec = read(PKG / "pyi" / "ala.spec")
    assert 'sys.platform == "darwin"' in spec and "BUNDLE(" in spec


# --------------------------------------------------------------------------- build scripts
@pytest.mark.parametrize("script", ["windows/build.ps1", "macos/build.sh", "linux/build.sh"])
def test_build_scripts_reference_spec_and_release_config(script):
    src = read(PKG / script)
    assert "packaging/pyi/ala.spec" in src or "packaging\\pyi\\ala.spec" in src
    assert "ala.release.yaml" in src
    assert ' keygen ' in src                      # every build smoke-tests the frozen binary


def test_posix_scripts_are_strict_bash():
    for s in ("macos/build.sh", "linux/build.sh"):
        assert read(PKG / s).startswith("#!/usr/bin/env bash")
        assert "set -euo pipefail" in read(PKG / s)


def test_linux_build_makes_deb_rpm_archive_and_checksums():
    src = read(PKG / "linux" / "build.sh")
    for word in ("dpkg-deb --build", "rpmbuild -bb", ".tar.gz", "SHA256SUMS-linux.txt"):
        assert word in src
    for file in ("ala.service", "ala-command.sh", "postinst.sh", "prerm.sh"):
        assert f"packaging/linux/{file}" in src
    # an upgrade must not replace the administrator's settings
    assert "%config(noreplace) /etc/ala/ala.yaml" in src and '/etc/ala/ala.yaml > "$pkg/DEBIAN/conffiles"' in src


def test_shell_scripts_have_linux_line_ends():
    """With Windows line ends, a script ends at once on Linux with "bad interpreter"."""
    for p in PKG.rglob("*.sh"):
        data = p.read_bytes()
        assert data.startswith(b"#!") and b"\r" not in data, p


def test_linux_package_keeps_the_key_to_root_and_starts_nothing_by_itself():
    post, pre = read(PKG / "linux" / "postinst.sh"), read(PKG / "linux" / "prerm.sh")
    assert "umask 077" in post and "[ ! -e /etc/ala/ala.env ]" in post        # an upgrade keeps the old key
    assert "install -d -o ala -g ala -m 0750 /var/lib/ala" in post
    started = [x.strip() for x in post.splitlines() if x.strip().startswith("systemctl")]
    assert started == ["systemctl daemon-reload", "systemctl try-restart ala"]  # try-restart: only if it was running
    assert "remove|0)" in pre and "rm " not in pre                            # removing the package keeps data and key


def test_the_command_of_the_linux_package_never_runs_ala_as_root():
    command = read(PKG / "linux" / "ala-command.sh")
    assert 'exec runuser -u ala -- /opt/ala/ala "$@"' in command


def test_one_version_everywhere():
    import ala
    version = tomllib.loads(read(ROOT / "pyproject.toml"))["project"]["version"]
    assert ala.__version__ == version
    chart = yaml.safe_load(read(ROOT / "deploy/helm/ala/Chart.yaml"))
    assert chart["version"] == chart["appVersion"] == version
    assert f'#define MyAppVersion "{version}"' in read(PKG / "windows" / "ala.iss")
    assert f'"CFBundleShortVersionString": "{version}"' in read(PKG / "pyi" / "ala.spec")
    texts = {f: read(ROOT / f) for f in ("README.md", "Dockerfile", "docs/install.md", "docs/operations.md", "deploy/docker-compose.yml",
                                         "deploy/docker-compose.scale.yml", "packaging/docker/compose.yaml")}
    named = {(f, v) for f, t in texts.items()
             for v in re.findall(r"(?:\bala:|\bala[-_]|ALA-Setup-|AI-Log-Analyzer(?:\.git)?[@#]v|--branch v|\bVERSION=)(\d+\.\d+\.\d+)", t)}
    assert {f for f, _ in named} >= set(texts) - {"README.md"}, "a file no longer names the version this way"
    assert {v for _, v in named} == {version}, named


# --------------------------------------------------------------------------- Inno Setup
def test_iss_version_and_source():
    iss = read(PKG / "windows" / "ala.iss")
    assert "MyAppVersion" in iss and "dist\\ala\\*" in iss
    assert "OutputBaseFilename=ALA-Setup-" in iss


def test_iss_installs_for_one_person_only():
    """The first version needed administrator rights and let every user of the computer change the key and the data."""
    iss = read(PKG / "windows" / "ala.iss")
    assert "PrivilegesRequired=lowest" in iss and "{localappdata}\\ALA" in iss
    for word in ("commonappdata", "users-modify", "HKLM"):
        assert word not in iss
    app_id = re.search(r"^AppId=\{\{([0-9A-F-]{36})\}$", iss, re.M)
    assert app_id and str(uuid.UUID(app_id[1])).upper() == app_id[1]


def test_iss_starts_ala_with_its_configuration_in_a_window_that_stays_open():
    iss = read(PKG / "windows" / "ala.iss")
    starts = [x for x in iss.splitlines() if x.startswith(("Name:", "Filename:")) and "serve" in x]
    assert len(starts) == 2                       # Start menu, and "Start ALA now" at the end of the installation
    for line in starts:
        assert 'Filename: "{cmd}"; Parameters: "/K ' in line and '--config ""{#MyData}\\ala.yaml"" serve' in line


def test_windows_configuration_is_the_release_one_and_starts_without_preparation(tmp_path, monkeypatch):
    """With the release configuration alone, the installed app ended at once: "no master key"."""
    from ala.config import load_settings
    from ala.context import AppContext
    text = read(PKG / "windows" / "ala.yaml")
    release, windows = yaml.safe_load(read(PKG / "common" / "ala.release.yaml")), yaml.safe_load(text)
    assert windows["security"].pop("allow_generated_key") is True and windows == release
    monkeypatch.delenv("ALA_MASTER_KEY", raising=False)
    (tmp_path / "ala.yaml").write_text(text, encoding="utf-8")
    ctx = AppContext(load_settings(str(tmp_path / "ala.yaml"), environ={}))
    try:
        assert ctx.settings.environment == "prod"
        assert (tmp_path / "var" / "master.key").is_file()
    finally:
        ctx.close()


def test_windows_build_script_asks_the_server_over_http_and_notices_failures():
    """The server it starts has no TLS. Asked over https only, a good build was reported as broken."""
    ps = read(PKG / "windows" / "build.ps1")
    assert "http://127.0.0.1:18443/api/v1/health" in ps and "https://127.0.0.1" not in ps
    assert ps.count("Assert-Success \"") >= 7      # PowerShell goes on after a program that failed
    assert ps.index('"$root\\build", "$root\\dist"') < ps.index("-m pip install \".\"")


# --------------------------------------------------------------------------- release config
def test_release_config_is_for_production_and_has_no_licence_check():
    cfg = yaml.safe_load(read(PKG / "common" / "ala.release.yaml"))
    assert not [k for k in cfg["security"] if "licen" in k]
    assert cfg["environment"] == "prod"


def test_release_config_validates_as_settings():
    from ala.config import Settings
    cfg = yaml.safe_load(read(PKG / "common" / "ala.release.yaml"))
    s = Settings.model_validate(cfg)
    assert s.security.cookie_secure and s.security.allow_generated_key is False


def test_release_config_has_no_inline_secrets():
    text = read(PKG / "common" / "ala.release.yaml")
    # the master key must be a reference, never a literal
    assert "env:ALA_MASTER_KEY" in text
    for bad in ("password:", "secret:", "-----BEGIN"):
        assert bad not in text


# --------------------------------------------------------------------------- Docker
def test_docker_compose_builds_root_dockerfile_with_the_release_config():
    comp = yaml.safe_load(read(PKG / "docker" / "compose.yaml"))
    svc = comp["services"]["ala"]
    assert svc["build"]["dockerfile"] == "Dockerfile"
    assert "ala.release.yaml" in json.dumps(svc["volumes"])
    assert (ROOT / "Dockerfile").is_file()


# --------------------------------------------------------------------------- free software
def test_mit_licence_is_stated_the_same_everywhere_and_travels_with_every_build():
    text = read(ROOT / "LICENSE")
    assert text.startswith("MIT License\n\nCopyright (c) ") and "WITHOUT WARRANTY OF ANY KIND" in text
    project = tomllib.loads(read(ROOT / "pyproject.toml"))["project"]
    assert project["license"] == "MIT" and project["license-files"] == ["LICENSE"]
    assert tomllib.loads(read(ROOT / "clients" / "rust" / "ala-fastpath" / "Cargo.toml"))["package"]["license"] == "MIT"
    assert '(os.path.join(_ROOT, "LICENSE"), ".")' in read(PKG / "pyi" / "ala.spec")
    assert re.search(r"^COPY .*\bLICENSE\b", read(ROOT / "Dockerfile"), re.M)


def test_readme_names_the_licence_and_the_parts_made_by_others():
    readme = read(ROOT / "README.md")
    assert "[MIT licence](LICENSE)" in readme and "Detection\n  Rule License 1.1" in readme
    assert "reproduced and distributed with the permission of\n  The MITRE Corporation" in readme


@pytest.mark.parametrize("value", [True, False])
def test_settings_file_of_an_older_copy_still_works_and_limits_nothing(tmp_path, monkeypatch, value):
    """Early installers wrote these settings, and an upgrade keeps the file. They used to lock SIEM, clouds and
    the number of organisations, or stop the start."""
    from ala.config import load_settings
    from ala.context import AppContext
    cfg = yaml.safe_load(read(PKG / "windows" / "ala.yaml"))
    cfg["security"].update(license_enforcement=value, require_license=value, license_file="gone.lic", license_keys=["x"])
    monkeypatch.delenv("ALA_MASTER_KEY", raising=False)
    (tmp_path / "ala.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    ctx = AppContext(load_settings(str(tmp_path / "ala.yaml"), environ={}))
    try:
        ctx.ensure_default_tenant()
        for i in range(3):
            ctx.store.create_tenant(f"org{i}", f"Organisation {i}")
        assert len(ctx.store.list_tenants()) >= 4 and not hasattr(ctx, "license")
    finally:
        ctx.close()


def test_there_is_no_licence_command(capsys):
    from ala.cli import build_parser
    with pytest.raises(SystemExit):
        build_parser().parse_args(["license", "show"])
    assert "invalid choice: 'license'" in capsys.readouterr().err


# --------------------------------------------------------------------------- private keys
def test_no_private_key_under_src():
    srcdir = ROOT / "src"
    for p in srcdir.rglob("*"):
        if p.is_file() and p.suffix in {".key", ".pem"}:
            assert "PRIVATE" not in p.read_text(errors="ignore"), f"a private key is under src/: {p}"


def test_git_leaves_private_keys_and_local_settings_out():
    """The Docker steps make the key and the settings file inside the copy of the repository."""
    ignored = read(ROOT / ".gitignore").splitlines()
    assert {"*.key", "secrets/", "/deploy/ala.yaml", ".env"} <= set(ignored)


# --------------------------------------------------------------------------- systemd hardening
def test_systemd_unit_is_hardened():
    unit = read(PKG / "linux" / "ala.service")
    for directive in ("NoNewPrivileges=true", "ProtectSystem=strict", "User=ala", "ExecStart=/opt/ala/ala serve",
                      "StateDirectoryMode=0750", "UMask=0027"):     # without these, every user could read the data
        assert directive in unit


def test_systemd_service_keeps_its_data_where_it_may_write(tmp_path):
    from ala.config import load_settings
    unit = read(PKG / "linux" / "ala.service")
    environ = dict(x.removeprefix("Environment=").split("=", 1) for x in unit.splitlines() if x.startswith("Environment="))
    (tmp_path / "ala.yaml").write_text(read(PKG / "common" / "ala.release.yaml"), encoding="utf-8")
    data_dir = load_settings(str(tmp_path / "ala.yaml"), environ=environ).data_dir
    assert data_dir == "/var/lib/ala" and f"ReadWritePaths={data_dir}" in unit
