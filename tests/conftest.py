"""Shared fixtures. Password hashing cost is lowered for tests only (production uses OWASP scrypt N=2^17)."""
from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("ALA_SCRYPT_N", str(2 ** 12))

import pytest  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
DATA = Path(__file__).resolve().parent / "data"


@pytest.fixture
def data_dir() -> Path:
    return DATA


@pytest.fixture
def keys():
    from ala.security.crypto import KeyManager
    return KeyManager(b"0123456789abcdef0123456789abcdef")


@pytest.fixture
def store():
    from ala.store import Store
    s = Store("sqlite:///:memory:")
    yield s
    s.close()


TEST_KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"  # base64url of 32 fixed bytes, tests only


def throwaway_dir(prefix: str) -> Path:
    """A folder for data that a whole test file shares. It is removed when the test run ends."""
    d = Path(tempfile.mkdtemp(prefix=prefix))
    atexit.register(shutil.rmtree, d, ignore_errors=True)
    return d


def build_ctx(directory: Path, **overrides):
    """A full AppContext on a temporary directory (SQLite store, fixed test master key)."""
    from ala.config import Settings
    from ala.context import AppContext
    os.environ["ALA_TEST_MASTER_KEY"] = TEST_KEY
    cfg = {"data_dir": str(directory), "environment": "prod",
           "security": {"master_key": "env:ALA_TEST_MASTER_KEY", "cookie_secure": False}}
    for k, v in overrides.items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict):
            cfg[k] = {**cfg[k], **v}
        else:
            cfg[k] = v
    return AppContext(Settings.model_validate(cfg), start_writers=False)


@pytest.fixture
def ctx(tmp_path):
    c = build_ctx(tmp_path)
    yield c
    c.store.close()


@pytest.fixture(scope="session")
def sim_ctx(tmp_path_factory):
    """A context that has processed one simulated organisation (baseline + all attack scenarios)."""
    from ala.sim import Simulator
    d = tmp_path_factory.mktemp("sim")
    sim = Simulator(seed=7)
    env = sim.environment_files(d / "env")
    c = build_ctx(d, enrich=env)
    recs = sim.raw_records()
    for i in range(0, len(recs), 1000):
        c.engine.process(recs[i:i + 1000])
    c.engine.flush()
    yield c
    c.store.close()
