# -*- mode: python ; coding: utf-8 -*-
"""Cross-platform PyInstaller spec for ALA. Builds a one-folder application for the host OS:

    Windows : dist/ala/ala.exe            (Inno Setup wraps this into ALA-Setup-<ver>.exe)
    macOS   : dist/ala/ala  + dist/ALA.app (packaging/macos/build.sh makes the .dmg)
    Linux   : dist/ala/ala                 (packaging/linux/build.sh makes .deb, .rpm and .tar.gz)

Run from the project root, e.g.  pyinstaller packaging/pyi/ala.spec --noconfirm
Optional extras (off by default to keep the binary lean and free of the LightGBM advisory):
    set ALA_PYI_EXTRAS=ml,kafka,postgres,cloud,shap   (comma list) before building.

The LICENSE file travels with every build, as the MIT licence asks.
"""
import os
import sys

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

block_cipher = None

# PyInstaller resolves paths in a .spec relative to the spec's own directory (SPECPATH), not the cwd.
_ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))   # project root (two levels up from packaging/pyi)
_ENTRY = os.path.join(SPECPATH, "entry.py")

# --- package data: rules, UI, ATT&CK/sigma/siem data, compliance frameworks, LLM prompts
datas = collect_data_files("ala", includes=[
    "data/**/*", "ui/*", "rules/**/*.yml", "compliance/frameworks/*.yaml", "llm/*.yaml", "sim/scenarios/*.yaml",
])
datas += [(os.path.join(_ROOT, "LICENSE"), ".")]

# --- hidden imports: ALA loads adapters/connectors/store dialects dynamically, so sweep the whole package
hiddenimports = collect_submodules("ala")
hiddenimports += ["uvicorn.logging", "uvicorn.loops.auto", "uvicorn.protocols.http.auto",
                  "uvicorn.protocols.websockets.auto", "uvicorn.lifespan.on", "anyio._backends._asyncio",
                  # SQLAlchemy dialects ship with SQLAlchemy and are imported unconditionally by store/db.py;
                  # only the psycopg *driver* is optional (the postgres extra), so always bundle both dialects
                  "sqlalchemy.dialects.sqlite", "sqlalchemy.dialects.postgresql"]

# --- optional extras, only when asked for (each adds weight / native libs)
_extras = {e.strip() for e in os.environ.get("ALA_PYI_EXTRAS", "").split(",") if e.strip()}
_EXTRA_MODS = {"ml": ["lightgbm"], "shap": ["shap"], "kafka": ["confluent_kafka"],
               "postgres": ["psycopg", "psycopg_binary"], "cloud": ["anthropic"]}   # dialect is always bundled above
for _name in _extras:
    for _mod in _EXTRA_MODS.get(_name, []):
        hiddenimports += [_mod, *collect_submodules(_mod)]   # psycopg picks its driver while it runs
        try:
            datas += collect_data_files(_mod)
        except Exception:
            pass

# --- exclude heavy modules we never import unless the matching extra was requested
excludes = ["tkinter", "test", "pytest", "_pytest"]
for _name, _mods in _EXTRA_MODS.items():
    if _name not in _extras:
        excludes += _mods

a = Analysis(
    [_ENTRY],
    pathex=[os.path.join(_ROOT, "src")],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
    optimize=2,                       # compile .pyc at -OO: no asserts, no docstrings in the shipped bytecode
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True,
    name="ala",
    debug=False, bootloader_ignore_signals=False, strip=False,
    upx=False,                        # UPX off: antivirus engines distrust packed exes, and it breaks code-signing
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False, target_arch=None, codesign_identity=None, entitlements_file=None,
    icon=None,
)
coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas, strip=False, upx=False, name="ala")

if sys.platform == "darwin":
    app = BUNDLE(
        coll, name="ALA.app", icon=None, bundle_identifier="com.ala.loganalyzer",
        info_plist={"CFBundleShortVersionString": "1.0.1", "NSHighResolutionCapable": True,
                    "LSBackgroundOnly": False},
    )
