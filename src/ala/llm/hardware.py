"""Hardware detection for choosing a local model that fits this machine."""
from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess  # noqa: S404 - fixed argument lists, no shell
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class GPU:
    name: str
    vendor: str
    vram_total_gb: float
    vram_free_gb: float | None = None


@dataclass
class Hardware:
    os: str
    arch: str
    cpu: str
    cores: int
    threads: int
    ram_total_gb: float
    ram_available_gb: float
    gpus: list[GPU] = field(default_factory=list)
    unified_memory: bool = False   # Apple Silicon: GPU uses system RAM

    @property
    def best_vram_gb(self) -> float:
        return max((g.vram_free_gb if g.vram_free_gb is not None else g.vram_total_gb for g in self.gpus),
                   default=0.0)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["best_vram_gb"] = round(self.best_vram_gb, 2)
        return d


def _run(args: list[str], timeout: float = 5.0) -> str:
    exe = shutil.which(args[0])
    if not exe:
        return ""
    try:
        return subprocess.run([exe] + args[1:], capture_output=True, text=True, timeout=timeout,  # noqa: S603
                              check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _nvidia() -> list[GPU]:
    out = _run(["nvidia-smi", "--query-gpu=name,memory.total,memory.free", "--format=csv,noheader,nounits"])
    gpus = []
    for line in out.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3:
            try:
                gpus.append(GPU(parts[0], "nvidia", float(parts[1]) / 1024, float(parts[2]) / 1024))
            except ValueError:
                continue
    return gpus


def _windows_gpus() -> list[GPU]:
    """Win32_VideoController.AdapterRAM caps at 4 GB, so read qwMemorySize from the registry instead."""
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []
    gpus = []
    base = r"SYSTEM\ControlSet001\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return []
    for i in range(32):
        try:
            sub = winreg.EnumKey(root, i)
        except OSError:
            break
        if not sub.isdigit():
            continue
        try:
            k = winreg.OpenKey(root, sub)
            name = winreg.QueryValueEx(k, "DriverDesc")[0]
            mem = winreg.QueryValueEx(k, "HardwareInformation.qwMemorySize")[0]
            vendor = "nvidia" if "nvidia" in name.lower() else "amd" if re.search(r"amd|radeon", name, re.I) \
                else "intel" if "intel" in name.lower() else "other"
            gpus.append(GPU(str(name), vendor, int(mem) / 1024 ** 3))
        except (OSError, ValueError, TypeError):
            continue
    return gpus


def _rocm() -> list[GPU]:
    out = _run(["rocm-smi", "--showmeminfo", "vram", "--csv"])
    gpus = []
    for line in out.splitlines()[1:]:
        nums = re.findall(r"\d+", line)
        if len(nums) >= 3:
            gpus.append(GPU("AMD GPU", "amd", int(nums[1]) / 1024 ** 3, (int(nums[1]) - int(nums[2])) / 1024 ** 3))
    return gpus


def detect() -> Hardware:
    try:
        import psutil
        vm = psutil.virtual_memory()
        total, avail = vm.total / 1024 ** 3, vm.available / 1024 ** 3
        cores = psutil.cpu_count(logical=False) or os.cpu_count() or 1
        threads = psutil.cpu_count(logical=True) or cores
    except ImportError:  # pragma: no cover - psutil is a dependency
        total = avail = 0.0
        cores = threads = os.cpu_count() or 1
    system = platform.system()
    cpu = platform.processor() or platform.machine()
    gpus = _nvidia()
    if not gpus and system == "Windows":
        gpus = [g for g in _windows_gpus() if g.vram_total_gb >= 1.0]
    if not gpus and system == "Linux":
        gpus = _rocm()
    unified = system == "Darwin" and platform.machine() == "arm64"
    if unified:  # Metal can use roughly 70% of unified memory for model weights
        gpus = [GPU("Apple Silicon GPU", "apple", total * 0.7, avail * 0.7)]
    return Hardware(os=system, arch=platform.machine(), cpu=cpu, cores=int(cores), threads=int(threads),
                    ram_total_gb=round(total, 2), ram_available_gb=round(avail, 2), gpus=gpus,
                    unified_memory=unified)
