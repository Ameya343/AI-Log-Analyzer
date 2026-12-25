"""Frozen entry point for the packaged ALA binary (PyInstaller).

A thin wrapper around ``ala.cli:main`` so the one-file/one-folder build behaves exactly like the
``ala`` console script. Kept tiny on purpose: all real logic lives in the package.
"""
import multiprocessing
import sys


def _main() -> int:
    from ala.cli import main
    return main(sys.argv[1:])


if __name__ == "__main__":
    multiprocessing.freeze_support()   # needed so worker subprocesses re-exec cleanly in a frozen build
    sys.exit(_main())
