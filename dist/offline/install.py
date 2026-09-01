#!/usr/bin/env python3
"""ULPF Offline Installer.

Run this script on the air-gapped target system to install ULPF
from the pre-packaged wheels and source.

Usage:
    python install.py [--venv .venv]
"""

import subprocess
import sys
from pathlib import Path


def main():
    pkg_dir = Path(__file__).resolve().parent
    wheels_dir = pkg_dir / "wheels"
    deps_dir = pkg_dir / "deps"

    print("ULPF Offline Installer")
    print("=" * 40)

    # Install dependencies from pre-downloaded wheels
    if deps_dir.exists() and list(deps_dir.glob("*")):
        print("Installing dependencies from offline cache...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-index",
             "--find-links", str(deps_dir)] +
            [str(f) for f in deps_dir.glob("*.whl")],
            check=True,
        )

    # Install ULPF from wheel or source
    ulpf_wheels = list(wheels_dir.glob("ulpf-*.whl")) if wheels_dir.exists() else []
    if ulpf_wheels:
        print(f"Installing ULPF from {ulpf_wheels[0].name}...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-index",
             "--find-links", str(deps_dir), str(ulpf_wheels[0])],
            check=True,
        )
    else:
        print("Installing ULPF from source...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", str(pkg_dir)],
            check=True,
        )

    print()
    print("Installation complete!")
    print("Run: ulpf doctor")
    print("Run: ulpf process <logfile>")


if __name__ == "__main__":
    main()
