#!/usr/bin/env python3
"""ULPF Offline Package Builder.

Creates a self-contained offline distribution package containing:
  - Python wheel for ULPF
  - Pre-downloaded dependency wheels
  - Local OCSF v1.1.0 schemas
  - Local OSSEM knowledge base
  - Mapping definitions
  - Sample log datasets
  - Installation script

The resulting package can be transferred to an air-gapped system
and installed without any internet connectivity.

Usage:
    python scripts/package-offline.py [--output-dir ./dist/offline]
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Package ULPF for air-gapped deployment")
    parser.add_argument(
        "--output-dir",
        default="dist/offline",
        help="Output directory for the offline package (default: dist/offline)",
    )
    parser.add_argument(
        "--skip-wheels",
        action="store_true",
        help="Skip downloading dependency wheels (for environments without pip download)",
    )
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parent.parent
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = project_root / output_dir

    print("=" * 60)
    print("  ULPF Offline Package Builder")
    print("=" * 60)

    # Clean and create output directory
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build ULPF wheel
    print("\n[1/6] Building ULPF wheel...")
    wheel_dir = output_dir / "wheels"
    wheel_dir.mkdir(exist_ok=True)

    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", str(wheel_dir), str(project_root)],
            check=True,
            capture_output=True,
            text=True,
        )
        wheels = list(wheel_dir.glob("ulpf-*.whl"))
        if wheels:
            print(f"  Built: {wheels[0].name}")
        else:
            print("  WARNING: No wheel produced, copying source instead")
    except subprocess.CalledProcessError as e:
        print(f"  WARNING: Wheel build failed ({e}), packaging source")

    # 2. Download dependency wheels
    if not args.skip_wheels:
        print("\n[2/6] Downloading dependency wheels...")
        deps_dir = output_dir / "deps"
        deps_dir.mkdir(exist_ok=True)
        try:
            subprocess.run(
                [
                    sys.executable, "-m", "pip", "download",
                    "--dest", str(deps_dir),
                    "--no-cache-dir",
                    f"--requirement=/dev/null",  # We'll install from pyproject.toml deps
                    "pydantic>=2.5.0",
                    "pydantic-settings>=2.0.0",
                    "duckdb>=1.0.0",
                    "typer>=0.12.0",
                    "rich>=13.0.0",
                    "pyyaml>=6.0.0",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            dep_count = len(list(deps_dir.glob("*")))
            print(f"  Downloaded {dep_count} dependency packages")
        except subprocess.CalledProcessError:
            print("  WARNING: pip download failed; dependency wheels not included")
            print("  TIP: Pre-install dependencies on the target system")
    else:
        print("\n[2/6] Skipping dependency wheel download (--skip-wheels)")

    # 3. Copy local schemas
    print("\n[3/6] Bundling local schemas...")
    schemas_src = project_root / "src" / "ulpf" / "schemas"
    schemas_dst = output_dir / "schemas"
    if schemas_src.exists():
        shutil.copytree(schemas_src, schemas_dst)
        schema_files = list(schemas_dst.rglob("*.json"))
        print(f"  Bundled {len(schema_files)} schema files")
    else:
        print("  WARNING: schemas directory not found")

    # 4. Copy sample datasets
    print("\n[4/6] Bundling sample datasets...")
    datasets_src = project_root / "datasets" / "samples"
    datasets_dst = output_dir / "datasets" / "samples"
    if datasets_src.exists():
        shutil.copytree(datasets_src, datasets_dst)
        sample_files = list(datasets_dst.glob("*"))
        print(f"  Bundled {len(sample_files)} sample log files")
    else:
        print("  WARNING: datasets/samples directory not found")

    # 5. Copy source code (as backup)
    print("\n[5/6] Bundling source code...")
    src_dst = output_dir / "src"
    shutil.copytree(
        project_root / "src",
        src_dst,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    shutil.copy2(project_root / "pyproject.toml", output_dir / "pyproject.toml")
    shutil.copy2(project_root / "README.md", output_dir / "README.md")
    print("  Bundled src/, pyproject.toml, README.md")

    # 6. Create installation script
    print("\n[6/6] Creating installation script...")
    install_script = output_dir / "install.py"
    install_script.write_text(
        '''#!/usr/bin/env python3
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
''',
        encoding="utf-8",
    )
    print(f"  Created {install_script.name}")

    # Create manifest
    manifest = {
        "package": "ulpf-offline",
        "version": "0.1.0",
        "created": datetime.now(timezone.utc).isoformat(),
        "python_requires": ">=3.12",
        "contents": {
            "wheels": [str(f.relative_to(output_dir)) for f in (output_dir / "wheels").rglob("*.whl")] if (output_dir / "wheels").exists() else [],
            "schemas": [str(f.relative_to(output_dir)) for f in (output_dir / "schemas").rglob("*.json")] if (output_dir / "schemas").exists() else [],
            "datasets": [str(f.relative_to(output_dir)) for f in (output_dir / "datasets").rglob("*") if f.is_file()] if (output_dir / "datasets").exists() else [],
        },
        "air_gap_ready": True,
        "network_required": False,
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Summary
    total_size = sum(f.stat().st_size for f in output_dir.rglob("*") if f.is_file())
    print(f"\n{'=' * 60}")
    print(f"  Offline package created: {output_dir}")
    print(f"  Total size: {total_size / (1024 * 1024):.1f} MB")
    print(f"  Manifest: {manifest_path}")
    print(f"\n  Transfer this directory to the air-gapped system and run:")
    print(f"    python install.py")
    print(f"{'=' * 60}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
