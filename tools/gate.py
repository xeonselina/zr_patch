"""Single fail-closed entry point. All enabled stages must succeed."""

import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
BASELINE = (
    ("privacy", [PYTHON, "tools/check_repository.py"]),
    ("facts", [PYTHON, "tools/check_facts.py"]),
    ("container-inventory", [PYTHON, "tools/scan_base.py", "--check"]),
    ("unit", [PYTHON, "-m", "pytest", "-q", "tests"]),
)
# Promote each hook into BASELINE once the corresponding artifacts are required.
# Explicitly requesting an unimplemented hook must fail, never count as a pass.
HOOKS = {
    "stage-b": [PYTHON, "tools/zr200_stage_b.py", "--check"],
    "stage-b-oss": [PYTHON, "tools/zr200_linux_reference.py", "--check"],
    "stage-b-dtb": [PYTHON, "tools/zr200_dtb_reference.py", "--check"],
    "stage-b-v2": [PYTHON, "tools/zr200_errata_and_crc.py", "--check"],
    "link": [PYTHON, "tools/check_link.py"],
    "verify": [PYTHON, "verify.py"],
    "qemu": ["docker/zr-qemu.sh", "test"],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--require-main", action="store_true",
                        help="require a verified module directory and completed MAIN inventory")
    for name in HOOKS:
        parser.add_argument(f"--{name}", action="store_true")
    args = parser.parse_args()
    stages = list(BASELINE)
    stages.extend((name, cmd) for name, cmd in HOOKS.items() if getattr(args, name.replace("-", "_")))
    for name, cmd in stages:
        if name == "container-inventory" and args.require_main:
            cmd = [*cmd, "--require-main"]
        print(f"==> {name}", flush=True)
        try:
            subprocess.run(cmd, cwd=ROOT, check=True)
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f"FAIL [{name}]: {exc}", file=sys.stderr)
            return 1
    print("PASS:", ", ".join(name for name, _ in stages))
    return 0


if __name__ == "__main__":
    sys.exit(main())
