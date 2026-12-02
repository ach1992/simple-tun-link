#!/usr/bin/env python3
"""Syntax-only validation of tracked shell/Python fixtures (no execution)."""
import ast
import os
import subprocess
from pathlib import Path

for raw in subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0"):
    if not raw:
        continue
    path = Path(os.fsdecode(raw))
    if path.suffix == ".sh":
        subprocess.run(["bash", "-n", "--", str(path)], check=True)
    elif path.suffix == ".py":
        ast.parse(path.read_bytes(), filename=str(path))
subprocess.run(["cmp", "-s", "scripts/install.sh", "cmd/stl/canonical-installer.sh"], check=True)
print("Tracked shell/Python syntax and embedded installer identity: PASS")
