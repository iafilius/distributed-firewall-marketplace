#!/usr/bin/env python3
"""
PoC Runner: Aerleon Multi-Vendor Firewall Generation & Migration Demo
"""
import sys
import os
import shutil

try:
    import yaml  # noqa: F401
except ImportError:
    if shutil.which("uv") and not os.environ.get("_POC_UV_REEXEC"):
        os.environ["_POC_UV_REEXEC"] = "1"
        os.execvp("uv", ["uv", "run", "--with", "pyyaml", "python3", __file__, *sys.argv[1:]])

# Add src to python path
current_dir = os.path.dirname(os.path.abspath(__file__))
src_dir = os.path.join(current_dir, "src")
sys.path.insert(0, src_dir)

from migration_bridge import run_orchestration

if __name__ == "__main__":
    run_orchestration(current_dir)
