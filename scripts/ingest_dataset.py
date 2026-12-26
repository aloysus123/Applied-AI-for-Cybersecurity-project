#!/usr/bin/env python3
"""
Root forwarding script for dataset ingestion.
Calls ai_scanner/scripts/ingest_dataset.py.
"""
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
TARGET_SCRIPT = ROOT_DIR / "ai_scanner" / "scripts" / "ingest_dataset.py"

if __name__ == "__main__":
    if not TARGET_SCRIPT.exists():
        print(f"Error: Could not find ingestion script at {TARGET_SCRIPT}", file=sys.stderr)
        sys.exit(1)
    # Execute the target script in this process
    sys.argv[0] = str(TARGET_SCRIPT)
    with open(TARGET_SCRIPT, "r", encoding="utf-8") as f:
        code = compile(f.read(), str(TARGET_SCRIPT), "exec")
        exec(code, {"__name__": "__main__", "__file__": str(TARGET_SCRIPT)})
