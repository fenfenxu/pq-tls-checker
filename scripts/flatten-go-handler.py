#!/usr/bin/env python3
from pathlib import Path
root = Path(__file__).resolve().parents[1]
prebuilt = root / "cloud-functions/edgeone-build/probe.go"
print(prebuilt.read_text(), end="")
