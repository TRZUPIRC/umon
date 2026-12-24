#!/usr/bin/env python3
"""CycloneDX SBOM for umon: no third-party packages, so it lists the shipped files and their SHA-256."""
import hashlib, json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))
from umon import VERSION  # noqa: E402

files = []
for base, dirs, names in os.walk(ROOT):
    dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__", "dist"))
    for n in sorted(names):
        path = os.path.join(base, n)
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        files.append({"type": "file", "name": os.path.relpath(path, ROOT),
                      "hashes": [{"alg": "SHA-256", "content": digest}]})
json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"type": "application", "name": "umon", "version": VERSION}},
           "components": files}, sys.stdout, indent=1)
