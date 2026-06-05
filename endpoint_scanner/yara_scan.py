"""YARA scanning — match files against malware/indicator rules.

YARA is the standard pattern-matching engine for identifying and classifying
malware by strings and signatures; it's used across EDR, malware triage, and
threat hunting.
"""
from __future__ import annotations

import os

import yara


def compile_rules(rules_dir: str) -> "yara.Rules":
    filepaths = {}
    for name in sorted(os.listdir(rules_dir)):
        if name.endswith((".yar", ".yara")):
            filepaths[name] = os.path.join(rules_dir, name)
    if not filepaths:
        raise ValueError(f"no .yar rules found in {rules_dir}")
    return yara.compile(filepaths=filepaths)


def scan_path(rules: "yara.Rules", root: str) -> list[dict]:
    """Scan every file under root; return one record per match."""
    findings = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(dirpath, name)
            try:
                matches = rules.match(full)
            except yara.Error:
                continue
            for m in matches:
                findings.append({
                    "file": full,
                    "rule": m.rule,
                    "tags": list(m.tags),
                    "meta": dict(m.meta),
                })
    return findings
