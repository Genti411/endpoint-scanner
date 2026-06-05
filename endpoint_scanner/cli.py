"""Command-line interface for the endpoint scanner.

  baseline <dir> [-o manifest.json]   record SHA-256 of every file
  check    <dir> [-m manifest.json]   diff current state vs the baseline
  yara     <dir> [-r rules/]          scan files against YARA rules

`check` and `yara` exit non-zero when changes / matches are found, so they slot
into cron jobs or CI as tripwires.
"""
from __future__ import annotations

import argparse
import json
import sys

from . import fim, yara_scan


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="endpoint-scanner")
    sub = parser.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("baseline", help="hash every file under a directory")
    b.add_argument("root")
    b.add_argument("-o", "--out", default="manifest.json")

    c = sub.add_parser("check", help="diff a directory against a baseline")
    c.add_argument("root")
    c.add_argument("-m", "--manifest", default="manifest.json")

    y = sub.add_parser("yara", help="scan files against YARA rules")
    y.add_argument("root")
    y.add_argument("-r", "--rules", default="rules")

    args = parser.parse_args(argv)

    if args.cmd == "baseline":
        man = fim.baseline(args.root)
        fim.save_manifest(man, args.out)
        print(f"baselined {len(man)} files -> {args.out}")
        return 0

    if args.cmd == "check":
        diff = fim.check(args.root, fim.load_manifest(args.manifest))
        print(json.dumps(
            {"added": diff.added, "modified": diff.modified, "deleted": diff.deleted},
            indent=2,
        ))
        print("CHANGED" if diff.changed else "OK (no changes)")
        return 1 if diff.changed else 0

    if args.cmd == "yara":
        rules = yara_scan.compile_rules(args.rules)
        findings = yara_scan.scan_path(rules, args.root)
        for f in findings:
            sev = f["meta"].get("severity", "?")
            print(f"[{sev:8}] {f['rule']} :: {f['file']}")
        print(f"{len(findings)} match(es)")
        return 1 if findings else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
