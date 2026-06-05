"""File Integrity Monitoring (FIM).

Baseline a directory by hashing every file (SHA-256), then later compare the
current state against that baseline to detect added, modified, or deleted files.
FIM is a core endpoint/host control and an explicit PCI-DSS requirement (10.5.5
/ 11.5) for detecting unauthorized changes to critical files.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field


def sha256_file(path: str, chunk: int = 65536) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def baseline(root: str) -> dict[str, str]:
    """Map every file under root (relative path) to its SHA-256 digest."""
    manifest: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                manifest[rel] = sha256_file(full)
            except OSError:
                continue
    return manifest


def save_manifest(manifest: dict[str, str], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)


def load_manifest(path: str) -> dict[str, str]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


@dataclass
class Diff:
    added: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.added or self.modified or self.deleted)


def check(root: str, manifest: dict[str, str]) -> Diff:
    """Compare the current state of root against a baseline manifest."""
    current = baseline(root)
    diff = Diff()
    for path, digest in current.items():
        if path not in manifest:
            diff.added.append(path)
        elif manifest[path] != digest:
            diff.modified.append(path)
    for path in manifest:
        if path not in current:
            diff.deleted.append(path)
    diff.added.sort()
    diff.modified.sort()
    diff.deleted.sort()
    return diff
