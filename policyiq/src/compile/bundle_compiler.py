"""
FR-4/FR-6: Compiles all ACTIVE rules into a versioned Rego bundle.
Supports listing versions and rolling back to a previous one.

Bundle layout:
  policies/bundles/v{N}/policy.rego     -- the compiled bundle
  policies/bundles/version_history.json -- metadata per version
  policies/bundles/current.txt          -- which version is "active" (FR-6 rollback target)
"""

import os
import json
from datetime import datetime, timezone
from typing import List

import sys
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "..", "..", "shared"))
from schemas import Rule  # noqa: E402

from .rego_generator import generate_rego_rule

BUNDLES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "policies", "bundles")
HISTORY_FILE = os.path.join(BUNDLES_DIR, "version_history.json")
CURRENT_FILE = os.path.join(BUNDLES_DIR, "current.txt")


class CompileError(Exception):
    pass


def _load_history() -> List[dict]:
    if not os.path.exists(HISTORY_FILE):
        return []
    with open(HISTORY_FILE, "r") as f:
        return json.load(f)


def _save_history(history: List[dict]) -> None:
    os.makedirs(BUNDLES_DIR, exist_ok=True)
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)


def get_current_version() -> int:
    if not os.path.exists(CURRENT_FILE):
        return 0
    with open(CURRENT_FILE, "r") as f:
        content = f.read().strip()
        return int(content) if content else 0


def _set_current_version(version: int) -> None:
    os.makedirs(BUNDLES_DIR, exist_ok=True)
    with open(CURRENT_FILE, "w") as f:
        f.write(str(version))


def compile_bundle(rules: List[Rule]) -> dict:
    """
    FR-4: Compiles the given (already-filtered ACTIVE) rules into a new
    versioned .rego bundle. FR-6: bumps the version and records history.

    Returns metadata about the newly created bundle version.
    """
    if not rules:
        raise CompileError("No active rules to compile — refusing to create an empty bundle.")

    history = _load_history()
    new_version = get_current_version() + 1

    rego_blocks = [generate_rego_rule(r) for r in rules]
    bundle_content = "package policyiq\n\n" + "\n".join(rego_blocks)

    version_dir = os.path.join(BUNDLES_DIR, f"v{new_version}")
    os.makedirs(version_dir, exist_ok=True)
    bundle_path = os.path.join(version_dir, "policy.rego")

    with open(bundle_path, "w") as f:
        f.write(bundle_content)

    metadata = {
        "version": new_version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "rule_count": len(rules),
        "rule_ids": [r.rule_id for r in rules],
        "bundle_path": bundle_path,
    }
    history.append(metadata)
    _save_history(history)
    _set_current_version(new_version)

    return metadata


def list_versions() -> List[dict]:
    return _load_history()


def rollback_to_version(version: int) -> dict:
    """FR-6: Points 'current' back at an existing, already-compiled version."""
    history = _load_history()
    matching = [v for v in history if v["version"] == version]
    if not matching:
        raise CompileError(f"No such bundle version: {version}")

    _set_current_version(version)
    return matching[0]