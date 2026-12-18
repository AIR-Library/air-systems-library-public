"""Load the ten Python systems this executable is made of, straight from saas_templates/python/.

WHAT: imports each system's reference implementation by file path, once, and hands back the modules. Nothing is
  copied: the executable runs the same files the library's own suites test (tools/run_suites.py).
IN: nothing (the paths are fixed relative to this repository).
OUT: SYSTEMS, a dict of system name -> module; load(name) for one module.
WHY: the prebuild ladder (owner, 2026-12-18): small actions combine into full prebuilds, and full prebuilds into an
  executable that runs end to end. BP-SAAS (AIR record prebuild:bp:saas:v1) names these ten systems as its parts;
  this file is where "made of" becomes real imports. Reuse before building: no system is rewritten here.
HOW ANOTHER PROJECT REUSES IT: copy the executable folder next to a saas_templates/python/ folder (or set
  SAAS_TEMPLATES_DIR) and import from saas_workspace.
TOUCHES: imports only. Two systems keep module-level state (permissions_rbac: an in-memory database and the current
  user; health_checks: the registered checks), so they are loaded once per process and shared.
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59 (owner: "Build BP-SAAS end to end as the first executable").
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from types import ModuleType

# The ten systems BP-SAAS is made of, in the blueprint's order (prebuild:bp:saas:v1, field "parts").
PARTS = (
    "auth_system",
    "organizations_teams",
    "permissions_rbac",
    "audit_logging",
    "data_export_compliance",
    "idempotency_keys",
    "billing_subscriptions",
    "stripe_webhook_entitlements",
    "quotas_rate_limiting",
    "health_checks",
)

_HERE = Path(__file__).resolve().parent
TEMPLATES = Path(os.environ.get("SAAS_TEMPLATES_DIR") or (_HERE.parents[2] / "saas_templates" / "python"))


def load(name: str) -> ModuleType:
    """One system's module, imported from saas_templates/python/<name>_python.py on first use.

    In: a name from PARTS. Out: the module (cached in sys.modules as saas_template_<name>).
    Raises KeyError for a name that is not a part, FileNotFoundError when the template file is missing.
    Touches: imports the file (which may create in-memory databases at import time)."""
    if name not in PARTS:
        raise KeyError(f"{name} is not one of BP-SAAS's parts")
    key = f"saas_template_{name}"
    if key in sys.modules:
        return sys.modules[key]
    path = TEMPLATES / f"{name}_python.py"
    if not path.is_file():
        raise FileNotFoundError(f"missing system template: {path}")
    spec = importlib.util.spec_from_file_location(key, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[key]
        raise
    return module


def load_all() -> dict[str, ModuleType]:
    """Every part, loaded. Out: {name: module}. Touches: imports."""
    return {name: load(name) for name in PARTS}
