"""Dynamic loader for custom compliance rules from ~/.sentineldb/rules/.

Security note
-------------
Custom rules are arbitrary Python executed inside the daemon process.  This is
an intentional extension point — operators who can write files to the configured
rules_dir are trusted.  The loader adds the following hardening:

1. **Path confinement** — every candidate .py file is resolved and checked to
   ensure it lives inside ``rules_dir`` (no symlink escape, no ``../`` tricks).
2. **RULE_ID sanitization** — the RULE_ID string is validated against a strict
   allowlist so it cannot inject control characters into logs or violation
   records.
3. **Attribute type enforcement** — string attributes are coerced/truncated;
   a non-callable ``check`` is rejected outright.
"""

import importlib.util
import logging
import re
from pathlib import Path
from types import ModuleType
from typing import Any

logger = logging.getLogger(__name__)

# RULE_ID may only contain safe identifier characters — no slashes, quotes,
# newlines, or other metacharacters that could affect downstream consumers.
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def _safe_str(value: Any, max_len: int = 256) -> str:
    """Coerce *value* to a string and truncate to *max_len* characters."""
    return str(value)[:max_len]


class CustomRule:
    """Wrapper around a dynamically loaded custom rule module."""

    def __init__(self, module: ModuleType):
        raw_rule_id = _safe_str(getattr(module, "RULE_ID", "UNKNOWN_CUSTOM"))
        if not _RULE_ID_RE.fullmatch(raw_rule_id):
            raise ValueError(
                f"RULE_ID {raw_rule_id!r} contains invalid characters. "
                "Only A-Z, a-z, 0-9 and _ are allowed (max 64 chars)."
            )
        self.RULE_ID: str = raw_rule_id
        self.DESCRIPTION: str = _safe_str(getattr(module, "DESCRIPTION", "Custom rule"))
        self.SEVERITY: str = _safe_str(getattr(module, "SEVERITY", "medium"), 32)
        self.REGULATION: str = _safe_str(getattr(module, "REGULATION", "internal"), 64)
        self._check_fn = getattr(module, "check", None)

    def check(self, prompt_text: str, response_text: str, config=None) -> list[Any]:
        if self._check_fn is None:
            return []
        return self._check_fn(prompt_text, response_text, config)


def load_custom_rules(rules_dir: str | Path) -> list[CustomRule]:
    """Scan rules_dir for .py files and load each as a custom rule.

    Skips files that:
    - End in .template
    - Start with _ or .
    - Resolve outside of rules_dir  (path traversal via symlinks etc.)
    - Fail to load or lack RULE_ID/check
    - Have an invalid RULE_ID
    """
    rules_path = Path(rules_dir).resolve()
    if not rules_path.exists():
        return []

    custom_rules = []
    for py_file in sorted(rules_path.glob("*.py")):
        if py_file.name.startswith(("_", ".")) or py_file.suffix != ".py":
            continue

        # Path confinement — ensure the resolved file is still inside rules_dir.
        try:
            py_file.resolve().relative_to(rules_path)
        except ValueError:
            logger.warning(
                "Skipping %s: resolved path escapes rules_dir (possible symlink attack)",
                py_file.name,
            )
            continue

        try:
            spec = importlib.util.spec_from_file_location(
                f"sentineldb_custom_{py_file.stem}", str(py_file)
            )
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            # Validate required attributes
            if not hasattr(module, "RULE_ID") or not hasattr(module, "check"):
                logger.warning("Skipping %s: missing RULE_ID or check()", py_file.name)
                continue

            if not callable(getattr(module, "check")):
                logger.warning("Skipping %s: check is not callable", py_file.name)
                continue

            custom_rules.append(CustomRule(module))
        except ValueError as e:
            # RULE_ID validation failure — log clearly and skip.
            logger.warning("Skipping %s: %s", py_file.name, e)
            continue
        except Exception as e:
            logger.warning("Failed to load custom rule %s: %s", py_file.name, e)
            continue

    return custom_rules
