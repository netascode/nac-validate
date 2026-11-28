# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2025 Daniel Schmidt

"""Constants and shared definitions for nac-validate."""

import os
from enum import IntEnum
from pathlib import Path

# Default paths
DEFAULT_SCHEMA = Path(".schema.yaml")
DEFAULT_RULES = Path(".rules/")

# Names of what nac-validate reads in a module's nac/ directory or at a bundle's root
ARTIFACTS_SCHEMA_FILENAME = "schema.yaml"
ARTIFACTS_RULES_DIRNAME = "rules"
ARTIFACTS_MANIFEST_FILENAME = "manifest.yaml"

# Output formatting widths
HEADER_SEPARATOR_WIDTH = 80
SUMMARY_SEPARATOR_WIDTH = 80

# File extensions
YAML_SUFFIXES = (".yaml", ".yml")

# Rule loading
RULE_MODULE_NAME = "nac_validate.rules"
VALID_RULE_MATCH_PARAM_COUNTS = (1, 2)

# Severity sort order, most severe first
SEVERITY_SORT_ORDER: dict[str, int] = {
    "HIGH": 0,
    "MEDIUM": 1,
    "LOW": 2,
}

# Severity a rule gets if it declares none, or one that is not known
DEFAULT_SEVERITY = "HIGH"

# Lowest severity that fails validation by default: every violation fails
DEFAULT_FAIL_ON = "LOW"


class ExitCode(IntEnum):
    """Exit codes for CLI.

    Specific exit codes help automation distinguish between error types:
    - 0: Validation passed
    - 1: Semantic validation failed (business rule violations)
    - 2: Syntax validation failed (YAML syntax or schema errors)
    - 3: Configuration error (missing schema, invalid rules, etc.)
    """

    SUCCESS = 0
    SEMANTIC_ERROR = 1
    SYNTAX_ERROR = 2
    CONFIG_ERROR = 3


_SEVERITY_COLOR_MAP: dict[str, str] = {
    "HIGH": "RED",
    "MEDIUM": "YELLOW",
    "LOW": "CYAN",
}


class _ColorsMeta(type):
    """Metaclass that returns empty strings when color is disabled."""

    _codes: "dict[str, str]" = {
        "RED": "\033[91m",
        "YELLOW": "\033[93m",
        "GREEN": "\033[92m",
        "CYAN": "\033[96m",
        "MAGENTA": "\033[95m",
        "BOLD": "\033[1m",
        "DIM": "\033[2m",
        "RESET": "\033[0m",
    }
    _enabled: bool = "NO_COLOR" not in os.environ

    def __getattr__(cls, name: str) -> str:
        if name in cls._codes:
            return cls._codes[name] if cls._enabled else ""
        raise AttributeError(name)


class Colors(metaclass=_ColorsMeta):
    """ANSI escape codes for terminal colorization.

    All codes become empty strings when NO_COLOR env var is set
    or disable() is called.
    """

    @classmethod
    def disable(cls) -> None:
        """Disable all color output."""
        _ColorsMeta._enabled = False

    @classmethod
    def for_severity(cls, severity: str) -> str:
        """Get the color code for a severity level."""
        color_name = _SEVERITY_COLOR_MAP.get(severity, "CYAN")
        return str(getattr(cls, color_name))
