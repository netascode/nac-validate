# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2025 Daniel Schmidt

"""Output formatting for semantic validation results.

This module is responsible for ALL presentation decisions. It takes
structured data from rules and renders it for different output formats.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .constants import (
    DEFAULT_FAIL_ON,
    DEFAULT_SEVERITY,
    SEVERITY_SORT_ORDER,
    SUMMARY_SEPARATOR_WIDTH,
    Colors,
)
from .models import (
    RuleBase,
    Violation,
    _is_violation_list,
    is_blocking,
    rule_severity,
)

if TYPE_CHECKING:
    from .exceptions import SyntaxErrorResult
    from .ignores import SuppressedViolation, UnusedIgnore
    from .validator import Validator


class OutputFormatter:
    """Formats structured validation results for terminal output.

    This formatter renders violation lists as colored terminal
    output with rich context sections.
    """

    # Separator characters
    HEAVY_SEP = "="
    LIGHT_SEP = "-"
    LINE_SEP = "─"

    def __init__(self, severity: str = "HIGH"):
        """Initialize formatter with severity level.

        Args:
            severity: Rule severity (HIGH, MEDIUM, LOW) affects color scheme
        """
        self.severity = severity
        self._set_colors()

    def _set_colors(self) -> None:
        """Set colors based on severity level."""
        self.primary_color = Colors.for_severity(self.severity)

    def _separator(self, char: str, width: int = 80) -> str:
        """Create a colored separator line."""
        sep = char * width
        if char == self.HEAVY_SEP:
            return f"{self.primary_color}{sep}{Colors.RESET}"
        elif char == self.LIGHT_SEP:
            return f"{Colors.DIM}{sep}{Colors.RESET}"
        elif char == self.LINE_SEP:
            return f"{Colors.CYAN}{sep}{Colors.RESET}"
        return sep

    def _header(self, text: str) -> str:
        """Format a section header with bold yellow."""
        return f"{Colors.BOLD}{Colors.YELLOW}{text}{Colors.RESET}"

    def _rule_header(self, rule_id: str, description: str) -> str:
        """Format the rule identifier header."""
        return (
            f"\n{self.primary_color}{Colors.BOLD}[RULE {rule_id}]{Colors.RESET} "
            f"{Colors.DIM}{description}{Colors.RESET}"
        )

    def format_violation(self, violation: Violation) -> list[str]:
        """Format a single violation as indented lines.

        Args:
            violation: The Violation to format

        Returns:
            List of formatted lines
        """
        lines = []
        lines.append(f"  {Colors.YELLOW}•{Colors.RESET} {violation.message}")
        if violation.path:
            lines.append(f"    {Colors.DIM}Path:{Colors.RESET} {violation.path}")
        return lines

    def format_violations_list(
        self, violations: list[Violation], label: str = "Affected Items"
    ) -> list[str]:
        """Format a list of violations with a header.

        Args:
            violations: List of Violation objects
            label: Header label for the section

        Returns:
            List of formatted lines
        """
        if not violations:
            return []

        lines = [f"\n{self._header(f'{label}:')}"]
        for v in violations:
            lines.extend(self.format_violation(v))
        return lines

    def format_context(self, rule: type[RuleBase]) -> list[str]:
        """Format the rich context sections, skipping any that are empty."""
        lines = []

        if rule.explanation:
            lines.append(f"\n{self._separator(self.LIGHT_SEP)}")
            lines.append(self._header("WHY THIS MATTERS:"))
            lines.append(self._separator(self.LIGHT_SEP))
            lines.append("")
            lines.append(rule.explanation)

        if rule.recommendation:
            lines.append(f"\n{self._separator(self.LINE_SEP)}")
            lines.append(self._header("RECOMMENDED FIX:"))
            lines.append(self._separator(self.LINE_SEP))
            lines.append("")
            lines.append(rule.recommendation)

        if rule.references:
            lines.append("")
            lines.append(f"{Colors.DIM}References:{Colors.RESET}")
            for ref in rule.references:
                lines.append(f"  {Colors.CYAN}{ref}{Colors.RESET}")

        return lines

    def format_rule_result(
        self, violations: list[Violation], rule: type[RuleBase] | None = None
    ) -> list[str]:
        """Format a list of Violation objects."""
        if not violations:
            return []

        lines = []
        has_context = rule is not None and any(
            (rule.title, rule.explanation, rule.recommendation)
        )

        if rule is not None and has_context:
            lines.append(f"\n{self._separator(self.HEAVY_SEP)}")
            if rule.title:
                lines.append(self._header(rule.title))
                lines.append(self._separator(self.HEAVY_SEP))
            lines.append("")
            lines.append(f"Found {len(violations)} violation(s).")

            lines.extend(
                self.format_violations_list(violations, rule.affected_items_label)
            )
            lines.extend(self.format_context(rule))
            lines.append(f"\n{self._separator(self.HEAVY_SEP)}")
        else:
            lines.append(f"\n{self._separator(self.LINE_SEP)}")
            for v in violations:
                lines.extend(self.format_violation(v))
            lines.append(self._separator(self.LINE_SEP))

        return lines

    def format_output(
        self,
        rule: type[RuleBase],
        result: list[Any],
        compact: bool = False,
    ) -> str:
        """Format complete rule output.

        Args:
            rule: The rule class
            result: list[Violation] or list[str]

        Returns:
            Complete formatted output string
        """
        parts = [self._rule_header(rule.id, rule.description)]

        if _is_violation_list(result) and not compact:
            parts.extend(self.format_rule_result(result, rule))
        elif _is_violation_list(result):
            parts.extend(self._format_violation_list_compact(result))
        else:
            parts.extend(self._format_legacy_list_output(result))

        return "\n".join(parts)

    def _format_legacy_list_output(self, results: list[Any]) -> list[str]:
        """Format legacy string/dict-based results as bullet points."""
        if not results:
            return []

        lines = [f"\n{self._separator(self.LINE_SEP)}"]
        for item in results:
            lines.append(f"  {Colors.YELLOW}•{Colors.RESET} {item}")
        lines.append(self._separator(self.LINE_SEP))

        return lines

    def _format_violation_list_compact(self, violations: list[Violation]) -> list[str]:
        """Format Violation objects as simple bullet points without rich context."""
        if not violations:
            return []

        lines = [f"\n{self._separator(self.LINE_SEP)}"]
        for v in violations:
            text = f"{v.path} - {v.message}" if v.path else v.message
            lines.append(f"  {Colors.YELLOW}•{Colors.RESET} {text}")
        lines.append(self._separator(self.LINE_SEP))

        return lines


def format_semantic_error(
    rule: type[RuleBase],
    result: list[Any],
    compact: bool = False,
    severity: str | None = None,
) -> str:
    """Convenience function for formatting semantic errors.

    ``severity`` replaces the one the rule declares (set by ``overrides.yaml``).
    """
    formatter = OutputFormatter(severity=severity or rule_severity(rule))
    return formatter.format_output(rule, result, compact=compact)


def format_json_result(
    rule: type[RuleBase],
    result: list[Any],
    severity: str | None = None,
) -> dict[str, Any]:
    """Format a rule result as a JSON-serializable dictionary.

    ``severity`` replaces the one the rule declares (set by ``overrides.yaml``).
    """
    base: dict[str, Any] = {
        "rule_id": rule.id,
        "severity": severity or rule_severity(rule),
        "description": rule.description,
    }

    title = getattr(rule, "title", "")
    explanation = getattr(rule, "explanation", "")
    recommendation = getattr(rule, "recommendation", "")
    references = getattr(rule, "references", [])

    if title:
        base["title"] = title
    if explanation:
        base["explanation"] = explanation
    if recommendation:
        base["recommendation"] = recommendation
    if references:
        base["references"] = references

    if _is_violation_list(result):
        base["errors"] = [
            {"message": v.message, "path": v.path, "details": v.details} for v in result
        ]
    else:
        base["errors"] = [{"message": s} for s in result]

    return base


def format_syntax_errors(errors: list[SyntaxErrorResult]) -> str:
    """Format syntax errors with color."""

    if not errors:
        return ""

    lines = [""]
    for err in errors:
        lines.append(
            f"  {Colors.RED}•{Colors.RESET} "
            f"{Colors.DIM}{_location(err)}{Colors.RESET}: {err.message}"
        )

    return "\n".join(lines)


def format_template_warnings(warnings: list[SyntaxErrorResult]) -> str:
    """Format warnings about what can't be checked in templates before rendering."""
    if not warnings:
        return ""
    lines = [""]
    for warning in warnings:
        lines.append(
            f"  {Colors.YELLOW}!{Colors.RESET} "
            f"{Colors.DIM}{_location(warning)}{Colors.RESET}: {warning.message}"
        )
    return "\n".join(lines)


def _location(result: SyntaxErrorResult) -> str:
    """The file of a result, with its line and column if known (``a.yaml:3:5``)."""
    if result.line is None:
        return result.file
    if result.column is None:
        return f"{result.file}:{result.line}"
    return f"{result.file}:{result.line}:{result.column}"


@dataclass
class _SeverityBucket:
    count: int = 0
    rule_ids: list[str] = field(default_factory=list)


def _bucket_by_severity(semantic_errors: list[Any]) -> dict[str, _SeverityBucket]:
    """Group violation counts and rule IDs by effective severity."""
    buckets: dict[str, _SeverityBucket] = {
        severity: _SeverityBucket() for severity in SEVERITY_SORT_ORDER
    }
    for error in semantic_errors:
        bucket = buckets[rule_severity(error)]
        bucket.count += len(error.errors)
        bucket.rule_ids.append(error.rule_id)
    return buckets


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'s' if count != 1 else ''}"


def format_validation_summary(
    syntax_passed: bool,
    semantic_passed: bool,
    file_count: int = 0,
    syntax_error_count: int = 0,
    semantic_errors: list[Any] | None = None,
    rules: dict[str, Any] | None = None,
    fail_on: str = DEFAULT_FAIL_ON,
    suppressed: Sequence[SuppressedViolation] = (),
    unused_ignores: Sequence[UnusedIgnore] = (),
    template_count: int = 0,
    warning_count: int = 0,
) -> str:
    """Format a summary of validation results.

    Args:
        syntax_passed: Whether syntax validation passed
        semantic_passed: Whether semantic validation passed
        file_count: Number of files validated
        syntax_error_count: Number of syntax errors found
        semantic_errors: SemanticErrorResult objects of every violated rule,
            including those below the failure threshold
        rules: Unused, kept for compatibility; the severity is read from
            ``semantic_errors``
        fail_on: Lowest severity that fails validation
        suppressed: Violations exempted by ignore comments
        unused_ignores: Rule IDs of ignore comments that exempted nothing
        template_count: Number of templates (``.tftpl``) checked
        warning_count: Number of template warnings, which don't fail validation

    Returns:
        Formatted summary string
    """
    lines = []
    lines.append(f"\n{Colors.BOLD}{'─' * SUMMARY_SEPARATOR_WIDTH}{Colors.RESET}")
    lines.append(f"{Colors.BOLD}Validation Summary{Colors.RESET}")
    lines.append(f"{'─' * SUMMARY_SEPARATOR_WIDTH}")

    # Syntax validation status
    warning_info = [_plural(warning_count, "warning")] if warning_count else []
    if syntax_passed:
        counts = [f"{file_count} files"] if file_count > 0 else []
        if template_count:
            counts.append(_plural(template_count, "template"))
        counts += warning_info
        file_info = f" ({', '.join(counts)})" if counts else ""
        lines.append(
            f"  {Colors.GREEN}✓{Colors.RESET} Syntax validation: "
            f"{Colors.GREEN}PASSED{Colors.RESET}{file_info}"
        )
    else:
        counts = [_plural(syntax_error_count, "error")] if syntax_error_count else []
        counts += warning_info
        error_info = f" ({', '.join(counts)})" if counts else ""
        lines.append(
            f"  {Colors.RED}✗{Colors.RESET} Syntax validation: "
            f"{Colors.RED}FAILED{Colors.RESET}{error_info}"
        )

    # Semantic validation status (only shown if syntax passed)
    if syntax_passed:
        semantic_errors = semantic_errors or []
        buckets = _bucket_by_severity(semantic_errors)
        failing = sum(
            b.count for sev, b in buckets.items() if is_blocking(sev, fail_on)
        )
        below = sum(b.count for b in buckets.values()) - failing
        counts = []
        if failing:
            counts.append(_plural(failing, "violation"))
        if below:
            counts.append(f"{_plural(below, 'violation')} below failure threshold")
        if suppressed:
            counts.append(f"{len(suppressed)} suppressed")
        count_info = f" ({', '.join(counts)})" if counts else ""
        if semantic_passed:
            lines.append(
                f"  {Colors.GREEN}✓{Colors.RESET} Semantic validation: "
                f"{Colors.GREEN}PASSED{Colors.RESET}{count_info}"
            )
        else:
            lines.append(
                f"  {Colors.RED}✗{Colors.RESET} Semantic validation: "
                f"{Colors.RED}FAILED{Colors.RESET}{count_info}"
            )

        # Count violations by severity
        if semantic_errors:
            lines.append("")
            for severity, bucket in buckets.items():
                if bucket.count > 0:
                    color = Colors.for_severity(severity)
                    rules_str = ", ".join(bucket.rule_ids)
                    note = (
                        ""
                        if is_blocking(severity, fail_on)
                        else f" {Colors.DIM}(below failure threshold){Colors.RESET}"
                    )
                    lines.append(
                        f"    {color}•{Colors.RESET} {bucket.count} {severity} severity "
                        f"violation{'s' if bucket.count != 1 else ''} "
                        f"(rules: {rules_str}){note}"
                    )
        if suppressed:
            if not semantic_errors:
                lines.append("")
            rule_ids = ", ".join(
                sorted({s.rule_id for s in suppressed}, key=_rule_id_sort_key)
            )
            lines.append(
                f"    {Colors.DIM}• {_plural(len(suppressed), 'violation')} "
                f"suppressed by ignore comments (rules: {rule_ids}){Colors.RESET}"
            )
        if unused_ignores:
            lines.append("")
            lines.append(
                f"  {Colors.YELLOW}!{Colors.RESET} Ignore comments that suppressed "
                f"nothing (remove them, or fix the rule ID):"
            )
            lines += [
                f"    {u.file}:{u.line} ignore[{u.rule_id}]"
                + (f" {Colors.DIM}({u.note}){Colors.RESET}" if u.note else "")
                for u in unused_ignores
            ]

    lines.append(f"{'─' * SUMMARY_SEPARATOR_WIDTH}\n")
    return "\n".join(lines)


def _rule_id_sort_key(rule_id: str) -> tuple[int, int, str]:
    """Sort numeric rule IDs numerically, followed by any other IDs as text."""
    text = str(rule_id)
    if text.isascii() and text.isdigit():
        return (0, int(text), text)
    return (1, 0, text)


def format_rules_list(
    rules: dict[str, Any],
    annotations: dict[str, str] | None = None,
    severities: Mapping[str, str] | None = None,
) -> str:
    """Format a list of validation rules for display.

    Args:
        rules: Dict of rule_id -> Rule class mappings
        annotations: Optional rule_id -> note appended after the rule line
        severities: Optional rule_id -> severity replacing the declared one

    Returns:
        Formatted rules list string
    """
    if not rules:
        return f"{Colors.YELLOW}No rules found{Colors.RESET}"

    lines = []
    lines.append(
        f"\n{Colors.CYAN}{Colors.BOLD}Available Validation Rules:{Colors.RESET}"
    )
    lines.append(f"{Colors.DIM}{'─' * SUMMARY_SEPARATOR_WIDTH}{Colors.RESET}\n")

    # Sort rules by ID
    sorted_rules = sorted(rules.items(), key=lambda x: _rule_id_sort_key(x[0]))

    for rule_id, rule in sorted_rules:
        severity = (severities or {}).get(rule_id) or getattr(
            rule, "severity", DEFAULT_SEVERITY
        )
        severity_color = Colors.for_severity(severity)

        lines.append(
            f"  {Colors.BOLD}[{rule_id}]{Colors.RESET} "
            f"{rule.description} "
            f"{severity_color}({severity}){Colors.RESET}"
            + (
                f" {annotations[rule_id]}"
                if annotations is not None and rule_id in annotations
                else ""
            )
        )

    lines.append(f"\n{Colors.DIM}{'─' * SUMMARY_SEPARATOR_WIDTH}{Colors.RESET}")
    lines.append(f"{Colors.DIM}Total: {len(rules)} rules{Colors.RESET}\n")

    return "\n".join(lines)


def format_artifacts_list(validator: Validator) -> str:
    """Format the effective schema, artifact layers and rules for display.

    Args:
        validator: Validator created from artifact layers

    Returns:
        Formatted artifacts list string
    """
    lines = [
        f"\n{Colors.CYAN}{Colors.BOLD}Artifact Layers (highest priority first):"
        f"{Colors.RESET}"
    ]
    shown = [layer for layer in validator.layers if not layer.is_empty]
    if not shown:
        lines.append(f"  {Colors.YELLOW}None{Colors.RESET}")
    for layer in shown:
        lines.append(f"  {layer.detail} {_origin(layer.tag)}")

    lines.append(f"\n{Colors.CYAN}{Colors.BOLD}Effective Schema:{Colors.RESET}")
    schema_layer = validator.schema_origin
    if schema_layer is None or schema_layer.schema is None:
        lines.append(f"  {Colors.YELLOW}None (syntax validation skipped){Colors.RESET}")
    else:
        # Schemas are not merged: the top one shadows every lower one
        shadowed = [
            layer.tag
            for layer in validator.layers
            if layer.schema is not None and layer is not schema_layer
        ]
        lines.append(f"  {schema_layer.schema} {_origin(schema_layer.tag, shadowed)}")

    priority = {layer.tag: i for i, layer in enumerate(validator.layers)}
    shadows: dict[str, list[str]] = {}
    for rule_id, shadowed_origin, _ in validator.shadowed_rules:
        shadows.setdefault(rule_id, []).append(shadowed_origin)
    annotations = {
        rule_id: _origin(
            origin,
            sorted(
                shadows.get(rule_id, []), key=lambda t: priority.get(t, len(priority))
            ),
        )
        for rule_id, origin in validator.rule_origins.items()
    }
    for change in validator.severity_changes:
        annotations[change.rule_id] = (
            annotations.get(change.rule_id, _label(change.origin))
            + f" {Colors.DIM}severity set by{Colors.RESET} "
            + _overrides(change.entry.source)
            + f" {Colors.DIM}(declares {change.declared}){Colors.RESET}"
        )
    lines.append(format_rules_list(validator.rules, annotations, validator.severities))
    lines += _format_unresolved(validator)
    lines += _format_disabled(validator)
    return "\n".join(lines)


def _label(tag: str) -> str:
    """Render a layer label; every label in the listing looks the same."""
    return f"{Colors.MAGENTA}[{tag}]{Colors.RESET}"


def _origin(tag: str, shadows: Sequence[str] = ()) -> str:
    """Render ``[tag]`` plus the lower layers it shadows, highest priority first."""
    text = _label(tag)
    if shadows:
        sep = f"{Colors.DIM},{Colors.RESET} "
        text += f" {Colors.DIM}shadows{Colors.RESET} " + sep.join(
            _label(s) for s in shadows
        )
    return text


def _overrides(source: str) -> str:
    """Render who an overrides.yaml entry came from: the project or a bundle label."""
    if source == "project":
        return f"{Colors.DIM}project overrides{Colors.RESET}"
    return f"{_label(source)} {Colors.DIM}overrides{Colors.RESET}"


def _format_unresolved(validator: Validator) -> list[str]:
    """Format rule files whose ID could not be read without running them."""
    if not validator.unresolved_rules:
        return []
    lines = [
        f"{Colors.CYAN}{Colors.BOLD}Rules With Unknown ID "
        f"(not statically resolvable):{Colors.RESET}"
    ]
    lines += [
        f"  {rule.file} {_label(tag)}" for rule, tag in validator.unresolved_rules
    ]
    lines.append("")
    return lines


def _format_disabled(validator: Validator) -> list[str]:
    """Format rules disabled by overrides.yaml and entries without effect."""
    lines: list[str] = []
    if validator.disabled_rules:
        lines.append(f"{Colors.CYAN}{Colors.BOLD}Disabled Rules:{Colors.RESET}")
        for disabled in sorted(
            validator.disabled_rules, key=lambda d: _rule_id_sort_key(d.rule_id)
        ):
            lines.append(
                f"  {Colors.BOLD}[{disabled.rule_id}]{Colors.RESET} "
                f"{disabled.description} {_label(disabled.origin)} "
                f"{Colors.DIM}disabled by{Colors.RESET} "
                f"{_overrides(disabled.entry.source)}"
            )
        lines.append("")
    if validator.unmatched_disables or validator.unmatched_severities:
        lines.append(
            f"{Colors.CYAN}{Colors.BOLD}Overrides Matching No Rule:{Colors.RESET}"
        )
        lines += [
            f"  {entry.pattern} {Colors.DIM}({Colors.RESET}"
            f"{_overrides(entry.source)}{Colors.DIM}){Colors.RESET}"
            for entry in validator.unmatched_disables
        ]
        lines += [
            f"  {entry.pattern}: {entry.severity} {Colors.DIM}({Colors.RESET}"
            f"{_overrides(entry.source)}{Colors.DIM}){Colors.RESET}"
            for entry in validator.unmatched_severities
        ]
        if validator.unresolved_rules:
            # Listing reads rules without running them, so these cannot match
            lines.append(
                f"  {Colors.DIM}Rules with an unknown ID are not matched here; "
                f"these entries may still apply to them.{Colors.RESET}"
            )
        lines.append("")
    if validator.shadowed_severity_changes:
        lines.append(
            f"{Colors.CYAN}{Colors.BOLD}Severities Without Effect "
            f"(rule shadowed):{Colors.RESET}"
        )
        lines += [
            f"  {Colors.BOLD}[{change.rule_id}]{Colors.RESET} {change.severity} "
            f"{Colors.DIM}by{Colors.RESET} {_overrides(change.entry.source)} "
            f"{Colors.DIM}for the rule from{Colors.RESET} {_label(change.origin)}"
            f"{Colors.DIM}, shadowed by{Colors.RESET} {_label(tag)}"
            for change, tag in sorted(
                validator.shadowed_severity_changes,
                key=lambda c: _rule_id_sort_key(c[0].rule_id),
            )
        ]
        lines.append("")
    return lines
