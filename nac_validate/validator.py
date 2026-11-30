# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2025 Daniel Schmidt

import ast
import hashlib
import importlib.machinery
import importlib.util
import logging
import re
import sys
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from inspect import signature
from pathlib import Path
from typing import Any

import yamale
from nac_artifacts import DisableEntry, EntryMatcher, SeverityEntry
from nac_yaml.yaml import find_yaml_files, load_yaml_files, write_yaml_file
from ruamel.yaml.error import MarkedYAMLError
from yamale.yamale_error import YamaleError

from .constants import (
    DEFAULT_FAIL_ON,
    DEFAULT_RULES,
    DEFAULT_SCHEMA,
    DEFAULT_SEVERITY,
    RULE_MODULE_NAME,
    SEVERITY_SORT_ORDER,
    VALID_RULE_MATCH_PARAM_COUNTS,
    YAML_SUFFIXES,
)
from .exceptions import (
    RuleLoadError,
    RulesDirectoryNotFoundError,
    SchemaConflictError,
    SchemaNotFoundError,
    SemanticErrorResult,
    SemanticValidationError,
    SyntaxErrorResult,
    SyntaxValidationError,
)
from .ignores import IgnoreMatcher, SuppressedViolation, UnusedIgnore, scan
from .layers import ValidationLayer, resolve_layers
from .models import (
    RuleResult,
    _is_violation_list,
    is_blocking,
    known_severity,
    rule_severity,
)
from .output_formatter import (
    format_json_result,
    format_semantic_error,
    format_syntax_errors,
    format_template_warnings,
    format_validation_summary,
)
from .schema import (
    Extension,
    Scope,
    Violation,
    check_data,
    check_schema,
    used_extensions,
    yamale_violation,
)
from .tftpl import (
    DEFAULT_TEMPLATE_ROOT,
    find_templates,
    include_path,
    template_findings,
)
from .variables import variable_findings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DisabledRule:
    """A rule that was loaded but disabled by an ``overrides.yaml`` entry.

    Attributes:
        rule_id: ID of the disabled rule.
        description: The rule's description.
        origin: Layer the rule came from.
        entry: The entry that disabled it, with the layer it came from.
    """

    rule_id: str
    description: str
    origin: str
    entry: DisableEntry


@dataclass(frozen=True)
class SeverityChange:
    """A rule whose severity is set by an ``overrides.yaml`` entry.

    Attributes:
        rule_id: ID of the rule.
        origin: Layer the rule came from.
        declared: The severity the rule declares itself.
        entry: The entry that sets the severity, with the layer it came from.
    """

    rule_id: str
    origin: str
    declared: str
    entry: SeverityEntry

    @property
    def severity(self) -> str:
        """The severity the rule has."""
        return self.entry.severity


class _NoBytecodeLoader(importlib.machinery.SourceFileLoader):
    """Source loader that never writes ``__pycache__`` next to the file.

    Used for rules of modules and bundles, whose directories are not the user's
    to write to. Unlike ``sys.dont_write_bytecode`` it affects no other imports.
    """

    def set_data(self, path: str, data: Any, *, _mode: int = 0o666) -> None:
        """Skip writing the bytecode cache file."""


UNRESOLVED = "unknown (not statically resolvable)"
_NOT_LITERAL = object()


@dataclass(frozen=True)
class DeclaredRule:
    """A rule read from its source without importing it (``--list-artifacts``).

    Stands in for the ``Rule`` class where only ``id``, ``description`` and
    ``severity`` are needed, so listing runs no code of a bundle or module.

    Attributes:
        id: The literal rule ID as text, or ``None`` if it is not a literal.
        description: The literal description, or a placeholder.
        severity: The literal severity, ``HIGH`` if not set, or a placeholder.
        file: The rule file.
    """

    id: str | None
    description: str
    severity: str
    file: Path


def _declared_rule(file_path: Path) -> DeclaredRule:
    """Read ``id``, ``description`` and ``severity`` of the top-level ``Rule``.

    Only string (and, for ``id``, integer) literals assigned in the class body
    are used. Anything else (computed, inherited, imported) is unknown.

    Raises:
        RuleLoadError: If the file is not valid Python or its ID cannot work.
    """
    try:
        tree = ast.parse(file_path.read_bytes(), filename=str(file_path))
    except (SyntaxError, ValueError) as e:
        raise RuleLoadError(file_path.name, f"Cannot parse: {e}") from None
    values: dict[str, Any] = {}
    for node in tree.body:
        if not (isinstance(node, ast.ClassDef) and node.name == "Rule"):
            continue
        values = {}  # a later definition of the class replaces an earlier one
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                targets, value = stmt.targets, stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets, value = [stmt.target], stmt.value
            else:
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    values[target.id] = (
                        value.value if isinstance(value, ast.Constant) else _NOT_LITERAL
                    )

    rule_id = values.get("id", _NOT_LITERAL)
    if rule_id is _NOT_LITERAL:
        text_id = None
    else:
        try:
            text_id = _normalize_rule_id(rule_id, file_path.name)
        except ValueError as e:
            raise RuleLoadError(file_path.name, str(e)) from None

    def text(name: str, default: Any = _NOT_LITERAL) -> str:
        value = values.get(name, default)
        return value if isinstance(value, str) else UNRESOLVED

    return DeclaredRule(
        id=text_id,
        description=text("description"),
        severity=text("severity", "HIGH"),
        file=file_path,
    )


def _warn_unknown_severities(
    rules: Mapping[str, Any], severities: Mapping[str, str]
) -> None:
    """Warn about rules declaring a severity other than HIGH, MEDIUM or LOW.

    Only the rules that will run are checked, so a disabled or shadowed rule
    is not reported, nor is one whose severity ``severities`` sets. A rule
    that declares no severity is ``HIGH`` silently. Rules read for listing only
    (``DeclaredRule``) are skipped.
    """
    for rule_id, rule in rules.items():
        if isinstance(rule, DeclaredRule) or rule_id in severities:
            continue
        severity = getattr(rule, "severity", DEFAULT_SEVERITY)
        if known_severity(severity) is None:
            logger.warning(
                "Rule %s declares unknown severity %r, treated as %s "
                "(expected one of %s)",
                rule_id,
                severity,
                DEFAULT_SEVERITY,
                ", ".join(SEVERITY_SORT_ORDER),
            )


def _normalize_rule_id(rule_id: Any, filename: str) -> str:
    """Return a rule ID as text: `id = 101` becomes "101", `id = "101"` is kept.

    IDs are matched and printed as text, so an ID that is not an int or a
    non-empty str cannot work. An ID that is not a number still works but is
    listed after the numeric ones, so it is only warned about.
    """
    if (
        isinstance(rule_id, bool)
        or not isinstance(rule_id, (int, str))
        or rule_id == ""
    ):
        raise ValueError(
            f'Rule ID must be a number such as 101 or "101", got {rule_id!r}'
        )
    text = str(rule_id)
    if not (text.isascii() and text.isdigit()):
        logger.warning(
            'Rule ID should be a number such as 101 or "101", got %r (%s)',
            rule_id,
            filename,
        )
    return text


class Validator:
    @staticmethod
    def _load_schema(schema_path: Path) -> Any | None:
        """Load Yamale schema from file path.

        Args:
            schema_path: Path to schema.yaml file

        Returns:
            Loaded yamale.Schema or None if default path doesn't exist

        Raises:
            SchemaNotFoundError: If non-default schema path doesn't exist
        """
        if schema_path.exists():
            logger.info("Loading schema from %s", schema_path)
            with warnings.catch_warnings():
                warnings.filterwarnings(
                    action="ignore",
                    category=SyntaxWarning,
                    message=r".*invalid escape sequence.*",
                )
                return yamale.make_schema(schema_path, parser="ruamel")
        elif schema_path == DEFAULT_SCHEMA:
            logger.info("No schema file found at default path")
            return None
        else:
            raise SchemaNotFoundError(f"Schema file not found: {schema_path}")

    @staticmethod
    def _load_rules_from_dir(
        rules_path: Path,
        origin: str = "local",
        key: str = "",
        *,
        inspect_only: bool = False,
    ) -> dict[str, Any]:
        """Load validation rules from a single directory.

        Rules from packaged layers are registered under an origin-specific module
        name so same-named files in different layers do not overwrite each other,
        and are loaded without writing bytecode into module or bundle directories.

        With ``inspect_only``, files are parsed instead of imported and the values
        are :class:`DeclaredRule`; rules whose ID is not a literal are keyed by
        their file path.
        """
        if not rules_path.exists():
            if rules_path == DEFAULT_RULES:
                logger.info("No rules found at default path")
                return {}
            else:
                raise RulesDirectoryNotFoundError(
                    f"Rules directory not found: {rules_path}"
                )

        logger.info("Loading %s rules from %s", origin, rules_path)
        rules: dict[str, Any] = {}
        if inspect_only:
            Validator._declare_rule_files(rules_path, rules)
            return rules
        prefix = (
            RULE_MODULE_NAME if origin == "local" else f"{RULE_MODULE_NAME}.{origin}"
        )
        if key:
            # Peer layers (several bundles) may contain files with the same name;
            # the hash keeps keys that only differ in punctuation apart
            safe_key = re.sub(r"\W", "_", key)
            digest = hashlib.sha256(key.encode()).hexdigest()[:8]
            prefix += f".{safe_key}_{digest}"
        Validator._load_rule_files(
            rules_path, prefix, rules, write_bytecode=origin == "local"
        )
        return rules

    @staticmethod
    def _declare_rule_files(rules_path: Path, rules: dict[str, Any]) -> None:
        """Read the rule files of a directory statically (see :class:`DeclaredRule`)."""
        for filename in sorted(f.name for f in rules_path.iterdir()):
            if Path(filename).suffix != ".py":
                continue
            rule = _declared_rule(rules_path / filename)
            if rule.id is None:
                rules[str(rule.file)] = rule
                continue
            if rule.id in rules:
                raise RuleLoadError(
                    filename,
                    f"Duplicate rule ID '{rule.id}' - already defined in rule "
                    f"'{rules[rule.id].description}'",
                )
            rules[rule.id] = rule

    @staticmethod
    def _load_rule_files(
        rules_path: Path,
        prefix: str,
        rules: dict[str, Any],
        *,
        write_bytecode: bool = True,
    ) -> None:
        for filename in sorted(f.name for f in rules_path.iterdir()):
            if Path(filename).suffix == ".py":
                try:
                    file_path = rules_path / filename
                    module_name = f"{prefix}.{Path(filename).stem}"
                    loader = (
                        None
                        if write_bytecode
                        else _NoBytecodeLoader(module_name, str(file_path))
                    )
                    spec = importlib.util.spec_from_file_location(
                        module_name, file_path, loader=loader
                    )
                    if spec is not None:
                        mod = importlib.util.module_from_spec(spec)
                        sys.modules[module_name] = mod
                        if spec.loader is not None:
                            spec.loader.exec_module(mod)

                            sig = signature(mod.Rule.match)
                            param_count = len(sig.parameters)
                            if param_count not in VALID_RULE_MATCH_PARAM_COUNTS:
                                raise RuleLoadError(
                                    filename,
                                    f"Rule.match() must accept 1 or 2 parameters, got {param_count}",
                                )
                            # IDs are matched as text (overrides, shadowing), so
                            # `id = 101` and `id = "101"` are the same rule. The
                            # class keeps the text form too, as validation results
                            # and output read `Rule.id`
                            rule_id = _normalize_rule_id(mod.Rule.id, filename)
                            mod.Rule.id = rule_id
                            if rule_id in rules:
                                existing = rules[rule_id]
                                raise RuleLoadError(
                                    filename,
                                    f"Duplicate rule ID '{rule_id}' - already defined in rule '{existing.description}'",
                                )
                            rules[rule_id] = mod.Rule
                except Exception as e:
                    raise RuleLoadError(filename, str(e)) from e

    @classmethod
    def _load_rules(
        cls,
        rules_path: Path | Sequence[Path],
        origin: str = "local",
        key: str = "",
        *,
        inspect_only: bool = False,
    ) -> dict[str, Any]:
        """Load validation rules from one or more directories."""
        if isinstance(rules_path, Path):
            return cls._load_rules_from_dir(
                rules_path, origin, key, inspect_only=inspect_only
            )
        rules: dict[str, Any] = {}
        sources: dict[str, Path] = {}
        for p in rules_path:
            dir_rules = cls._load_rules_from_dir(
                p, origin, key, inspect_only=inspect_only
            )
            for rule_id in dir_rules:
                if rule_id in rules:
                    raise RuleLoadError(
                        str(p),
                        f"Duplicate rule ID '{rule_id}' - already defined in rule "
                        f"'{rules[rule_id].description}' from {sources[rule_id]}",
                    )
                sources[rule_id] = p
            rules.update(dir_rules)
        return rules

    def __init__(
        self,
        schema: Any | None,
        rules: Any | None = None,
        *,
        severities: Mapping[str, str] | None = None,
    ):
        """Create a validator from a loaded schema and rules, or their paths.

        Args:
            schema: Loaded schema, or the path of a schema file
            rules: Rules by ID, or the path of a rules directory
            severities: Severity (HIGH, MEDIUM or LOW) by rule ID, replacing the
                severity the rule declares

        Raises:
            SchemaError: If the schema uses an extension incorrectly
            ValueError: If a severity in ``severities`` is unknown
        """
        self.severities: dict[str, str] = {}
        for rule_id, value in (severities or {}).items():
            severity = known_severity(value)
            if severity is None:
                raise ValueError(
                    f"Unknown severity {value!r} for rule {rule_id!r}, expected "
                    "one of " + ", ".join(SEVERITY_SORT_ORDER)
                )
            self.severities[str(rule_id)] = severity
        self.schema: Any | None = None
        self.rules: dict[str, Any] = {}
        if isinstance(schema, (str | Path)):
            inst = self.from_paths(
                Path(schema), Path(rules) if rules else DEFAULT_RULES
            )
            self.schema = inst.schema
            self.rules = inst.rules
        else:
            if schema is not None:
                check_schema(schema)
            self.schema = schema
            if isinstance(rules, dict):
                self.rules = rules
                _warn_unknown_severities(rules, self.severities)
        self.layers: list[ValidationLayer] = []
        self.schema_origin: ValidationLayer | None = None
        self.rule_origins: dict[str, str] = {}
        self.shadowed_rules: list[tuple[str, str, str]] = []
        self.disabled_rules: list[DisabledRule] = []
        self.unmatched_disables: list[DisableEntry] = []
        self.severity_changes: list[SeverityChange] = []
        # Changes without effect, as a rule of a higher layer shadows the rule
        # they apply to: (change, label of the shadowing layer)
        self.shadowed_severity_changes: list[tuple[SeverityChange, str]] = []
        self.unmatched_severities: list[SeverityEntry] = []
        self.unresolved_rules: list[tuple[DeclaredRule, str]] = []
        self.data: dict[str, Any] | None = None
        # Data merged from the paths by the syntax validation, for reuse
        self._merged_data: tuple[tuple[Path, ...], dict[str, Any]] | None = None
        # Data of the last file the syntax validation loaded, to reuse for a
        # document check of a single file
        self._file_data: dict[str, Any] | None = None
        # Extensions configured in the schema, with the schema they are of
        self._extensions: tuple[Any, list[Extension]] | None = None
        self.errors: list[str] = []
        self.structured_syntax_errors: list[SyntaxErrorResult] = []
        self.file_count: int = 0
        # The include of the schema templates (.tftpl) render into, from the
        # manifest of a bundle or the module
        self.template_include: str = DEFAULT_TEMPLATE_ROOT
        # Templates checked by the last syntax validation, and what they
        # can't have checked before rendering, which fails nothing
        self.template_count: int = 0
        self.template_warnings: list[SyntaxErrorResult] = []
        # Warnings of the variable schemas (variable_schema) of the last
        # syntax validation, which fail nothing
        self.variable_warnings: list[SyntaxErrorResult] = []
        # Violated rules of the last semantic validation, failing or not
        self.semantic_results: list[SemanticErrorResult] = []
        # Violations suppressed by ignore comments in the data, and comments
        # that suppressed nothing, of the last semantic validation
        self.suppressed: list[SuppressedViolation] = []
        self.unused_ignores: list[UnusedIgnore] = []
        self.fail_on: str = DEFAULT_FAIL_ON

    @classmethod
    def from_paths(
        cls, schema_path: Path, rules_path: Path | list[Path]
    ) -> "Validator":
        """Create validator by loading schema and rules from file system paths.

        Only the given local paths are used: schema and rules packaged with an
        installed module or a bundle, and ``overrides.yaml``, are not. Use
        :meth:`from_project` to validate the way the CLI does.

        Args:
            schema_path: Path to schema.yaml file
            rules_path: Path to directory containing rule .py files

        Returns:
            Initialized Validator instance

        Raises:
            SchemaNotFoundError: If non-default schema path doesn't exist
            SchemaError: If the schema uses an extension incorrectly
            RulesDirectoryNotFoundError: If non-default rules path doesn't exist
            RuleLoadError: If rule file has invalid structure
        """
        schema = cls._load_schema(schema_path)
        rules = cls._load_rules(rules_path)
        return cls(schema, rules)

    @classmethod
    def from_project(
        cls,
        project_dir: Path,
        *,
        schema: Path = DEFAULT_SCHEMA,
        rules: Sequence[Path] = (DEFAULT_RULES,),
        bundles: Sequence[Path] | None = None,
        module_dir: Path | None = None,
        artifacts: bool = True,
        inspect_only: bool = False,
    ) -> "Validator":
        """Create validator from all artifact layers of a project, like the CLI.

        Combines the local schema and rules with those packaged in bundles and
        an installed module, applying ``overrides.yaml``.

        Experimental: loading schema and rules from bundles and modules may
        change in future versions and is not subject to semantic versioning
        guarantees.

        Args:
            project_dir: Project directory (where ``nac/`` and ``.terraform/`` live)
            schema: Local schema file
            rules: Local rules directories
            bundles: Bundles to use instead of those found in ``nac/bundles/``
            module_dir: Module directory to use instead of the discovered one
            artifacts: Whether to load bundles, the module and ``nac/overrides.yaml``
                (on by default here, opt-in with ``--artifacts`` in the CLI);
                with False only the local schema and rules are used
            inspect_only: Read rules without running them, see :meth:`from_layers`

        Returns:
            Initialized Validator instance

        Raises:
            SchemaNotFoundError: If a non-default local schema doesn't exist
            SchemaConflictError: If several bundles provide a schema
            RulesDirectoryNotFoundError: If a non-default local rules path doesn't exist
            RuleLoadError: If a rule file has invalid structure
            ArtifactError: If a bundle, the module or an overrides.yaml is invalid
        """
        layers = resolve_layers(
            project_dir,
            schema=schema,
            rules=rules,
            bundles=bundles,
            module_dir=module_dir,
            artifacts=artifacts,
        )
        return cls.from_layers(layers, inspect_only=inspect_only)

    @classmethod
    def from_layers(
        cls, layers: Sequence[ValidationLayer], *, inspect_only: bool = False
    ) -> "Validator":
        """Create validator from artifact layers, highest priority first.

        The schema comes from the highest layer providing one (schemas are not
        merged). Rules are merged by ID, with higher layers shadowing lower ones.
        Entries of ``overrides.yaml`` disable rules of a layer, or set their
        severity.

        Args:
            layers: Resolved artifact layers, highest priority first
            inspect_only: Parse rule files instead of importing them, so no rule
                code runs (``--list-artifacts``). Rules are then
                :class:`DeclaredRule` and the validator cannot validate. Rules
                whose ID is not a literal are kept in ``unresolved_rules`` and
                take part in no duplicate, shadowing or disable check; a real
                run still resolves them by importing.

        Returns:
            Initialized Validator instance

        Raises:
            SchemaNotFoundError: If a non-default local schema doesn't exist
            SchemaError: If the schema uses an extension incorrectly
            RulesDirectoryNotFoundError: If a non-default local rules path doesn't exist
            RuleLoadError: If a rule file has invalid structure
        """
        schema_layers = [
            (layer, layer.schema) for layer in layers if layer.schema is not None
        ]
        schema = None
        if schema_layers:
            top, top_schema = schema_layers[0]
            peers = [(lay, s) for lay, s in schema_layers if lay.origin == top.origin]
            if len(peers) > 1:
                raise SchemaConflictError(
                    "Several bundles provide a schema ("
                    + ", ".join(f"{lay.tag}: {s}" for lay, s in peers)
                    + "); schemas cannot be merged, keep one"
                )
            schema = cls._load_schema(top_schema)
            # A local schema is often a stale copy; a bundle replacing the module's is by design
            if top.origin == "local":
                for lower, lower_schema in schema_layers[1:]:
                    logger.warning(
                        "Local schema (%s) shadows schema from %s layer (%s)",
                        top_schema,
                        lower.tag,
                        lower_schema,
                    )

        # Layers with the same origin (several bundles) are peers of one tier
        tiers: list[list[ValidationLayer]] = []
        for layer in layers:
            if tiers and tiers[-1][0].origin == layer.origin:
                tiers[-1].append(layer)
            else:
                tiers.append([layer])

        rules: dict[str, Any] = {}
        origins: dict[str, str] = {}
        shadowed: list[tuple[str, str, str]] = []
        disabled: list[DisabledRule] = []
        all_entries: dict[DisableEntry, None] = {}
        changes: dict[str, SeverityChange] = {}
        shadowed_changes: list[tuple[SeverityChange, str]] = []
        severity_entries: dict[SeverityEntry, None] = {}
        used_severity_entries: set[SeverityEntry] = set()
        unresolved: list[tuple[DeclaredRule, str]] = []
        for tier in reversed(tiers):
            tier_rules: dict[str, Any] = {}
            tier_origins: dict[str, str] = {}
            tier_changes: dict[str, SeverityChange] = {}
            for layer in tier:
                layer_rules = cls._load_rules(
                    layer.rules_dirs,
                    layer.origin,
                    layer.tag,
                    inspect_only=inspect_only,
                )
                for rule_id, rule in list(layer_rules.items()):
                    if isinstance(rule, DeclaredRule) and rule.id is None:
                        unresolved.append((layer_rules.pop(rule_id), layer.tag))
                # Severity entries are matched before disabling, so an entry
                # for a disabled rule is not reported as matching no rule
                severity_matcher = EntryMatcher(layer.rule_severities)
                severity_entries.update(dict.fromkeys(layer.rule_severities))
                for rule_id, rule in layer_rules.items():
                    severity_entry = severity_matcher.match(rule_id)
                    if severity_entry is None:
                        continue
                    used_severity_entries.add(severity_entry)
                    tier_changes[rule_id] = SeverityChange(
                        rule_id,
                        layer.tag,
                        str(getattr(rule, "severity", DEFAULT_SEVERITY)),
                        severity_entry,
                    )
                matcher = EntryMatcher(layer.disabled_rules)
                all_entries.update(dict.fromkeys(layer.disabled_rules))
                # Entries only remove rules of lower tiers; a peer's or a higher
                # layer's rule with the same ID is never touched
                for rule_id in list(layer_rules):
                    entry = matcher.match(rule_id)
                    if entry is not None:
                        rule = layer_rules.pop(rule_id)
                        tier_changes.pop(rule_id, None)
                        disabled.append(
                            DisabledRule(rule_id, rule.description, layer.tag, entry)
                        )
                        logger.info(
                            "Rule %s from %s disabled by %s overrides",
                            rule_id,
                            layer.tag,
                            entry.source,
                        )
                for rule_id, rule in layer_rules.items():
                    if rule_id in tier_rules:
                        raise RuleLoadError(
                            layer.tag,
                            f"Duplicate rule ID '{rule_id}' - also provided by "
                            f"{tier_origins[rule_id]}",
                        )
                    tier_rules[rule_id] = rule
                    tier_origins[rule_id] = layer.tag
            for rule_id, tag in tier_origins.items():
                if rule_id in origins:
                    logger.info(
                        "Rule %s from %s shadows rule from %s",
                        rule_id,
                        tag,
                        origins[rule_id],
                    )
                    shadowed.append((rule_id, origins[rule_id], tag))
                origins[rule_id] = tag
                # A shadowing rule keeps only its own layer's severity change;
                # an entry for the shadowed rule no longer has any effect
                dropped = changes.pop(rule_id, None)
                if dropped is not None and rule_id not in tier_changes:
                    shadowed_changes.append((dropped, tag))
                    logger.info(
                        "Severity %s for rule %s from %s set by %s overrides has "
                        "no effect: the rule from %s shadows it",
                        dropped.severity,
                        rule_id,
                        dropped.origin,
                        dropped.entry.source,
                        tag,
                    )
            changes.update(tier_changes)
            rules.update(tier_rules)

        for change in changes.values():
            logger.info(
                "Rule %s from %s has severity %s (declares %s) set by %s overrides",
                change.rule_id,
                change.origin,
                change.severity,
                change.declared,
                change.entry.source,
            )
        validator = cls(
            schema,
            rules,
            severities={rule_id: c.severity for rule_id, c in changes.items()},
        )
        validator.layers = list(layers)
        validator.schema_origin = schema_layers[0][0] if schema_layers else None
        validator.template_include = next(
            (lay.template_root for lay in layers if lay.template_root is not None),
            DEFAULT_TEMPLATE_ROOT,
        )
        validator.rule_origins = origins
        validator.shadowed_rules = shadowed
        validator.disabled_rules = disabled
        used = {d.entry for d in disabled}
        validator.unmatched_disables = [e for e in all_entries if e not in used]
        validator.severity_changes = list(changes.values())
        validator.shadowed_severity_changes = shadowed_changes
        validator.unmatched_severities = [
            e for e in severity_entries if e not in used_severity_entries
        ]
        # Highest priority layer first, like the layers
        priority = {layer.tag: i for i, layer in enumerate(layers)}
        validator.unresolved_rules = sorted(unresolved, key=lambda u: priority[u[1]])
        return validator

    def load_data(self, data: dict[str, Any]) -> None:
        """Load a pre-parsed data model directly.

        When data is loaded this way, validate_syntax will validate the schema
        once against the full model instead of walking individual files.

        Args:
            data: Pre-parsed merged YAML data dictionary
        """
        self.data = data

    def _load_data_from_paths(
        self, input_paths: Sequence[Path | str]
    ) -> dict[str, Any]:
        """Load and merge YAML data from file system paths.

        Args:
            input_paths: List of paths to load data from

        Returns:
            Merged YAML data dictionary
        """
        self.data = self._merged_data_from_paths([Path(p) for p in input_paths])
        # Handed over to self.data, so a later load reads the files again
        self._merged_data = None
        return self.data

    def _validate_syntax_file(self, file_path: Path, strict: bool = True) -> None:
        """Run syntactic validation for a single file"""
        if file_path.is_file() and file_path.suffix in YAML_SUFFIXES:
            logger.info("Validate file: %s", file_path)

            # YAML syntax validation
            data = None
            try:
                data = load_yaml_files([file_path], typ="safe")
            except MarkedYAMLError as e:
                line: int | None = None
                column: int | None = None
                if e.problem_mark is not None:
                    line = int(e.problem_mark.line) + 1
                    column = int(e.problem_mark.column) + 1
                line_str = line if line is not None else 0
                column_str = column if column is not None else 0
                msg = f"Syntax error '{file_path}': Line {line_str}, Column {column_str} - {e.problem}"
                logger.debug(msg)
                self.errors.append(msg)
                self.structured_syntax_errors.append(
                    SyntaxErrorResult(
                        file=str(file_path),
                        line=line,
                        column=column,
                        message=e.problem or "Unknown YAML syntax error",
                    )
                )
                return

            self._file_data = data
            self._record_schema_errors(
                str(file_path),
                self.check_file(data, strict=strict),
                data,
                logging.DEBUG,
            )

    def _validate_templates(self, paths: Sequence[Path], strict: bool) -> None:
        """Check the templates (``*.tftpl``) of the paths before rendering.

        They are checked against the part of the schema they render into (the
        include ``template_include``). Their errors are syntax errors, and
        what can't be checked before rendering is a warning.
        """
        templates = find_templates(paths)
        if not templates:
            return
        root = None
        if self.schema is not None:
            root = include_path(self.schema, self.template_include)
            if root is None:
                logger.warning(
                    "The schema has no include '%s' for templates to render into; "
                    "templates are only checked for template and YAML errors",
                    self.template_include,
                )
        for file_path in templates:
            logger.info("Validate template: %s", file_path)
            self.template_count += 1
            try:
                text = file_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as e:
                self._record_template_error(file_path, None, None, str(e))
                continue
            for finding in template_findings(self, text, root, strict=strict):
                line, column = finding.line + 1, finding.column + 1
                if finding.severity == "error":
                    self._record_template_error(
                        file_path, line, column, finding.message
                    )
                else:
                    logger.debug(
                        "Template warning '%s': Line %s, Column %s - %s",
                        file_path,
                        line,
                        column,
                        finding.message,
                    )
                    self.template_warnings.append(
                        SyntaxErrorResult(str(file_path), line, column, finding.message)
                    )

    def _validate_variables(
        self, data: Any, source: str, files: Sequence[Path] = ()
    ) -> None:
        """Check the variable schemas (``variable_schema``) of the merged data.

        Errors are syntax errors, warnings are kept in ``variable_warnings``.
        Data without variable schemas is not checked. A finding is reported
        for the file of ``files`` that defines its path, if any, else for
        ``source``.
        """
        loaded: dict[Path, Any] = {}
        for finding in variable_findings(data):
            message = f"{finding.path}: {finding.message}"
            file = _defining_file(finding.path, files, loaded) or source
            result = SyntaxErrorResult(file, None, None, message)
            if finding.severity == "error":
                msg = f"Syntax error '{file}': {message}"
                logger.debug(msg)
                self.errors.append(msg)
                self.structured_syntax_errors.append(result)
            else:
                logger.debug("Variable schema warning '%s': %s", file, message)
                self.variable_warnings.append(result)

    def _record_template_error(
        self, file_path: Path, line: int | None, column: int | None, message: str
    ) -> None:
        place = f"Line {line}, Column {column} - " if line is not None else ""
        msg = f"Syntax error '{file_path}': {place}{message}"
        logger.debug(msg)
        self.errors.append(msg)
        self.structured_syntax_errors.append(
            SyntaxErrorResult(str(file_path), line, column, message)
        )

    def _used_extensions(self) -> list[Extension]:
        """Extensions configured in the schema, found once per schema."""
        if self.schema is None:
            return []
        if self._extensions is None or self._extensions[0] is not self.schema:
            self._extensions = (self.schema, used_extensions(self.schema))
        return self._extensions[1]

    def _yamale_violations(self, data: Any, strict: bool) -> list[Violation]:
        try:
            yamale.validate(self.schema, [(data, "<data>")], strict=strict)
        except YamaleError as e:
            return [
                yamale_violation(error, data)
                for result in e.results
                for error in result.errors
            ]
        return []

    def _document_extensions(self, files: int) -> list[Extension]:
        """Extensions checked on data merged from files that passed one by one.

        A single file has nothing to merge, so only extensions not checked per
        file need it, e.g. references.
        """
        document = [e for e in self._used_extensions() if Scope.DOCUMENT in e.scopes]
        if files == 1:
            document = [e for e in document if Scope.FILE not in e.scopes]
        return document

    def check_file(self, data: Any, *, strict: bool = True) -> list[Violation]:
        """Check the data of one file against the schema, like the CLI does.

        Yamale validation first, then the schema extensions checked per file.
        The extensions are only checked if the data passed Yamale validation,
        as they rely on its structure. Empty data has nothing to check, and
        without a schema there is nothing to check against.

        Args:
            data: Data of one file, e.g. from ``nac_yaml.yaml.parse_yaml()``
            strict: Report keys the schema doesn't define

        Returns:
            Violations with the path segments of the data they are at
        """
        if self.schema is None or not data:
            return []
        violations = self._yamale_violations(data, strict)
        if violations:
            return violations
        return check_data(
            self.schema, data, self._used_extensions(), Scope.FILE, strict
        )

    def check_merged(
        self, data: Any, *, files: int, strict: bool = True
    ) -> list[Violation]:
        """Check data merged from files that each passed :meth:`check_file`.

        Checks the schema extensions that relate values across files, like
        unique keys and references, on the merged data, like the CLI does once
        every file passed.

        Args:
            data: Data merged from the files, e.g. by
                ``nac_yaml.yaml.merge_documents()``
            files: Number of files merged; for a single file, extensions
                already checked per file are left out
            strict: Report keys the schema doesn't define

        Returns:
            Violations with the path segments of the merged data they are at
        """
        if self.schema is None or not data or files <= 0:
            return []
        document = self._document_extensions(files)
        if not document:
            return []
        return check_data(self.schema, data, document, Scope.DOCUMENT, strict)

    def check_model(self, data: Any, *, strict: bool = True) -> list[Violation]:
        """Check a whole data model at once instead of file by file.

        Used for data loaded with :meth:`load_data`: Yamale validation of the
        whole model, then every schema extension, those relating values across
        files in the document scope.

        Returns:
            Violations with the path segments of the data they are at
        """
        if self.schema is None:
            return []
        violations = self._yamale_violations(data, strict)
        if violations:
            return violations
        extensions = self._used_extensions()
        file_only = [e for e in extensions if Scope.DOCUMENT not in e.scopes]
        return check_data(
            self.schema, data, file_only, Scope.FILE, strict
        ) + check_data(self.schema, data, extensions, Scope.DOCUMENT, strict)

    def _forget_loaded_data(self) -> None:
        """Drop data loaded by a previous run, as files may have changed."""
        self._merged_data = None
        self._file_data = None

    def _merged_data_from_paths(self, paths: Sequence[Path]) -> dict[str, Any]:
        """Load and merge YAML data from paths, reusing a previous load."""
        key = tuple(paths)
        if self._merged_data is None or self._merged_data[0] != key:
            logger.info("Loading yaml files from %s", list(paths))
            self._merged_data = (key, load_yaml_files(list(paths), typ="safe"))
        return self._merged_data[1]

    def _record_schema_errors(
        self,
        source: str,
        errors: Sequence[Violation],
        data: Any,
        log_level: int,
    ) -> None:
        """Record violations of the schema, with list items named in their paths."""
        for err in errors:
            named_path = self._get_named_path(data, err.path, dict(err.labels))
            transformed_err = f"{named_path}: {err.message}"
            msg = f"Syntax error '{source}': {transformed_err}"
            logger.log(log_level, msg)
            self.errors.append(msg)
            self.structured_syntax_errors.append(
                SyntaxErrorResult(
                    file=source,
                    line=None,
                    column=None,
                    message=transformed_err,
                )
            )

    def _get_named_path(
        self,
        data: dict[str, Any],
        path: str | Sequence[str | int],
        labels: Mapping[int, str] | None = None,
    ) -> str:
        """Convert a numeric path to a named path for better error messages.

        The path is a dotted string or, to keep map keys with dots intact, the
        sequence of its segments. List items are named by the given labels
        (by position in the path), e.g. from the schema's primary keys, or
        else by a guess of their key.
        """
        path_segments = path.split(".") if isinstance(path, str) else list(path)
        named_path = []
        current: Any = data

        for position, segment in enumerate(path_segments):
            try:
                if isinstance(current, list) and (
                    isinstance(segment, int) or segment.isdigit()
                ):
                    current_item = current[int(segment)]
                    if labels is not None and position in labels:
                        named_path.append(labels[position])
                    elif isinstance(current_item, dict) and current_item:
                        preferred_keys = ("name", "id")
                        primary_key = next(
                            (
                                (k, current_item[k])
                                for k in preferred_keys
                                if k in current_item
                            ),
                            next(
                                (
                                    (k, v)
                                    for k, v in current_item.items()
                                    if isinstance(v, str | int | float)
                                ),
                                next(iter(current_item.items())),
                            ),
                        )
                        named_path.append(f"[{primary_key[0]}={primary_key[1]}]")
                    current = current_item
                elif isinstance(current, dict) and segment in current:
                    named_path.append(str(segment))
                    current = current[segment]
                else:
                    named_path.append(str(segment))
            except (IndexError, KeyError, TypeError):
                # Append the segment as is if an error occurs
                named_path.append(str(segment))

        return ".".join(named_path)

    def validate_syntax(
        self,
        input_paths: Sequence[Path | str] | None = None,
        strict: bool = True,
        rich_output: bool = True,
    ) -> None:
        """Run syntactic validation.

        YAML files are checked against the schema, and templates
        (``*.tftpl``) in the paths against the part of it they render into.
        """
        resolved_paths: list[Path] | None = (
            [Path(p) for p in input_paths] if input_paths is not None else None
        )
        self.errors.clear()
        self.structured_syntax_errors.clear()
        self.file_count = 0
        self.template_count = 0
        self.template_warnings.clear()
        self.variable_warnings.clear()
        self._forget_loaded_data()

        if self.data is not None:
            source = (
                str(resolved_paths[0])
                if resolved_paths is not None and len(resolved_paths) > 0
                else "<pre-loaded>"
            )
            if self.schema is not None:
                self._record_schema_errors(
                    source,
                    self.check_model(self.data, strict=strict),
                    self.data,
                    logging.ERROR,
                )
            if not self.errors:
                self._validate_variables(self.data, source)
        else:
            if resolved_paths is None or len(resolved_paths) == 0:
                return
            # The files the data is merged from, in merge order
            for file_path, _explicit in find_yaml_files(resolved_paths):
                self._validate_syntax_file(file_path, strict)
                self.file_count += 1
            # Violations only visible after merging, checked once every file
            # passed; the merged data is only loaded if an extension needs it
            if (
                not self.errors
                and self.schema is not None
                and self.file_count > 0
                and self._document_extensions(self.file_count)
            ):
                if self.file_count == 1 and self._file_data is not None:
                    # Merging a single file gives its data, already loaded
                    self._merged_data = (tuple(resolved_paths), self._file_data)
                data = self._merged_data_from_paths(resolved_paths)
                self._record_schema_errors(
                    ", ".join(str(p) for p in resolved_paths),
                    self.check_merged(data, files=self.file_count, strict=strict),
                    data,
                    logging.DEBUG,
                )
            if not self.errors and self.file_count > 0:
                if self.file_count == 1 and self._file_data is not None:
                    self._merged_data = (tuple(resolved_paths), self._file_data)
                self._validate_variables(
                    self._merged_data_from_paths(resolved_paths),
                    ", ".join(str(p) for p in resolved_paths),
                    [f for f, _explicit in find_yaml_files(resolved_paths)],
                )
            self._validate_templates(resolved_paths, strict)

        if rich_output and self.template_warnings:
            print(format_template_warnings(self.template_warnings), file=sys.stderr)
        if rich_output and self.variable_warnings:
            print(format_template_warnings(self.variable_warnings), file=sys.stderr)
        if self.errors:
            if rich_output:
                print(
                    format_syntax_errors(self.structured_syntax_errors),
                    file=sys.stderr,
                )
                print(
                    format_validation_summary(
                        syntax_passed=False,
                        semantic_passed=True,
                        file_count=self.file_count,
                        syntax_error_count=len(self.structured_syntax_errors),
                        warning_count=len(self.template_warnings)
                        + len(self.variable_warnings),
                    ),
                    file=sys.stderr,
                )
            raise SyntaxValidationError(
                self.errors.copy(), self.structured_syntax_errors.copy()
            )

    def _get_violation_count(self, result: list[Any]) -> int:
        """Get the violation count from a rule result."""
        if not result:
            return 0
        if _is_violation_list(result):
            return len(result)
        return len(result)

    def _result_has_violations(self, result: list[Any]) -> bool:
        """Check if a rule result contains violations."""
        return self._get_violation_count(result) > 0

    def validate_semantics(
        self,
        input_paths: Sequence[Path | str],
        rich_output: bool = True,
        compact: bool = False,
        *,
        fail_on: str = DEFAULT_FAIL_ON,
    ) -> None:
        """Run semantic validation.

        Violations of every rule are reported, and kept in
        ``semantic_results``. Only those of rules with a severity at or above
        ``fail_on`` fail validation. Violations exempted by an ignore comment
        in the data files (``# nac-validate: ignore[101]``) are kept in
        ``suppressed`` instead, and comments that exempted nothing in
        ``unused_ignores``.

        Args:
            input_paths: Paths to load the data from, unless already loaded
            rich_output: Print violations and a summary to stderr
            compact: Leave out the rule context in the printed violations
            fail_on: Lowest severity that fails validation (HIGH, MEDIUM, LOW)

        Raises:
            ValueError: If ``fail_on`` is not a known severity
            SemanticValidationError: If a rule at or above ``fail_on`` is violated
        """
        threshold = known_severity(fail_on)
        if threshold is None:
            raise ValueError(
                f"Unknown severity '{fail_on}', expected one of "
                + ", ".join(SEVERITY_SORT_ORDER)
            )
        self.fail_on = threshold
        self.semantic_results = []
        self.suppressed = []
        self.unused_ignores = []
        if not self.rules:
            return

        if self.data is None:
            self._load_data_from_paths(input_paths)
        data = self.data

        semantic_errors: list[str] = []
        structured_results: list[SemanticErrorResult] = []
        # Store raw results for JSON output
        raw_results: dict[str, list[Any]] = {}

        for rule_result in self.run_rules(data):
            if rule_result.error is not None:
                raise rule_result.error
            if self._result_has_violations(rule_result.violations):
                raw_results[rule_result.rule_id] = rule_result.violations

        self._apply_ignore_comments(input_paths, raw_results)

        if raw_results:
            for rule_id, result in raw_results.items():
                rule = self.rules[rule_id]
                severity = self.rule_severity(rule_id)
                blocking = is_blocking(severity, threshold)

                # Build structured result for JSON output
                json_result = format_json_result(
                    rule=rule,
                    result=result,
                    severity=severity,
                )
                structured_results.append(
                    SemanticErrorResult(
                        rule_id=rule_id,
                        description=rule.description,
                        severity=severity,
                        errors=json_result["errors"],
                        blocking=blocking,
                        title=json_result.get("title", ""),
                        explanation=json_result.get("explanation", ""),
                        recommendation=json_result.get("recommendation", ""),
                        references=json_result.get("references"),
                    )
                )

                if rich_output:
                    formatted_msg = format_semantic_error(
                        rule=rule,
                        result=result,
                        compact=compact,
                        severity=severity,
                    )
                    print(formatted_msg, file=sys.stderr)
                if blocking:
                    semantic_errors.append(f"Rule {rule_id}: {rule.description}")

        self.semantic_results = structured_results
        if semantic_errors:
            if rich_output:
                print(
                    format_validation_summary(
                        syntax_passed=True,
                        semantic_passed=False,
                        file_count=self.file_count,
                        semantic_errors=structured_results,
                        fail_on=threshold,
                        suppressed=self.suppressed,
                        unused_ignores=self.unused_ignores,
                        template_count=self.template_count,
                        warning_count=len(self.template_warnings)
                        + len(self.variable_warnings),
                    ),
                    file=sys.stderr,
                )

            raise SemanticValidationError(semantic_errors, structured_results)

    def run_rules(self, data: Any) -> list[RuleResult]:
        """Run every rule on the data, without printing or raising.

        A rule raising an exception, e.g. on incomplete data, does not stop
        the others: its result holds the exception. Ignore comments are not
        applied, see :class:`nac_validate.ignores.IgnoreMatcher`.

        Args:
            data: Merged data model

        Returns:
            One result per rule, in the order of ``rules``
        """
        results: list[RuleResult] = []
        for rule_id, rule in self.rules.items():
            logger.info("Verifying rule id %s", rule_id)
            result = RuleResult(rule_id, self.rule_severity(rule_id))
            try:
                if len(signature(rule.match).parameters) == 1:
                    violations = rule.match(data)
                else:
                    violations = rule.match(data, self.schema)
            except Exception as e:  # reported with the rule, see the docstring
                result.error = e
            else:
                result.violations = (
                    violations
                    if isinstance(violations, list)
                    else list(violations or [])
                )
            results.append(result)
        return results

    def _apply_ignore_comments(
        self, input_paths: Sequence[Path | str], raw_results: dict[str, list[Any]]
    ) -> None:
        """Remove violations exempted by ignore comments in the data files.

        Rules left without violations are removed from ``raw_results``.
        """
        comments = scan(input_paths) if input_paths else []
        if not comments:
            return
        matcher = IgnoreMatcher(comments)
        for rule_id in list(raw_results):
            kept, suppressed = matcher.suppress(rule_id, raw_results[rule_id])
            if not suppressed:
                continue
            self.suppressed += suppressed
            if kept:
                raw_results[rule_id] = kept
            else:
                del raw_results[rule_id]
        self.unused_ignores = matcher.unused()
        logger.info(
            "Ignore comments: %d in data files, %d violation(s) suppressed, "
            "%d file(s) read again to resolve them",
            len(comments),
            len(self.suppressed),
            len(matcher.parsed_files),
        )

    def rule_severity(self, rule_id: str) -> str:
        """Severity of a rule: set by ``overrides.yaml`` or declared by the rule.

        A declared severity other than HIGH, MEDIUM or LOW counts as HIGH.
        """
        return self.severities.get(rule_id) or rule_severity(self.rules[rule_id])

    def print_success_summary(self) -> None:
        """Print validation success summary to stderr."""
        print(
            format_validation_summary(
                syntax_passed=True,
                semantic_passed=True,
                file_count=self.file_count,
                semantic_errors=self.semantic_results,
                fail_on=self.fail_on,
                suppressed=self.suppressed,
                unused_ignores=self.unused_ignores,
                template_count=self.template_count,
                warning_count=len(self.template_warnings) + len(self.variable_warnings),
            ),
            file=sys.stderr,
        )

    def write_output(self, input_paths: Sequence[Path | str], path: Path) -> None:
        """Write loaded YAML data to output file, with the leading keys of list
        items first (see ``order_keys``)."""
        data = self.data
        if data is None:
            data = self._load_data_from_paths(input_paths)
        write_yaml_file(order_keys(data), path)


# Leading key order of the items of a ``devices`` list in the output
_DEVICE_KEY_ORDER = ("name", "url", "managed", "configuration", "cli_templates")

# Candidates for the leading key of a list item in the output (the first one
# present goes first), the keys commonly used as primary key of list items.
# vrf goes last, as items keyed by ip or prefix may also have a vrf.
_LIST_ITEM_LEADING_KEYS = (
    "id",
    "order",
    "sequence",
    "seq",
    "sequence_number",
    "sequence_id",
    "name",
    "number",
    "ip",
    "address",
    "prefix",
    "vrf",
)


def _ordered_map_keys(
    value: Mapping[Any, Any], parent_key: Any, in_list: bool
) -> list[Any]:
    """The keys of a map in output order: for list items a leading key goes
    first: for the items of a ``devices`` list the keys of
    ``_DEVICE_KEY_ORDER`` (if present), otherwise the first present of
    ``_LIST_ITEM_LEADING_KEYS``. The other keys keep their order."""
    leading: list[Any] = []
    if in_list:
        if parent_key == "devices":
            leading = [k for k in _DEVICE_KEY_ORDER if k in value]
        if not leading:
            leading = [k for k in _LIST_ITEM_LEADING_KEYS if k in value][:1]
    rest = [k for k in value if k not in leading]
    return leading + rest


def order_keys(data: Any, parent_key: Any = None, in_list: bool = False) -> Any:
    """Copy of data with list items starting with the same keys as in the
    output of the Terraform utils provider's ``yaml_encode``: the first present
    of ``id``, ``order``, ``sequence``, ``seq``, ``sequence_number``,
    ``sequence_id``, ``name``, ``number``, ``ip``, ``address``, ``prefix`` and
    ``vrf``, and for items of a ``devices`` list ``name``, ``url``,
    ``managed``, ``configuration`` and ``cli_templates``. All other keys keep
    their order."""
    if isinstance(data, Mapping):
        return {
            k: order_keys(data[k], k)
            for k in _ordered_map_keys(data, parent_key, in_list)
        }
    if isinstance(data, list):
        return [order_keys(item, parent_key, True) for item in data]
    return data


# A segment of a data path, e.g. ``templates``, ``[name=l2]`` or ``[2]``
_PATH_SEGMENT = re.compile(r"\[(\d+)\]|\[([^=\]]+)=([^\]]*)\]|([^.\[\]]+)")


def _path_depth(data: Any, path: str) -> int:
    """The number of segments of a data path (see ``VariableFinding``) that
    exist in data."""
    depth = 0
    current = data
    for m in _PATH_SEGMENT.finditer(path):
        index, key, value, name = m.groups()
        if index is not None:
            if not isinstance(current, list) or int(index) >= len(current):
                break
            current = current[int(index)]
        elif key is not None:
            if not isinstance(current, list):
                break
            current = next(
                (
                    item
                    for item in current
                    if isinstance(item, Mapping) and str(item.get(key)) == value
                ),
                None,
            )
            if current is None:
                break
        else:
            if not isinstance(current, Mapping) or name not in current:
                break
            current = current[name]
        depth += 1
    return depth


def _defining_file(
    path: str, files: Sequence[Path], loaded: dict[Path, Any]
) -> str | None:
    """The file that defines most of a data path, e.g. the file of the template
    of ``nxos.templates[name=l2].variable_schema``; the first one of equals.
    None if no file defines more than its first segment. loaded caches the
    data of the files."""
    best: str | None = None
    best_depth = 1
    for file in files:
        if file not in loaded:
            try:
                loaded[file] = load_yaml_files([file], typ="safe")
            except (MarkedYAMLError, OSError):  # reported by the syntax check
                loaded[file] = None
        depth = _path_depth(loaded[file], path)
        if depth > best_depth:
            best, best_depth = str(file), depth
    return best
