# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Daniel Schmidt

"""Variable schemas (``variable_schema``) of templates, device groups and global.

A ``variable_schema`` declares the template variables a template uses, or the
variables every device of a device group (or of the model, for ``global``)
must have. String entries are variables, as one-line Yamale expressions, and
map entries are includes for structured values, local to their schema::

    nxos:
      templates:
        - name: bgp_peers
          type: file
          file: templates/bgp_peers.yaml.tftpl
          variables:                    # defaults, lowest precedence
            peers: []
          variable_schema:
            peers: list(include('peer'))
            peer:
              ip: ip()
              asn: int(min=1, max=4294967295)

The check is independent of the architecture: device models have
``<arch>.templates`` (a list), ``global``, ``device_groups``, ``devices`` and
``template_instances``; Meraki has ``meraki.templates.networks`` and
``meraki.templates.devices`` (and template inheritance). Data without
``variable_schema`` is not checked at all.

Static checks, for every architecture:

- the expressions parse and the includes resolve (errors); unused includes
  and declared variables a template does not use are warnings
- template defaults (the ``variables`` of a template) have the declared types
- a template only uses the variables it declares (errors): references are
  found by a conservative scan of ``${...}`` and ``%{...}``, which can miss a
  reference but never reports a false one
- Meraki: network and device variables that no applied template declares,
  and a child template declaring a variable of a parent with another type,
  are warnings

Resolved checks, for device models: the variables a template sees where it is
applied (the device variables, deep merged over global, the device groups
and the device, with the template defaults below them, and the instance and
item variables of template instances) are validated against its schema, and
the resolved variables of every device against the schemas of ``global`` and
its device groups. Instance and item variables a template does not declare
are errors. Each distinct set of values of the declared variables is
validated once.

Values only known when rendering are not checked: values with ``${...}`` or
``%{...}``, and strings that convert to a declared ``int``, ``num`` or
``bool`` (e.g. of ``!env`` tags, which are resolved to strings when loading).
"""

from __future__ import annotations

import copy
import json
import re
import warnings
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from yamale.schema import Schema
from yamale.validators import Validator

from .tftpl import _CLOSE, _directive_keyword, _expression_end, _string_end

VARIABLE_SCHEMA = "variable_schema"

#: Variables the renderer adds, which cannot be declared
BUILTIN_VARIABLES = frozenset({"GLOBAL", "DEVICES", "DEVICE", "ITEMS"})

Severity = Literal["error", "warning"]


@dataclass(frozen=True)
class VariableFinding:
    """A problem of variables, at a path of the data, e.g.
    ``nxos.templates[name=l2].variable_schema.vni``."""

    path: str
    message: str
    severity: Severity = "error"


# --- Merging ------------------------------------------------------------------


def _shape(value: Any) -> str:
    if isinstance(value, Mapping):
        return "map"
    if isinstance(value, list):
        return "list"
    return "scalar"


def merge_variables(
    base: Mapping[str, Any] | None, overlay: Mapping[str, Any] | None
) -> tuple[dict[str, Any], list[str]]:
    """Deep merge ``overlay`` onto ``base`` like the renderer does.

    Maps are merged recursively, every other value of ``overlay`` (lists,
    scalars, ``None``) replaces the value of ``base``, and ``None`` is replaced
    by any value. A variable that is a different kind of value (map, list or
    scalar) in both is a conflict; its value is the one of ``base``.

    Returns:
        The merged variables, sharing unmodified values with the inputs, and
        the conflicts (``variable "a.b" (map vs scalar)``), sorted
    """
    conflicts: list[str] = []
    merged = _merge(base or {}, overlay or {}, "", conflicts)
    return merged, sorted(conflicts)


def _merge(
    base: Mapping[str, Any],
    overlay: Mapping[str, Any],
    path: str,
    conflicts: list[str],
) -> dict[str, Any]:
    result = dict(base)
    for key, value in overlay.items():
        lower = result.get(key)
        if lower is None or value is None:
            result[key] = value
            continue
        child = f"{path}.{key}" if path else str(key)
        if isinstance(lower, Mapping) and isinstance(value, Mapping):
            result[key] = _merge(lower, value, child, conflicts)
            continue
        if _shape(lower) != _shape(value):
            conflicts.append(f'variable "{child}" ({_shape(lower)} vs {_shape(value)})')
            continue
        result[key] = value
    return result


def _conflict_message(conflicts: Sequence[str]) -> str:
    return "conflicting types for " + ", ".join(conflicts)


# --- Schemas ------------------------------------------------------------------


def _walk_validators(node: Any) -> Iterator[Validator]:
    """The validators of a schema node, nested ones included."""
    if isinstance(node, Validator):
        yield node
        for child in getattr(node, "validators", ()) or ():
            yield from _walk_validators(child)
        for value in node.kwargs.values():
            if isinstance(value, Validator):
                yield from _walk_validators(value)
    elif isinstance(node, Mapping):
        for value in node.values():
            yield from _walk_validators(value)
    elif isinstance(node, (list, tuple)):
        for value in node:
            yield from _walk_validators(value)


def _included(node: Any) -> set[str]:
    """The names of the includes a schema node references."""
    return {
        str(v.args[0]) for v in _walk_validators(node) if v.tag == "include" and v.args
    }


_TYPE_ERROR = re.compile(
    r"^(?P<path>.*): '(?P<value>.*)' is not a (?P<type>int|num|bool)\.$"
)


def _converts(value: str, type_: str) -> bool:
    """Whether the renderer converts a string to the declared type."""
    text = value.strip()
    if type_ == "bool":
        return text.lower() in ("true", "false")
    try:
        number = float(text)
    except ValueError:
        return False
    return type_ == "num" or number.is_integer()


class VariableSchema:
    """A parsed ``variable_schema``: its variables and includes.

    Entries that don't parse are reported in ``findings`` and left out, so the
    rest is still checked.
    """

    def __init__(self, path: str, raw: Any, owner: str) -> None:
        self.path = path
        #: Who declares the variables, for messages, e.g. ``template "l2"``
        self.owner = owner
        self.expressions: dict[str, str] = {}
        self.includes: dict[str, Mapping[str, Any]] = {}
        self.validators: dict[str, Validator] = {}
        self.findings: list[VariableFinding] = []
        self.schema: Schema | None = None
        with warnings.catch_warnings():
            # Regexes are written as in schema.yaml (e.g. '^\d+$'), whose
            # invalid escape sequences are not reported either (a
            # DeprecationWarning before Python 3.12)
            for category in (SyntaxWarning, DeprecationWarning):
                warnings.filterwarnings(
                    action="ignore",
                    category=category,
                    message=r".*invalid escape sequence.*",
                )
            self._parse(path, raw)

    def _parse(self, path: str, raw: Any) -> None:
        if not isinstance(raw, Mapping):
            self._error(path, "must be a map of variables and includes")
            return
        for name, entry in raw.items():
            name = str(name)
            entry_path = f"{path}.{name}"
            if name in BUILTIN_VARIABLES:
                self._error(
                    entry_path,
                    f'"{name}" is a built-in variable and cannot be declared',
                )
            elif isinstance(entry, str):
                try:
                    parsed = Schema({name: entry}, name=path)
                except SyntaxError as e:
                    self._error(entry_path, _syntax_message(e))
                    continue
                self.expressions[name] = entry
                self.validators[name] = parsed._schema[name]
            elif isinstance(entry, Mapping):
                try:
                    Schema(copy.deepcopy(dict(entry)), name=f"{path}.{name}")
                except SyntaxError as e:
                    self._error(entry_path, _syntax_message(e))
                    continue
                self.includes[name] = entry
            else:
                self._error(
                    entry_path,
                    "must be a Yamale expression (a variable) or a map (an include)",
                )
        schema = Schema(dict(self.expressions), name=path)
        if self.includes:
            # Yamale replaces the expressions of nested maps in place
            schema.add_include(
                {k: copy.deepcopy(dict(v)) for k, v in self.includes.items()}
            )
        self.schema = schema
        self._check_includes()

    @property
    def variables(self) -> set[str]:
        """The declared variables (not the includes)."""
        return set(self.expressions)

    def _error(self, path: str, message: str) -> None:
        self.findings.append(VariableFinding(path, message))

    def _check_includes(self) -> None:
        used: set[str] = set()
        for name, validator in self.validators.items():
            for include in sorted(_included(validator)):
                used.add(include)
                self._check_include(f"{self.path}.{name}", include)
        # Includes referenced by used includes, transitively
        pending = list(used & set(self.includes))
        includes = self.schema.includes if self.schema is not None else {}
        while pending:
            include = pending.pop()
            nested = includes[include]._schema
            for child in sorted(_included(nested)):
                self._check_include(f"{self.path}.{include}", child)
                if child in self.includes and child not in used:
                    used.add(child)
                    pending.append(child)
        for include in sorted(set(self.includes) - used):
            self.findings.append(
                VariableFinding(
                    f"{self.path}.{include}",
                    f'include "{include}" is not used',
                    "warning",
                )
            )

    def _check_include(self, path: str, include: str) -> None:
        if include in self.includes:
            return
        if include in self.expressions:
            self._error(path, f'"{include}" is a variable, not an include')
        else:
            self._error(
                path, f'include "{include}" is not defined in the variable_schema'
            )

    def check(self, values: Mapping[str, Any], *, required: bool = True) -> list[str]:
        """Validate the values of declared variables (other keys are ignored).

        Args:
            values: Variables by name
            required: Report declared variables that are missing, also within
                structured values; off for values written at one level (e.g.
                template defaults), which other levels may complete

        Returns:
            Messages, e.g. ``variable "vni": Required field missing``
        """
        if self.schema is None:
            return []
        data = {k: values[k] for k in self.expressions if k in values}
        result = self.schema.validate(data, self.path, True)
        messages = []
        for error in result.errors:
            text = str(error)
            if "${" in text or "%{" in text:
                continue  # only known when rendering
            if not required and text.endswith("Required field missing"):
                continue
            match = _TYPE_ERROR.match(text)
            if match and _converts(match["value"], match["type"]):
                continue  # converted when rendering, e.g. an !env tag
            path, _, message = text.partition(": ")
            path = path.rstrip()  # Yamale writes "path : 'x' is not a map"
            if message == "Required field missing":
                messages.append(f'variable "{path}" is required')
            else:
                messages.append(f'variable "{path}": {message}' if message else text)
        return messages


def _syntax_message(error: SyntaxError) -> str:
    message = str(error)
    # Drop Yamale's node suffix, the path is reported separately
    return re.sub(r"\s*at node '[^']*'\s*$", "", message).strip()


# --- References ---------------------------------------------------------------

_KEYWORDS = frozenset({"true", "false", "null", "for", "in", "if", "else"})
_TOKEN = re.compile(
    r"""
    (?P<space>\s+)
    | (?P<ident>[A-Za-z_][A-Za-z0-9_-]*)
    | (?P<number>[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)
    | (?P<op>==|!=|<=|>=|&&|\|\||=>|\.\.\.|[-+*/%<>!?:.,()\[\]{}=])
    """,
    re.VERBOSE,
)
_FOR_DIRECTIVE = re.compile(
    r"^for\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:,\s*([A-Za-z_][A-Za-z0-9_]*))?\s+in\s+(.+)$",
    re.DOTALL,
)
_SET_DIRECTIVE = re.compile(
    r"^set\s+([A-Za-z_][A-Za-z0-9_-]*)\s*=(?!=)\s*(\S.*)$",
    re.DOTALL,
)


@dataclass
class References:
    """Root variable names referenced by templates, and whether every
    expression could be scanned (otherwise some references may be missing)."""

    names: set[str] = field(default_factory=set)
    complete: bool = True

    def add(self, other: References) -> None:
        self.names |= other.names
        self.complete = self.complete and other.complete


def scan_template(text: str, bound: frozenset[str] = frozenset()) -> References:
    """Find the root variable names a template text references.

    ``bound`` are names bound around the text, e.g. by enclosing ``for``
    loops. Function names, attributes (``a.b``), object keys, loop variables,
    names bound by ``%{ set name = ... }`` (until the end of the enclosing
    ``if`` or ``else`` branch, ``for`` body or template) and keywords are not
    references. An expression that can't be scanned is skipped (and the
    result marked incomplete), and so is the rest of a template whose
    ``%{ for }``, ``%{ set }`` or block structure can't be scanned.
    """
    refs = References()
    if "${" not in text and "%{" not in text:
        return refs
    # Names bound per enclosing block: the template, then the open if and for
    # directives (loop variables and set names)
    frames: list[tuple[str, set[str]]] = [("template", set())]
    i, n = 0, len(text)
    while i < n:
        if text.startswith(("$${", "%%{"), i):
            i += 3
            continue
        if not text.startswith(("${", "%{"), i):
            i += 1
            continue
        end = _expression_end(text, i + 2)
        if end < 0:
            refs.complete = False
            return refs
        body = text[i + 2 : end - 1].strip()
        body = body.removeprefix("~").removesuffix("~").strip()
        current = bound.union(*(names for _, names in frames))
        if text[i] == "$":
            refs.add(scan_expression(body, current))
        else:
            keyword = _directive_keyword(body)
            if keyword == "for":
                match = _FOR_DIRECTIVE.match(body)
                if not match:
                    refs.complete = False
                    return refs
                refs.add(scan_expression(match[3], current))
                frames.append(("for", {n for n in (match[1], match[2]) if n}))
            elif keyword == "if":
                refs.add(scan_expression(body[2:], current))
                frames.append(("if", set()))
            elif keyword == "set":
                match = _SET_DIRECTIVE.match(body)
                if not match:
                    refs.complete = False
                    return refs
                # The expression is evaluated before the name is bound
                refs.add(scan_expression(match[2], current))
                frames[-1][1].add(match[1])
            elif keyword == "else":
                if frames[-1][0] != "if":
                    refs.complete = False
                    return refs
                frames[-1] = ("if", set())
            elif keyword in _CLOSE:
                if frames[-1][0] != _CLOSE[keyword]:
                    refs.complete = False
                    return refs
                frames.pop()
            else:
                refs.complete = False
                return refs
        i = end
    return refs


def scan_expression(expression: str, bound: frozenset[str] = frozenset()) -> References:
    """Find the root variable names an HCL expression references, see
    :func:`scan_template`."""
    refs = References()
    tokens: list[tuple[str, str]] = []
    i, n = 0, len(expression)
    while i < n:
        if expression[i] == '"':
            end = _string_end(expression, i + 1)
            if end < 0:
                return References(set(), False)
            # A string is a template itself
            inner = expression[i + 1 : end - 1]
            tokens.append(("string", inner))
            i = end
            continue
        if expression.startswith(("<<", "//", "/*"), i):
            return References(set(), False)  # a heredoc or a comment
        match = _TOKEN.match(expression, i)
        if not match:
            return References(set(), False)  # e.g. a # comment
        kind = match.lastgroup or ""
        if kind != "space":
            tokens.append((kind, match.group()))
        i = match.end()
    # Names bound by for expressions ([for x in xs : ...], {for k, v in m : ...})
    local = set(bound)
    for index, (kind, value) in enumerate(tokens):
        if kind == "ident" and value == "for":
            for kind2, value2 in tokens[index + 1 :]:
                if kind2 == "ident" and value2 == "in":
                    break
                if kind2 == "ident":
                    local.add(value2)
    brackets: list[str] = []
    for index, (kind, value) in enumerate(tokens):
        if kind == "string":
            refs.add(scan_template(value, frozenset(local)))
            continue
        if kind == "op" and value in "([{":
            brackets.append(value)
            continue
        if kind == "op" and value in ")]}":
            if brackets:
                brackets.pop()
            continue
        if kind != "ident" or value in _KEYWORDS or value in local:
            continue
        previous = tokens[index - 1][1] if index > 0 else ""
        following = tokens[index + 1][1] if index + 1 < len(tokens) else ""
        if previous == ".":
            continue  # an attribute
        if following == "(":
            continue  # a function
        if (
            brackets
            and brackets[-1] == "{"
            and previous in ("{", ",")
            and following in ("=", ":")
        ):
            continue  # an object key
        if "-" in value:
            refs.complete = False  # HCL allows dashes in names: unclear
            continue
        refs.names.add(value)
    return refs


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def template_references(template: Mapping[str, Any]) -> References:
    """The variables the content of a template references. File templates
    are not part of the data, so their references are unknown."""
    refs = References()
    kind = template.get("type")
    if kind == "model":
        configuration = template.get("configuration")
        if isinstance(configuration, Mapping):
            # templates and variables within the configuration are ignored
            configuration = {
                k: v
                for k, v in configuration.items()
                if k not in ("templates", "variables")
            }
        for text in _strings(configuration):
            refs.add(scan_template(text))
    elif kind == "cli":
        content = template.get("content")
        if isinstance(content, str):
            refs.add(scan_template(content))
    else:
        refs.complete = False
    return refs


# --- Paths --------------------------------------------------------------------


def _item(entry: Any, index: int, key: str = "name") -> str:
    if isinstance(entry, Mapping) and entry.get(key) is not None:
        return f"[{key}={entry[key]}]"
    return f"[{index}]"


def _named(items: Any) -> list[tuple[int, Mapping[str, Any]]]:
    if not isinstance(items, list):
        return []
    return [(i, item) for i, item in enumerate(items) if isinstance(item, Mapping)]


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _names(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v) for v in value if isinstance(v, (str, int))]


# --- Template checks ----------------------------------------------------------


def _check_defaults(
    schema: VariableSchema, defaults: Any, path: str, findings: list[VariableFinding]
) -> None:
    """Template defaults have the declared types; other levels may complete
    them, so missing values are not reported."""
    for name, value in _mapping(defaults).items():
        if name not in schema.expressions:
            continue
        for message in schema.check({name: value}, required=False):
            findings.append(VariableFinding(f"{path}.{name}", message))


def _check_references(
    schema: VariableSchema,
    refs: References,
    declared: set[str],
    used_elsewhere: set[str],
    complete: bool,
    findings: list[VariableFinding],
) -> None:
    """Undeclared references are errors, unused declarations warnings (only
    if every reference is known)."""
    for name in sorted(refs.names - declared - BUILTIN_VARIABLES):
        findings.append(
            VariableFinding(
                schema.path,
                f'{schema.owner} uses variable "{name}", which its variable_schema does not declare',
            )
        )
    if complete:
        for name in sorted(schema.variables - refs.names - used_elsewhere):
            findings.append(
                VariableFinding(
                    f"{schema.path}.{name}",
                    f'variable "{name}" is declared but not used by {schema.owner}',
                    "warning",
                )
            )


# --- Device models ------------------------------------------------------------


@dataclass
class _Pending:
    """A distinct set of values to validate, and where it applies."""

    schema: VariableSchema
    values: dict[str, Any]
    places: dict[str, list[str]] = field(default_factory=dict)


class _DeviceModel:
    """Variable schemas of a device model (``<arch>.templates`` is a list)."""

    def __init__(self, arch: str, section: Mapping[str, Any]) -> None:
        self.arch = arch
        self.section = section
        self.findings: list[VariableFinding] = []
        self.templates: dict[str, tuple[int, Mapping[str, Any]]] = {}
        for index, template in _named(section.get("templates")):
            if isinstance(template.get("name"), str):
                self.templates[template["name"]] = (index, template)
        self.global_ = _mapping(section.get("global"))
        self.groups = _named(section.get("device_groups"))
        self.devices = _named(section.get("devices"))
        self.instances = _named(section.get("template_instances"))
        self.schemas: dict[str, VariableSchema] = {}
        self._group_vars: dict[tuple[int, ...], tuple[dict[str, Any], list[str]]] = {}
        self._pending: dict[tuple[int, str], _Pending] = {}

    def has_schemas(self) -> bool:
        return (
            VARIABLE_SCHEMA in self.global_
            or any(VARIABLE_SCHEMA in g for _, g in self.groups)
            or any(VARIABLE_SCHEMA in t for _, t in self.templates.values())
        )

    def check(self) -> list[VariableFinding]:
        if not self.has_schemas():
            return []
        self._parse()
        self._check_templates()
        self._check_instance_variables()
        self._resolve()
        self._validate_pending()
        return self.findings

    def _parse(self) -> None:
        for name, (_, template) in self.templates.items():
            if VARIABLE_SCHEMA in template:
                path = f"{self.arch}.templates[name={name}].{VARIABLE_SCHEMA}"
                self.schemas[name] = VariableSchema(
                    path, template[VARIABLE_SCHEMA], f'template "{name}"'
                )
        for schema in self.schemas.values():
            self.findings += schema.findings
        if VARIABLE_SCHEMA in self.global_:
            self.global_schema = VariableSchema(
                f"{self.arch}.global.{VARIABLE_SCHEMA}",
                self.global_[VARIABLE_SCHEMA],
                "global",
            )
            self.findings += self.global_schema.findings
        else:
            self.global_schema = None
        self.group_schemas: dict[int, VariableSchema] = {}
        for index, group in self.groups:
            if VARIABLE_SCHEMA in group:
                schema = VariableSchema(
                    f"{self.arch}.device_groups{_item(group, index)}.{VARIABLE_SCHEMA}",
                    group[VARIABLE_SCHEMA],
                    f'device group "{group.get("name")}"',
                )
                self.group_schemas[index] = schema
                self.findings += schema.findings

    def _check_templates(self) -> None:
        for name, schema in self.schemas.items():
            index, template = self.templates[name]
            path = f"{self.arch}.templates[name={name}]"
            _check_defaults(
                schema, template.get("variables"), f"{path}.variables", self.findings
            )
            refs = template_references(template)
            _check_references(
                schema, refs, schema.variables, set(), refs.complete, self.findings
            )

    def _check_instance_variables(self) -> None:
        """Instance and item variables belong to one template: a name it
        doesn't declare is an error."""
        for index, instance in self.instances:
            schema = self.schemas.get(str(instance.get("template")))
            if schema is None:
                continue
            path = f"{self.arch}.template_instances{_item(instance, index)}"
            levels = [(f"{path}.variables", instance.get("variables"))]
            for item_index, item in _named(instance.get("items")):
                levels.append(
                    (
                        f"{path}.items{_item(item, item_index)}.variables",
                        item.get("variables"),
                    )
                )
            for level_path, variables in levels:
                for name in _mapping(variables):
                    if name not in schema.variables:
                        self.findings.append(
                            VariableFinding(
                                f"{level_path}.{name}",
                                f'variable "{name}" is not declared by the variable_schema of {schema.owner}',
                            )
                        )

    def _member(self, device: Mapping[str, Any], group: Mapping[str, Any]) -> bool:
        return group.get("name") in _names(device.get("device_groups")) or device.get(
            "name"
        ) in _names(group.get("devices"))

    def _device_variables(
        self, device: Mapping[str, Any], groups: list[tuple[int, Mapping[str, Any]]]
    ) -> tuple[dict[str, Any], list[str]]:
        """Global, device group and device variables, deep merged."""
        key = tuple(i for i, _ in groups)
        if key not in self._group_vars:
            variables: dict[str, Any] = dict(_mapping(self.global_.get("variables")))
            conflicts: list[str] = []
            for _, group in groups:
                variables, found = merge_variables(
                    variables, _mapping(group.get("variables"))
                )
                conflicts += found
            self._group_vars[key] = (variables, conflicts)
        variables, conflicts = self._group_vars[key]
        variables, found = merge_variables(variables, _mapping(device.get("variables")))
        return variables, conflicts + found

    def _resolve(self) -> None:
        instances_by_device: dict[str, list[tuple[int, Mapping[str, Any]]]] = {}
        group_members = {
            index: {str(d.get("name")) for _, d in self.devices if self._member(d, g)}
            for index, g in self.groups
        }
        for index, instance in self.instances:
            if str(instance.get("template")) not in self.schemas:
                continue
            for name in self._instance_devices(instance, group_members):
                instances_by_device.setdefault(name, []).append((index, instance))

        for device_index, device in self.devices:
            name = str(device.get("name"))
            groups = [(i, g) for i, g in self.groups if self._member(device, g)]
            variables, conflicts = self._device_variables(device, groups)
            if conflicts:
                self.findings.append(
                    VariableFinding(
                        f"{self.arch}.devices{_item(device, device_index)}.variables",
                        _conflict_message(conflicts),
                    )
                )
                continue
            on = name
            if self.global_schema is not None:
                self._add(
                    self.global_schema, variables, "variable_schema of global", on
                )
            for index, _ in groups:
                if index in self.group_schemas:
                    schema = self.group_schemas[index]
                    self._add(
                        schema, variables, f"variable_schema of {schema.owner}", on
                    )
            for template in _names(self.global_.get("templates")):
                self._apply(template, variables, "global", on)
            for _, group in groups:
                group_vars, found = merge_variables(
                    variables, _mapping(group.get("variables"))
                )
                if not found:
                    for template in _names(group.get("templates")):
                        self._apply(
                            template,
                            group_vars,
                            f'device group "{group.get("name")}"',
                            on,
                        )
            for template in _names(device.get("templates")):
                self._apply(template, variables, "device", on)
            for _, instance in instances_by_device.get(name, []):
                self._apply_instance(instance, variables, name, group_members, on)

    def _instance_devices(
        self, instance: Mapping[str, Any], group_members: dict[int, set[str]]
    ) -> set[str]:
        devices = set(_names(instance.get("devices")))
        for index, group in self.groups:
            if group.get("name") in _names(instance.get("device_groups")):
                devices |= group_members[index]
        return devices

    def _apply_instance(
        self,
        instance: Mapping[str, Any],
        variables: dict[str, Any],
        device: str,
        group_members: dict[int, set[str]],
        on: str,
    ) -> None:
        name = f'template instance "{instance.get("name")}"'
        instance_vars, conflicts = merge_variables(
            variables, _mapping(instance.get("variables"))
        )
        if conflicts:
            return  # reported by the renderer, with the instance
        items = instance.get("items")
        if items is None:
            self._apply(str(instance.get("template")), instance_vars, name, on)
            return
        instance_devices = self._instance_devices(instance, group_members)
        for index, item in _named(items):
            targets = set(_names(item.get("devices")))
            for group_index, group in self.groups:
                if group.get("name") in _names(item.get("device_groups")):
                    targets |= group_members[group_index] & instance_devices
            if (
                item.get("devices") is not None or item.get("device_groups") is not None
            ) and device not in targets:
                continue
            item_vars, conflicts = merge_variables(
                instance_vars, _mapping(item.get("variables"))
            )
            if not conflicts:
                self._apply(
                    str(instance.get("template")),
                    item_vars,
                    f"{name} items{_item(item, index)}",
                    on,
                )

    def _apply(
        self, template: str, variables: dict[str, Any], where: str, on: str
    ) -> None:
        schema = self.schemas.get(template)
        if schema is None:
            return
        _, definition = self.templates[template]
        merged, conflicts = merge_variables(
            _mapping(definition.get("variables")), variables
        )
        if conflicts:
            return  # reported by the renderer
        self._add(schema, merged, f"{schema.owner} applied by {where}", on)

    def _add(
        self, schema: VariableSchema, variables: Mapping[str, Any], where: str, on: str
    ) -> None:
        values = {k: variables[k] for k in schema.expressions if k in variables}
        key = (id(schema), json.dumps(values, sort_keys=True, default=str))
        pending = self._pending.get(key)
        if pending is None:
            pending = self._pending[key] = _Pending(schema, values)
        pending.places.setdefault(where, []).append(on)

    def _validate_pending(self) -> None:
        for pending in self._pending.values():
            messages = pending.schema.check(pending.values)
            if not messages:
                continue
            places = "; ".join(
                f"{where} on {_some(ons)}" for where, ons in pending.places.items()
            )
            for message in messages:
                self.findings.append(
                    VariableFinding(pending.schema.path, f"{places}: {message}")
                )


def _some(devices: list[str], limit: int = 3) -> str:
    """``device "a"`` or ``devices "a", "b" (and 3 more)``."""
    shown = ", ".join(f'"{d}"' for d in devices[:limit])
    if len(devices) > limit:
        shown += f" (and {len(devices) - limit} more)"
    return f"device {shown}" if len(devices) == 1 else f"devices {shown}"


# --- Meraki -------------------------------------------------------------------


class _Meraki:
    """Variable schemas of Meraki templates (``<arch>.templates`` is a map of
    ``networks`` and ``devices`` templates, which can inherit from others)."""

    def __init__(self, arch: str, section: Mapping[str, Any]) -> None:
        self.arch = arch
        self.section = section
        self.findings: list[VariableFinding] = []
        templates = _mapping(section.get("templates"))
        self.kinds: dict[str, dict[str, tuple[int, Mapping[str, Any]]]] = {}
        for kind in ("networks", "devices"):
            by_name: dict[str, tuple[int, Mapping[str, Any]]] = {}
            for index, template in _named(templates.get(kind)):
                name = template.get("name")
                if isinstance(name, str) and name not in by_name:
                    by_name[name] = (index, template)  # the first definition wins
            self.kinds[kind] = by_name
        self.schemas: dict[tuple[str, str], VariableSchema] = {}

    def has_schemas(self) -> bool:
        return any(
            VARIABLE_SCHEMA in t
            for by_name in self.kinds.values()
            for _, t in by_name.values()
        )

    def check(self) -> list[VariableFinding]:
        if not self.has_schemas():
            return []
        for kind, by_name in self.kinds.items():
            for name, (_index, template) in by_name.items():
                if VARIABLE_SCHEMA in template:
                    path = (
                        f"{self.arch}.templates.{kind}[name={name}].{VARIABLE_SCHEMA}"
                    )
                    schema = VariableSchema(
                        path, template[VARIABLE_SCHEMA], f'template "{name}"'
                    )
                    self.schemas[(kind, name)] = schema
                    self.findings += schema.findings
        for kind in self.kinds:
            self._check_templates(kind)
        self._check_unknown_variables()
        return self.findings

    def _ancestors(self, kind: str, name: str) -> list[str]:
        """The templates a template inherits from, transitively."""
        result: list[str] = []
        pending = list(
            reversed(_names(self.kinds[kind].get(name, (0, {}))[1].get("templates")))
        )
        while pending:
            parent = pending.pop()
            if parent in result or parent == name or parent not in self.kinds[kind]:
                continue
            result.append(parent)
            pending += reversed(_names(self.kinds[kind][parent][1].get("templates")))
        return result

    def _check_templates(self, kind: str) -> None:
        by_name = self.kinds[kind]
        ancestors = {name: self._ancestors(kind, name) for name in by_name}
        descendants: dict[str, list[str]] = {name: [] for name in by_name}
        for name, parents in ancestors.items():
            for parent in parents:
                descendants[parent].append(name)
        refs = {name: template_references(t) for name, (_, t) in by_name.items()}
        for name, (_, template) in by_name.items():
            schema = self.schemas.get((kind, name))
            if schema is None:
                continue
            path = f"{self.arch}.templates.{kind}[name={name}]"
            _check_defaults(
                schema, template.get("variables"), f"{path}.variables", self.findings
            )
            # A child's declaration overrides its parents' declarations
            declared = set(schema.variables)
            for parent in ancestors[name]:
                parent_schema = self.schemas.get((kind, parent))
                if parent_schema is None:
                    continue
                declared |= parent_schema.variables
                self._check_overrides(schema, parent_schema, parent)
            # A declaration is used where the family uses the variable: a child
            # overrides it for its parents too. The family are the templates
            # combined with it by inheritance: its parents, the templates
            # inheriting from it and their other parents (siblings)
            family = {*ancestors[name], *descendants[name]}
            for descendant in descendants[name]:
                family.update(ancestors[descendant])
            family.discard(name)
            used_elsewhere: set[str] = set()
            complete = refs[name].complete
            for relative in sorted(family):
                used_elsewhere |= refs[relative].names
                complete = complete and refs[relative].complete
            _check_references(
                schema, refs[name], declared, used_elsewhere, complete, self.findings
            )

    def _check_overrides(
        self, schema: VariableSchema, parent_schema: VariableSchema, parent: str
    ) -> None:
        for name in sorted(schema.variables & parent_schema.variables):
            own = schema.validators[name].tag
            inherited = parent_schema.validators[name].tag
            if own != inherited and {own, inherited} != {"int", "num"}:
                self.findings.append(
                    VariableFinding(
                        f"{schema.path}.{name}",
                        f'variable "{name}" overrides the declaration of template "{parent}" '
                        f"with another type ({own} instead of {inherited})",
                        "warning",
                    )
                )

    def _declared(self, kind: str, names: list[str]) -> set[str] | None:
        """The variables the templates (and their parents) declare, or None if
        one of them has no variable_schema."""
        declared: set[str] = set()
        for name in names:
            if name not in self.kinds[kind]:
                continue
            for template in [name, *self._ancestors(kind, name)]:
                schema = self.schemas.get((kind, template))
                if schema is None:
                    return None
                declared |= schema.variables
        return declared

    def _check_unknown_variables(self) -> None:
        """Network and device variables no applied template declares, if every
        applied template has a variable_schema (warnings)."""
        for d_index, domain in _named(self.section.get("domains")):
            for o_index, org in _named(domain.get("organizations")):
                for n_index, network in _named(org.get("networks")):
                    path = (
                        f"{self.arch}.domains{_item(domain, d_index)}"
                        f".organizations{_item(org, o_index)}.networks{_item(network, n_index)}"
                    )
                    devices = _named(network.get("devices"))
                    # Network variables are also used by the device templates
                    declared = self._declared(
                        "networks", _names(network.get("templates"))
                    )
                    for _, device in devices:
                        device_declared = self._declared(
                            "devices", _names(device.get("templates"))
                        )
                        if declared is not None and device_declared is not None:
                            declared |= device_declared
                        else:
                            declared = None
                    if _names(network.get("templates")) and declared is not None:
                        self._warn_unknown(network, declared, path)
                    for index, device in devices:
                        names = _names(device.get("templates"))
                        device_declared = self._declared("devices", names)
                        if names and device_declared is not None:
                            key = "name" if device.get("name") is not None else "serial"
                            self._warn_unknown(
                                device,
                                device_declared,
                                f"{path}.devices{_item(device, index, key)}",
                            )

    def _warn_unknown(
        self, owner: Mapping[str, Any], declared: set[str], path: str
    ) -> None:
        for name in _mapping(owner.get("variables")):
            if name not in declared:
                self.findings.append(
                    VariableFinding(
                        f"{path}.variables.{name}",
                        f'variable "{name}" is not declared by the variable_schema of any applied template',
                        "warning",
                    )
                )


# --- Entry point --------------------------------------------------------------


def variable_findings(data: Any) -> list[VariableFinding]:
    """Check the variable schemas of the data model, see the module docstring.

    Returns nothing, without resolving any variables, if the data has no
    ``variable_schema``.
    """
    findings: list[VariableFinding] = []
    for arch, section in _mapping(data).items():
        if not isinstance(section, Mapping):
            continue
        if isinstance(section.get("templates"), Mapping):
            findings += _Meraki(str(arch), section).check()
        else:
            findings += _DeviceModel(str(arch), section).check()
    return findings
