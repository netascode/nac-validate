# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Daniel Schmidt

"""Templates (``.tftpl``): YAML with HCL template directives and interpolations.

A file template renders into a part of the data model, e.g. the configuration
of a device. It can only be checked exactly once it is rendered for a device,
but its YAML can be checked before:

- :func:`mask_template` replaces the HCL parts by text of the same length, so
  that every character keeps its line and column. Lines with only directives
  (``%{ if ... }``, ``%{ set ... }``, ``%{ endfor }``) and assertions (``${fail(...)}``) become
  blank, and every interpolation (``${...}``, on its first line) becomes a
  placeholder the template-variable alternative of the schema
  (``regex("^.*[\\$\\%]\\{.*$")``) accepts. It also checks that the
  directives are balanced and that ``set`` directives are well-formed.
- :func:`check_template` validates the masked YAML against the part of the
  schema the template renders into. The body of a loop is checked once, and
  keys repeated in different branches of an ``if`` are no error, nor are
  duplicate items there or duplicates of interpolations.

Not checked: keys made by interpolations (``${name}:``), YAML made by an
interpolation alone on its line (``${indent(2, yamlencode(x))}``, where the
template only parses without it; keys missing beside it are warnings too),
and directives in the middle of a line (left out too if the template only
parses without them); they are reported as warnings.

:func:`template_findings` gives the problems and violations of a template with
their lines and columns, and :func:`find_templates` the templates of paths,
for the CLI.
"""

from __future__ import annotations

import bisect
import os
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from nac_yaml.yaml import node_position
from ruamel.yaml import YAML
from ruamel.yaml.error import MarkedYAMLError

from .schema import KeyPath, schema_at

if TYPE_CHECKING:
    from .validator import Validator

__all__ = [
    "DEFAULT_TEMPLATE_ROOT",
    "TEMPLATE_SUFFIX",
    "Directive",
    "Interpolation",
    "MaskedTemplate",
    "TemplateCheck",
    "TemplateFinding",
    "TemplateProblem",
    "TemplateViolation",
    "check_template",
    "find_templates",
    "include_path",
    "mask_template",
    "template_findings",
]

Severity = Literal["error", "warning"]

#: Suffix of template files, e.g. ``bgp.yaml.tftpl``
TEMPLATE_SUFFIX = ".tftpl"

#: The include templates render into if the module's manifest names none
#: (``templates.file.root``)
DEFAULT_TEMPLATE_ROOT = "device_configuration"

# Directives opening and closing a block
_OPEN = {"if": "endif", "for": "endfor"}
_CLOSE = {"endif": "if", "endfor": "for"}

# A set directive, %{ set name = expression }, binds a name until the end of
# the enclosing if or else branch, for body or template (utils provider 2.7.0)
_SET = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*=(?!=)\s*(.*)$", re.DOTALL)
# Names a set directive cannot bind, as in the renderer
_RESERVED_SET_NAMES = frozenset(
    {"if", "else", "endif", "for", "endfor", "in", "null", "true", "false"}
)
# The keyword of a directive: the name it starts with, as HCL reads it
# (%{if(a)} is an if directive, %{ set=1 } a set directive)
_KEYWORD = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


def _directive_keyword(content: str) -> str:
    """The keyword of the content of a ``%{ ... }``, without ``~`` and
    surrounding whitespace: its leading name, else its first word."""
    match = _KEYWORD.match(content)
    if match:
        return match.group()
    return content.split(None, 1)[0] if content else ""


@dataclass(frozen=True)
class Interpolation:
    """A ``${ ... }`` of a template, with the offsets of its text."""

    start: int
    end: int
    line: int
    column: int
    expression: str


@dataclass(frozen=True)
class Directive:
    """A ``%{ ... }`` of a template, e.g. ``if``, ``else`` or ``endfor``."""

    start: int
    end: int
    line: int
    column: int
    keyword: str
    expression: str


@dataclass(frozen=True)
class TemplateProblem:
    """A problem of a template's HCL parts, at 0-based line and columns."""

    line: int
    column: int
    end_column: int
    message: str
    severity: Severity = "error"


@dataclass(frozen=True)
class MaskedTemplate:
    """A template with its HCL parts masked, see :func:`mask_template`."""

    text: str
    interpolations: tuple[Interpolation, ...] = ()
    directives: tuple[Directive, ...] = ()
    problems: tuple[TemplateProblem, ...] = ()
    # The interpolations left out as assertions (``${fail(...)}``)
    assertions: tuple[Interpolation, ...] = ()


class _Lines:
    """Line and column of offsets of a text."""

    def __init__(self, text: str) -> None:
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]

    def at(self, offset: int) -> tuple[int, int]:
        line = bisect.bisect_right(self.starts, offset) - 1
        return line, offset - self.starts[line]


def _expression_end(text: str, i: int) -> int:
    """The offset after the ``}`` closing an expression starting at ``i``, or
    -1 if it isn't closed. Braces in strings, and strings in nested
    interpolations of strings, are skipped."""
    depth = 1
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i = _string_end(text, i + 1)
            if i < 0:
                return -1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _string_end(text: str, i: int) -> int:
    """The offset after the ``"`` closing a string starting at ``i``, or -1."""
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        if c == "\n":
            return -1
        if text.startswith(("${", "%{"), i) and not text.startswith(
            ("$${", "%%{"), i - 1
        ):
            i = _expression_end(text, i + 2)
            if i < 0:
                return -1
            continue
        i += 1
    return -1


def mask_template(text: str) -> MaskedTemplate:
    """Replace the HCL parts of a template by text of the same length.

    See the module docstring. The result has the same lines and columns as the
    template; problems are unclosed ``${``/``%{``, unbalanced directives, and
    warnings about what can't be checked.
    """
    lines = _Lines(text)
    masked = list(text)
    interpolations: list[Interpolation] = []
    directives: list[Directive] = []
    problems: list[TemplateProblem] = []
    flow = _FlowTracker()
    i = 0
    n = len(text)
    while i < n:
        if text.startswith(("$${", "%%{"), i):
            # Escaped: the literal text ${ or %{
            i += 3
            continue
        if not text.startswith(("${", "%{"), i):
            i = flow.step(text, masked, i)
            continue
        end = _expression_end(text, i + 2)
        line, column = lines.at(i)
        if end < 0:
            kind = text[i : i + 2]
            problems.append(
                TemplateProblem(
                    line, column, column + 2, f"{kind} is not closed with }}"
                )
            )
            break
        content = text[i + 2 : end - 1].strip().strip("~").strip()
        if text[i] == "$":
            interpolations.append(Interpolation(i, end, line, column, content))
            # A value of its own in a flow collection ([${x}], {a: ${x}}) is
            # quoted, as braces end plain values there; elsewhere it stays
            # plain. One of 4 characters (${x}) becomes '${', which the
            # template-variable alternative of the schema accepts as well
            if flow.whole_value(text, masked, i, end):
                if _placeable(text, i, end, 5):
                    _fill_interpolation(text, masked, i, end, '"${', '}"')
                else:
                    _fill_interpolation(text, masked, i, end, "'${", "'")
            else:
                _fill_interpolation(text, masked, i, end, "${", "}")
        else:
            keyword = _directive_keyword(content)
            expression = content[len(keyword) :].strip()
            directives.append(Directive(i, end, line, column, keyword, expression))
            _fill(masked, i, end, " ", " ")
        i = end
    assertions = _assertions(text, interpolations, directives, lines)
    for x in assertions:
        _fill(masked, x.start, x.end, " ", " ")
    problems += _balance(directives, lines)
    problems += _inline_directives(text, [*directives, *assertions], lines)
    problems += _interpolated_keys(text, interpolations, lines)
    return MaskedTemplate(
        "".join(masked),
        tuple(interpolations),
        tuple(directives),
        tuple(problems),
        tuple(assertions),
    )


def _fill(masked: list[str], start: int, end: int, first: str, last: str) -> None:
    """Replace the characters from start to end, but newlines, keeping their number."""
    for j in range(start, end):
        if masked[j] != "\n":
            masked[j] = "_" if first != " " else " "
    if first != " ":
        masked[start : start + len(first)] = list(first)
        masked[end - len(last) : end] = list(last)


def _placeable(text: str, start: int, end: int, width: int) -> bool:
    """Whether the first line of an interpolation has room for a placeholder."""
    newline = text.find("\n", start, end)
    return (newline if newline >= 0 else end) - start >= width


def _fill_interpolation(
    text: str, masked: list[str], start: int, end: int, first: str, last: str
) -> None:
    """Mask an interpolation, one over several lines on its first line.

    The lines it continues on become blank, so that what follows it keeps its
    indentation: ``${join(",",`` and ``  [a, b])}`` become ``${________}``
    and a blank line.
    """
    newline = text.find("\n", start, end)
    if newline >= 0 and newline - start >= len(first) + len(last):
        _fill(masked, start, newline, first, last)
        _fill(masked, newline, end, " ", " ")
    else:
        _fill(masked, start, end, first, last)


def _assertions(
    text: str,
    interpolations: list[Interpolation],
    directives: list[Directive],
    lines: _Lines,
) -> list[Interpolation]:
    """The ``${fail(...)}`` of lines with nothing else but directives, e.g.
    ``%{ if x < 0 }${fail("x is negative")}%{ endif }``, or alone on their
    line, e.g. in the branch of an ``if`` on the lines around it. A comment may
    follow them, and they may continue on further lines.

    They render to nothing or stop rendering, so they are left out like the
    directives.
    """
    found: list[Interpolation] = []
    candidate_lines = {d.line for d in directives} | {
        x.line for x in interpolations if x.expression.startswith("fail(")
    }
    for line in sorted(candidate_lines):
        start = lines.starts[line]
        end = _line_end(text, start)
        # The parts starting on the line, and on the lines they continue on
        while True:
            parts: list[Interpolation | Directive] = [
                *(x for x in interpolations if start <= x.start < end),
                *(d for d in directives if start <= d.start < end),
            ]
            last = max((p.end for p in parts), default=end)
            if last <= end:
                break
            end = _line_end(text, last)
        on_line = [p for p in parts if isinstance(p, Interpolation)]
        if not on_line or not all(x.expression.startswith("fail(") for x in on_line):
            continue
        rest = list(text[start:end])
        for part in parts:
            for j in range(part.start - start, part.end - start):
                rest[j] = " "
        if re.fullmatch(r"(#.*)?", "".join(rest).strip()):
            found += [x for x in on_line if x not in found]
    return found


def _line_end(text: str, offset: int) -> int:
    """The offset after the line an offset is on, including its newline."""
    newline = text.find("\n", offset)
    return newline + 1 if newline >= 0 else len(text)


class _FlowTracker:
    """Whether the YAML of a template is in a flow collection (``[...]``,
    ``{...}``), following it character by character outside the HCL parts.

    Brackets in quoted scalars and comments are skipped, and a bracket only
    opens a collection where a value starts (``a: [``, ``- {``), not within a
    plain scalar (``a: x[0]``).
    """

    def __init__(self) -> None:
        self.depth = 0
        self.quote: str | None = None
        self.comment = False

    def step(self, text: str, masked: list[str], i: int) -> int:
        """Follow the character at ``i``, returning the offset of the next one."""
        c = text[i]
        if c == "\n":
            self.comment = False
        elif self.comment:
            pass
        elif self.quote == '"':
            if c == "\\":
                return i + 2
            if c == '"':
                self.quote = None
        elif self.quote == "'":
            if c == "'":
                if text.startswith("''", i):
                    return i + 2
                self.quote = None
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n"):
            self.comment = True
        elif c in "\"'" and _value_start(masked, i):
            self.quote = c
        elif c in "[{" and (self.depth > 0 or _value_start(masked, i)):
            self.depth += 1
        elif c in "]}" and self.depth > 0:
            self.depth -= 1
        return i + 1

    def whole_value(self, text: str, masked: list[str], start: int, end: int) -> bool:
        """Whether an interpolation is a whole item or value of a flow
        collection, rather than part of a scalar. A key (``{${k}: v}``) is
        not: a colon follows it."""
        if self.depth == 0 or self.quote is not None or self.comment:
            return False
        after = text[end:].lstrip(" \t\r\n")
        return _value_start(masked, start) and after[:1] in (",", "]", "}")


def _value_start(masked: list[str], i: int) -> bool:
    """Whether a YAML value can start at ``i``: at the start of a line, after
    ``[``, ``{`` or ``,`` of a flow collection, or after ``:``, ``-`` or
    ``?`` and a space. Directives before it are masked as spaces."""
    j = i - 1
    while j >= 0 and masked[j] in " \t":
        j -= 1
    if j < 0 or masked[j] in "\n[{,":
        return True
    return masked[j] in ":-?" and j < i - 1


def _balance(directives: list[Directive], lines: _Lines) -> list[TemplateProblem]:
    problems = []
    stack: list[Directive] = []
    for d in directives:
        if d.keyword in _OPEN:
            stack.append(d)
        elif d.keyword == "else":
            if not stack or stack[-1].keyword != "if":
                problems.append(_problem(d, "else without if"))
        elif d.keyword in _CLOSE:
            if stack and stack[-1].keyword == _CLOSE[d.keyword]:
                stack.pop()
            else:
                problems.append(_problem(d, f"{d.keyword} without {_CLOSE[d.keyword]}"))
        elif d.keyword == "set":
            message = _set_problem(d.expression)
            if message is not None:
                problems.append(_problem(d, message))
        else:
            problems.append(
                _problem(
                    d,
                    f"Unknown directive {d.keyword!r}, "
                    "expected if, else, endif, for, endfor or set",
                )
            )
    for d in stack:
        problems.append(_problem(d, f"{d.keyword} without {_OPEN[d.keyword]}"))
    return problems


def _set_problem(expression: str) -> str | None:
    """What is wrong with the ``name = expression`` of a set directive."""
    match = _SET.match(expression)
    if not match:
        return "Invalid set directive, expected %{ set name = expression }"
    if match[1] in _RESERVED_SET_NAMES:
        return (
            f"Invalid set directive, {match[1]!r} is a reserved word and cannot be set"
        )
    if not match[2].strip():
        return "Invalid set directive, missing expression after ="
    return None


def _problem(
    d: Directive | Interpolation, message: str, severity: Severity = "error"
) -> TemplateProblem:
    width = d.end - d.start
    return TemplateProblem(d.line, d.column, d.column + width, message, severity)


# Warning about a line with directives and YAML
_INLINE_DIRECTIVE = "A directive in the middle of a line is not checked"


def _inline_directives(
    text: str, directives: Sequence[Directive | Interpolation], lines: _Lines
) -> list[TemplateProblem]:
    """Warn about directives sharing their line with YAML, which isn't checked
    as rendered. Assertions on the line (``${fail(...)}``) and a comment are no
    YAML."""
    problems = []
    spans: dict[int, list[Directive | Interpolation]] = {}
    for d in directives:
        spans.setdefault(d.line, []).append(d)
    for line, found in spans.items():
        start = lines.starts[line]
        end = lines.starts[line + 1] - 1 if line + 1 < len(lines.starts) else len(text)
        rest = list(text[start:end])
        # Also the parts continuing from lines above
        for d in directives:
            for j in range(max(d.start, start) - start, min(d.end, end) - start):
                rest[j] = " "
        if not re.fullmatch(r"(#.*)?", "".join(rest).strip()):
            problems.append(_problem(found[0], _INLINE_DIRECTIVE, "warning"))
    return problems


def _interpolated_keys(
    text: str, interpolations: list[Interpolation], lines: _Lines
) -> list[TemplateProblem]:
    problems = []
    for x in interpolations:
        before = text[lines.starts[x.line] : x.start]
        after = text[x.end : x.end + 200]
        if re.fullmatch(r"[\s-]*", before) and re.match(r"[^\s:]*\s*:(\s|$)", after):
            problems.append(
                TemplateProblem(
                    x.line,
                    x.column,
                    x.column + x.end - x.start,
                    "A key made by an interpolation is not checked",
                    "warning",
                )
            )
    return problems


@dataclass(frozen=True)
class TemplateViolation:
    """A violation of the schema in a template.

    Attributes:
        path: Path in the template's data, below the template root
        message: What is wrong, with interpolations as they are written
            rather than their placeholders
        note: Why it is only a warning: the value is an interpolation or on
            a line with a directive, so what it renders to may be valid, or
            a missing key may be in YAML left out. Empty for an error.
    """

    path: KeyPath
    message: str
    note: str = ""

    @property
    def placeholder(self) -> bool:
        """Whether it is only a warning."""
        return bool(self.note)


@dataclass(frozen=True)
class TemplateCheck:
    """The result of :func:`check_template`."""

    masked: MaskedTemplate
    #: The masked template parsed in round-trip mode (positions of its keys),
    #: None if it doesn't parse or is empty
    document: Any = None
    violations: list[TemplateViolation] = field(default_factory=list)
    problems: list[TemplateProblem] = field(default_factory=list)


def check_template(
    validator: Validator,
    text: str,
    root: Sequence[str | int] | None,
    *,
    strict: bool = True,
) -> TemplateCheck:
    """Check a template against the part of the schema it renders into.

    Args:
        validator: Validator with the schema
        text: The template
        root: Data path the template renders into, e.g.
            ``("nxos", "devices", 0, "configuration")``, see
            :func:`include_path`; None to only check the HCL parts and the
            YAML, e.g. if the schema has no such part
        strict: Report keys the schema doesn't define

    Returns:
        The masked template, the violations below the root (relative to it)
        and the problems of the HCL parts and of the YAML
    """
    masked = mask_template(text)
    problems = list(masked.problems)
    yaml = YAML(typ="rt")
    # Keys may repeat in different branches of an if
    yaml.allow_duplicate_keys = True
    # If the template only parses without them: interpolations alone on their
    # lines that make YAML, e.g. keys with ${indent(2, yamlencode(x))}, and
    # lines with directives and YAML, which have a warning already (the
    # directives leave the YAML indented as it is not rendered)
    generated: list[Interpolation] = []
    blanked: set[int] = set()
    try:
        document = yaml.load(masked.text)
    except MarkedYAMLError:
        generated = [
            x
            for x in _alone_on_line(text, masked.interpolations)
            if x not in masked.assertions
        ]
        blanked = {p.line for p in masked.problems if p.message == _INLINE_DIRECTIVE}
        try:
            if not generated and not blanked:
                raise
            document = yaml.load(_blank(masked.text, generated, blanked))
        except MarkedYAMLError as e:
            # The error without them, if it isn't theirs
            mark = e.problem_mark or e.context_mark
            line, column = (mark.line, mark.column) if mark is not None else (0, 0)
            message = "; ".join(p for p in (e.context, e.problem) if p) or str(e)
            problems.append(TemplateProblem(line, column, column + 1, message))
            return TemplateCheck(masked, None, [], problems)
        problems += [
            TemplateProblem(
                x.line,
                x.column,
                x.column + x.end - x.start,
                "YAML made by an interpolation is not checked",
                "warning",
            )
            for x in generated
        ]
    if document is None or validator.schema is None or root is None:
        return TemplateCheck(masked, document, [], problems)
    root = tuple(root)
    wrapped = _wrap(validator.schema, root, document)
    # Lines with directives and YAML: what they render to is not checked
    inline = {d.line for d in masked.directives}
    violations = []
    for v in validator.check_file(wrapped, strict=strict):
        path = tuple(v.path)
        if path[: len(root)] != root:
            continue
        below = path[len(root) :]
        # A key made by an interpolation has its own warning
        if any(isinstance(p, str) and "${" in p for p in below):
            continue
        # Duplicates of interpolations can't be told before rendering, nor
        # duplicates in items of different branches of an if
        if v.message.startswith(_DUPLICATE) and (
            "${" in v.message or _across_branches(document, below, masked.directives)
        ):
            continue
        line, _column = _position(document, below)
        # A key the schema doesn't define, or a missing one, is wrong whatever
        # its value renders to, unless YAML left out may have it
        value = v.message not in _KEY_ERRORS
        if value and _is_placeholder(document, below):
            note = _INTERPOLATION_NOTE
        elif value and line in inline:
            note = _DIRECTIVE_NOTE
        elif (generated or blanked) and v.message == _MISSING:
            note = _LEFT_OUT_NOTE
        else:
            note = ""
        message = _unmask(masked, text, line, v.message)
        violations.append(TemplateViolation(below, message, note))
    return TemplateCheck(masked, document, violations, problems)


# Yamale's errors about keys rather than values. A missing key may be made by
# an interpolation that makes YAML
_MISSING = "Required field missing"
_KEY_ERRORS = ("Unexpected element", _MISSING)

# Notes on violations that are only warnings
_INTERPOLATION_NOTE = " (an interpolation: what it renders to is not checked)"
_DIRECTIVE_NOTE = " (beside a directive: what the line renders to is not checked)"
_LEFT_OUT_NOTE = " (it may be in YAML that is not checked)"


def _alone_on_line(
    text: str, interpolations: Sequence[Interpolation]
) -> list[Interpolation]:
    """The interpolations with nothing but whitespace or a comment around them
    on their lines."""
    alone = []
    for x in interpolations:
        before = text[text.rfind("\n", 0, x.start) + 1 : x.start]
        newline = text.find("\n", x.end)
        after = text[x.end : newline if newline >= 0 else len(text)]
        if not before.strip() and re.fullmatch(r"\s*(#.*)?", after):
            alone.append(x)
    return alone


def _blank(
    text: str, interpolations: Sequence[Interpolation], lines: Iterable[int] = ()
) -> str:
    """A masked template with interpolations and lines replaced by spaces,
    but newlines."""
    chars = list(text)
    for x in interpolations:
        _fill(chars, x.start, x.end, " ", " ")
    starts = _Lines(text).starts
    for line in lines:
        end = starts[line + 1] if line + 1 < len(starts) else len(text)
        _fill(chars, starts[line], end, " ", " ")
    return "".join(chars)


# Yamale's errors about duplicates of primary keys and unique values
_DUPLICATE = "Duplicate "


def _across_branches(
    document: Any, path: KeyPath, directives: Sequence[Directive]
) -> bool:
    """Whether items of the list at a path are in different branches of an if,
    so that only one of them is rendered."""
    value = document
    for segment in path:
        try:
            value = value[segment]
        except (KeyError, IndexError, TypeError):
            return False
    if not isinstance(value, list):
        return False
    branches = [
        _branch(directives, _position(document, (*path, i))[0])
        for i in range(len(value))
    ]
    return any(
        _exclusive(a, b) for k, a in enumerate(branches) for b in branches[k + 1 :]
    )


def _branch(directives: Sequence[Directive], line: int) -> dict[int, int]:
    """The branches of ifs a line is in: the index of each if around it and
    the number of its ``else`` before the line."""
    stack: list[tuple[Directive, int, int]] = []
    for index, d in enumerate(directives):
        if d.line >= line:
            break
        if d.keyword in _OPEN:
            stack.append((d, index, 0))
        elif d.keyword == "else" and stack and stack[-1][0].keyword == "if":
            top, top_index, branch = stack[-1]
            stack[-1] = (top, top_index, branch + 1)
        elif (
            d.keyword in _CLOSE and stack and stack[-1][0].keyword == _CLOSE[d.keyword]
        ):
            stack.pop()
    return {index: branch for d, index, branch in stack if d.keyword == "if"}


def _exclusive(a: dict[int, int], b: dict[int, int]) -> bool:
    """Whether two lines are in different branches of the same if."""
    return any(index in b and b[index] != branch for index, branch in a.items())


def _is_placeholder(document: Any, path: KeyPath) -> bool:
    """Whether the value at a path is or holds an interpolation."""
    value = document
    for segment in path:
        try:
            value = value[segment]
        except (KeyError, IndexError, TypeError):
            return False
    return _holds_placeholder(value)


def _holds_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        return "${" in value
    if isinstance(value, dict):
        return any(_holds_placeholder(v) for v in value.values())
    if isinstance(value, list):
        return any(_holds_placeholder(v) for v in value)
    return False


def _wrap(schema: Any, root: KeyPath, data: Any) -> Any:
    """The data at a root path of a document, with the required keys around it.

    E.g. for ``("nxos", "devices", 0, "configuration")`` a device with a
    ``name`` and ``url``, so only the template's own data has violations.
    """
    value = data
    for i in range(len(root) - 1, -1, -1):
        segment = root[i]
        if isinstance(segment, int):
            value = [value]
            continue
        container: dict[str, Any] = {}
        info = schema_at(schema, root[:i])
        for key in info.keys if info is not None else ():
            if key.required and key.key != segment:
                container[key.key] = _sample(schema, (*root[:i], key.key))
        container[segment] = value
        value = container
    return value


def _sample(schema: Any, path: KeyPath) -> Any:
    """A value the schema accepts at a path, for a required key around a template."""
    info = schema_at(schema, path)
    if info is None:
        return "x"
    if info.values:
        return info.values[0]
    if "map" in info.kinds:
        return {k.key: _sample(schema, (*path, k.key)) for k in info.keys if k.required}
    if "list" in info.kinds:
        return []
    summary = info.summary
    if summary.startswith(("integer", "number")):
        return int(dict(info.constraints).get("min", 0))
    if summary.startswith("boolean"):
        return True
    return "x"


def include_path(schema: Any, include: str, max_depth: int = 6) -> KeyPath | None:
    """The data path of the first place the schema uses an include, e.g.
    ``("nxos", "devices", 0, "configuration")`` for ``device_configuration``.

    The places are searched breadth first, list items as position 0.
    """
    queue: list[KeyPath] = [()]
    seen = set()
    while queue:
        path = queue.pop(0)
        info = schema_at(schema, path)
        if info is None:
            continue
        if path and f"({include})" in info.summary and "list" not in info.kinds:
            return path
        if len(path) >= max_depth:
            continue
        for key in info.keys:
            child = (*path, key.key)
            if "list" in key.kinds:
                child = (*child, 0)
            if child not in seen:
                seen.add(child)
                queue.append(child)
    return None


def find_templates(paths: Sequence[Path | str]) -> list[Path]:
    """The templates (``*.tftpl``) of files and directories.

    Files given directly are included if they have the suffix, directories
    are searched recursively, their files sorted by relative path like YAML
    files (``a.yaml.tftpl``, ``a/b.yaml.tftpl``, ``b.yaml.tftpl``). Paths
    that are neither are left out.
    """
    files: list[Path] = []
    for path in paths:
        if os.path.isfile(path):
            if Path(path).suffix == TEMPLATE_SUFFIX:
                files.append(Path(path))
            continue
        found: list[tuple[str, Path]] = []
        for directory, _subdirs, filenames in os.walk(path):
            relative = Path(directory).relative_to(path).as_posix()
            prefix = "" if relative == "." else f"{relative}/"
            for filename in filenames:
                if filename.endswith(TEMPLATE_SUFFIX):
                    found.append((prefix + filename, Path(directory, filename)))
        files.extend(file for _key, file in sorted(found))
    return files


@dataclass(frozen=True)
class TemplateFinding:
    """A problem or violation of a template, at a 0-based line and column."""

    line: int
    column: int
    message: str
    severity: Severity = "error"


# Yamale's error for the template-variable alternative of a field
_REGEX_ERROR = re.compile(r"^'.*' is not a regex match\.$", re.S)


def template_findings(
    validator: Validator,
    text: str,
    root: Sequence[str | int] | None,
    *,
    strict: bool = True,
) -> list[TemplateFinding]:
    """The problems and schema violations of a template, by line and column.

    Errors are problems of the directives and the YAML and violations of the
    schema. Warnings are what can't be checked before rendering: values that
    are interpolations where the schema takes no template variable, keys made
    by interpolations, YAML made by an interpolation alone on its line and
    directives in the middle of a line.

    Yamale reports every alternative of an ``any()``, so for a field that
    takes a template variable a second violation says the value is no
    variable (``... is not a regex match``); it is left out when another
    violation is at the same path or below it.

    Args:
        validator: Validator with the schema
        text: The template
        root: Data path the template renders into, see :func:`check_template`
        strict: Report keys the schema doesn't define

    Returns:
        The findings, sorted by line and column
    """
    check = check_template(validator, text, root, strict=strict)
    findings = [
        TemplateFinding(p.line, p.column, p.message, p.severity) for p in check.problems
    ]
    for v in check.violations:
        if _REGEX_ERROR.match(v.message) and any(
            w is not v
            and w.path[: len(v.path)] == v.path
            and not _REGEX_ERROR.match(w.message)
            for w in check.violations
        ):
            continue
        line, column = _position(check.document, v.path)
        message = v.message + v.note
        findings.append(
            TemplateFinding(
                line,
                column,
                f"{_format_path(v.path)}: {message}" if v.path else message,
                "warning" if v.placeholder else "error",
            )
        )
    findings.sort(key=lambda f: (f.line, f.column))
    return findings


def _position(document: Any, path: KeyPath) -> tuple[int, int]:
    """Where the key or item of a path is, or the nearest one around it."""
    for length in range(len(path), 0, -1):
        position = node_position(document, path[:length])
        if position is not None:
            return position
    return 0, 0


def _unmask(masked: MaskedTemplate, text: str, line: int, message: str) -> str:
    """A message with the placeholders of a line's interpolations replaced by
    their text, e.g. ``${vlan.id}`` instead of ``${_______}``."""
    for x in masked.interpolations:
        if x.line != line:
            continue
        placeholder = masked.text[x.start : x.end].strip().strip("\"'")
        if placeholder in message:
            message = message.replace(placeholder, text[x.start : x.end], 1)
    return message


def _format_path(path: KeyPath) -> str:
    """A data path as text, e.g. ``vlans[0].id``."""
    result = ""
    for segment in path:
        if isinstance(segment, int):
            result += f"[{segment}]"
        else:
            result += f".{segment}" if result else str(segment)
    return result
