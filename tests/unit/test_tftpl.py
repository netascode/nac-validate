# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Daniel Schmidt

"""Unit tests for templates (``.tftpl``)."""

from pathlib import Path

import pytest
import yamale

from nac_validate import Validator
from nac_validate.tftpl import (
    TemplateFinding,
    check_template,
    find_templates,
    include_path,
    mask_template,
    template_findings,
)

SCHEMA = """
nxos: include('nxos', required=False)
---
nxos:
  devices: list(include('device'), primary_key='name', required=False)
device:
  name: str()
  url: str()
  configuration: include('device_configuration', required=False)
device_configuration:
  hostname: any(str(), regex("^.*[\\$\\%]\\{.*$"), required=False)
  mtu: any(int(min=576), regex("^.*[\\$\\%]\\{.*$"), required=False)
  mode: enum('a', 'b', required=False)
  vlans: list(include('vlan'), primary_key='id', required=False)
  tags: list(int(), required=False)
  ids: any(list(int()), regex("^.*[\\$\\%]\\{.*$"), required=False)
vlan:
  id: any(int(), regex("^.*[\\$\\%]\\{.*$"))
  name: str(required=False)
"""

ROOT = ("nxos", "devices", 0, "configuration")

# Yamale reads the template-variable regex as NAC schemas write it, "\$"
pytestmark = pytest.mark.filterwarnings("ignore:invalid escape sequence:SyntaxWarning")


def validator() -> Validator:
    return Validator(yamale.make_schema(content=SCHEMA))


class TestMask:
    """Tests for mask_template()."""

    def test_same_length_lines_and_columns(self) -> None:
        text = (
            'hostname: ${name}-${try(suffix, "x")}\n'
            "%{ for v in vlans ~}\n"
            "vlans:\n"
            "  - id: ${v.id}\n"
            "%{~ endfor }\n"
        )
        masked = mask_template(text)
        assert len(masked.text) == len(text)
        assert masked.text.split("\n") == [
            "hostname: ${____}-${" + "_" * 16 + "}",
            " " * len("%{ for v in vlans ~}"),
            "vlans:",
            "  - id: ${____}",
            " " * len("%{~ endfor }"),
            "",
        ]
        assert [(x.line, x.column, x.expression) for x in masked.interpolations] == [
            (0, 10, "name"),
            (0, 18, 'try(suffix, "x")'),
            (3, 8, "v.id"),
        ]
        assert [(d.line, d.keyword, d.expression) for d in masked.directives] == [
            (1, "for", "v in vlans"),
            (4, "endfor", ""),
        ]
        assert masked.problems == ()

    def test_braces_in_strings_and_nested_interpolations(self) -> None:
        text = 'a: ${join("}", [for x in l : "${x}{"])}\n'
        masked = mask_template(text)
        assert masked.text == "a: ${" + "_" * (len(text) - 7) + "}\n"

    def test_values_of_flow_collections_are_quoted(self) -> None:
        masked = mask_template("tags: [${try(t, 1)}, 2]\n")
        assert masked.text == 'tags: ["${_______}", 2]\n'

    def test_values_of_flow_mappings_are_quoted(self) -> None:
        masked = mask_template("bgp: {asn: ${asn}, id: ${id}}\n")
        assert masked.text == 'bgp: {asn: "${_}", id: "${}"}\n'

    def test_short_values_of_flow_collections(self) -> None:
        """${x} is too short to quote as "${_}", '${' is accepted as well."""
        masked = mask_template("ids: [${a}, ${b}]\n")
        assert masked.text == "ids: ['${', '${']\n"

    def test_flow_collections_over_lines(self) -> None:
        masked = mask_template("ids: [\n  ${aa},\n  2,\n]\n")
        assert masked.text == 'ids: [\n  "${}",\n  2,\n]\n'

    def test_brackets_in_scalars_and_comments_are_no_flow(self) -> None:
        text = 'a: "[${aa}]"\nb: x[${bb}]\nc: 1 # [\nd: ${dd}, e\n'
        assert mask_template(text).text == (
            'a: "[${__}]"\nb: x[${__}]\nc: 1 # [\nd: ${__}, e\n'
        )

    def test_interpolations_over_lines_are_masked_on_their_first(self) -> None:
        """So that the line they continue on keeps no text at column 0."""
        masked = mask_template('hostname: ${join("-",\n  [a, b])}\nmtu: 9000\n')
        assert (
            masked.text == "hostname: ${" + "_" * 8 + "}\n" + " " * 10 + "\nmtu: 9000\n"
        )

    def test_assertions_are_left_out(self) -> None:
        text = (
            '%{ for d in l }%{ if d < 0 }${fail("negative")}%{ endif }%{ endfor }\n'
            "mode: a\n"
        )
        masked = mask_template(text)
        assert masked.text.split("\n")[0].strip() == ""
        assert masked.problems == ()

    def test_assertions_alone_on_their_line_are_left_out(self) -> None:
        text = (
            "%{ for d in l ~}\n"
            "  %{~ if d < 0 ~}\n"
            '    ${fail("${d} is negative")}\n'
            "  %{~ endif ~}\n"
            "%{ endfor ~}\n"
            '${fail("always")}\n'
            "mode: a\n"
        )
        masked = mask_template(text)
        assert masked.text.split("\n")[2].strip() == ""
        assert masked.text.split("\n")[5].strip() == ""
        assert masked.problems == ()

    def test_assertions_with_a_comment_or_over_lines(self) -> None:
        text = (
            "%{ if a ~}\n"
            '  ${fail("a")} # why\n'
            "%{ endif ~}\n"
            "%{ if b ~}\n"
            "  ${fail(\n"
            '    "b")}\n'
            "%{ endif ~}\n"
            '%{ if c }${fail(\n  "c")}%{ endif } # why\n'
            "mode: a\n"
        )
        masked = mask_template(text)
        assert [x.expression for x in masked.assertions] == [
            'fail("a")',
            'fail(\n    "b")',
            'fail(\n  "c")',
        ]
        assert masked.text.split("\n")[1].strip() == "# why"
        assert all(not line.strip() for line in masked.text.split("\n")[4:6])
        assert masked.problems == ()

    def test_comments_beside_directives_are_no_yaml(self) -> None:
        masked = mask_template("%{ if x } # why\nmode: a\n%{ endif }\n")
        assert masked.problems == ()

    def test_other_interpolations_alone_on_their_line_are_not_assertions(
        self,
    ) -> None:
        """They render YAML, as does a fail() beside YAML on its line."""
        for line in ['${x ? "a: 1" : fail("y")}', '- ${fail("y")}']:
            masked = mask_template(f"{line}\nmode: a\n")
            assert masked.text.split("\n")[0].strip() != ""

    def test_assertions_beside_yaml(self) -> None:
        masked = mask_template('mode: a %{ if x }${fail("y")}%{ endif }\n')
        assert [p.message for p in masked.problems] == [
            "A directive in the middle of a line is not checked"
        ]

    def test_escapes(self) -> None:
        text = "a: $${literal} %%{ also }\n"
        assert mask_template(text).text == text

    def test_unbalanced_directives(self) -> None:
        masked = mask_template(
            "%{ if a }\n%{ for b in c }\n%{ endif }\n%{ else }\n%{ endfor }\n%{ bogus }\n"
        )
        assert [(p.line, p.message) for p in masked.problems] == [
            (2, "endif without if"),
            (3, "else without if"),
            (
                5,
                "Unknown directive 'bogus', expected if, else, endif, for, endfor or set",
            ),
            (0, "if without endif"),
        ]

    def test_set_directives(self) -> None:
        text = (
            "%{ set leafs = [for d in DEVICES : d if d.leaf] }\n"
            "%{ if a }\n"
            "%{~ set x = 1 ~}\n"
            "%{ endif }\n"
            "hostname: ${x}\n"
        )
        masked = mask_template(text)
        assert masked.problems == ()
        assert masked.text.splitlines()[:4] == [
            " " * len(s) for s in text.splitlines()[:4]
        ]

    def test_invalid_set_directives(self) -> None:
        masked = mask_template(
            "%{ set }\n%{ set x }\n%{ set for = 1 }\n%{ set x = }\n%{ set x == 1 }\n"
        )
        assert [(p.line, p.message) for p in masked.problems] == [
            (0, "Invalid set directive, expected %{ set name = expression }"),
            (1, "Invalid set directive, expected %{ set name = expression }"),
            (2, "Invalid set directive, 'for' is a reserved word and cannot be set"),
            (3, "Invalid set directive, missing expression after ="),
            (4, "Invalid set directive, expected %{ set name = expression }"),
        ]

    def test_keyword_is_the_leading_name(self) -> None:
        """HCL reads %{if(a)} as an if directive and %{ set=1 } as a set
        directive, not as directives named 'if(a)' or 'set=1'."""
        masked = mask_template("%{if(a)}\n%{endif}\n%{ set=1 }\n")
        assert [d.keyword for d in masked.directives] == ["if", "endif", "set"]
        assert [(p.line, p.message) for p in masked.problems] == [
            (2, "Invalid set directive, expected %{ set name = expression }"),
        ]

    def test_unclosed(self) -> None:
        (problem,) = mask_template("a: 1\nb: ${x\n").problems
        assert (problem.line, problem.column, problem.message) == (
            1,
            3,
            "${ is not closed with }",
        )

    def test_what_is_not_checked_is_a_warning(self) -> None:
        masked = mask_template("${key}: 1\nmode: %{ if x }a%{ else }b%{ endif }\n")
        assert [(p.line, p.message, p.severity) for p in masked.problems] == [
            (1, "A directive in the middle of a line is not checked", "warning"),
            (0, "A key made by an interpolation is not checked", "warning"),
        ]


class TestCheck:
    """Tests for check_template()."""

    def test_valid(self) -> None:
        text = (
            "hostname: ${name}\n"
            "mtu: ${try(mtu, 9216)}\n"
            "%{ for v in vlans }\n"
            "vlans:\n"
            "  - id: ${v}\n"
            "%{ endfor }\n"
        )
        result = check_template(validator(), text, ROOT)
        assert result.violations == []
        assert result.problems == []

    def test_errors_below_the_root(self) -> None:
        result = check_template(validator(), "mtu: 100\nbogus: 1\nmode: c\n", ROOT)
        assert {(v.path, v.placeholder) for v in result.violations} == {
            (("bogus",), False),
            (("mode",), False),
            (("mtu",), False),
        }

    def test_valid_with_set(self) -> None:
        text = (
            "%{ set ids = [for v in vlans : v.id] }\n"
            "hostname: ${name}\n"
            "%{ for id in ids }\n"
            '%{ set vlan_name = "L2_${id}" }\n'
            "vlans:\n"
            "  - id: ${id}\n"
            "    name: ${vlan_name}\n"
            "%{ endfor }\n"
        )
        result = check_template(validator(), text, ROOT)
        assert result.violations == []
        assert result.problems == []

    def test_branches_may_repeat_keys(self) -> None:
        text = "%{ if a }\nmode: a\n%{ else }\nmode: b\n%{ endif }\n"
        assert check_template(validator(), text, ROOT).violations == []

    def test_interpolations_where_the_schema_has_no_variables(self) -> None:
        result = check_template(validator(), "tags: [${tag}, 2]\nmode: ${m}\n", ROOT)
        assert {(v.path, v.placeholder) for v in result.violations} >= {
            (("mode",), True),
            (("tags", 0), True),
        }
        assert all(v.placeholder for v in result.violations)

    def test_keys_made_by_interpolations(self) -> None:
        result = check_template(validator(), "${key}: 1\n", ROOT)
        assert result.violations == []
        assert [p.severity for p in result.problems] == ["warning"]

    def test_yaml_error(self) -> None:
        result = check_template(validator(), "mode: [a\n", ROOT)
        assert result.document is None
        assert [p.line for p in result.problems] == [1]

    def test_yaml_made_by_an_interpolation(self) -> None:
        """Keys it may make are no error, unknown keys beside it still are."""
        text = "vlans:\n  - name: a\n    ${indent(4, extra)}\n    bogus: 1\n"
        result = check_template(validator(), text, ROOT)
        assert [(p.line, p.column, p.message, p.severity) for p in result.problems] == [
            (2, 4, "YAML made by an interpolation is not checked", "warning")
        ]
        assert {(v.path, v.message, v.placeholder) for v in result.violations} == {
            (("vlans", 0, "bogus"), "Unexpected element", False),
            (("vlans", 0, "id"), "Required field missing", True),
        }

    def test_assertions_alone_on_their_line_make_no_yaml(self) -> None:
        """A fail() indented in the branch of an if renders nothing."""
        text = (
            "%{ for d in DEVICES ~}\n"
            "  %{~ if !can(d.variables.node_id) ~}\n"
            '    ${fail("node_id is required for ${d.name}")}\n'
            "  %{~ endif ~}\n"
            "%{ endfor ~}\n"
            "\n"
            "mode: a\n"
        )
        result = check_template(validator(), text, ROOT)
        assert result.problems == []
        assert result.document == {"mode": "a"}

    def test_assertions_beside_yaml_made_by_an_interpolation(self) -> None:
        """Only the interpolation that makes YAML is reported, not the fail()."""
        text = (
            "%{ if x ~}\n"
            '    ${fail("a")}\n'
            "%{ endif ~}\n"
            "vlans:\n"
            "  - name: a\n"
            "    ${indent(4, extra)}\n"
        )
        result = check_template(validator(), text, ROOT)
        assert [(p.line, p.message) for p in result.problems] == [
            (5, "YAML made by an interpolation is not checked")
        ]

    def test_yaml_error_beside_an_interpolation_alone_on_its_line(self) -> None:
        text = "a:\n  b: 1\n  ${x}\nmode: [a\n"
        result = check_template(validator(), text, ROOT)
        assert result.document is None
        assert [(p.message, p.severity) for p in result.problems] == [
            (
                "while parsing a flow sequence; expected ',' or ']', but got '<stream end>'",
                "error",
            )
        ]

    def test_lines_with_directives_and_yaml(self) -> None:
        """They are left out if the template only parses without them."""
        text = "mtu: 9000\n%{ if a }hostname: ${h}%{ endif }\nmode: a\n"
        result = check_template(validator(), text, ROOT)
        assert result.violations == []
        assert [(p.line, p.severity) for p in result.problems] == [(1, "warning")]

    def test_keys_missing_beside_lines_with_directives(self) -> None:
        text = "vlans:\n  - name: a\n%{ if a }    id: 1%{ endif }\n"
        result = check_template(validator(), text, ROOT)
        assert [(v.path, v.message, v.placeholder) for v in result.violations] == [
            (("vlans", 0, "id"), "Required field missing", True)
        ]

    def test_duplicates_in_branches_of_an_if(self) -> None:
        text = (
            "vlans:\n%{ if a }\n  - id: 10\n    name: a\n%{ else }\n"
            "  - id: 10\n    name: b\n%{ endif }\n"
        )
        assert check_template(validator(), text, ROOT).violations == []

    def test_duplicates_in_the_same_branch(self) -> None:
        text = "vlans:\n%{ if a }\n  - id: 10\n  - id: 10\n%{ endif }\n"
        result = check_template(validator(), text, ROOT)
        assert [(v.path, v.message) for v in result.violations] == [
            (("vlans",), "Duplicate primary key id=10 in 2 items")
        ]

    def test_duplicates_of_interpolations(self) -> None:
        text = (
            "vlans:\n%{ for v in a }\n  - id: ${v.id}\n%{ endfor }\n"
            "%{ for v in b }\n  - id: ${v.id}\n%{ endfor }\n"
        )
        assert check_template(validator(), text, ROOT).violations == []

    def test_include_path(self) -> None:
        schema = validator().schema
        assert include_path(schema, "device_configuration") == ROOT
        assert include_path(schema, "vlan") == (*ROOT, "vlans", 0)
        assert include_path(schema, "nope") is None

    def test_keys_are_wrong_whatever_the_value(self) -> None:
        result = check_template(validator(), "bogus: ${x}\n", ROOT)
        assert [(v.path, v.placeholder) for v in result.violations] == [
            (("bogus",), False)
        ]

    def test_without_root_only_hcl_and_yaml(self) -> None:
        result = check_template(validator(), "bogus: 1\n%{ if a }\n", None)
        assert result.violations == []
        assert [p.message for p in result.problems] == ["if without endif"]


class TestFindings:
    """Tests for template_findings()."""

    def test_errors_and_warnings_by_position(self) -> None:
        text = "mtu: 100\n%{ for v in vlans }\nmode: ${m}\n${key}: 1\n"
        assert template_findings(validator(), text, ROOT) == [
            TemplateFinding(0, 0, "mtu: 100 is less than 576", "error"),
            TemplateFinding(1, 0, "for without endfor", "error"),
            TemplateFinding(
                2,
                0,
                "mode: '${m}' not in ('a', 'b')"
                " (an interpolation: what it renders to is not checked)",
                "warning",
            ),
            TemplateFinding(
                3, 0, "A key made by an interpolation is not checked", "warning"
            ),
        ]

    def test_variable_alternative_is_left_out(self) -> None:
        """A list that may be a variable has one warning, at its item."""
        text = "ids: [${try(id, 1)}, 2]\n"
        (finding,) = template_findings(validator(), text, ROOT)
        assert finding == TemplateFinding(
            0,
            6,
            "ids[0]: '${try(id, 1)}' is not a int."
            " (an interpolation: what it renders to is not checked)",
            "warning",
        )

    def test_short_interpolation_in_a_flow_collection(self) -> None:
        (finding,) = template_findings(validator(), "tags: [${t}, 2]\n", ROOT)
        assert finding == TemplateFinding(
            0,
            7,
            "tags[0]: '${t}' is not a int."
            " (an interpolation: what it renders to is not checked)",
            "warning",
        )

    def test_variable_alternative_at_the_same_path(self) -> None:
        text = "ids: abc\n"
        assert [f.message for f in template_findings(validator(), text, ROOT)] == [
            "ids: 'abc' is not a list."
        ]

    def test_missing_key_at_its_parent(self) -> None:
        text = "vlans:\n  - name: a\n"
        assert template_findings(validator(), text, ROOT) == [
            TemplateFinding(1, 4, "vlans[0].id: Required field missing", "error")
        ]

    def test_missing_key_beside_yaml_left_out(self) -> None:
        text = "vlans:\n  - name: a\n%{ if a }    id: 1%{ endif }\n"
        assert template_findings(validator(), text, ROOT)[0] == TemplateFinding(
            1,
            4,
            "vlans[0].id: Required field missing"
            " (it may be in YAML that is not checked)",
            "warning",
        )

    def test_value_beside_a_directive(self) -> None:
        text = "mode: c %{ if a }%{ endif }\n"
        finding, _directive = template_findings(validator(), text, ROOT)
        assert finding == TemplateFinding(
            0,
            0,
            "mode: 'c' not in ('a', 'b')"
            " (beside a directive: what the line renders to is not checked)",
            "warning",
        )

    def test_yaml_error(self) -> None:
        (finding,) = template_findings(validator(), "mode: [a\n", ROOT)
        assert (finding.line, finding.severity) == (1, "error")


class TestFind:
    """Tests for find_templates()."""

    def test_files_and_directories(self, tmp_path: Path) -> None:
        for name in ("b.yaml.tftpl", "a/c.yaml.tftpl", "a.yaml.tftpl", "d.yaml"):
            (tmp_path / "t" / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / "t" / name).write_text("a: 1\n")
        single = tmp_path / "t" / "d.yaml"
        found = find_templates([tmp_path / "t", single, tmp_path / "missing"])
        assert [f.relative_to(tmp_path / "t").as_posix() for f in found] == [
            "a.yaml.tftpl",
            "a/c.yaml.tftpl",
            "b.yaml.tftpl",
        ]
        assert find_templates([tmp_path / "t" / "b.yaml.tftpl"]) == [
            tmp_path / "t" / "b.yaml.tftpl"
        ]


class TestReview:
    """Values that can't be checked before rendering, and messages."""

    def test_values_on_lines_with_directives_are_warnings(self) -> None:
        text = "mode: %{ if x }a%{ else }b%{ endif }\n"
        result = check_template(validator(), text, ROOT)
        assert [(v.path, v.placeholder) for v in result.violations] == [
            (("mode",), True)
        ]

    def test_messages_show_the_interpolation(self) -> None:
        result = check_template(validator(), "mode: ${try(m, 1)}\n", ROOT)
        assert {v.message for v in result.violations} == {
            "'${try(m, 1)}' not in ('a', 'b')"
        }

    def test_unknown_keys_on_lines_with_directives_stay_errors(self) -> None:
        result = check_template(validator(), "bogus: %{ if x }1%{ endif }\n", ROOT)
        assert [(v.path, v.placeholder) for v in result.violations] == [
            (("bogus",), False)
        ]
