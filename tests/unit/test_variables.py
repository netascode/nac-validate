# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Daniel Schmidt

"""Unit tests for variable schemas (``variable_schema``)."""

import time
import warnings
from pathlib import Path
from typing import Any

import pytest
import yaml

from nac_validate import Validator
from nac_validate.exceptions import SyntaxValidationError
from nac_validate.variables import (
    VariableFinding,
    VariableSchema,
    merge_variables,
    scan_expression,
    scan_template,
    variable_findings,
)

FIXTURES = Path(__file__).parent / "fixtures"


def findings(text: str) -> list[tuple[str, str, str]]:
    return [
        (f.severity, f.path, f.message) for f in variable_findings(yaml.safe_load(text))
    ]


def messages(text: str, severity: str = "error") -> list[str]:
    return [
        f"{path}: {message}" for s, path, message in findings(text) if s == severity
    ]


# --- Merging ------------------------------------------------------------------


def _merge_case(case: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
    merged: dict[str, Any] = {}
    for level in case["levels"]:
        merged, conflicts = merge_variables(merged, level)
        if conflicts:
            return None, conflicts
    merged, conflicts = merge_variables(case.get("defaults") or {}, merged)
    return (None, conflicts) if conflicts else (merged, [])


@pytest.mark.parametrize(
    "case",
    yaml.safe_load((FIXTURES / "variable_merge.yaml").read_text())["cases"],
    ids=lambda case: case["name"],
)
def test_merge_shared_fixtures(case: dict[str, Any]) -> None:
    """The merge cases shared with the renderer (terraform-provider-utils)."""
    merged, conflicts = _merge_case(case)
    if "conflicts" in case:
        assert conflicts == case["conflicts"]
    else:
        assert conflicts == []
        assert merged == case["expected"]


@pytest.mark.parametrize(
    "case",
    yaml.safe_load((FIXTURES / "variable_schema.yaml").read_text())["cases"],
    ids=lambda case: case["name"],
)
def test_schema_shared_fixtures(case: dict[str, Any]) -> None:
    """The schema cases shared with the renderer (terraform-provider-utils)."""
    schema = VariableSchema("t.variable_schema", case["schema"], 'template "t"')
    assert schema.findings == []
    assert sorted(schema.check(case["values"])) == sorted(case["problems"])


def test_schema_regex_escapes_do_not_warn() -> None:
    """Regexes with escapes such as \\d don't give Python SyntaxWarnings."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        schema = VariableSchema(
            "t.variable_schema",
            {
                "id": r"regex('^\d+$')",
                "ids": "list(include('p'), required=False)",
                "p": {"id": r"str(matches='\d')"},
            },
            'template "t"',
        )
    assert schema.findings == []
    assert schema.check({"id": "x"}) == ["variable \"id\": 'x' is not a regex match."]


def test_merge_does_not_modify_inputs() -> None:
    base = {"a": {"x": 1}}
    overlay = {"a": {"y": 2}}
    merged, _ = merge_variables(base, overlay)
    assert merged == {"a": {"x": 1, "y": 2}}
    assert base == {"a": {"x": 1}}
    assert overlay == {"a": {"y": 2}}


# --- References ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "names"),
    [
        ("plain text", set()),
        ("${vlan_id}", {"vlan_id"}),
        ("L2_${vlan_id}_${site}", {"vlan_id", "site"}),
        ("${peer.asn} ${x[0].y}", {"peer", "x"}),
        ("${upper(name)}", {"name"}),
        ('${try(vlan_name, "L2_${vlan_id}")}', {"vlan_name", "vlan_id"}),
        ("${ {key = value, other: v2} }", {"value", "v2"}),
        ("${[for p in peers : p.ip if p.enabled]}", {"peers"}),
        ("${{for k, v in m : k => v}}", {"m"}),
        ("%{ for p in peers ~}${p.ip}${other}%{ endfor ~}", {"peers", "other"}),
        ("%{ if enabled }x%{ else }${y}%{ endif }", {"enabled", "y"}),
        ("%{if(enabled)}x%{endif}", {"enabled"}),
        ("$${escaped} %%{ if x }", set()),
        ("${a ? b : c} ${true} ${null}", {"a", "b", "c"}),
        ("${GLOBAL.devices} ${DEVICE.name}", {"GLOBAL", "DEVICE"}),
        ("${ITEMS.network}", {"ITEMS"}),
        (
            "%{ set leafs = [for d in DEVICES : d if contains(d.groups, g)] }${leafs}",
            {"DEVICES", "g"},
        ),
        ("%{~ set x = x + 1 ~}${x}", {"x"}),
        ("%{ for p in ps }%{ set ip = p.ip }${ip}%{ endfor }${ip}", {"ps", "ip"}),
        ("%{ if a }%{ set v = 1 }${v}%{ else }${v}%{ endif }${v}", {"a", "v"}),
        ("%{ if a }%{ set v = 1 }${v}%{ endif }", {"a"}),
        ("%{ set v = 1 }%{ if a }${v}%{ else }${v}%{ endif }${v}", {"a"}),
    ],
)
def test_scan_template(text: str, names: set[str]) -> None:
    refs = scan_template(text)
    assert refs.names == names
    assert refs.complete


@pytest.mark.parametrize(
    "text",
    [
        "${unclosed",
        "%{ for }${x}%{ endfor }",
        "%{ endfor }",
        "${<<EOT\nx\nEOT}",
        "${my-var}",
        "%{ set }${x}",
        "%{ set x == 1 }${x}",
        "%{ set=1 }${x}",
        "%{ set x = }${x}",
        "%{ for p in ps }%{ endif }${x}",
        "%{ else }${x}",
    ],
)
def test_scan_template_incomplete(text: str) -> None:
    """What can't be scanned is skipped, and the result marked incomplete."""
    assert not scan_template(text).complete


def test_scan_loop_variables_scoped() -> None:
    refs = scan_template("%{ for p in ps }${p}%{ endfor }${p}")
    assert refs.names == {"ps", "p"}


def test_set_names_and_items_in_template_with_schema() -> None:
    """Names of set directives and ITEMS are no undeclared references, but
    what the expression of a set directive references must be declared."""
    text = """
nxos:
  templates:
    - name: t
      type: cli
      variable_schema:
        vlan: int()
      content: |
        %{ set id = [for n in ITEMS.t : n.variables.vlan if contains(n.devices, DEVICE.name)] }
        %{ set other = undeclared }
        vlan ${vlan} ${id} ${other}
  devices:
    - name: D1
"""
    assert messages(text) == [
        'nxos.templates[name=t].variable_schema: template "t" uses variable "undeclared", '
        "which its variable_schema does not declare",
    ]


def test_items_cannot_be_declared() -> None:
    schema = VariableSchema("t.variable_schema", {"ITEMS": "str()"}, "template")
    assert [f.message for f in schema.findings] == [
        '"ITEMS" is a built-in variable and cannot be declared'
    ]


def test_scan_expression_function_and_attribute() -> None:
    assert scan_expression("length(a.b) + c").names == {"a", "c"}


# --- Schemas ------------------------------------------------------------------


def test_schema_entries() -> None:
    schema = VariableSchema(
        "t.variable_schema",
        {
            "peers": "list(include('peer'), min=1)",
            "settings": "include('bgp', required=False)",
            "peer": {"ip": "ip()", "asn": "int()"},
            "bgp": {"asn": "int()", "nested": "include('inner')"},
            "inner": {"x": "int()"},
            "orphan": {"x": "int()"},
            "bad": "int(min=)",
            "GLOBAL": "str()",
            "number": 5,
            "wrong": "include('peers')",
            "missing": "include('nope')",
        },
        "template",
    )
    assert schema.variables == {"peers", "settings", "wrong", "missing"}
    # Python's message for the syntax error depends on its version
    assert [
        f.message.startswith("Invalid schema expression: 'int(min=)'.")
        for f in schema.findings
        if f.path.endswith(".bad")
    ] == [True]
    assert {
        (f.severity, f.path.split(".")[-1], f.message) for f in schema.findings
    } >= {
        ("error", "GLOBAL", '"GLOBAL" is a built-in variable and cannot be declared'),
        (
            "error",
            "number",
            "must be a Yamale expression (a variable) or a map (an include)",
        ),
        ("error", "wrong", '"peers" is a variable, not an include'),
        ("error", "missing", 'include "nope" is not defined in the variable_schema'),
        ("warning", "orphan", 'include "orphan" is not used'),
    }
    # inner is used through bgp
    assert not [f for f in schema.findings if f.path.endswith(".inner")]


def test_schema_check() -> None:
    schema = VariableSchema(
        "s",
        {
            "vlan_id": "int(min=1, max=4094)",
            "enabled": "bool(required=False)",
            "name": "str()",
            "peers": "list(include('peer'))",
            "peer": {"ip": "ip()", "asn": "int()"},
        },
        "template",
    )
    assert schema.check({"vlan_id": 10, "name": "x", "peers": []}) == []
    assert schema.check({"vlan_id": 5000, "peers": [{"ip": "x"}]}) == [
        'variable "vlan_id": 5000 is greater than 4094',
        'variable "name" is required',
        "variable \"peers.0.ip\": 'x' is not a ip.",
        'variable "peers.0.asn" is required',
    ]
    # Values only known when rendering, and strings the renderer converts
    assert (
        schema.check(
            {"vlan_id": "${id}", "name": "x", "peers": "${p}", "enabled": "true"}
        )
        == []
    )
    assert schema.check({"vlan_id": "514", "name": "x", "peers": []}) == []
    assert schema.check({"vlan_id": "x514", "name": "x", "peers": []}) == [
        "variable \"vlan_id\": 'x514' is not a int."
    ]
    # Values written at one level, which other levels may complete
    assert schema.check({"peers": [{"ip": "10.0.0.1"}]}, required=False) == []


# --- Device models ------------------------------------------------------------

DEVICE_MODEL = """
nxos:
  global:
    variables:
      ntp_servers: [10.0.0.1]
      site: {name: DC1}
    variable_schema:
      ntp_servers: list(ip())
  device_groups:
    - name: LEAFS
      devices: [LEAF-03]
      variables:
        asn: 65000
      variable_schema:
        loopback0_ip: ip()
        asn: int(min=1, max=4294967295)
  devices:
    - name: LEAF-01
      device_groups: [LEAFS]
      variables: {loopback0_ip: 10.0.0.1}
    - name: LEAF-02
      device_groups: [LEAFS]
      variables: {loopback0_ip: nope}
    - name: LEAF-03
      variables: {loopback0_ip: 10.0.0.3, asn: "65003"}
    - name: SPINE-01
      templates: [service_l2]
  templates:
    - name: service_l2
      type: model
      variables:
        rt_imports: []
      variable_schema:
        vlan_id: int(min=1, max=4094)
        vni: int(min=4096, max=16777214)
        vlan_name: str(max=32, required=False)
        rt_imports: list(str())
      configuration:
        vlan:
          vlans:
            - id: ${vlan_id}
              vn_segment: ${vni}
              name: '${try(vlan_name, "L2_${vlan_id}")}'
              rts: '${jsonencode(rt_imports)}'
  template_instances:
    - name: SERVICE_PROD_WEB
      template: service_l2
      device_groups: [LEAFS]
      variables: {vlan_id: 1001}
      items:
        - name: web01
          variables: {vni: 31001}
        - name: web02
          devices: [LEAF-01]
          variables: {vni: 31002, typo: 1}
"""


def test_device_model() -> None:
    assert messages(DEVICE_MODEL) == [
        "nxos.template_instances[name=SERVICE_PROD_WEB].items[name=web02].variables.typo: "
        'variable "typo" is not declared by the variable_schema of template "service_l2"',
        "nxos.device_groups[name=LEAFS].variable_schema: "
        'variable_schema of device group "LEAFS" on device "LEAF-02": '
        "variable \"loopback0_ip\": 'nope' is not a ip.",
        "nxos.templates[name=service_l2].variable_schema: "
        'template "service_l2" applied by device on device "SPINE-01": '
        'variable "vlan_id" is required',
        "nxos.templates[name=service_l2].variable_schema: "
        'template "service_l2" applied by device on device "SPINE-01": '
        'variable "vni" is required',
    ]
    assert messages(DEVICE_MODEL, "warning") == []


def test_device_model_without_schemas() -> None:
    """Data without variable_schema is not checked."""
    data = yaml.safe_load(DEVICE_MODEL.replace("variable_schema", "x_schema"))
    assert variable_findings(data) == []


def test_device_model_distinct_values_once() -> None:
    """Devices with the same values are reported once."""
    devices = "\n".join(
        f"    - name: D{i}\n      device_groups: [G]" for i in range(10)
    )
    text = f"""
nxos:
  device_groups:
    - name: G
      variable_schema:
        asn: int()
  devices:
{devices}
"""
    assert messages(text) == [
        "nxos.device_groups[name=G].variable_schema: "
        'variable_schema of device group "G" on devices "D0", "D1", "D2" (and 7 more): '
        'variable "asn" is required'
    ]


def test_device_model_defaults_and_references() -> None:
    text = """
nxos:
  templates:
    - name: t
      type: cli
      variables:
        port: "x514"
        unknown_default: 1
      variable_schema:
        port: int()
        unused: str(required=False)
        server: ip()
      content: |
        logging server ${server} port ${port} ${undeclared}
        %{ for s in DEVICES }${s.name}%{ endfor }
  global:
    templates: [t]
    variables: {server: 10.0.0.1}
  devices:
    - name: D1
"""
    assert messages(text) == [
        "nxos.templates[name=t].variables.port: variable \"port\": 'x514' is not a int.",
        'nxos.templates[name=t].variable_schema: template "t" uses variable "undeclared", '
        "which its variable_schema does not declare",
        'nxos.templates[name=t].variable_schema: template "t" applied by global on device "D1": '
        "variable \"port\": 'x514' is not a int.",
    ]
    assert messages(text, "warning") == [
        'nxos.templates[name=t].variable_schema.unused: variable "unused" is declared but '
        'not used by template "t"'
    ]


def test_device_model_defaults_below_variables() -> None:
    """Template defaults satisfy required variables and are deep merged below
    the variables; group templates see the group's own variables on top."""
    text = """
nxos:
  templates:
    - name: t
      type: file
      file: t.yaml.tftpl
      variables:
        syslog: {port: 514}
      variable_schema:
        syslog: include('syslog_settings')
        syslog_settings:
          server: ip()
          port: int()
  device_groups:
    - name: G
      templates: [t]
      variables: {syslog: {server: 10.0.0.1}}
  devices:
    - name: D1
      device_groups: [G]
      variables: {syslog: {server: bad}}
"""
    # The group's own variables are applied again on top for its templates
    assert messages(text) == []


def test_device_model_conflicts() -> None:
    text = """
nxos:
  global:
    variables: {s: {a: 1}}
    variable_schema:
      s: map()
  devices:
    - name: D1
      variables: {s: [1]}
"""
    assert messages(text) == [
        'nxos.devices[name=D1].variables: conflicting types for variable "s" (map vs list)'
    ]


# --- Meraki -------------------------------------------------------------------

MERAKI = """
meraki:
  templates:
    networks:
      - name: base
        type: model
        variables:
          site: default
        variable_schema:
          site: str()
          vlan: int(min=1, max=4094)
          role: str(required=False)
        configuration:
          notes: '${site}/${vlan}/${try(role, "x")}'
      - name: branch
        type: model
        templates: [base]
        variables:
          site: 5
        variable_schema:
          vlan: str()
          radius: list(include('server'))
          server:
            host: ip()
        configuration:
          time_zone: '${radius[0].host}/${missing}'
      - name: plain
        type: model
        configuration:
          notes: '${anything}'
    devices:
      - name: ap
        type: model
        variable_schema:
          ap_name: str()
        configuration:
          name: ${ap_name}
  domains:
    - name: EU
      organizations:
        - name: Acme
          networks:
            - name: Net1
              templates: [branch]
              variables: {site: rome, typo: 1, ap_name: x}
              devices:
                - serial: Q2XX
                  templates: [ap]
                  variables: {ap_name: lobby, other: 2}
            - name: Net2
              templates: [branch, plain]
              variables: {typo: 1}
"""


def test_meraki() -> None:
    assert messages(MERAKI) == [
        'meraki.templates.networks[name=branch].variable_schema: template "branch" uses '
        'variable "missing", which its variable_schema does not declare',
    ]
    assert messages(MERAKI, "warning") == [
        'meraki.templates.networks[name=branch].variable_schema.vlan: variable "vlan" overrides '
        'the declaration of template "base" with another type (str instead of int)',
        "meraki.domains[name=EU].organizations[name=Acme].networks[name=Net1].variables.typo: "
        'variable "typo" is not declared by the variable_schema of any applied template',
        "meraki.domains[name=EU].organizations[name=Acme].networks[name=Net1].devices[serial=Q2XX]"
        '.variables.other: variable "other" is not declared by the variable_schema of any '
        "applied template",
    ]


def test_meraki_siblings_use_declarations() -> None:
    """A declaration used by a template combined with it by a common child
    (a sibling) is not unused, one used by an unrelated template is."""
    text = """
meraki:
  templates:
    networks:
      - name: addressing
        type: model
        variable_schema:
          site: int()
        configuration:
          name: x
      - name: inventory
        type: model
        variable_schema:
          site: int()
        configuration:
          notes: ${site}
      - name: branch
        type: model
        templates: [addressing, inventory]
      - name: other
        type: model
        variable_schema:
          zone: str()
        configuration:
          name: x
      - name: user
        type: model
        variable_schema:
          zone: str()
        configuration:
          notes: ${zone}
"""
    assert messages(text, "warning") == [
        "meraki.templates.networks[name=other].variable_schema.zone: "
        'variable "zone" is declared but not used by template "other"'
    ]


def test_meraki_defaults_of_family() -> None:
    """Template defaults are checked against the declarations of the template
    (int and num are compatible overrides)."""
    text = """
meraki:
  templates:
    networks:
      - name: base
        type: model
        variables: {port: "x"}
        variable_schema:
          port: num()
        configuration:
          notes: ${port}
      - name: child
        type: model
        templates: [base]
        variable_schema:
          port: int()
        configuration:
          name: x
"""
    assert messages(text) == [
        "meraki.templates.networks[name=base].variables.port: variable \"port\": 'x' is not a num."
    ]
    assert messages(text, "warning") == []


# --- Validator ----------------------------------------------------------------


def test_validator_syntax(tmp_path: Path) -> None:
    data = tmp_path / "data.yaml"
    data.write_text(DEVICE_MODEL)
    validator = Validator(None)
    with pytest.raises(SyntaxValidationError):
        validator.validate_syntax([data], rich_output=False)
    assert any('variable "vni" is required' in e for e in validator.errors)

    data.write_text(MERAKI.replace("${missing}", ""))
    validator.validate_syntax([data], rich_output=False)
    assert len(validator.variable_warnings) == 3
    assert validator.variable_warnings[0].file == str(data)


def test_validator_finding_files(tmp_path: Path) -> None:
    """Findings name the file that defines their path."""
    templates = tmp_path / "templates.yaml"
    templates.write_text("""
nxos:
  templates:
    - name: l2
      type: model
      variable_schema:
        vlan_id: int(max=4094)
      configuration:
        vlan: ${vlan_id}
""")
    instances = tmp_path / "instances.yaml"
    instances.write_text("""
nxos:
  devices:
    - name: leaf1
  template_instances:
    - name: web
      template: l2
      devices: [leaf1]
      variables: {vlan_id: 5000, vlanid: 1}
""")
    validator = Validator(None)
    with pytest.raises(SyntaxValidationError):
        validator.validate_syntax([tmp_path], rich_output=False)
    files = {
        e.message.split(":")[0]: e.file for e in validator.structured_syntax_errors
    }
    assert files == {
        "nxos.templates[name=l2].variable_schema": str(templates),
        "nxos.template_instances[name=web].variables.vlanid": str(instances),
    }


def test_finding_defaults() -> None:
    assert VariableFinding("a", "b").severity == "error"


# --- Timing -------------------------------------------------------------------


def _inventory(
    devices: int, groups: int, instances: int, schemas: bool
) -> dict[str, Any]:
    """A large device model, with or without variable schemas."""
    schema = {"vlan_id": "int(min=1, max=4094)", "vni": "int()", "name": "str()"}
    templates = [
        {
            "name": f"t{i}",
            "type": "model",
            "variables": {"name": "x"},
            "configuration": {
                "vlan": {"id": "${vlan_id}", "vni": "${vni}", "name": "${name}"}
            },
            **({"variable_schema": schema} if schemas else {}),
        }
        for i in range(5)
    ]
    group_schema = {
        "asn": "int()",
        "syslog": "include('s')",
        "s": {"server": "ip()", "port": "int()"},
    }
    return {
        "nxos": {
            "global": {"variables": {"vlan_id": 10, "vni": 10010}},
            "templates": templates,
            "device_groups": [
                {
                    "name": f"G{g}",
                    "templates": ["t0"],
                    "variables": {
                        "syslog": {"server": f"10.{g}.0.1", "port": 514},
                        "asn": 65000 + g,
                    },
                    **({"variable_schema": group_schema} if schemas else {}),
                }
                for g in range(groups)
            ],
            "devices": [
                {
                    "name": f"D{i}",
                    "device_groups": [f"G{i % groups}"],
                    "variables": {"id": i},
                }
                for i in range(devices)
            ],
            "template_instances": [
                {
                    "name": f"I{n}",
                    "template": f"t{n % 5}",
                    "device_groups": [f"G{n % groups}"],
                    "variables": {"vlan_id": 100 + n},
                    "items": [
                        {"name": f"i{k}", "variables": {"vni": 10000 + 10 * n + k}}
                        for k in range(5)
                    ],
                }
                for n in range(instances)
            ],
        }
    }


def test_large_inventory_stays_fast() -> None:
    """Without variable schemas nothing is resolved; with them, each distinct
    set of values is validated once (1,000 devices, 50,000 template
    applications)."""
    plain = _inventory(1000, 20, 200, schemas=False)
    start = time.perf_counter()
    assert variable_findings(plain) == []
    assert time.perf_counter() - start < 0.05

    with_schemas = _inventory(1000, 20, 200, schemas=True)
    start = time.perf_counter()
    assert variable_findings(with_schemas) == []
    assert time.perf_counter() - start < 3  # about 0.25s on an M4 Pro
