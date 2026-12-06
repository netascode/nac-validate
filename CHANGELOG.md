## Unreleased

- Leave out a `${fail(...)}` alone on its line when checking templates, e.g. in the branch of an `if` on the lines around it, like one on the line of its directive (`%{ if x }${fail("...")}%{ endif }`): it renders to nothing or stops rendering, so it is no longer reported as YAML made by an interpolation. Such assertions may also be followed by a comment and continue on further lines, and a comment beside a directive is no longer reported as a directive in the middle of a line

## 2.3.0

- Support the `set` directive of templates (`%{ set name = expression }`, Terraform utils provider 2.7.0): templates (`*.tftpl`) using it are checked like other directives, and malformed ones (no name, a reserved name such as `for`, or no expression) are errors. The reference scan of variable schemas treats its name as bound until the end of the enclosing `if` or `else` branch, `for` body or template, and checks the references of its expression. Before, a `set` directive was an unknown directive, and the scan skipped the rest of the template
- Add `ITEMS` to the built-in variables (Terraform utils provider 2.7.0): templates with a `variable_schema` may use it without declaring it, and a `variable_schema` cannot declare it

## 2.2.0

- Put the leading keys of list items first in the merged output (`--output`), like `yaml_encode` of the Terraform utils provider: the first present of `id`, `order`, `sequence`, `seq`, `sequence_number`, `sequence_id`, `name`, `number`, `ip`, `address`, `prefix` and `vrf`, and for items of a `devices` list `name`, `url`, `managed`, `configuration` and `cli_templates`. All other keys keep the order of the input files
- Check variable schemas (`variable_schema` of templates, device groups and `global`) with the syntax validation of the merged data: expressions, includes, the types of template defaults and undeclared references in templates (a conservative scan of `${...}` and `%{...}`) for every architecture, and on device models the variables a template sees where it is applied (deep merged like the renderer, with the template defaults below them) and the resolved variables of every device. Errors fail syntax validation; unused declarations and includes, Meraki variables no applied template declares and Meraki type overrides in template inheritance are warnings, listed under `variable_warnings` in the JSON output. Findings name the file that defines their path, e.g. the file of the template or the template instance. Data without `variable_schema` is not checked
- Add `nac_validate.variables` with `variable_findings()`, `VariableSchema`, `merge_variables()` and the reference scan (`scan_template()`, `scan_expression()`)
- Add ignore comments in data files to exempt objects from rules: `# nac-validate: ignore[505, 506] reason` after an entry or on the line above it, or `# nac-validate: ignore-file[413]`. Violations are matched by the list item selectors of their path (`devices[name=edge-1]`), so comments keep working when files are merged. Suppressed violations are counted in the summary and listed under `suppressed` in the JSON output; comments that suppressed nothing are reported as a warning and under `unused_ignores`. Files are only read again when a comment names a rule that reported violations
- Add `--fail-on {HIGH,MEDIUM,LOW}` option (`NAC_VALIDATE_FAIL_ON`) to set the lowest rule severity that fails semantic validation. Violations of less severe rules are still reported, counted as below the failure threshold in the summary and marked `"blocking": false` in the JSON output, but no longer affect the exit code. Defaults to `LOW`, so every violation fails as before
- Log a warning for rules declaring a severity other than `HIGH`, `MEDIUM` or `LOW` (case-insensitive), and treat them as `HIGH`. Before, such rules were counted as `LOW` in the summary
- Read `severity.rules` in `nac/overrides.yaml` (and in bundles' `overrides.yaml`) to change the severity of packaged rules of lower layers (`"205": LOW`). The new severity applies to the output, the JSON output and `--fail-on`, and `--list-artifacts` shows each change, entries matching no rule and entries without effect because the rule is shadowed. Two bundles setting different severities for the same rule are a configuration error unless the project sets it
- Skip bundles whose `overrides.yaml` only has entries for other tools (`disable.templates`), like bundles without schema or rules
- Refer to list items by their schema primary key instead of their index in error messages (`Duplicate unique key ip=x in items [name=a], [name=b]`)
- Update nac-yaml to 2.2.1: faster parsing, and files in directories are merged in sorted order
- Add a library API for tools such as editors: `Validator.check_file()`, `check_merged()` and `check_model()` return schema violations with path segments, `Validator.run_rules()` returns a `RuleResult` per rule and reports a rule that raises instead of stopping, and ignore comments can be read from text (`read_comments()`, `IgnoreMatcher(texts=...)`). `walk_data()`, `walk_schema_contexts()`, `ReferenceIndex`, `parse_path()` and `is_blocking()` are now public. `nac_validate.schema.schema_at(schema, path)` describes what the schema says about the value at a data path (`("nxos", "devices", 0)`) for completion and hover: its kinds, the keys of its maps, whether it is required, enum and bool values, constraints, references, the primary key of its lists and whether it can be a template variable
- Validate the files of a directory in merge order
- Check templates (`*.tftpl`) in the paths before they are rendered: directive, YAML and schema errors fail syntax validation, with the file, line and column; what can't be checked before rendering (interpolations in fields without template variables, keys made by interpolations, YAML made by an interpolation alone on its line, directives in the middle of a line) is a warning, listed under `template_warnings` in the JSON output. Templates are validated against the include named by `templates.file.root` in the manifest of the module or a bundle, else `device_configuration`. Syntax errors in the text output now show the line and column when known
- Add `nac_validate.tftpl` to check templates (`.tftpl`) before they are rendered: `mask_template()` replaces their HCL directives and interpolations by text of the same length and checks that directives are balanced, `check_template()` validates the YAML against the part of the schema the template renders into, `include_path()` finds that part by its include (e.g. `device_configuration`), and `template_findings()` and `find_templates()` give the CLI's results and files
- Schema errors at map keys containing dots or colons name the whole key, and Yamale's `path : message` errors are printed as `path: message`
- Fix ignore comments not applying to list items selected by a boolean, null or float field (`[enabled=True]` for `enabled: true`)
- Add `ordered` schema option for lists to document that the order of the items is significant (`list(str(), ordered=True)`). Without it, or with `ordered=False`, the order is not significant. It is not checked against the data
- Add `type` schema option for `ip()` to restrict the form of a value: `address` (`10.0.0.1`), `interface` (host address with prefix length, `10.0.0.1/24`, not the network or broadcast address) or `network` (no host bits set, `10.0.0.0/24`), or several comma-separated (`ip(type='address,network')`). Prefix lengths must be numbers, not netmasks
- Add `description` schema option on every validator (`str(description='Name of the tenant')`) to document schema elements. It is not checked against the data, only that it is a non-empty string
- Add reference schema options: `ref_name` on a list with a single-field `primary_key` registers its items' keys under a name (shared by several lists for references to any of them), `ref` on a field requires its value to be such a key. Targets are looked up following the nesting of the data (e.g. the VRFs of the same device); `ref_in` selects the enclosing items by fields of the referencing item (e.g. `tenant` + `vrf`), `ref_scope='any'` on a list lifts the isolation of its items, and `ref_implicit` lists values that exist without being defined (globs allowed). Checked on the merged data, also for a single file. `nac_validate.schema.references()` gives rules the references of the data, for visibility the schema can't express
- Add `unique` schema option for lists, for values that must be unique without identifying an item: `unique=True` on a list of single values (`list(str(), unique=True)`), or comma-separated fields of the items whose combination must be unique (`unique='prefix,vrf'`). Unlike `primary_key`, the fields may be optional: a field that is not set is a value of its own, and items setting none of the fields are not compared. Checked per file and on the merged data

## 2.1.0

- Add `primary_key` schema option for lists (`list(include('item'), primary_key='name')`): every item must set the key and its value must be unique within the list, checked per file and on the merged data. A composite key names several comma-separated fields (`primary_key='node_id,name'`), whose combination must be unique
- Fail loading a schema with an invalid schema option (e.g. `primary_key` on a `str()`), and log a warning for unknown keywords of schema validators, like a misspelled option
- Drop support for Python 3.10 (end of life); Python 3.11 or later is now required
- Update nac-yaml to 2.1.0: `!vault` values are now decrypted with the password from `ANSIBLE_VAULT_PASSWORD`
- Fix syntax validation failure for empty or comment-only YAML files
- **Packaged schema and rules** (EXPERIMENTAL, may change in future versions and is not subject to semantic versioning guarantees)
  - Add `--artifacts/--no-artifacts` CLI option (env `NAC_VALIDATE_ARTIFACTS`) to opt in to loading schema and rules from bundles and modules; it is off by default for now (implied by `--bundle` and `--module-dir`) and will become the default in a future version
  - Bundles and the module are looked up relative to the current working directory (`nac/bundles/`, `nac/overrides.yaml`, `.terraform/` or `TF_DATA_DIR`), not the location of the data, `-s` or `-r`
  - Discover schema and rules packaged with an installed Terraform module (`nac/schema.yaml`, `nac/rules/`, located via `terraform init`'s `modules.json`) and with bundles dropped into the project (every `.zip`, `.tar.gz` or `.tgz` file and every directory in `nac/bundles/`, holding `schema.yaml` and `rules/` at the bundle root); local `-s`/`-r` and `.schema.yaml`/`.rules/` take priority over the bundle, which takes priority over the module (archives are extracted once into a git-ignored `nac/bundles/.cache/`)
  - Add `--bundle` (repeatable) and `--module-dir` CLI options (env `NAC_VALIDATE_BUNDLE`, `NAC_VALIDATE_MODULE_DIR`). Several bundles are peers of one priority tier and may split rules and the schema between them; a rule ID or schema provided by two bundles is an error, as are two bundles with the same manifest `name` (e.g. an old and a new version left in `nac/bundles/`). Bundles in `nac/bundles/` that provide nothing for nac-validate (e.g. only test templates) are skipped
  - Add `overrides.yaml` to disable rules of lower layers by rule ID (`disable: {rules: [...]}`): `nac/overrides.yaml` in the project disables rules of a bundle and the module, a bundle's `overrides.yaml` disables rules of the module. Local rules are never affected. Entries are declarative: one that matches nothing is not an error, and `--list-artifacts` shows disabled rules and entries that matched no rule
- Add `--list-artifacts` CLI option showing the effective schema, artifact layers and rules with their origin; `--list-rules` remains as an undocumented alias. Rules are read from their source instead of imported, so listing runs no rule code; a rule whose ID is not a literal is listed as having an unknown ID, and a rule file that is valid Python but incomplete (e.g. without an `id`) is listed instead of failing
- Fix duplicate rule IDs across multiple `-r` directories going undetected; they now raise an error instead of the later directory silently replacing the earlier rule. Setups that relied on a later `-r` directory replacing a rule now fail; remove or renumber one of the rules
- Fix unexpected error when a rule declaring an integer ID (`id = 101`) reports a violation; rule IDs are now stored as text when rules are loaded. An ID that is not a number logs a warning and is listed after the numeric IDs instead of breaking `--list-artifacts`; an ID that is not an int or a non-empty string fails loading the rule

## 2.0.0

- Add `RuleBase` base class for semantic validation rules
- Overhaul CLI output: validation results now show structured errors with file paths, line context, and rule identifiers, followed by a checklist-style summary per rule
- Add `--json` CLI option for machine-readable JSON validation output
- Add `--list-rules` CLI option to display available validation rules
- Add `--no-color` CLI option to disable colored terminal output
- Add `--compact` CLI option to reduce output verbosity
- BREAKING CHANGE (via `nac-yaml`): Rework list merge logic — within-file duplicates are now preserved; if any file contains duplicate dict items in a list, merging is disabled for that entire list and items are concatenated instead
- BREAKING CHANGE (via `nac-yaml`): Two dict items in a list now merge when all shared primitive fields match, even if both sides have additional unique primitive fields

## 1.2.0

- Add `jmespath` as a direct dependency
- Enhance displayed paths in error messages by showing keys instead of indexes for list items

## 1.1.0

- Enhance error handling and logging
- Migrate to `uv` package manager
- Update license references

## 1.0.0

- BREAKING CHANGE: Rename tool from `iac-validate` to `nac-validate`
- Modernize CLI interface using [typer](https://github.com/fastapi/typer)
- BREAKING CHANGE: Do not deduplicate items in a list of primitive values, for example a list of strings
- BREAKING CHANGE: Deduplicate items in a list of dictionaries consistently, regardless of whether they are in the same file or not
- Add option to get access to schema from semantic validation rules

## 0.2.7

- Suppress Yamale syntax warnings when running Python 3.12+

## 0.2.6

- Fix issue with directly nested lists in YAML files

## 0.2.5

- Check non-default schema and rules paths for existence

## 0.2.4

- Dependency updates

## 0.2.3

- Handle file errors gracefully
- Allow empty YAML files

## 0.2.2

- Add `--non-strict` CLI argument to accept unexpected elements in YAML files

## 0.2.1

- Do not merge YAML dictionary list items, where each list item has unique attributes with primitive values

## 0.2.0

- Preserve YAML quotes in output
- Add `!env` tag to read values from environment variables

## 0.1.8

- Use `ruamel.yaml` package consistently

## 0.1.7

- Add `output` CLI argument

## 0.1.6

- Add YAML syntax validation

## 0.1.5

- Add pre-commit config

## 0.1.4

- Add support for logging multiple error messsages

## 0.1.3

- Add support for Ansible Vault encrypted values

## 0.1.2

- Allow multiple paths as argument

## 0.1.1

- No changes

## 0.1.0

- Initial release
