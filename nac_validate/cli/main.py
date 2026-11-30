# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2025 Daniel Schmidt

"""CLI entry point for nac-validate.

This module is a thin orchestration layer that:
- Parses CLI arguments (via Typer)
- Calls validation services
- Formats and displays output
- Returns appropriate exit codes
"""

import json
import logging
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any

import typer
from nac_artifacts import ArtifactError

import nac_validate.validator

from ..constants import DEFAULT_RULES, DEFAULT_SCHEMA, Colors, ExitCode
from ..exceptions import (
    RuleLoadError,
    RulesDirectoryNotFoundError,
    SchemaConflictError,
    SchemaError,
    SchemaNotFoundError,
    SemanticErrorResult,
    SemanticValidationError,
    SyntaxValidationError,
)
from ..output_formatter import (
    format_artifacts_list,
)
from .options import (
    DEFAULT_FAIL_ON_SEVERITY,
    Artifacts,
    Bundle,
    Compact,
    FailOn,
    Format,
    ListArtifacts,
    ListRules,
    ModuleDir,
    NoColor,
    NonStrict,
    Output,
    OutputFormat,
    Rules,
    Schema,
    Verbosity,
    VerbosityLevel,
    Version,
)

app = typer.Typer(add_completion=False)

logger = logging.getLogger(__name__)

# Problems with the schema, rules or artifacts, reported as configuration errors
CONFIG_ERRORS = (
    SchemaNotFoundError,
    SchemaConflictError,
    SchemaError,
    RulesDirectoryNotFoundError,
    RuleLoadError,
    ArtifactError,
)


def artifacts_enabled(
    artifacts: bool | None, bundles: list[Path] | None, module_dir: Path | None
) -> bool:
    """Whether to load bundles and modules: opt-in, implied by explicit paths.

    Raises:
        typer.Exit: If ``--no-artifacts`` is combined with ``--bundle`` or
            ``--module-dir``.
    """
    explicit = bool(bundles) or module_dir is not None
    if artifacts is False and explicit:
        print(
            f"{Colors.RED}Error: --bundle and --module-dir cannot be combined "
            f"with --no-artifacts (or NAC_VALIDATE_ARTIFACTS=false).{Colors.RESET}"
        )
        raise typer.Exit(ExitCode.CONFIG_ERROR)
    return bool(artifacts) or explicit


def print_artifacts_list(
    schema: Path,
    rules_path: list[Path],
    bundles: list[Path] | None,
    module_dir: Path | None,
    artifacts: bool,
) -> None:
    """Load and print the effective schema, layers and rules, then exit.

    Rules are parsed, not imported, so no code of a bundle or module runs.
    Bundle archives are still extracted into ``nac/bundles/.cache/``.
    """
    try:
        validator = nac_validate.validator.Validator.from_project(
            Path.cwd(),
            schema=schema,
            rules=rules_path,
            bundles=bundles,
            module_dir=module_dir,
            artifacts=artifacts,
            # Read statically: listing must not run bundle or module code
            inspect_only=True,
        )
    except CONFIG_ERRORS as e:
        print(f"{Colors.YELLOW}Could not load rules or artifacts: {e}{Colors.RESET}")
        raise typer.Exit(ExitCode.CONFIG_ERROR) from None

    print(format_artifacts_list(validator))
    if not artifacts:
        print(
            "\nBundles and modules are not loaded; use --artifacts to include them "
            "(this will become the default in a future version)."
        )
    raise typer.Exit(ExitCode.SUCCESS)


def semantic_json(
    results: list[SemanticErrorResult],
    validator: nac_validate.validator.Validator | None = None,
) -> dict[str, Any]:
    """Build the JSON output for semantic validation results.

    ``suppressed``, ``unused_ignores``, ``template_warnings`` and
    ``variable_warnings`` are added when the validator has any.
    """
    output: dict[str, Any] = {
        "syntax_errors": [],
        "semantic_errors": [
            {
                k: v
                for k, v in asdict(r).items()
                if v is not None and v != "" and v != []
            }
            for r in results
        ],
    }
    if validator is not None and validator.suppressed:
        output["suppressed"] = [asdict(s) for s in validator.suppressed]
    if validator is not None and validator.unused_ignores:
        output["unused_ignores"] = [
            {k: v for k, v in asdict(u).items() if v != ""}
            for u in validator.unused_ignores
        ]
    return with_template_warnings(output, validator)


def with_template_warnings(
    output: dict[str, Any], validator: nac_validate.validator.Validator | None
) -> dict[str, Any]:
    """Add the validator's template and variable schema warnings, if any, to a
    JSON output."""
    if validator is not None and validator.template_warnings:
        output["template_warnings"] = [asdict(w) for w in validator.template_warnings]
    if validator is not None and validator.variable_warnings:
        output["variable_warnings"] = [asdict(w) for w in validator.variable_warnings]
    return output


def configure_logging(level: str) -> None:
    """Configure logging with the specified level."""
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(levelname)s - %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
        force=True,
    )


@app.command()
def main(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            help="List of paths pointing to YAML files, templates (.tftpl) or directories.",
            exists=True,
            dir_okay=True,
            file_okay=True,
        ),
    ] = None,
    verbosity: Verbosity = VerbosityLevel.WARNING,
    schema: Schema = DEFAULT_SCHEMA,
    rules: Rules = None,
    output: Output = None,
    non_strict: NonStrict = False,
    format: Format = OutputFormat.TEXT,
    no_color: NoColor = False,
    compact: Compact = False,
    fail_on: FailOn = DEFAULT_FAIL_ON_SEVERITY,
    version: Version = False,
    list_artifacts: ListArtifacts = False,
    list_rules: ListRules = False,
    artifacts: Artifacts = None,
    bundle: Bundle = None,
    module_dir: ModuleDir = None,
) -> None:
    """A CLI tool to perform syntactic and semantic validation of YAML files."""
    if rules is None:
        rules = [DEFAULT_RULES]

    if no_color:
        Colors.disable()

    # For JSON format at default verbosity, suppress logging to keep stdout clean
    if format == OutputFormat.JSON and verbosity == VerbosityLevel.WARNING:
        configure_logging("CRITICAL")
    else:
        configure_logging(verbosity)

    load_artifacts = artifacts_enabled(artifacts, bundle, module_dir)

    # Handle --list-artifacts (and its hidden alias --list-rules)
    if list_artifacts or list_rules:
        print_artifacts_list(schema, rules, bundle, module_dir, load_artifacts)
        # print_artifacts_list raises typer.Exit, but just in case:
        raise typer.Exit(ExitCode.SUCCESS)

    # Require paths for validation
    if paths is None or len(paths) == 0:
        print(
            f"{Colors.RED}Error: Missing argument 'PATHS...'.{Colors.RESET}\n"
            f"Use --help for usage information, or --list-artifacts to see the effective schema and rules."
        )
        raise typer.Exit(ExitCode.CONFIG_ERROR)

    validator = None
    rich_output = format == OutputFormat.TEXT

    try:
        validator = nac_validate.validator.Validator.from_project(
            Path.cwd(),
            schema=schema,
            rules=rules,
            bundles=bundle,
            module_dir=module_dir,
            artifacts=load_artifacts,
        )
        validator.validate_syntax(paths, not non_strict, rich_output)
        validator.validate_semantics(paths, rich_output, compact, fail_on=fail_on)
        if output:
            validator.write_output(paths, output)

    except CONFIG_ERRORS as e:
        if format == OutputFormat.JSON:
            print(
                json.dumps(
                    {"error": str(e), "syntax_errors": [], "semantic_errors": []}
                )
            )
        else:
            logger.error(str(e))
        raise typer.Exit(ExitCode.CONFIG_ERROR) from e

    except SyntaxValidationError as e:
        if format == OutputFormat.JSON:
            syntax_errors = [
                {k: v for k, v in asdict(r).items() if v is not None}
                for r in e.structured_results
            ]
            json_output = {
                "syntax_errors": syntax_errors,
                "semantic_errors": [],
            }
            print(json.dumps(with_template_warnings(json_output, validator), indent=2))
        raise typer.Exit(ExitCode.SYNTAX_ERROR) from e

    except SemanticValidationError as e:
        if format == OutputFormat.JSON:
            print(json.dumps(semantic_json(e.structured_results, validator), indent=2))
        raise typer.Exit(ExitCode.SEMANTIC_ERROR) from e

    except Exception as e:
        if format == OutputFormat.JSON:
            print(
                json.dumps(
                    {
                        "error": f"Unexpected error: {e}",
                        "syntax_errors": [],
                        "semantic_errors": [],
                    }
                )
            )
        else:
            logger.error("Unexpected error: %s", e)
        raise typer.Exit(ExitCode.CONFIG_ERROR) from e

    # Success, possibly with violations below the failure threshold
    if format == OutputFormat.JSON:
        if (
            validator.semantic_results
            or validator.suppressed
            or validator.unused_ignores
            or validator.template_warnings
            or validator.variable_warnings
        ):
            print(
                json.dumps(
                    semantic_json(validator.semantic_results, validator), indent=2
                )
            )
        else:
            print(json.dumps({"syntax_errors": [], "semantic_errors": []}))
    else:
        validator.print_success_summary()
    raise typer.Exit(ExitCode.SUCCESS)
