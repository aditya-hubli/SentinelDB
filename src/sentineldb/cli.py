"""CLI entry point for SentinelDB."""

import argparse
import sys
import textwrap
from pathlib import Path


SENTINELDB_DIR = Path.home() / ".sentineldb"

EXAMPLE_CUSTOM_RULE = '''\
# Example custom compliance rule for SentinelDB
# Rename this file to remove .template extension to activate it.
# Then add the RULE_ID to enabled_rules in ~/.sentineldb/config.yaml
#
# Contract:
#   RULE_ID: str — unique identifier
#   DESCRIPTION: str — human-readable description
#   SEVERITY: str — low | medium | high | critical
#   REGULATION: str — GDPR | EU_AI_ACT | internal
#   check(prompt_text, response_text, config=None) -> list[dict]

RULE_ID = "MY_CUSTOM_RULE"
DESCRIPTION = "Describe what this rule detects"
SEVERITY = "high"
REGULATION = "internal"


def check(prompt_text: str, response_text: str, config=None):
    violations = []
    # Your detection logic here
    # Example:
    # if "secret_keyword" in response_text.lower():
    #     violations.append({
    #         "rule_id": RULE_ID,
    #         "severity": SEVERITY,
    #         "detail": "Found secret keyword in response",
    #         "confidence": 0.9,
    #     })
    return violations
'''


def cmd_init(args: argparse.Namespace) -> None:
    """Create the ~/.sentineldb/ directory structure."""
    from sentineldb.config import get_default_config_yaml

    # Create directories (idempotent — always ensure subdirs exist)
    data_dir = SENTINELDB_DIR / "data"
    rules_dir = SENTINELDB_DIR / "rules"
    data_dir.mkdir(parents=True, exist_ok=True)
    rules_dir.mkdir(parents=True, exist_ok=True)

    # Write default config only if missing
    config_path = SENTINELDB_DIR / "config.yaml"
    if config_path.exists():
        print(f"SentinelDB already initialized at {SENTINELDB_DIR}")
        return
    config_path.write_text(get_default_config_yaml(), encoding="utf-8")

    # Write example custom rule template
    template_path = rules_dir / "example_custom_rule.py.template"
    template_path.write_text(EXAMPLE_CUSTOM_RULE, encoding="utf-8")

    print(textwrap.dedent(f"""\
        SentinelDB initialized at {SENTINELDB_DIR}

          Config:  {SENTINELDB_DIR}/config.yaml
          Data:    {SENTINELDB_DIR}/data/
          Rules:   {SENTINELDB_DIR}/rules/

        Add to your MCP client config:
        {{
          "mcpServers": {{
            "sentineldb": {{
              "command": "sentineldb",
              "args": ["serve"]
            }}
          }}
        }}"""))


def cmd_serve(args: argparse.Namespace) -> None:
    """Start the MCP server over stdio."""
    if not SENTINELDB_DIR.exists():
        print("Run 'sentineldb init' first.")
        sys.exit(1)

    from sentineldb.server import mcp

    mcp.run(transport="stdio")


def cmd_version(args: argparse.Namespace) -> None:
    """Print the version string."""
    from sentineldb import __version__

    print(f"sentineldb {__version__}")


def main() -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="sentineldb",
        description="SentinelDB — runtime AI compliance and audit platform",
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("init", help="Initialize ~/.sentineldb/ directory structure")
    subparsers.add_parser("serve", help="Start the MCP server over stdio")
    subparsers.add_parser("version", help="Print the version")

    args = parser.parse_args()

    if args.command == "init":
        cmd_init(args)
    elif args.command == "serve":
        cmd_serve(args)
    elif args.command == "version":
        cmd_version(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
