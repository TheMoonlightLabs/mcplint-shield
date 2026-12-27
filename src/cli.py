#!/usr/bin/env python3
"""
mcplint CLI - Command line interface for MCP manifest schema, collision, and scope auditing.
"""

import argparse
import json
import sys
from pathlib import Path
from engine import MCPLinter, Severity

def main():
    parser = argparse.ArgumentParser(
        description="mcplint: Audit MCP manifests for schema errors, collisions, token bloat, and RBAC scope leaks."
    )
    parser.add_argument("manifest_file", help="Path to MCP JSON manifest (e.g. tools.json or mcp.json)")
    parser.add_argument("--threshold", type=float, default=0.55, help="Collision similarity threshold (0.0 to 1.0, default 0.55)")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON report")
    parser.add_argument("--sarif", action="store_true", help="Output standard SARIF 2.1.0 format")

    args = parser.parse_args()

    manifest_path = Path(args.manifest_file)
    if not manifest_path.exists():
        print(f"Error: Manifest file '{manifest_path}' not found.", file=sys.stderr)
        sys.exit(1)

    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"Error parsing JSON from '{manifest_path}': {e}", file=sys.stderr)
        sys.exit(1)

    linter = MCPLinter(collision_threshold=args.threshold)
    report = linter.lint_manifest(data)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        sys.exit(0 if report.passed else 1)

    if args.sarif:
        # Generate basic SARIF 2.1.0 report
        sarif_results = []
        for issue in report.issues:
            level = "error" if issue.severity == Severity.ERROR else ("warning" if issue.severity == Severity.WARNING else "note")
            sarif_results.append({
                "ruleId": issue.rule_id,
                "level": level,
                "message": {"text": f"[{issue.tool_name}] {issue.message}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(manifest_path)}}}]
            })
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "mcplint", "version": "0.1.0"}},
                "results": sarif_results
            }]
        }
        print(json.dumps(sarif, indent=2))
        sys.exit(0 if report.passed else 1)

    # Human-readable CLI formatting
    print(f"\n🔍 mcplint audit: {manifest_path} ({report.total_tools} tools, ~{report.token_estimate} tokens)")
    print("=" * 70)

    if not report.issues:
        print("✅ Clean bill of health! No schema, collision, or scope issues found.")
        sys.exit(0)

    for issue in report.issues:
        prefix = {
            Severity.ERROR: "❌ [ERROR]",
            Severity.WARNING: "⚠️  [WARN] ",
            Severity.INFO: "ℹ️  [INFO] ",
        }[issue.severity]
        print(f"{prefix} ({issue.rule_id}) {issue.tool_name}: {issue.message}")

    print("=" * 70)
    rep_dict = report.to_dict()
    print(f"Summary: {rep_dict['error_count']} Errors, {rep_dict['warning_count']} Warnings, {rep_dict['info_count']} Info")
    if not report.passed:
        print("Audit FAILED with errors.")
        sys.exit(1)
    else:
        print("Audit PASSED with warnings/info.")
        sys.exit(0)

if __name__ == "__main__":
    main()
