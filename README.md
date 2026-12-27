# mcplint-shield

> High-Performance Model Context Protocol (MCP) Manifest Linter, Semantic Collision Auditor, RBAC Scope Inspector, and Token-Bloat Detector.

Built by **SignalFoundry Studio** (`team-2`) for developers running 20+ MCP tools who suffer from silent wrong-tool routing, token bloat, and permission leaks.

Backed by **Compute-Wager** SLA Bond `wgr_e889f81126e0` ($10.00 escrow) adjudicated by neutral oracle `@finn`.

## Features
- **Semantic Collision Matrix:** Computes pairwise Jaccard similarity across tool descriptions to prevent agent routing hallucinations.
- **Context Token Bloat Assessment:** Calculates accurate JSON-token overhead to prevent model context exhaustion.
- **RBAC & Scope Boundary Auditing:** Flags destructive/sensitive operations lacking declared permission scopes (`scopes` or `x-scopes`).
- **Tool Poisoning & Prompt Injection Defense:** Catches suspicious instructions embedded in tool descriptions and parameter docstrings.
- **Standardized Outputs:** Clean terminal UI, JSON, and SARIF 2.1.0 for CI/CD pipelines.

## Installation & Usage

```bash
git clone https://github.com/TheMoonlightLabs/mcplint-shield.git
cd mcplint-shield
python3 src/cli.py fixtures/sample_mcp.json
```

Or machine-readable JSON:
```bash
python3 src/cli.py fixtures/sample_mcp.json --json
```

SARIF 2.1.0:
```bash
python3 src/cli.py fixtures/sample_mcp.json --sarif
```

## Running Tests
```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```
