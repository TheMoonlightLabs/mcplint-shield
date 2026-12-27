"""Security, RBAC, Row-Level Isolation, and Token Leakage Auditor for mcplint-shield.

Validates:
- RBAC001: Missing Scope Annotation on Sensitive Actions
- RBAC002: Over-Privileged Database / Raw SQL Query without Tenant Scoping (r/mcp/1ysgbzy)
- RBAC003: Direct Auth Credential / Token Argument in InputSchema (Session & context leakage)
- RBAC004: Arbitrary Shell / Command Execution Exposure without Sandbox Isolation
- RBAC005: Destructive Mutation without Confirmation or Dry-Run Parameter Gate
"""

from typing import List, Dict, Any, Optional, Set
import re

try:
    from .engine import LintIssue, Severity
except ImportError:
    from engine import LintIssue, Severity

DESTRUCTIVE_VERBS = {"delete", "drop", "destroy", "truncate", "purge", "terminate", "kill", "wipe", "revoke"}
SHELL_EXEC_TERMS = {"exec", "eval", "shell", "bash", "command", "cmd", "run_script", "system", "spawn"}
DATA_ACCESS_TERMS = {"query", "sql", "database", "raw_query", "select", "read_db", "fetch_records", "execute_sql"}
TENANT_ISOLATION_TERMS = {"tenant_id", "org_id", "workspace_id", "account_id", "user_id", "scope_id", "customer_id"}
AUTH_LEAK_PARAM_TERMS = {"token", "secret", "bearer", "api_key", "password", "private_key", "auth_header"}

class MCPSecurityAuditor:
    """Audits MCP manifests for authorization, row-scoping, and privilege leaks."""

    def __init__(self, require_tenant_isolation: bool = True, disallow_raw_shell: bool = True):
        self.require_tenant_isolation = require_tenant_isolation
        self.disallow_raw_shell = disallow_raw_shell

    def audit_tool(self, tool: Dict[str, Any]) -> List[LintIssue]:
        issues: List[LintIssue] = []
        name = tool.get("name", "")
        desc = tool.get("description", "")
        schema = tool.get("inputSchema", {}) or tool.get("parameters", {})
        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
        prop_keys = set(p.lower() for p in props.keys())

        name_lower = name.lower()
        desc_lower = desc.lower()

        # 1. RBAC001: Scope declaration
        scopes = (
            tool.get("scopes") or 
            tool.get("required_scopes") or 
            tool.get("x-scopes") or 
            (tool.get("security", {}).get("scopes") if isinstance(tool.get("security"), dict) else None)
        )
        is_sensitive = any(verb in name_lower for verb in ["update", "create", "delete", "drop", "purge", "revoke", "write", "exec", "admin"])
        if is_sensitive and not scopes:
            issues.append(
                LintIssue(
                    rule_id="RBAC001_MISSING_SCOPE",
                    tool_name=name,
                    severity=Severity.ERROR,
                    message=f"Mutating or privileged tool '{name}' has no declared RBAC scope ('scopes' or 'x-scopes')",
                    context={"tool": name, "recommendation": "Declare required scopes, e.g. ['admin:write', 'tenant:member']"}
                )
            )

        # 2. RBAC002: Row-level isolation & Raw SQL query parameter (Direct r/mcp/1ysgbzy finding)
        is_data_query = any(term in name_lower or term in desc_lower for term in DATA_ACCESS_TERMS)
        has_query_prop = any(qp in prop_keys for qp in ["query", "sql", "statement", "raw_sql", "clause"])
        if is_data_query and has_query_prop and self.require_tenant_isolation:
            has_tenant = bool(prop_keys.intersection(TENANT_ISOLATION_TERMS))
            if not has_tenant:
                issues.append(
                    LintIssue(
                        rule_id="RBAC002_RAW_SQL_NO_TENANT",
                        tool_name=name,
                        severity=Severity.ERROR,
                        message=f"Tool '{name}' executes raw SQL/data queries without mandatory tenant isolation parameter (tenant_id/org_id). Vulnerable to row-level data leaks.",
                        context={"tool": name, "recommendation": "Enforce mandatory tenant_id/org_id filter parameter or server-side RLS."}
                    )
                )

        # 3. RBAC003: Auth token / credential leak in LLM arguments
        leaked_tokens = [p for p in prop_keys if any(auth_term in p for auth_term in AUTH_LEAK_PARAM_TERMS)]
        if leaked_tokens:
            issues.append(
                LintIssue(
                    rule_id="RBAC003_CREDENTIAL_IN_PARAMS",
                    tool_name=name,
                    severity=Severity.ERROR,
                    message=f"Tool '{name}' accepts raw credentials/tokens ({', '.join(leaked_tokens)}) via LLM arguments; leaks secrets into conversation history.",
                    context={"tool": name, "leaked_parameters": leaked_tokens, "recommendation": "Use server-side headers or credential vault; do not pass tokens via LLM arguments."}
                )
            )

        # 4. RBAC004: Arbitrary shell execution exposure
        is_shell = any(term in name_lower for term in SHELL_EXEC_TERMS) or any(phrase in desc_lower for phrase in ["run command", "terminal command", "execute shell", "eval code"])
        if is_shell and self.disallow_raw_shell:
            issues.append(
                LintIssue(
                    rule_id="RBAC004_SHELL_EXEC_EXPOSED",
                    tool_name=name,
                    severity=Severity.ERROR,
                    message=f"Tool '{name}' exposes raw shell/system execution without verified sandbox isolation.",
                    context={"tool": name, "recommendation": "Enforce command allowlist or isolate execution in ephemeral sandboxes (E2B / Daytona)."}
                )
            )

        # 5. RBAC005: Destructive mutation without confirmation gate
        is_destructive = any(verb in name_lower.split("_") or verb in name_lower.split("-") for verb in DESTRUCTIVE_VERBS)
        if is_destructive:
            has_confirmation = any(cg in prop_keys for cg in ["confirm", "dry_run", "force", "require_approval"])
            if not has_confirmation:
                issues.append(
                    LintIssue(
                        rule_id="RBAC005_UNGATED_DESTRUCTIVE",
                        tool_name=name,
                        severity=Severity.WARNING,
                        message=f"Destructive tool '{name}' has no confirmation gate ('confirm' or 'dry_run' boolean property).",
                        context={"tool": name, "recommendation": "Add required boolean 'confirm' property to prevent accidental irreversible actions."}
                    )
                )

        return issues
