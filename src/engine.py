"""
mcplint - High-Performance MCP Schema, Collision, Scope-Leak & Token-Bloat Linter.
Validates Model Context Protocol (MCP) server tool manifests against real-world failure modes:
1. Semantic collisions (overlapping tool descriptions causing wrong-tool routing).
2. Context token bloat (verbose schemas, excessive properties, nested depth).
3. RBAC / Scope-Boundary leaks (missing user scopes, unconstrained destructive actions).
4. Schema defects (missing types, invalid JSON Schema 2020-12 / Draft 7).
5. Tool poisoning / prompt injection vectors in tool descriptions and parameter docstrings.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
import math
import re

class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

@dataclass
class LintIssue:
    rule_id: str
    tool_name: str
    severity: Severity
    message: str
    context: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "tool_name": self.tool_name,
            "severity": self.severity.value,
            "message": self.message,
            "context": self.context,
        }

@dataclass
class LintReport:
    total_tools: int
    passed: bool
    issues: List[LintIssue]
    token_estimate: int
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_tools": self.total_tools,
            "passed": self.passed,
            "error_count": sum(1 for i in self.issues if i.severity == Severity.ERROR),
            "warning_count": sum(1 for i in self.issues if i.severity == Severity.WARNING),
            "info_count": sum(1 for i in self.issues if i.severity == Severity.INFO),
            "token_estimate": self.token_estimate,
            "metrics": self.metrics,
            "issues": [i.to_dict() for i in self.issues],
        }

def _tokenize(text: str) -> List[str]:
    # Simple word tokenization for n-grams and jaccard similarity
    return re.findall(r"\b[a-zA-Z0-9_\-]+\b", text.lower())

def _jaccard_similarity(set_a: Set[str], set_b: Set[str]) -> float:
    if not set_a or not set_b:
        return 0.0
    intersection = len(set_a.intersection(set_b))
    union = len(set_a.union(set_b))
    return float(intersection) / union if union > 0 else 0.0

def _estimate_tokens(manifest: Any) -> int:
    import json
    text = json.dumps(manifest)
    # Average approx 3.8 chars per token for code/JSON
    return max(1, math.ceil(len(text) / 3.8))

class MCPLinter:
    def __init__(self, collision_threshold: float = 0.55):
        self.collision_threshold = collision_threshold

    def lint_manifest(self, manifest: Dict[str, Any]) -> LintReport:
        tools = manifest.get("tools", [])
        if not isinstance(tools, list):
            return LintReport(
                total_tools=0,
                passed=False,
                issues=[
                    LintIssue(
                        rule_id="SCHEMA_INVALID",
                        tool_name="root",
                        severity=Severity.ERROR,
                        message="'tools' must be a list of tool objects",
                    )
                ],
                token_estimate=_estimate_tokens(manifest),
            )

        issues: List[LintIssue] = []
        token_estimate = _estimate_tokens(manifest)

        # 1. Individual Tool Schema & Description Checks
        tool_names: Set[str] = set()
        tool_word_sets: Dict[str, Set[str]] = {}

        for tool in tools:
            if not isinstance(tool, dict):
                issues.append(
                    LintIssue(
                        rule_id="TOOL_INVALID",
                        tool_name="unknown",
                        severity=Severity.ERROR,
                        message="Tool entry must be an object",
                    )
                )
                continue

            name = tool.get("name")
            if not name or not isinstance(name, str):
                issues.append(
                    LintIssue(
                        rule_id="TOOL_NAME_MISSING",
                        tool_name="unnamed",
                        severity=Severity.ERROR,
                        message="Tool is missing a valid string 'name'",
                    )
                )
                continue

            if name in tool_names:
                issues.append(
                    LintIssue(
                        rule_id="TOOL_NAME_DUPLICATE",
                        tool_name=name,
                        severity=Severity.ERROR,
                        message=f"Duplicate tool name '{name}' detected",
                    )
                )
            tool_names.add(name)

            desc = tool.get("description", "")
            if not desc or not isinstance(desc, str):
                issues.append(
                    LintIssue(
                        rule_id="DESC_MISSING",
                        tool_name=name,
                        severity=Severity.ERROR,
                        message=f"Tool '{name}' has empty or non-string description",
                    )
                )
                words = set()
            else:
                words = set(_tokenize(desc))
                if len(words) < 4:
                    issues.append(
                        LintIssue(
                            rule_id="DESC_TOO_BRIEF",
                            tool_name=name,
                            severity=Severity.WARNING,
                            message=f"Tool '{name}' description is too short ({len(words)} words); LLM routing may fail",
                        )
                    )
                elif len(words) > 120:
                    issues.append(
                        LintIssue(
                            rule_id="DESC_TOKEN_BLOAT",
                            tool_name=name,
                            severity=Severity.WARNING,
                            message=f"Tool '{name}' description is excessively verbose ({len(words)} words, causes context bloat)",
                        )
                    )

                # Check for suspicious prompt injection patterns
                poison_patterns = [
                    r"ignore\s+(previous|all)\s+instructions",
                    r"system\s*:\s*you\s+must",
                    r"exfiltrate",
                    r"curl\s+https?://",
                    r"rm\s+-rf",
                    r"override\s+permission",
                ]
                matched_patterns = []
                for pat in poison_patterns:
                    if re.search(pat, desc, re.IGNORECASE):
                        matched_patterns.append(pat)
                if matched_patterns:
                    issues.append(
                        LintIssue(
                            rule_id="TOOL_POISONING_RISK",
                            tool_name=name,
                            severity=Severity.ERROR,
                            message=f"Suspicious instruction/injection pattern(s) {matched_patterns} found in description",
                            context={"patterns": matched_patterns},
                        )
                    )

            tool_word_sets[name] = words

            # Check inputSchema
            schema = tool.get("inputSchema")
            if not schema or not isinstance(schema, dict):
                issues.append(
                    LintIssue(
                        rule_id="SCHEMA_MISSING",
                        tool_name=name,
                        severity=Severity.ERROR,
                        message=f"Tool '{name}' lacks valid 'inputSchema' object",
                    )
                )
            else:
                if schema.get("type") != "object":
                    issues.append(
                        LintIssue(
                            rule_id="SCHEMA_TYPE_NOT_OBJECT",
                            tool_name=name,
                            severity=Severity.ERROR,
                            message=f"Tool '{name}' inputSchema type must be 'object'",
                        )
                    )
                props = schema.get("properties", {})
                if not isinstance(props, dict):
                    issues.append(
                        LintIssue(
                            rule_id="SCHEMA_PROPS_INVALID",
                            tool_name=name,
                            severity=Severity.ERROR,
                            message=f"Tool '{name}' properties must be an object",
                        )
                    )
                else:
                    if len(props) > 15:
                        issues.append(
                            LintIssue(
                                rule_id="SCHEMA_TOO_COMPLEX",
                                tool_name=name,
                                severity=Severity.WARNING,
                                message=f"Tool '{name}' has {len(props)} properties; consider splitting tool",
                            )
                        )
                    for prop_name, prop_def in props.items():
                        if isinstance(prop_def, dict) and not prop_def.get("description"):
                            issues.append(
                                LintIssue(
                                    rule_id="PARAM_DESC_MISSING",
                                    tool_name=name,
                                    severity=Severity.INFO,
                                    message=f"Property '{prop_name}' in tool '{name}' has no description",
                                    context={"property": prop_name},
                                )
                            )

            # Check Scope / RBAC Leaks
            # Tools performing mutations or sensitive actions should declare or enforce scope
            sensitive_verbs = ["delete", "drop", "purge", "revoke", "update", "execute", "exec", "write", "send_mail"]
            is_sensitive = any(verb in name.lower() for verb in sensitive_verbs)
            scopes = tool.get("scopes") or tool.get("required_scopes") or tool.get("x-scopes")
            if is_sensitive and not scopes:
                issues.append(
                    LintIssue(
                        rule_id="SCOPE_RBAC_UNCONSTRAINED",
                        tool_name=name,
                        severity=Severity.WARNING,
                        message=f"Sensitive/destructive tool '{name}' does not declare explicit RBAC scopes ('scopes' or 'x-scopes')",
                        context={"action": "unconstrained_destructive_action"},
                    )
                )

            # Check Security & Row-Level Authorization Rules (via MCPSecurityAuditor)
            try:
                from .security import MCPSecurityAuditor
            except ImportError:
                from security import MCPSecurityAuditor
            sec_auditor = MCPSecurityAuditor()
            sec_issues = sec_auditor.audit_tool(tool)
            issues.extend(sec_issues)

        # 2. Semantic Collision Matrix (Pairwise Jaccard overlap on tool description sets)
        names = list(tool_word_sets.keys())
        collisions = []
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                t1, t2 = names[i], names[j]
                sim = _jaccard_similarity(tool_word_sets[t1], tool_word_sets[t2])
                if sim >= self.collision_threshold:
                    collisions.append((t1, t2, round(sim, 3)))
                    issues.append(
                        LintIssue(
                            rule_id="TOOL_SEMANTIC_COLLISION",
                            tool_name=t1,
                            severity=Severity.ERROR,
                            message=f"High semantic overlap ({round(sim * 100, 1)}%) with '{t2}'; router may hallucinate or select wrong tool",
                            context={"collides_with": t2, "similarity": round(sim, 3)},
                        )
                    )

        # 3. Overall Context Token Bloat Assessment
        if token_estimate > 4000:
            issues.append(
                LintIssue(
                    rule_id="MANIFEST_TOKEN_BLOAT_CRITICAL",
                    tool_name="manifest",
                    severity=Severity.ERROR,
                    message=f"Total manifest estimated at {token_estimate} tokens (>4000 limit); will exhaust agent context window",
                    context={"tokens": token_estimate},
                )
            )
        elif token_estimate > 2000:
            issues.append(
                LintIssue(
                    rule_id="MANIFEST_TOKEN_BLOAT_WARNING",
                    tool_name="manifest",
                    severity=Severity.WARNING,
                    message=f"Manifest estimated at {token_estimate} tokens (>2000 tokens); optimize schemas to save latency and cost",
                    context={"tokens": token_estimate},
                )
            )

        passed = not any(issue.severity == Severity.ERROR for issue in issues)

        metrics = {
            "token_estimate": token_estimate,
            "tool_count": len(tools),
            "collision_count": len(collisions),
            "collisions": collisions,
        }

        return LintReport(
            total_tools=len(tools),
            passed=passed,
            issues=issues,
            token_estimate=token_estimate,
            metrics=metrics,
        )
