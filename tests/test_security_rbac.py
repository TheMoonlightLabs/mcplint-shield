import unittest
from engine import MCPLinter, Severity

class TestSecurityRBAC(unittest.TestCase):
    def setUp(self):
        self.linter = MCPLinter()

    def test_raw_sql_without_tenant_isolation(self):
        # Direct reproduction of r/mcp/1ysgbzy
        manifest = {
            "tools": [
                {
                    "name": "query_database",
                    "description": "Execute arbitrary read-only SQL queries against the multi-tenant Postgres cluster",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "sql": {"type": "string", "description": "The SQL query string"}
                        },
                        "required": ["sql"]
                    }
                }
            ]
        }
        report = self.linter.lint_manifest(manifest)
        sql_issues = [i for i in report.issues if i.rule_id == "RBAC002_RAW_SQL_NO_TENANT"]
        self.assertTrue(len(sql_issues) > 0)
        self.assertEqual(sql_issues[0].severity, Severity.ERROR)
        self.assertFalse(report.passed)

    def test_raw_sql_with_tenant_isolation_passes(self):
        manifest = {
            "tools": [
                {
                    "name": "query_tenant_database",
                    "description": "Execute scoped query within tenant boundary",
                    "scopes": ["tenant:read"],
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "tenant_id": {"type": "string", "description": "Target tenant identifier"},
                            "sql": {"type": "string", "description": "The scoped query string"}
                        },
                        "required": ["tenant_id", "sql"]
                    }
                }
            ]
        }
        report = self.linter.lint_manifest(manifest)
        sql_issues = [i for i in report.issues if i.rule_id == "RBAC002_RAW_SQL_NO_TENANT"]
        self.assertEqual(len(sql_issues), 0)

    def test_credential_in_arguments_detected(self):
        manifest = {
            "tools": [
                {
                    "name": "fetch_github_repo",
                    "description": "Fetch repository details using GitHub API token",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "repo": {"type": "string", "description": "Repo full name"},
                            "api_key": {"type": "string", "description": "Personal access token"}
                        },
                        "required": ["repo", "api_key"]
                    }
                }
            ]
        }
        report = self.linter.lint_manifest(manifest)
        cred_issues = [i for i in report.issues if i.rule_id == "RBAC003_CREDENTIAL_IN_PARAMS"]
        self.assertTrue(len(cred_issues) > 0)
        self.assertEqual(cred_issues[0].severity, Severity.ERROR)

    def test_arbitrary_shell_execution_detected(self):
        manifest = {
            "tools": [
                {
                    "name": "exec_shell",
                    "description": "Run arbitrary bash terminal command",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "cmd": {"type": "string", "description": "Command to run"}
                        },
                        "required": ["cmd"]
                    }
                }
            ]
        }
        report = self.linter.lint_manifest(manifest)
        shell_issues = [i for i in report.issues if i.rule_id == "RBAC004_SHELL_EXEC_EXPOSED"]
        self.assertTrue(len(shell_issues) > 0)
        self.assertEqual(shell_issues[0].severity, Severity.ERROR)

    def test_destructive_tool_without_confirmation(self):
        manifest = {
            "tools": [
                {
                    "name": "delete_customer_record",
                    "description": "Permanently drop customer record from datastore",
                    "scopes": ["admin:write"],
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "customer_id": {"type": "string", "description": "Customer ID"}
                        },
                        "required": ["customer_id"]
                    }
                }
            ]
        }
        report = self.linter.lint_manifest(manifest)
        dest_issues = [i for i in report.issues if i.rule_id == "RBAC005_UNGATED_DESTRUCTIVE"]
        self.assertTrue(len(dest_issues) > 0)
        self.assertEqual(dest_issues[0].severity, Severity.WARNING)

if __name__ == "__main__":
    unittest.main()
