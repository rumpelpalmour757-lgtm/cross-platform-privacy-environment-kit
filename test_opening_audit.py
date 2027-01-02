"""Opening hints use synthetic, in-memory data only."""
from copy import deepcopy
import unittest

from haven_opening_audit import audit


def switch(kind, title, size=None, on=True):
    return {"kind": kind, "title": title, "id": f"{kind}:{title}", "size": size, "on": on}


class OpeningAuditTests(unittest.TestCase):
    def test_minimal_terminal_mode_does_not_claim_desktop_savings(self):
        for value in ("1", "True", "yes", "ON"):
            hints = audit({"env": {"CLAUDE_CODE_SIMPLE": value}}, [switch("skill", "a", 2)], 30)
            self.assertIn("最小模式", hints[0])
            self.assertIn("桌面版", hints[0])

    def test_overrides_count_only_listed_names_without_disclosing_them(self):
        settings = {"env": {"ANTHROPIC_BASE_URL": "private-url", "ANTHROPIC_AUTH_TOKEN": "private-token"},
                    "skillOverrides": {"private-a": "name-only", "private-missing": "name-only",
                                       "private-tool:private-action": "off"}}
        rows = [switch("skill", "private-a", 900), switch("plugin", "private-tool", 15)]
        before = deepcopy((settings, rows))
        hints = audit(settings, rows, 0)
        self.assertTrue(any("1 个" in hint and "只列名字" in hint for hint in hints))
        self.assertTrue(any("skillOverrides" in hint and "插件" in hint for hint in hints))
        self.assertNotIn("private", str(hints))
        self.assertEqual((settings, rows), before)

    def test_mcp_denials_apply_to_whole_servers_not_individual_tools(self):
        settings = {"permissions": {"deny": ["mcp__private-server", "mcp__private-other__action"]},
                    "env": {"ENABLE_TOOL_SEARCH": "false"}}
        rows = [switch("server", "private-server"), switch("server", "private-other")]
        hints = audit(settings, rows, 0)
        self.assertTrue(any("1 个" in hint and "permissions.deny" in hint for hint in hints))
        self.assertTrue(any("按需加载" in hint for hint in hints))
        self.assertNotIn("private", str(hints))
        rows[1]["on"] = False
        self.assertFalse(any("按需加载" in hint for hint in audit(settings, rows, 0)))

    def test_tool_search_conflict_requires_enabled_server_and_matching_settings(self):
        rows = [switch("server", "example")]
        env = {"ENABLE_TOOL_SEARCH": "true", "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS": "1"}
        self.assertIn("按需加载", "".join(audit({"env": env}, rows, 0)))
        self.assertEqual(audit({"env": env}, [], 0), [])
        for mode in ("auto", "auto:5", "force", ""):
            env["ENABLE_TOOL_SEARCH"] = mode
            self.assertEqual(audit({"env": env}, rows, 0), [])

    def test_only_report_language_plugins_when_the_tool_is_disabled(self):
        settings = {"enabledPlugins": {"example@claude-code-lsps": True}}
        self.assertEqual(audit(settings, [], 0), [])
        for option in ({"env": {"ENABLE_LSP_TOOL": "0"}}, {"permissions": {"deny": ["LSP"]}}):
            self.assertIn("LSP", "".join(audit({**settings, **option}, [], 0)))
            self.assertEqual(audit(option, [], 0), [])

    def test_artifact_skills_are_a_dependency_only_when_artifact_is_enabled(self):
        for option in ({"disableBundledSkills": True}, {"env": {"CLAUDE_CODE_DISABLE_BUNDLED_SKILLS": "1"}},
                       {"skillOverrides": {"artifact-design": "off"}}):
            self.assertIn("Artifact", "".join(audit({**option, "enableArtifact": True}, [], 0)))
            self.assertEqual(audit({**option, "enableArtifact": False}, [], 0), [])

    def test_compare_lengths_only_when_active_descriptions_are_known(self):
        rows = [switch("skill", "a", 10), switch("plugin", "b", 30), switch("plugin", "c", 500, False)]
        self.assertEqual(audit({}, rows, 40), [])
        self.assertIn("CLAUDE.md", "".join(audit({}, rows, 41)))
        self.assertEqual(audit({}, rows + [switch("plugin", "unknown")], 41), [])
        self.assertEqual(audit({}, [], 41), [])

    def test_unrelated_or_malformed_settings_are_quiet(self):
        settings = {"env": {"CLAUDE_CODE_SIMPLE": {}, "ENABLE_TOOL_SEARCH": []}, "permissions": {"deny": [{}]},
                    "skillOverrides": [], "enabledPlugins": None}
        self.assertEqual(audit(settings, [switch("server", "test")], 0), [])
        self.assertEqual(audit({"env": [], "permissions": False}, [], 0), [])
