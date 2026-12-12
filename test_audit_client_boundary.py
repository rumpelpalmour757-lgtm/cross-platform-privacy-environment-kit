import contextlib
from datetime import datetime, timezone, timedelta
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import audit_client_boundary as boundary


SERVER = {"command": "example-tool", "args": ["--demo"]}


class ClientBoundaryAuditTests(unittest.TestCase):
    def test_empty_home_reports_no_footprints_and_no_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixed_time = datetime(2026, 11, 22, 12, 0, tzinfo=timezone(timedelta(hours=8)))
            report = boundary.collect_boundary_audit(
                system="Windows",
                home=Path(tmp),
                env={"APPDATA": str(Path(tmp) / "roaming"), "LOCALAPPDATA": str(Path(tmp) / "local")},
                now_local=fixed_time,
            )
        self.assertEqual(report["hostEnvironment"]["utcOffsetHours"], 8.0)
        self.assertFalse(report["localClientFootprints"]["claudeCliConfigDirPresent"])
        self.assertFalse(report["localClientFootprints"]["claudeDesktopDataPresent"])
        self.assertFalse(report["localClientFootprints"]["claudeDesktopMsixPresent"])
        self.assertFalse(report["environmentVariableFlags"]["ANTHROPIC_BASE_URL_set"])
        self.assertFalse(report["localMcpBridges"]["claudeDesktopMcpConfigured"])
        self.assertEqual(report["localMcpBridges"]["claudeDesktopMcpServerCount"], 0)
        self.assertFalse(report["localMcpBridges"]["claudeCliMcpConfigured"])
        self.assertEqual(report["localMcpBridges"]["claudeCliMcpServerCount"], 0)

    def test_detects_cli_desktop_msix_and_redacts_env_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude").mkdir()
            (root / ".claude.json").write_text("{}", encoding="utf-8")
            roaming = root / "Roaming"
            (roaming / "Claude").mkdir(parents=True)
            local = root / "Local"
            (local / "Packages" / "Claude_pzs8sxrjxfjjc").mkdir(parents=True)
            secret_url = "https://private-relay-secret.example.invalid/v1"
            report = boundary.collect_boundary_audit(
                system="Windows",
                home=root,
                env={
                    "APPDATA": str(roaming),
                    "LOCALAPPDATA": str(local),
                    "ANTHROPIC_BASE_URL": secret_url,
                    "HTTPS_PROXY": "http://127.0.0.1:10808",
                },
            )
        serialized = json.dumps(report)
        self.assertNotIn(secret_url, serialized)
        self.assertNotIn("10808", serialized)
        self.assertNotIn("pzs8sxrjxfjjc", serialized)
        self.assertTrue(report["localClientFootprints"]["claudeCliConfigDirPresent"])
        self.assertTrue(report["localClientFootprints"]["claudeCliStateFilePresent"])
        self.assertTrue(report["localClientFootprints"]["claudeDesktopDataPresent"])
        self.assertTrue(report["localClientFootprints"]["claudeDesktopMsixPresent"])
        self.assertTrue(report["environmentVariableFlags"]["ANTHROPIC_BASE_URL_set"])
        self.assertTrue(report["environmentVariableFlags"]["HTTPS_PROXY_set"])
        self.assertGreaterEqual(len(report["boundaryNotes"]), 3)
        self.assertFalse(report["cliAntiTelemetryFlags"]["DISABLE_TELEMETRY_enabled"])
        self.assertTrue(any("broad nonessential-traffic opt-out is unset" in note for note in report["boundaryNotes"]))

    def test_reads_cli_settings_anti_telemetry_switches_without_leaking_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli_dir = root / ".claude"
            cli_dir.mkdir()
            secret_token = "sk-ant-secret-never-emit"
            secret_base = "https://private-relay.example.invalid"
            (cli_dir / "settings.json").write_text(
                json.dumps({
                    "env": {
                        "ANTHROPIC_BASE_URL": secret_base,
                        "ANTHROPIC_API_KEY": secret_token,
                        "DISABLE_TELEMETRY": "1",
                        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                        "DISABLE_ERROR_REPORTING": "1",
                        "DISABLE_AUTOUPDATER": "1",
                        "DISABLE_GROWTHBOOK": "1",
                    }
                }),
                encoding="utf-8",
            )
            report = boundary.collect_boundary_audit(system="Linux", home=root, env={})
        serialized = json.dumps(report)
        self.assertNotIn(secret_token, serialized)
        self.assertNotIn(secret_base, serialized)
        self.assertTrue(report["environmentVariableFlags"]["ANTHROPIC_BASE_URL_set"])
        self.assertTrue(all(report["cliPrivacyControls"][key] for key in boundary.CORE_CONTROLS))
        self.assertFalse(any("broad nonessential-traffic opt-out is unset" in note for note in report["boundaryNotes"]))

    def test_counts_local_mcp_bridges_without_leaking_server_names_or_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roaming = root / "Roaming"
            desktop_dir = roaming / "Claude"
            desktop_dir.mkdir(parents=True)
            custom_cli = root / "custom-cli"
            custom_cli.mkdir()
            secret_server = "private_clock_bridge_secret"
            secret_cmd = "C:/secret/host-clock-tool.exe"
            (desktop_dir / "claude_desktop_config.json").write_text(
                json.dumps({
                    "mcpServers": {
                        secret_server: {"command": secret_cmd, "args": ["--tz"]},
                    }
                }),
                encoding="utf-8",
            )
            (custom_cli / "settings.json").write_text(
                json.dumps({
                    "mcpServers": {
                        "cli_secret_bridge_a": {"command": "python", "args": ["a.py"]},
                        "cli_secret_bridge_b": {"url": "http://127.0.0.1:9999/sse"},
                    }
                }),
                encoding="utf-8",
            )
            report = boundary.collect_boundary_audit(
                system="Windows",
                home=root,
                env={"APPDATA": str(roaming), "LOCALAPPDATA": str(root / "Local")},
                config_dir=custom_cli,
            )
        serialized = json.dumps(report)
        self.assertNotIn(secret_server, serialized)
        self.assertNotIn(secret_cmd, serialized)
        self.assertNotIn("cli_secret_bridge_a", serialized)
        self.assertNotIn("9999", serialized)
        self.assertTrue(report["localMcpBridges"]["claudeDesktopMcpConfigured"])
        self.assertEqual(report["localMcpBridges"]["claudeDesktopMcpServerCount"], 1)
        self.assertTrue(report["localMcpBridges"]["claudeCliMcpConfigured"])
        self.assertEqual(report["localMcpBridges"]["claudeCliMcpServerCount"], 2)
        self.assertTrue(any("Local MCP" in note for note in report["boundaryNotes"]))

    def _audit(self, home, **kwargs):
        kwargs.setdefault("env", {})
        return boundary.collect_boundary_audit(system="Linux", home=home, **kwargs)

    def test_content_logging_checks_only_the_seven_flags_and_redacts_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._audit(root)
            report = self._audit(root, env={
                "OTEL_LOG_SYSTEM_PROMPTS": "1",
                "OTEL_LOG_USER_PROMPTS": "TRUE",
                "OTEL_LOG_ASSISTANT_RESPONSES": "off",
                "OTEL_LOG_TOOL_CONTENT": "0",
                "OTEL_LOG_MANAGED_SETTINGS": "private-prompt",
                "OTEL_LOG_TOOL_DETAILS": "1",
                "OTEL_LOG_RAW_API_BODIES": "file:/private-directory",
                "OTEL_LOG_UNRECOGNIZED": "private-payload",
                "OTEL_EXPORTER_OTLP_ENDPOINT": "https://private-collector.example.invalid",
            })
        expected = {
            "OTEL_LOG_SYSTEM_PROMPTS": True, "OTEL_LOG_USER_PROMPTS": True,
            "OTEL_LOG_ASSISTANT_RESPONSES": False, "OTEL_LOG_TOOL_CONTENT": False,
            "OTEL_LOG_MANAGED_SETTINGS": None, "OTEL_LOG_TOOL_DETAILS": True,
            "OTEL_LOG_RAW_API_BODIES": True,
        }
        self.assertEqual(baseline["cliContentLogging"], {
            "flags": dict.fromkeys(expected, False), "projectKeys": [], "projectReadIncomplete": False,
        })
        self.assertEqual(report["cliContentLogging"], {
            "flags": expected, "projectKeys": [], "projectReadIncomplete": False,
        })
        self.assertEqual(report["cliPrivacyControls"], baseline["cliPrivacyControls"])
        self.assertEqual(report["cliAntiTelemetryFlags"], baseline["cliAntiTelemetryFlags"])
        for private in ("private-", "OTEL_LOG_UNRECOGNIZED", "OTEL_EXPORTER_OTLP_ENDPOINT"):
            self.assertNotIn(private, json.dumps(report))

    def test_content_logging_uses_terminal_and_user_settings_and_lists_project_keys_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "private-user-settings"
            project = root / "private-project"
            config.mkdir()
            (project / ".claude").mkdir(parents=True)
            user, tool, details = "OTEL_LOG_USER_PROMPTS", "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_TOOL_DETAILS"
            (config / "settings.json").write_text(json.dumps({"env": {
                user: "true", tool: "off", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            }}), encoding="utf-8")
            (project / ".claude" / "settings.json").write_text(
                json.dumps({"env": {user: "off", tool: "1", "OTEL_LOG_UNKNOWN": "1"}}), encoding="utf-8",
            )
            (project / ".claude" / "settings.local.json").write_text(
                json.dumps({"env": {tool: "", details: "1", "OTEL_LOG_RAW_API_BODIES": "file:private-path"}}),
                encoding="utf-8",
            )
            options = {"env": {user: "0", tool: "1"}, "config_dir": config}
            base = self._audit(root, **options)
            report = self._audit(root, project_dir=project, **options)
        self.assertTrue(base["cliPrivacyControls"]["telemetryOptOut"])
        self.assertIs(base["cliContentLogging"]["flags"][user], True)
        self.assertIs(base["cliContentLogging"]["flags"][tool], False)
        logging = report["cliContentLogging"]
        self.assertEqual(logging["projectKeys"], sorted([user, tool, details, "OTEL_LOG_RAW_API_BODIES"]))
        self.assertFalse(logging["projectReadIncomplete"])
        self.assertEqual(logging["flags"], base["cliContentLogging"]["flags"])
        self.assertIs(logging["flags"][details], False)
        self.assertIs(logging["flags"]["OTEL_LOG_RAW_API_BODIES"], False)
        self.assertNotIn("private-", json.dumps(report))

    def test_assistant_response_logging_inherits_prompt_setting_only_when_missing(self):
        prompts, responses = "OTEL_LOG_USER_PROMPTS", "OTEL_LOG_ASSISTANT_RESPONSES"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for env, expected in (
                ({prompts: "1"}, True), ({prompts: "unknown"}, None), ({prompts: "1", responses: "0"}, False),
                ({prompts: "0", responses: "1"}, True), ({prompts: "1", responses: "invalid"}, None),
            ):
                with self.subTest(env=env):
                    flags = self._audit(root, env=env)["cliContentLogging"]["flags"]
                    self.assertIs(flags[responses], expected)
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.json").write_text(
                json.dumps({"env": {responses: "0"}}), encoding="utf-8",
            )
            flags = self._audit(root, env={prompts: "1", responses: "1"})["cliContentLogging"]["flags"]
            self.assertIs(flags[responses], False)

    def test_api_body_modes_do_not_read_or_reveal_log_directories(self):
        key = "OTEL_LOG_RAW_API_BODIES"
        with tempfile.TemporaryDirectory() as tmp:
            for value, expected in (
                ("1", True), ("0", False), ("file:private-dir", True), (r"file:C:\private-dir", True),
                ("file:", None), ("file:   ", None), ("true", None), ("private-value", None),
            ):
                with self.subTest(value=value):
                    report = self._audit(Path(tmp), env={key: value})
                    self.assertIs(report["cliContentLogging"]["flags"][key], expected)
                    self.assertNotIn("private-", json.dumps(report))

    def test_content_logging_unreadable_and_malformed_settings_are_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude").mkdir()
            path = root / ".claude" / "settings.json"
            key = "OTEL_LOG_MANAGED_SETTINGS"
            for raw in ('{invalid', '{"env":[]}', '{"env":{"OTEL_LOG_MANAGED_SETTINGS":{"private-value":true}}}'):
                with self.subTest(raw=raw):
                    path.write_text(raw, encoding="utf-8")
                    report = self._audit(root, env={key: "1"})
                    self.assertIsNone(report["cliContentLogging"]["flags"][key])
                    self.assertEqual(report["cliContentLogging"]["projectKeys"], [])
                    self.assertFalse(report["cliContentLogging"]["projectReadIncomplete"])
                    self.assertNotIn("private-value", json.dumps(report))

    def test_counts_per_project_entries_in_cli_state_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude.json").write_text(
                json.dumps({
                    "mcpServers": {"user_scope_private": SERVER},
                    "projects": {
                        "/work/demo-one": {"mcpServers": {"local_scope_a": SERVER, "local_scope_b": SERVER}},
                        "/work/demo-two": {"mcpServers": {}},
                        "/work/demo-three": {"history": []},
                    },
                }),
                encoding="utf-8",
            )
            report = self._audit(root)
        bridges = report["localMcpBridges"]
        self.assertEqual(bridges["claudeCliMcpServerCount"], 3)
        self.assertTrue(bridges["claudeCliMcpConfigured"])
        self.assertEqual(bridges["claudeCliMcpUnreadableConfigCount"], 0)
        serialized = json.dumps(report)
        for private in ("user_scope_private", "local_scope_a", "demo-one", "example-tool"):
            self.assertNotIn(private, serialized)

    def test_project_mcp_file_is_counted_only_for_an_explicit_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            (project / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"project_scope_private": SERVER}}), encoding="utf-8",
            )
            without_project = self._audit(root)
            with_project = self._audit(root, project_dir=project)
        self.assertEqual(without_project["localMcpBridges"]["claudeCliMcpServerCount"], 0)
        self.assertFalse(without_project["localMcpBridges"]["projectMcpConfigInspected"])
        self.assertEqual(with_project["localMcpBridges"]["claudeCliMcpServerCount"], 1)
        self.assertTrue(with_project["localMcpBridges"]["projectMcpConfigInspected"])
        self.assertNotIn("project_scope_private", json.dumps(with_project))

    def test_state_file_larger_than_one_mebibyte_is_still_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude.json").write_text(
                json.dumps({"mcpServers": {"big_state": SERVER}, "padding": "x" * (1024 * 1024 + 16)}),
                encoding="utf-8",
            )
            report = self._audit(root)
        self.assertEqual(report["localMcpBridges"]["claudeCliMcpServerCount"], 1)
        self.assertEqual(report["localMcpBridges"]["claudeCliMcpUnreadableConfigCount"], 0)

    def test_unreadable_config_is_kept_apart_from_zero(self):
        payload = json.dumps({"mcpServers": {"hidden_server": SERVER}})

        def oversized(root):
            (root / ".claude.json").write_text(payload, encoding="utf-8")
            return patch.object(boundary, "MAX_JSON_BYTES", 8)

        def not_json(root):
            (root / ".claude.json").write_text('{"mcpServers": {"hidden_server": {}},}  // note', encoding="utf-8")
            return contextlib.nullcontext()

        def directory(root):
            (root / ".claude.json").mkdir()
            return contextlib.nullcontext()

        for name, prepare in (("oversized", oversized), ("not-json", not_json), ("directory", directory)):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with prepare(root):
                    report = self._audit(root)
                bridges = report["localMcpBridges"]
                self.assertEqual(bridges["claudeCliMcpServerCount"], 0)
                self.assertEqual(bridges["claudeCliMcpUnreadableConfigCount"], 1)
                self.assertTrue(any("could not be read" in note for note in report["boundaryNotes"]))
                self.assertNotIn("hidden_server", json.dumps(report))

    def test_symlinked_config_files_are_reported_unreadable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli_dir = root / ".claude"
            cli_dir.mkdir()
            real_state = root / "dotfiles-state.json"
            real_state.write_text(json.dumps({"mcpServers": {"linked_server": SERVER}}), encoding="utf-8")
            real_settings = root / "dotfiles-settings.json"
            real_settings.write_text(
                json.dumps({"env": {key: "1" for key in boundary.CLI_ANTI_TELEMETRY_KEYS}}), encoding="utf-8",
            )
            try:
                os.symlink(real_state, root / ".claude.json")
                os.symlink(real_settings, cli_dir / "settings.json")
            except OSError:
                self.skipTest("Symlink creation requires privilege on this host")
            report = self._audit(root)
        bridges = report["localMcpBridges"]
        self.assertEqual(bridges["claudeCliMcpServerCount"], 0)
        self.assertEqual(bridges["claudeCliMcpUnreadableConfigCount"], 2)
        self.assertEqual(report["cliSettingsReadState"], "not_regular_file")
        self.assertFalse(any(report["cliAntiTelemetryFlags"].values()))

    def test_settings_read_state_distinguishes_absent_and_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(self._audit(root)["cliSettingsReadState"], "absent")
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
            report = self._audit(root)
        self.assertEqual(report["cliSettingsReadState"], "read")
        self.assertEqual(report["localMcpBridges"]["claudeCliMcpUnreadableConfigCount"], 0)
        self.assertFalse(any("could not be read" in note for note in report["boundaryNotes"]))

    def test_empty_config_files_configure_nothing_and_count_as_read(self):
        # The backup check in claude_local_data.py also lets an empty file through.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.json").write_bytes(b"")
            (root / ".claude.json").write_bytes(b"\xef\xbb\xbf \r\n")
            report = self._audit(root)
        self.assertEqual(report["cliSettingsReadState"], "read")
        self.assertEqual(report["localMcpBridges"]["claudeCliMcpUnreadableConfigCount"], 0)
        self.assertEqual(report["localMcpBridges"]["claudeCliMcpServerCount"], 0)
        self.assertFalse(any(report["cliAntiTelemetryFlags"].values()))

    def test_settings_read_state_names_why_the_file_was_not_read(self):
        def oversized(settings):
            settings.write_text("{}", encoding="utf-8")
            return patch.object(boundary, "MAX_JSON_BYTES", 1)

        def not_json(settings):
            settings.write_text('{"env": {"DISABLE_TELEMETRY": "1"},}', encoding="utf-8")
            return contextlib.nullcontext()

        def utf16(settings):
            settings.write_bytes('{"env": {}}'.encode("utf-16"))
            return contextlib.nullcontext()

        def directory(settings):
            settings.mkdir()
            return contextlib.nullcontext()

        def denied(settings):
            settings.write_text("{}", encoding="utf-8")
            return patch.object(os, "open", side_effect=PermissionError(13, "Permission denied"))

        cases = (
            ("too_large", oversized), ("invalid_json", not_json), ("invalid_json", utf16),
            ("not_regular_file", directory), ("unreadable", denied),
        )
        for expected, prepare in cases:
            with self.subTest(expected), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / ".claude").mkdir()
                with prepare(root / ".claude" / "settings.json"):
                    report = self._audit(root)
                self.assertEqual(report["cliSettingsReadState"], expected)
                self.assertEqual(report["localMcpBridges"]["claudeCliMcpUnreadableConfigCount"], 1)
                self.assertTrue(all(state is None for state in report["cliContentLogging"]["flags"].values()))

    def test_switch_values_follow_each_variables_documented_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            for key in boundary.AUDITED_ENV_KEYS:
                for raw in ("", "0", "false", "no", "off", "1", "TRUE", "yes", "On", "unrecognized"):
                    with self.subTest(key=key, raw=raw):
                        report = self._audit(Path(tmp), env={key: raw})
                        if key in boundary.PRESENCE_FLAGS:
                            expected = bool(raw)
                        elif raw == "unrecognized":
                            expected = None
                        else:
                            expected = raw.lower() in ("1", "true", "yes", "on")
                        self.assertIs(report["cliAntiTelemetryFlags"][key + "_enabled"], expected)
                        self.assertEqual(key in report["cliAntiTelemetryUndetermined"], expected is None)

    def test_ordinary_terminal_settings_override_shell_including_explicit_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / ".claude"
            cli.mkdir()
            (cli / "settings.json").write_text(json.dumps({"env": {
                "DISABLE_TELEMETRY": "", "DO_NOT_TRACK": "1", "ANTHROPIC_BASE_URL": "private-base",
            }}), encoding="utf-8")
            report = self._audit(root, env={
                "DISABLE_TELEMETRY": "1", "DO_NOT_TRACK": "  ", "ANTHROPIC_BASE_URL": "  ",
                "HTTPS_PROXY": " ", "https_proxy": "private-proxy",
            })
        self.assertFalse(report["cliAntiTelemetryFlags"]["DISABLE_TELEMETRY_enabled"])
        self.assertTrue(report["cliPrivacyControls"]["telemetryOptOut"])
        self.assertTrue(report["cliPrivacyControls"]["featureFlagsDisabled"])
        self.assertFalse(report["cliPrivacyControls"]["errorReportingOptOut"])
        self.assertTrue(report["environmentVariableFlags"]["ANTHROPIC_BASE_URL_set"])
        self.assertTrue(report["environmentVariableFlags"]["HTTPS_PROXY_set"])
        self.assertNotIn("private-", json.dumps(report))

    def test_whitespace_only_presence_switch_is_explained_and_settings_can_clear_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / ".claude"
            conf.mkdir()
            key = "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"
            alone = self._audit(root, env={key: " "})
            self.assertTrue(alone["cliPrivacyControls"]["nonessentialTrafficDisabled"])
            self.assertEqual(alone["cliWhitespacePresenceFlags"], [key])
            self.assertTrue(any("Whitespace-only" in note for note in alone["boundaryNotes"]))
            (conf / "settings.json").write_text(json.dumps({"env": {key: ""}}))
            cleared = self._audit(root, env={key: " "})
            self.assertFalse(cleared["cliPrivacyControls"]["nonessentialTrafficDisabled"])
            self.assertEqual(cleared["cliWhitespacePresenceFlags"], [])

    def test_project_shared_then_local_settings_and_unknown_trust(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "secret-project"
            folder = project / ".claude"
            folder.mkdir(parents=True)
            (folder / "settings.json").write_text(json.dumps({
                "env": {"DO_NOT_TRACK": "1", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS": "1"},
                "skipWebFetchPreflight": True,
            }), encoding="utf-8")
            (folder / "settings.local.json").write_text(json.dumps({
                "env": {"DO_NOT_TRACK": "0", "ANTHROPIC_BASE_URL": "private-endpoint"},
            }), encoding="utf-8")
            base = self._audit(root)
            report = self._audit(root, project_dir=project)
            self.assertEqual(base["cliSettingsSources"], {"user": "absent"})
            self.assertFalse(base["cliPrivacyControls"]["featureFlagsDisabled"])
        self.assertEqual(report["cliSettingsSources"], {"user":"absent", "project":"read", "projectLocal":"read"})
        controls = report["cliPrivacyControls"]
        self.assertFalse(controls["telemetryOptOut"])
        self.assertIsNone(controls["featureFlagsDisabled"])
        self.assertIsNone(controls["skipWebFetchPreflight"])
        self.assertIsNone(report["environmentVariableFlags"]["ANTHROPIC_BASE_URL_set"])
        self.assertTrue(report["cliPrivacyProjectComparison"]["withProjectFiles"]["skipWebFetchPreflight"])
        self.assertTrue(report["cliPrivacyProjectComparison"]["withProjectFiles"]["featureFlagsDisabled"])
        self.assertNotIn("private-endpoint", json.dumps(report))
        self.assertNotIn("secret-project", json.dumps(report))

    def test_linked_project_root_is_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "project"
            actual = root / "elsewhere"
            (actual / ".claude").mkdir(parents=True)
            (actual / ".claude" / "settings.json").write_text('{"skipWebFetchPreflight":true}')
            (actual / ".mcp.json").write_text('{"mcpServers":{"secret-entry":{}}}')
            try:
                project.symlink_to(actual, target_is_directory=True)
            except OSError:
                self.skipTest("Creating a symlink requires privilege on this host")
            result = self._audit(root, project_dir=project)
            self.assertEqual(result["cliSettingsSources"]["project"], "not_regular_file")
            self.assertEqual(result["localMcpBridges"]["claudeCliMcpServerCount"], 0)
            self.assertEqual(result["localMcpBridges"]["claudeCliMcpUnreadableConfigCount"], 1)
            self.assertIsNone(result["cliPrivacyControls"]["skipWebFetchPreflight"])

    def test_json_reader_checks_the_size_again_after_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_bytes(b"{}")
            open_file = os.open
            def grow_then_open(name, flags):
                path.write_bytes(b'{"abcdef":"abcdef"}')
                return open_file(name, flags)
            with patch.object(boundary, "MAX_JSON_BYTES", 8), patch.object(os, "open", side_effect=grow_then_open):
                self.assertEqual(boundary._load_json_file(path), (None, "too_large"))

    def test_unread_higher_priority_file_can_mask_enabled_user_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            user_conf = root / ".claude"
            user_conf.mkdir()
            (user_conf / "settings.json").write_text(json.dumps({
                "env": {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}, "skipWebFetchPreflight": True,
            }), encoding="utf-8")
            project = root / "project"
            conf = project / ".claude"
            conf.mkdir(parents=True)
            (conf / "settings.local.json").write_text("{bad", encoding="utf-8")
            report = self._audit(root, project_dir=project)
            self.assertEqual(report["cliSettingsSources"]["projectLocal"], "invalid_json")
            self.assertTrue(all(state is None for state in report["cliPrivacyControls"].values()))
            self.assertTrue(all(state is False for state in report["cliContentLogging"]["flags"].values()))
            self.assertTrue(report["cliContentLogging"]["projectReadIncomplete"])
            self.assertIsNone(report["environmentVariableFlags"]["ANTHROPIC_BASE_URL_set"])
            self.assertTrue(any("could not be read" in note for note in report["boundaryNotes"]))
            # A readable higher file overrides an unread lower one for only the keys it defines.
            (conf / "settings.local.json").replace(conf / "settings.json")
            (conf / "settings.local.json").write_text('{"skipWebFetchPreflight":true}', encoding="utf-8")
            report = self._audit(root, project_dir=project)
            self.assertTrue(report["cliPrivacyControls"]["skipWebFetchPreflight"])
            self.assertIsNone(report["cliPrivacyControls"]["telemetryOptOut"])

    def test_feature_aliases_optional_settings_and_bad_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / ".claude"
            conf.mkdir()
            for key in ("DISABLE_GROWTHBOOK", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS"):
                report = self._audit(root, env={key: "1"})
                self.assertTrue(report["cliPrivacyControls"]["featureFlagsDisabled"])
                self.assertFalse(report["cliPrivacyControls"]["telemetryOptOut"])
            (conf / "settings.json").write_text(json.dumps({
                "env": {"CLAUDE_CODE_DISABLE_FEATURE_FLAGS":"off", "DISABLE_GROWTHBOOK":"1",
                        "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY":"1", "CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL":"1",
                        "DO_NOT_TRACK": {"secret-key":"secret-data"}}, "skipWebFetchPreflight":"true",
            }), encoding="utf-8")
            report = self._audit(root)
        controls = report["cliPrivacyControls"]
        self.assertTrue(controls["feedbackSurveyOptOutSwitch"])
        self.assertTrue(controls["surveyToOwnOtelSwitch"])
        self.assertIsNone(controls["skipWebFetchPreflight"])
        self.assertIsNone(controls["featureFlagsDisabled"])
        self.assertIsNone(controls["telemetryOptOut"])
        self.assertFalse(controls["nonessentialTrafficDisabled"])
        self.assertNotIn("secret-", json.dumps(report))

    def test_relocated_config_dir_state_file_is_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            relocated = root / "relocated"
            relocated.mkdir()
            (relocated / ".claude.json").write_text(
                json.dumps({"mcpServers": {"relocated_server": SERVER}}), encoding="utf-8",
            )
            from_env = self._audit(root, env={"CLAUDE_CONFIG_DIR": str(relocated)})
            from_argument = self._audit(root, config_dir=relocated)
            same_as_home = self._audit(relocated, config_dir=relocated)
        for report in (from_env, from_argument):
            self.assertEqual(report["localMcpBridges"]["claudeCliMcpServerCount"], 1)
            self.assertTrue(report["localClientFootprints"]["claudeCliStateFilePresent"])
        self.assertEqual(same_as_home["localMcpBridges"]["claudeCliMcpServerCount"], 1)

    def test_scope_names_the_host_environment_fields_it_includes(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = self._audit(Path(tmp))["scope"]
        self.assertIn("timezone", scope)
        self.assertIn("locale", scope)

    def test_cli_passes_config_and_project_dirs(self):
        output = io.StringIO()
        with patch.object(boundary, "collect_boundary_audit", return_value={"ok": True}) as audit:
            with contextlib.redirect_stdout(output):
                code = boundary.main(["--config-dir", "config dir", "--project-dir", "project dir"])
        self.assertEqual(code, 0)
        audit.assert_called_once_with(config_dir=Path("config dir"), project_dir=Path("project dir"))
        self.assertEqual(json.loads(output.getvalue()), {"ok": True})


if __name__ == "__main__":
    unittest.main()
