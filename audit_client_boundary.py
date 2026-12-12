#!/usr/bin/env python3
"""Read-only, redacted audit of host OS locale/timezone and local Claude client footprints."""

import argparse
from datetime import datetime
import json
import locale
import os
from pathlib import Path
import platform
import stat


# Client state files grow with per-project history; read them up to this size.
MAX_JSON_BYTES = 32 * 1024 * 1024
UNREAD_STATES = ("not_regular_file", "too_large", "invalid_json", "unreadable")
FLAG_ON_VALUES = ("1", "true", "yes", "on")
FLAG_OFF_VALUES = ("0", "false", "no", "off")

CLI_ANTI_TELEMETRY_KEYS = (
    "DISABLE_TELEMETRY",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "DISABLE_ERROR_REPORTING",
    "DISABLE_AUTOUPDATER",
    "DISABLE_GROWTHBOOK",
)

# Inspect content logging separately from the first-party telemetry opt-outs.
CLI_CONTENT_LOGGING_KEYS = (
    "OTEL_LOG_SYSTEM_PROMPTS",  # Static observation only, no documented runtime semantics.
    "OTEL_LOG_USER_PROMPTS",
    "OTEL_LOG_ASSISTANT_RESPONSES",
    "OTEL_LOG_TOOL_CONTENT",
    "OTEL_LOG_MANAGED_SETTINGS",
    "OTEL_LOG_TOOL_DETAILS",
    "OTEL_LOG_RAW_API_BODIES",
)


# https://code.claude.com/docs/en/env-vars distinguishes presence from boolean switches.
PRESENCE_FLAGS = {
    "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
}
AUDITED_ENV_KEYS = CLI_ANTI_TELEMETRY_KEYS + (
    "DO_NOT_TRACK", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
    "CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL",
)
CORE_CONTROLS = ("telemetryOptOut", "errorReportingOptOut", "autoUpdatesDisabled",
                 "featureFlagsDisabled", "nonessentialTrafficDisabled")
MISSING = object()
UNKNOWN = object()


def _utc_offset_hours(now_local):
    offset = now_local.utcoffset()
    if offset is None:
        return None
    return round(offset.total_seconds() / 3600.0, 2)


def _detect_timezone_name(sys_name, local_time):
    if sys_name == "Windows" and os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
            ) as key:
                key_name, _ = winreg.QueryValueEx(key, "TimeZoneKeyName")
                if isinstance(key_name, str) and key_name.strip():
                    return key_name.strip()
        except OSError:
            pass
    tz = local_time.tzname() or "unknown"
    if "?" in tz:
        offset = _utc_offset_hours(local_time)
        if offset is not None:
            sign = "+" if offset >= 0 else ""
            return f"UTC{sign}{offset:g}"
    return tz


def _detect_locale():
    lang_tag = None
    try:
        loc = locale.getlocale()
        if loc and loc[0]:
            lang_tag = loc[0]
    except (OSError, ValueError):
        lang_tag = None
    if not lang_tag:
        for env_key in ("LC_ALL", "LC_MESSAGES", "LANG"):
            raw = (os.environ.get(env_key) or "").strip()
            if raw:
                lang_tag = raw.split(".", 1)[0]
                break
    return lang_tag or "unknown"


def _safe_exists(path):
    try:
        return os.path.lexists(path)
    except OSError:
        return False


def _has_msix_claude(local_appdata):
    if not local_appdata:
        return False
    packages = Path(local_appdata) / "Packages"
    try:
        if not packages.is_dir():
            return False
        return any(entry.name.startswith("Claude_") for entry in packages.iterdir())
    except OSError:
        return False


def _load_json_file(file_path):
    """Return (data, state) so callers keep "nothing configured" apart from "not checked".

    state is "absent" or "read", or one of the states in UNREAD_STATES for a file
    that exists but was not read: "not_regular_file" (symbolic link, directory, or
    other special entry), "too_large", "invalid_json", or "unreadable" (could not
    be opened or listed). An empty file is "read" with no data: it configures nothing,
    the same view claude_local_data.py takes when it checks a backup.
    """
    try:
        info = os.lstat(file_path)
    except (FileNotFoundError, NotADirectoryError):
        return None, "absent"
    except (OSError, ValueError):
        return None, "unreadable"
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return None, "not_regular_file"
    if info.st_size > MAX_JSON_BYTES:
        return None, "too_large"
    try:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(file_path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
                return None, "not_regular_file"
            payload = stream.read(MAX_JSON_BYTES + 1)
        if len(payload) > MAX_JSON_BYTES:
            return None, "too_large"
        raw = payload.decode("utf-8-sig")
    except OSError:
        return None, "unreadable"
    except UnicodeError:
        return None, "invalid_json"
    if not raw.strip():
        return {}, "read"
    try:
        return json.loads(raw), "read"
    except (ValueError, RecursionError):
        return None, "invalid_json"


def _load_project_json(project, relative_path):
    path = Path(project)
    # Treat the explicitly supplied project and its .claude child as entry points, not symlink targets.
    for component in ("", *Path(relative_path).parts[:-1]):
        path = path / component
        try:
            info = path.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return None, "absent"
        except OSError:
            return None, "unreadable"
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return None, "not_regular_file"
    return _load_json_file(Path(project) / relative_path)


def _mcp_entry_count(data):
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    return len(servers) if isinstance(servers, dict) else 0


def _project_scoped_mcp_count(data):
    # The CLI state file keeps per-project entries under projects.<path>.mcpServers.
    projects = data.get("projects") if isinstance(data, dict) else None
    if not isinstance(projects, dict):
        return 0
    return sum(_mcp_entry_count(entry) for entry in projects.values())


def _observed_setting(layers, key, env=None):
    """For a normal terminal launch with these settings loaded, higher files win per key."""
    value = MISSING if env is None else env.get(key, MISSING)
    for data, state in layers:
        if state == "absent":
            continue
        if state != "read" or not isinstance(data, dict):
            value = UNKNOWN
            continue
        entries = data if env is None else data.get("env", {})
        if not isinstance(entries, dict):
            value = UNKNOWN
        elif key in entries:
            value = entries[key]
    return value


def _base_url_configured(layers, env):
    value = _observed_setting(layers, "ANTHROPIC_BASE_URL", env)
    if value is MISSING:
        return False
    return bool(value.strip()) if isinstance(value, str) else None


def _switch_state(key, value):
    if value is MISSING or value == "":
        return False
    if not isinstance(value, str):
        return None
    if key in PRESENCE_FLAGS:
        return True
    if value.lower() in FLAG_ON_VALUES:
        return True
    if value.lower() in FLAG_OFF_VALUES:
        return False
    return None


def _any_switch(*states):
    if True in states:
        return True
    return None if None in states else False


def _audit_content_logging(layers, env):
    """Inspect shell and user settings for an ordinary terminal launch, without reading logs."""
    raw = {key: _observed_setting(layers[:1], key, env) for key in CLI_CONTENT_LOGGING_KEYS}
    # https://code.claude.com/docs/en/env-vars documents the fallback and two body modes.
    if raw["OTEL_LOG_ASSISTANT_RESPONSES"] is MISSING:
        raw["OTEL_LOG_ASSISTANT_RESPONSES"] = raw["OTEL_LOG_USER_PROMPTS"]
    flags = {key: _switch_state(key, value) for key, value in raw.items()}
    body_mode = raw["OTEL_LOG_RAW_API_BODIES"]
    if isinstance(body_mode, str) and body_mode.startswith("file:"):
        # Check for a nonempty directory component without touching the filesystem.
        flags["OTEL_LOG_RAW_API_BODIES"] = True if body_mode[5:].strip() else None
    elif flags["OTEL_LOG_RAW_API_BODIES"] and body_mode != "1":
        flags["OTEL_LOG_RAW_API_BODIES"] = None

    # Project settings have special restrictions, including some off-only exceptions.
    # Inventory names separately without inferring the effective runtime value.
    project_keys = set()
    incomplete = False
    for data, state in layers[1:]:
        if state == "absent":
            continue
        entries = data.get("env", {}) if isinstance(data, dict) else None
        if state != "read" or not isinstance(entries, dict):
            incomplete = True
            continue
        project_keys.update(key for key in CLI_CONTENT_LOGGING_KEYS if key in entries)
    return {"flags": flags, "projectKeys": sorted(project_keys), "projectReadIncomplete": incomplete}


def _audit_privacy_controls(layers, env):
    raw = {key: _observed_setting(layers, key, env) for key in AUDITED_ENV_KEYS}
    switches = {key: _switch_state(key, value) for key, value in raw.items()}
    bundle = switches["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"]
    telemetry = _any_switch(bundle, switches["DISABLE_TELEMETRY"], switches["DO_NOT_TRACK"])
    feature_keys = ("CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "DISABLE_GROWTHBOOK")
    # The two names refer to one control. The docs do not specify how opposing aliases resolve.
    aliases = {switches[key] for key in feature_keys if raw[key] is not MISSING}
    feature = aliases.pop() if len(aliases) == 1 else (None if aliases else False)
    preflight = _observed_setting(layers, "skipWebFetchPreflight")
    controls = {
        "telemetryOptOut": telemetry,
        "errorReportingOptOut": _any_switch(bundle, switches["DISABLE_ERROR_REPORTING"]),
        "autoUpdatesDisabled": _any_switch(bundle, switches["DISABLE_AUTOUPDATER"]),
        "featureFlagsDisabled": _any_switch(telemetry, feature),
        "nonessentialTrafficDisabled": bundle,
        "feedbackSurveyOptOutSwitch": switches["CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"],
        "surveyToOwnOtelSwitch": switches["CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL"],
        "skipWebFetchPreflight": False if preflight is MISSING else (
            preflight if type(preflight) is bool else None
        ),
    }
    return switches, controls


def collect_boundary_audit(system=None, home=None, env=None, now_local=None, config_dir=None, project_dir=None):
    sys_name = system or platform.system()
    env_map = os.environ if env is None else env
    home_dir = Path(home) if home is not None else Path.home()
    local_time = now_local or datetime.now().astimezone()

    config_override = (env_map.get("CLAUDE_CONFIG_DIR") or "").strip()
    if config_dir is not None:
        cli_dir = Path(config_dir)
    elif config_override:
        cli_dir = Path(config_override)
    else:
        cli_dir = home_dir / ".claude"
    cli_state_files = [home_dir / ".claude.json"]
    if cli_dir != home_dir / ".claude" and cli_dir / ".claude.json" not in cli_state_files:
        # With a relocated configuration directory the state file may live inside it.
        cli_state_files.append(cli_dir / ".claude.json")
    cli_state_present = any(_safe_exists(path) for path in cli_state_files)
    settings_data, settings_state = _load_json_file(cli_dir / "settings.json")
    settings_layers = {"user": (settings_data, settings_state)}
    if project_dir is not None:
        for scope, name in (("project", "settings.json"), ("projectLocal", "settings.local.json")):
            settings_layers[scope] = _load_project_json(project_dir, Path(".claude") / name)
    layers = list(settings_layers.values())
    switches, controls = _audit_privacy_controls(layers, env_map)
    whitespace_presence = []
    for key in sorted(PRESENCE_FLAGS):
        value = _observed_setting(layers, key, env_map)
        if isinstance(value, str) and value and not value.strip():
            whitespace_presence.append(key)
    base_url_set = _base_url_configured(layers, env_map)
    project_comparison = None
    if project_dir is not None:
        user_switches, user_controls = _audit_privacy_controls(layers[:1], env_map)
        # If loading the project changes a conclusion, the audit cannot establish it without trust evidence.
        if user_controls != controls:
            project_comparison = {"withProjectFiles": controls, "withoutProjectFiles": user_controls}
        switches = {key: value if value == user_switches[key] else None for key, value in switches.items()}
        controls = {key: value if value == user_controls[key] else None for key, value in controls.items()}
        if base_url_set != _base_url_configured(layers[:1], env_map):
            base_url_set = None

    desktop_appdata_present = False
    desktop_msix_present = False
    desktop_config_dir = None
    if sys_name == "Windows":
        appdata = (env_map.get("APPDATA") or "").strip()
        local_appdata = (env_map.get("LOCALAPPDATA") or "").strip()
        if appdata:
            desktop_config_dir = Path(appdata) / "Claude"
            desktop_appdata_present = _safe_exists(desktop_config_dir)
        desktop_msix_present = _has_msix_claude(local_appdata)
    elif sys_name == "Darwin":
        desktop_config_dir = home_dir / "Library" / "Application Support" / "Claude"
        desktop_appdata_present = _safe_exists(desktop_config_dir)
    elif sys_name == "Linux":
        xdg_config = (env_map.get("XDG_CONFIG_HOME") or "").strip()
        base = Path(xdg_config) if xdg_config else (home_dir / ".config")
        desktop_config_dir = base / "Claude"
        desktop_appdata_present = _safe_exists(desktop_config_dir)

    desktop_mcp_count = 0
    desktop_mcp_unreadable = 0
    if desktop_config_dir is not None:
        data, state = _load_json_file(desktop_config_dir / "claude_desktop_config.json")
        desktop_mcp_count = _mcp_entry_count(data)
        desktop_mcp_unreadable = int(state in UNREAD_STATES)
    cli_mcp_count = _mcp_entry_count(settings_data)
    cli_mcp_unreadable = int(settings_state in UNREAD_STATES)
    for state_file in cli_state_files:
        data, state = _load_json_file(state_file)
        cli_mcp_count += _mcp_entry_count(data) + _project_scoped_mcp_count(data)
        cli_mcp_unreadable += int(state in UNREAD_STATES)
    if project_dir is not None:
        data, state = _load_project_json(project_dir, ".mcp.json")
        cli_mcp_count += _mcp_entry_count(data)
        cli_mcp_unreadable += int(state in UNREAD_STATES)
    local_mcp_bridges = {
        "claudeDesktopMcpConfigured": desktop_mcp_count > 0,
        "claudeDesktopMcpServerCount": desktop_mcp_count,
        "claudeDesktopMcpUnreadableConfigCount": desktop_mcp_unreadable,
        "claudeCliMcpConfigured": cli_mcp_count > 0,
        "claudeCliMcpServerCount": cli_mcp_count,
        "claudeCliMcpUnreadableConfigCount": cli_mcp_unreadable,
        "projectMcpConfigInspected": project_dir is not None,
    }

    env_flags = {
        "ANTHROPIC_BASE_URL_set": base_url_set,
        "CLAUDE_CONFIG_DIR_set": bool(config_override),
        "HTTP_PROXY_set": any((env_map.get(key) or "").strip() for key in ("HTTP_PROXY", "http_proxy")),
        "HTTPS_PROXY_set": any((env_map.get(key) or "").strip() for key in ("HTTPS_PROXY", "https_proxy")),
        "ALL_PROXY_set": any((env_map.get(key) or "").strip() for key in ("ALL_PROXY", "all_proxy")),
        "NO_PROXY_set": any((env_map.get(key) or "").strip() for key in ("NO_PROXY", "no_proxy")),
    }

    desktop_present = desktop_appdata_present or desktop_msix_present
    project_settings_present = any(state != "absent" for _, state in layers[1:])
    cli_present = _safe_exists(cli_dir) or cli_state_present or project_settings_present or settings_state != "absent"
    warnings = []
    if desktop_present:
        warnings.append(
            "Native Claude Desktop data footprint detected. Desktop reads host OS locale/timezone directly "
            "and issues cold-start network requests (Sentry, first-party events, updates) even when logged out."
        )
    if cli_present or any(state is not False for state in switches.values()):
        warnings.append(
            "Static settings for an ordinary Claude Code terminal launch. Settings files override the "
            "audit process environment. Only user settings and files directly under an explicitly supplied "
            "project's .claude directory are inspected; project-local values override shared project values. "
            "Workspace trust, worktree-root settings, managed policy, command-line settings, hosted launch "
            "overrides, client version and actual traffic were not verified."
        )
        if controls["nonessentialTrafficDisabled"] is False:
            warnings.append("The broad nonessential-traffic opt-out is unset or off in the inspected sources.")
        if None in controls.values():
            warnings.append("Some privacy settings could not be determined from the inspected sources.")
        if controls["telemetryOptOut"] is True and switches["CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"] is not True:
            warnings.append("The metrics opt-out also opts out of Anthropic-bound session surveys.")
        if controls["skipWebFetchPreflight"] is True:
            warnings.append("skipWebFetchPreflight disables the WebFetch hostname safety check; other requests are independent.")
        if switches["CLAUDE_CODE_DISABLE_FEATURE_FLAGS"]:
            warnings.append("The newer feature flag switch requires Claude Code v2.1.319 or later.")
        if switches["DISABLE_GROWTHBOOK"]:
            warnings.append("The legacy feature flag switch requires Claude Code v2.1.124 or later.")
        if switches["CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL"]:
            warnings.append(
                "The survey-to-OTel switch can route ratings to your own collector when Anthropic-bound "
                "survey traffic is disabled. An active collector and survey delivery were not verified."
            )
    if whitespace_presence:
        warnings.append("Whitespace-only settings were observed for presence-based switches: "
                        + ", ".join(whitespace_presence)
                        + ". Claude Code documents any nonempty string as enabling these opt-outs.")
    if env_flags["ANTHROPIC_BASE_URL_set"]:
        warnings.append("A custom API base URL is configured in the inspected sources. Its value is redacted.")
    if desktop_mcp_count > 0 or cli_mcp_count > 0:
        warnings.append(
            "Local MCP / host-tool bridge configuration detected. Local MCP servers run in the host OS "
            "context and may expose host clock, timezone, or local filesystem metadata into sessions; "
            "review enabled bridges when strict host isolation is required."
        )
    unreadable_configs = desktop_mcp_unreadable + cli_mcp_unreadable + sum(
        state in UNREAD_STATES for _, state in layers[1:]
    )
    if unreadable_configs:
        warnings.append(
            f"{unreadable_configs} local client configuration file(s) exist but could not be read "
            "(symbolic link or other non-regular file, oversized, not valid JSON, or not readable); counts "
            "and switch states that depend on those files are incomplete."
        )

    return {
        "schemaVersion": 1,
        "platform": sys_name,
        "scope": (
            "Read-only redacted host boundary audit. Values, paths, usernames, and tokens are omitted; "
            "host timezone name, UTC offset, and locale are included."
        ),
        "hostEnvironment": {
            "timezoneName": _detect_timezone_name(sys_name, local_time),
            "utcOffsetHours": _utc_offset_hours(local_time),
            "detectedLocale": _detect_locale(),
        },
        "localClientFootprints": {
            "claudeCliConfigDirPresent": _safe_exists(cli_dir),
            "claudeCliStateFilePresent": cli_state_present,
            "claudeProjectSettingsPresent": project_settings_present,
            "claudeDesktopDataPresent": desktop_appdata_present,
            "claudeDesktopMsixPresent": desktop_msix_present,
        },
        "environmentVariableFlags": env_flags,
        "cliAntiTelemetryFlags": {f"{key}_enabled": state for key, state in switches.items()},
        "cliAntiTelemetryUndetermined": [key for key, state in switches.items() if state is None],
        "cliPrivacyControls": controls,
        "cliContentLogging": _audit_content_logging(layers, env_map),
        "cliWhitespacePresenceFlags": whitespace_presence,
        "cliPrivacyProjectComparison": project_comparison,
        "cliSettingsSources": {scope: state for scope, (_, state) in settings_layers.items()},
        "cliSettingsReadState": settings_state,
        "localMcpBridges": local_mcp_bridges,
        "boundaryNotes": warnings or [
            "No native Claude Desktop or CLI data footprints were observed in default host locations."
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, help="Override the Claude CLI configuration directory.")
    parser.add_argument("--project-dir", type=Path, help="Inspect the two .claude settings files and .mcp.json directly in this project.")
    args = parser.parse_args(argv)
    result = collect_boundary_audit(config_dir=args.config_dir, project_dir=args.project_dir)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
