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
UNREAD_STATES = ("not_regular_file", "too_large", "invalid_json", "invalid_shape", "unreadable")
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
MSIX_CLAUDE_PREFIXES = ("claude_", "anthropicpbc.claude_")
COWORK_VM_SERVICE_NAME = "CoworkVMServiceStore"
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
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return None


def _has_msix_claude(local_appdata):
    if not local_appdata:
        return None
    packages = Path(local_appdata) / "Packages"
    try:
        return any(entry.name.lower().startswith(MSIX_CLAUDE_PREFIXES) for entry in packages.iterdir())
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return None


def _is_regular_dir(path):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return None
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return None
    return True


def _discover_windows_desktop_locations(appdata, local_appdata):
    """Locate standard Roaming and relocated LocalAppData Claude Desktop directories without following links."""
    presence = []
    profile_dirs = []
    unreadable_roots = 0

    if appdata:
        roaming_claude = Path(appdata) / "Claude"
        roaming_state = _safe_exists(roaming_claude)
        presence.append(roaming_state)
        if roaming_state is True:
            if _is_regular_dir(roaming_claude) is True:
                profile_dirs.append(roaming_claude)
            else:
                unreadable_roots += 1
    else:
        presence.append(None)

    if local_appdata:
        local_base = Path(local_appdata)
        claude_data = local_base / "Claude-Data"
        claude_3p = local_base / "Claude-3p"
        claude_logs = local_base / "Claude" / "logs"

        data_state = _safe_exists(claude_data)
        presence.append(data_state)
        if data_state is True:
            if _is_regular_dir(claude_data) is True:
                try:
                    children = sorted(claude_data.iterdir(), key=lambda p: p.name.lower())
                except (OSError, ValueError):
                    unreadable_roots += 1
                else:
                    found_child_dir = False
                    for child in children:
                        child_dir = _is_regular_dir(child)
                        if child_dir is True:
                            profile_dirs.append(child)
                            found_child_dir = True
                        elif child_dir is None:
                            try:
                                cinfo = os.lstat(child)
                            except (OSError, ValueError):
                                unreadable_roots += 1
                            else:
                                if (stat.S_ISDIR(cinfo.st_mode)
                                        or getattr(cinfo, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                                    unreadable_roots += 1
                    if not found_child_dir or _safe_exists(claude_data / "claude_desktop_config.json") is True:
                        profile_dirs.append(claude_data)
            else:
                unreadable_roots += 1

        data_3p_state = _safe_exists(claude_3p)
        presence.append(data_3p_state)
        if data_3p_state is True:
            if _is_regular_dir(claude_3p) is True:
                profile_dirs.append(claude_3p)
            else:
                unreadable_roots += 1

        presence.append(_safe_exists(claude_logs))
    else:
        presence.append(None)

    if not appdata and not local_appdata:
        unreadable_roots += 1

    return _any_switch(*presence), profile_dirs, unreadable_roots


def _inspect_cowork_vm_service(sys_name):
    """Read-only, redacted status check for the Windows CoworkVMServiceStore service."""
    if sys_name != "Windows":
        return {"installed": False, "status": "not_applicable", "startType": "not_applicable"}
    if os.name != "nt":
        return {"installed": None, "status": "unavailable", "startType": "unknown"}

    start_map = {0: "boot", 1: "system", 2: "auto", 3: "manual", 4: "disabled"}
    installed = None
    start_type = "unknown"
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            rf"SYSTEM\CurrentControlSet\Services\{COWORK_VM_SERVICE_NAME}",
        ) as key:
            installed = True
            try:
                raw_start, _ = winreg.QueryValueEx(key, "Start")
                if isinstance(raw_start, int):
                    start_type = start_map.get(raw_start, "unknown")
            except OSError:
                start_type = "unknown"
    except FileNotFoundError:
        return {"installed": False, "status": "not_installed", "startType": "not_installed"}
    except OSError:
        installed = None

    status = "unavailable"
    try:
        import ctypes
        from ctypes import wintypes

        class _ServiceStatus(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", wintypes.DWORD),
                ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD),
                ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD),
                ("dwCheckPoint", wintypes.DWORD),
                ("dwWaitHint", wintypes.DWORD),
            ]

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        advapi32.OpenSCManagerW.restype = wintypes.HANDLE
        advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ServiceStatus)]
        advapi32.QueryServiceStatus.restype = wintypes.BOOL
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL

        state_map = {
            1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running",
            5: "continue_pending", 6: "pause_pending", 7: "paused",
        }
        scm = advapi32.OpenSCManagerW(None, None, 0x0001)  # SC_MANAGER_CONNECT
        if scm:
            svc = None
            try:
                svc = advapi32.OpenServiceW(scm, COWORK_VM_SERVICE_NAME, 0x0004)  # SERVICE_QUERY_STATUS
                if svc:
                    installed = True
                    st = _ServiceStatus()
                    if advapi32.QueryServiceStatus(svc, ctypes.byref(st)):
                        status = state_map.get(st.dwCurrentState, "unknown")
                else:
                    err = ctypes.get_last_error()
                    if err == 1060 and installed is not True:  # ERROR_SERVICE_DOES_NOT_EXIST
                        return {"installed": False, "status": "not_installed", "startType": "not_installed"}
            finally:
                if svc:
                    advapi32.CloseServiceHandle(svc)
                advapi32.CloseServiceHandle(scm)
    except (OSError, AttributeError, ValueError):
        status = "unavailable"

    return {"installed": installed, "status": status, "startType": start_type}


def _extract_crashpad_latched(data, state):
    if state == "absent":
        return False
    if state != "read" or not isinstance(data, dict):
        return None
    prefs = data.get("preferences")
    if prefs is None:
        return False
    if not isinstance(prefs, dict):
        return None
    if "crashpadUploadLatched" not in prefs:
        return False
    value = prefs["crashpadUploadLatched"]
    return value if type(value) is bool else None


def _unique_object(pairs):
    # Duplicate names make the effective value parser-dependent.
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_value):
    # Python's decoder otherwise accepts NaN and infinities, which are not JSON values.
    raise ValueError("non-JSON numeric constant")


def _load_json_file(file_path):
    """Return (data, state) so callers keep "nothing configured" apart from "not checked".

    state is "absent" or "read", or one of the states in UNREAD_STATES for a file
    that exists but was not read: "not_regular_file" (symbolic link, directory, or
    other special entry), "too_large", "invalid_json", "invalid_shape" or "unreadable" (could not
    be opened or listed). An empty file is "read" with no data: it configures nothing,
    the same view claude_local_data.py takes when it checks a backup.
    """
    try:
        info = os.lstat(file_path)
    except FileNotFoundError:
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
        data = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        return None, "invalid_json"
    if not isinstance(data, dict):
        return None, "invalid_shape"
    if Path(file_path).name in ("settings.json", "settings.local.json") and not isinstance(data.get("env", {}), dict):
        return None, "invalid_shape"
    return data, "read"


def _load_project_json(project, relative_path):
    path = Path(project)
    # Treat the explicitly supplied project and its .claude child as entry points, not symlink targets.
    for component in ("", *Path(relative_path).parts[:-1]):
        path = path / component
        try:
            info = path.lstat()
        except FileNotFoundError:
            # A missing explicitly selected root is different from an absent optional file.
            return None, "absent" if component else "unreadable"
        except (OSError, ValueError):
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


def _mcp_incomplete(data, state, *, include_projects=False):
    if state == "absent":
        return False
    if state != "read" or not isinstance(data, dict) or not isinstance(data.get("mcpServers", {}), dict):
        return True
    if not include_projects:
        return False
    projects = data.get("projects", {})
    return not isinstance(projects, dict) or any(
        _mcp_incomplete(entry, "read") for entry in projects.values()
    )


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


def _selected_project(boundary):
    sources = boundary.get("cliSettingsSources")
    footprints = boundary.get("localClientFootprints")
    bridges = boundary.get("localMcpBridges")
    return (
        isinstance(sources, dict) and ("project" in sources or "projectLocal" in sources)
        or isinstance(footprints, dict) and footprints.get("claudeProjectSettingsPresent") is True
        or isinstance(bridges, dict) and bridges.get("projectMcpConfigInspected") is True
        or boundary.get("cliPrivacyProjectComparison") is not None
    )


def settings_sources_incomplete(boundary):
    """Check read evidence, including older snapshots that did not enumerate layers."""
    if not isinstance(boundary, dict):
        return True
    state = boundary.get("cliSettingsReadState")
    if state not in (None, "absent", "read"):
        return True
    for section, flag in (("localClientFootprints", "claudeProjectSettingsPresent"),
                          ("localMcpBridges", "projectMcpConfigInspected")):
        values = boundary.get(section, {})
        if not isinstance(values, dict) or (flag in values and type(values[flag]) is not bool):
            return True
    selected = _selected_project(boundary)
    if "cliSettingsSources" not in boundary:
        return True
    sources = boundary["cliSettingsSources"]
    if not isinstance(sources, dict) or "user" not in sources:
        return True
    if state is not None and sources["user"] != state:
        return True
    if any(value not in ("read", "absent") for value in sources.values()):
        return True
    if selected:
        if not all(key in sources for key in ("project", "projectLocal")):
            return True
        footprints = boundary.get("localClientFootprints")
        observed = sources["project"] == "read" or sources["projectLocal"] == "read"
        if isinstance(footprints, dict) and footprints.get("claudeProjectSettingsPresent", observed) is not observed:
            return True
    return False


def content_logging_states(boundary):
    """Keep terminal evidence intact but never apply a project setting without trust evidence."""
    keys = CLI_CONTENT_LOGGING_KEYS
    unknown = dict.fromkeys(keys)
    if settings_sources_incomplete(boundary):
        return unknown
    config = boundary.get("cliContentLogging")
    if not isinstance(config, dict) or config.get("projectReadIncomplete") is not False:
        return unknown
    flags = config.get("flags")
    project_keys = config.get("projectKeys", None if _selected_project(boundary) else [])
    extra = boundary.get("cliContentLoggingUndetermined", [])
    if not isinstance(flags, dict) or any(
        not isinstance(names, list) or any(key not in keys for key in names) for names in (project_keys, extra)
    ):
        return unknown
    uncertain = set(project_keys).union(extra)
    if "OTEL_LOG_USER_PROMPTS" in project_keys:
        # The response setting can inherit from user prompts.
        uncertain.add("OTEL_LOG_ASSISTANT_RESPONSES")
    if flags.get("OTEL_LOG_SYSTEM_PROMPTS") is True:
        uncertain.add("OTEL_LOG_SYSTEM_PROMPTS")
    return {
        key: flags[key] if key not in uncertain and type(flags.get(key)) is bool else None
        for key in keys
    }


def privacy_settings_uncertain(boundary):
    """Reject unresolved or contradictory evidence before summarizing CLI privacy controls."""
    if settings_sources_incomplete(boundary) or boundary.get("cliPrivacyProjectComparison") is not None:
        return True
    if boundary.get("cliAntiTelemetryUndetermined", []) != []:
        return True
    if _selected_project(boundary) and "cliPrivacyProjectComparison" not in boundary:
        return True
    flags = boundary.get("cliAntiTelemetryFlags")
    if not isinstance(flags, dict) or any(type(value) is not bool for value in flags.values()):
        return True
    if "cliPrivacyControls" not in boundary:
        # An old empty inventory is only meaningful if the caller verifies no CLI footprint.
        return bool(flags) and any(key + "_enabled" not in flags for key in CLI_ANTI_TELEMETRY_KEYS)
    controls = boundary["cliPrivacyControls"]
    if not isinstance(controls, dict) or any(type(value) is not bool for value in controls.values()):
        return True
    if any(key not in controls for key in CORE_CONTROLS) or any(
        key + "_enabled" not in flags for key in AUDITED_ENV_KEYS
    ):
        return True
    switches = {key: flags[key + "_enabled"] for key in AUDITED_ENV_KEYS}
    expected = _derived_privacy_controls(switches)
    return any(controls.get(key, value) is not value for key, value in expected.items())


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


def _derived_privacy_controls(switches):
    bundle = switches["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"]
    telemetry = _any_switch(bundle, switches["DISABLE_TELEMETRY"], switches["DO_NOT_TRACK"])
    return {
        "telemetryOptOut": telemetry,
        "errorReportingOptOut": _any_switch(bundle, switches["DISABLE_ERROR_REPORTING"]),
        "autoUpdatesDisabled": _any_switch(bundle, switches["DISABLE_AUTOUPDATER"]),
        "featureFlagsDisabled": _any_switch(
            telemetry, switches["CLAUDE_CODE_DISABLE_FEATURE_FLAGS"], switches["DISABLE_GROWTHBOOK"],
        ),
        "nonessentialTrafficDisabled": bundle,
        "feedbackSurveyOptOutSwitch": switches["CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"],
        "surveyToOwnOtelSwitch": switches["CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL"],
    }


def _audit_privacy_controls(layers, env):
    raw = {key: _observed_setting(layers, key, env) for key in AUDITED_ENV_KEYS}
    switches = {key: _switch_state(key, value) for key, value in raw.items()}
    feature_keys = ("CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "DISABLE_GROWTHBOOK")
    # A bundle cannot resolve contradictory explicit names for the same setting.
    aliases = {switches[key] for key in feature_keys if raw[key] is not MISSING}
    controls = _derived_privacy_controls(switches)
    if len(aliases) > 1:
        controls["featureFlagsDisabled"] = None
    preflight = _observed_setting(layers, "skipWebFetchPreflight")
    controls["skipWebFetchPreflight"] = False if preflight is MISSING else (
        preflight if type(preflight) is bool else None
    )
    return switches, controls


def collect_boundary_audit(
    system=None,
    home=None,
    env=None,
    now_local=None,
    config_dir=None,
    project_dir=None,
    service_inspector=None,
):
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
    cli_state_present = _any_switch(*(_safe_exists(path) for path in cli_state_files))
    cli_dir_present = _safe_exists(cli_dir)
    settings_data, settings_state = _load_json_file(cli_dir / "settings.json")
    if (config_dir is not None or config_override) and cli_dir_present is not True and settings_state == "absent":
        settings_state = "unreadable"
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
    desktop_profile_dirs = []
    desktop_unreadable_roots = 0
    if sys_name == "Windows":
        appdata = (env_map.get("APPDATA") or "").strip()
        local_appdata = (env_map.get("LOCALAPPDATA") or "").strip()
        desktop_appdata_present, desktop_profile_dirs, desktop_unreadable_roots = (
            _discover_windows_desktop_locations(appdata, local_appdata)
        )
        desktop_msix_present = _has_msix_claude(local_appdata)
    elif sys_name == "Darwin":
        desktop_config_dir = home_dir / "Library" / "Application Support" / "Claude"
        desktop_appdata_present = _safe_exists(desktop_config_dir)
        if desktop_appdata_present is True:
            if _is_regular_dir(desktop_config_dir) is True:
                desktop_profile_dirs.append(desktop_config_dir)
            else:
                desktop_unreadable_roots += 1
    elif sys_name == "Linux":
        xdg_config = (env_map.get("XDG_CONFIG_HOME") or "").strip()
        base = Path(xdg_config) if xdg_config else (home_dir / ".config")
        desktop_config_dir = base / "Claude"
        desktop_appdata_present = _safe_exists(desktop_config_dir)
        if desktop_appdata_present is True:
            if _is_regular_dir(desktop_config_dir) is True:
                desktop_profile_dirs.append(desktop_config_dir)
            else:
                desktop_unreadable_roots += 1
    else:
        desktop_unreadable_roots += 1

    desktop_mcp_count = 0
    desktop_mcp_unreadable = desktop_unreadable_roots
    ant_did_states = []
    sentry_states = []
    fcache_states = []
    crashpad_states = []
    for profile_dir in desktop_profile_dirs:
        data, state = _load_json_file(profile_dir / "claude_desktop_config.json")
        desktop_mcp_count += _mcp_entry_count(data)
        desktop_mcp_unreadable += int(_mcp_incomplete(data, state))
        crashpad_states.append(_extract_crashpad_latched(data, state))
        ant_did_states.append(_safe_exists(profile_dir / "ant-did"))
        sentry_states.append(_any_switch(
            _safe_exists(profile_dir / "sentry" / "session.json"),
            _safe_exists(profile_dir / "sentry" / "scope_v3.json"),
            _safe_exists(profile_dir / "sentry"),
        ))
        fcache_states.append(_safe_exists(profile_dir / "fcache"))

    if desktop_unreadable_roots > 0 or desktop_appdata_present is None:
        ant_did_states.append(None)
        sentry_states.append(None)
        fcache_states.append(None)
        crashpad_states.append(None)

    inspect_service = _inspect_cowork_vm_service if service_inspector is None else service_inspector
    cowork_vm_service = inspect_service(sys_name)
    desktop_telemetry = {
        "antDidPresent": _any_switch(*ant_did_states) if ant_did_states else False,
        "sentryStatePresent": _any_switch(*sentry_states) if sentry_states else False,
        "fcachePresent": _any_switch(*fcache_states) if fcache_states else False,
        "crashpadUploadLatched": _any_switch(*crashpad_states) if crashpad_states else False,
        "coworkVmService": cowork_vm_service,
    }
    cli_mcp_count = _mcp_entry_count(settings_data)
    cli_mcp_unreadable = int(_mcp_incomplete(settings_data, settings_state))
    for state_file in cli_state_files:
        data, state = _load_json_file(state_file)
        cli_mcp_count += _mcp_entry_count(data) + _project_scoped_mcp_count(data)
        cli_mcp_unreadable += int(_mcp_incomplete(data, state, include_projects=True))
    if project_dir is not None:
        data, state = _load_project_json(project_dir, ".mcp.json")
        cli_mcp_count += _mcp_entry_count(data)
        cli_mcp_unreadable += int(_mcp_incomplete(data, state))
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
    desktop_1p_signals = [
        label for key, label in (
            ("antDidPresent", "ant-did"),
            ("sentryStatePresent", "sentry"),
            ("fcachePresent", "fcache"),
            ("crashpadUploadLatched", "crashpadUploadLatched"),
        )
        if desktop_telemetry[key] is True
    ]
    project_settings_present = any(state != "absent" for _, state in layers[1:])
    cli_present = cli_dir_present or cli_state_present or project_settings_present or settings_state != "absent"
    warnings = []
    if desktop_present:
        warnings.append(
            "Native Claude Desktop data footprint detected. Desktop-launched sessions may use different "
            "settings. File presence does not establish which client is running or which requests it makes."
        )
    if desktop_1p_signals:
        warnings.append(
            "Claude Desktop 1p telemetry/crash artifacts observed ("
            + ", ".join(desktop_1p_signals)
            + "). CLI anti-telemetry environment switches (such as DISABLE_TELEMETRY or "
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC) do not disable Claude Desktop 1p telemetry."
        )
    if isinstance(cowork_vm_service, dict) and cowork_vm_service.get("installed") is True:
        warnings.append(
            "Windows CoworkVMServiceStore service is installed "
            f"(status={cowork_vm_service.get('status', 'unknown')}, "
            f"startType={cowork_vm_service.get('startType', 'unknown')}). "
            "Review service permissions and firewall rules separately from user-session CLI settings."
        )
    if None in (cli_dir_present, cli_state_present, desktop_appdata_present, desktop_msix_present):
        warnings.append("Some client locations could not be checked. No definitive absence can be established there.")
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
            f"{unreadable_configs} local client configuration source(s) could not be read or validated. "
            "Counts and switch states that depend on them are incomplete."
        )

    report = {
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
            "claudeCliConfigDirPresent": cli_dir_present,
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
        "claudeDesktopTelemetry": desktop_telemetry,
        "boundaryNotes": warnings or [
            "No native Claude Desktop or CLI data footprints were observed in default host locations."
        ],
    }
    # Keep the original flags for callers inspecting just the user and terminal layers.
    # Even an explicit "off" for an undocumented key cannot establish its effect.
    if _observed_setting(layers[:1], "OTEL_LOG_SYSTEM_PROMPTS", env_map) is not MISSING:
        report["cliContentLoggingUndetermined"] = ["OTEL_LOG_SYSTEM_PROMPTS"]
    state = content_logging_states(report)
    report["cliContentLoggingUndetermined"] = [key for key, value in state.items() if value is None]
    return report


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
