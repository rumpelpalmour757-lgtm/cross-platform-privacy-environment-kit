"""Static opening hints. Use the inventory already on screen, never a session, path or process."""


def audit(settings, rows, own) -> list[str]:
    """Return fixed wording and counts only. A switch is not proof of actual loading or usage."""
    def section(key):
        value = settings.get(key)
        return value if isinstance(value, dict) else {}

    env = section("env")

    def flag(name):
        value = env.get(name)
        return value.lower() if isinstance(value, str) else ""

    enabled = ("1", "true", "yes", "on")
    disabled = ("0", "false", "no", "off")
    overrides = section("skillOverrides")
    deny = section("permissions").get("deny")
    denied = {key for key in deny if isinstance(key, str)} if isinstance(deny, list) else set()
    hints = []
    minimal = flag("CLAUDE_CODE_SIMPLE") in enabled
    if minimal:
        hints.append("终端设置了最小模式，生效时会跳过技能、插件、外部工具和个人说明。桌面版不受影响。")

    if any(":" in key for key in overrides):
        hints.append("skillOverrides 里有带冒号的条目。插件里的技能不能单独关，关插件会影响整组技能。")
    active = [row for row in rows if row["on"]]
    names = sum(row["kind"] == "skill" and overrides.get(row["title"]) == "name-only" for row in active)
    if names:
        hints.append(f"有 {names} 个技能已设为只列名字，开局不会带上整段介绍。")

    servers = [row["title"] for row in active if row["kind"] == "server"]
    blocked = sum(f"mcp__{name}" in denied for name in servers)
    if blocked:
        hints.append(f"有 {blocked} 个外部工具组虽然开着，permissions.deny 仍禁止整组使用。")
    if len(servers) > blocked:
        search = flag("ENABLE_TOOL_SEARCH")
        if search in disabled:
            hints.append("外部工具已设为不按需加载。可以在 /context 里看工具说明占了多少。")
        elif search in enabled and flag("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS") in enabled:
            hints.append("外部工具设置了按需加载，但禁用实验功能可能让它失效。用 /context 核对。")

    if flag("ENABLE_LSP_TOOL") in disabled or "LSP" in denied:
        if any(name.endswith("@claude-code-lsps") and on is True for name, on in section("enabledPlugins").items()):
            hints.append("代码分析工具 LSP 已禁用，配套的语言插件还开着。")
    if settings.get("enableArtifact") is True:
        bundled_off = settings.get("disableBundledSkills") is True or flag("CLAUDE_CODE_DISABLE_BUNDLED_SKILLS") in enabled
        if bundled_off or any(key.startswith("artifact-") and value == "off" for key, value in overrides.items()):
            hints.append("Artifact 开着，但它需要的内置技能已被禁用，制作设计稿等功能可能受影响。")

    sizes = [row["size"] for row in active if row["kind"] in ("skill", "plugin")]
    if not minimal and sizes and None not in sizes and 0 < sum(sizes) < own:
        hints.append("CLAUDE.md 和个人规则比列表里已开启的技能、插件说明加起来还长，可以先看看有没有重复的要求。")
    return hints
