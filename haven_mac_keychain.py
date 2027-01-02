"""Check for one default macOS keychain entry after Claude Code's own logout."""
import os
from pathlib import Path


def check_after_logout(config: Path, *, keychain=None) -> tuple[str, bool]:
    """Only an explicit item-not-found result counts as absence."""
    try:
        if os.environ.get("CLAUDE_CONFIG_DIR") or config != Path.home() / ".claude":
            return "使用自定义配置目录，未查默认钥匙串。当前配置的残留情况待核实。", False

        import objc
        import Security

        # Ask only for a status. No data, attributes, result pointer or unlock dialog.
        query = {
            Security.kSecClass: Security.kSecClassGenericPassword,
            Security.kSecAttrService: "Claude Code-credentials",
            Security.kSecUseAuthenticationUI: Security.kSecUseAuthenticationUIFail,
        }
        if keychain is not None:  # Disposable test keychain only. Normal logout uses the default search list.
            query[Security.kSecMatchSearchList] = [keychain]
        status = Security.SecItemCopyMatching(query, objc.NULL)
        # Bridges may omit the NULL out parameter or return it as a second element.
        if isinstance(status, tuple) and len(status) == 2 and status[1] is objc.NULL:
            status = status[0]
        if type(status) is int and status == Security.errSecItemNotFound:
            return "未发现 Claude Code 的默认钥匙串条目。", True
        if type(status) is int and status == Security.errSecSuccess:
            return "钥匙串仍有同名条目，无法确认是否属于刚退出的账号。Haven 没有删除它。", False
    except Exception:  # Missing bridge or native error. Do not expose system details.
        pass
    return "无法确认默认条目是否还在。请在 Mac 的“钥匙串访问”中核对。", False
