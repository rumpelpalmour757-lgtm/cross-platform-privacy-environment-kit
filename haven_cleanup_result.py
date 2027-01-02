"""Compare cleanup inventories and report what actually moved."""
from dataclasses import dataclass


@dataclass
class Moves:
    """One result across a group of files, even when a later move must stop."""
    moved: int = 0
    size: int = 0
    left: int = 0
    unverified: int = 0
    full: bool = False
    backup_failed: bool = False

    @property
    def stopped(self):
        return self.full or self.backup_failed

    def report(self, result, title, size_words):
        text = f"移走 {self.moved} 个文件，{size_words(self.size)}"
        if self.left:
            text += f"。{self.left} 个没动，正在用或刚变过"
        if self.unverified:
            text += f"。{self.unverified} 个原文件内容与备份时不符或无法核对，已留在原位"
        if self.full:
            text += "。磁盘满了，后面的没有继续"
        if self.backup_failed:
            text += "。备份副本内容不符或无法读取，已停止清理。对应的原文件留在原位"
            result["backup_failed"] = True
        result["moved"] |= self.moved > 0
        result["lines"].append([title, text, not (self.left or self.unverified or self.stopped)])


def selected_cache_files(rows, selected):
    """Use the same eligible files for the confirmation count and the final check."""
    return {name: seen for row in rows if row["id"] in selected for name, seen in row["files"].items()}


def confirmed_caches(rows, choice):
    """Only files eligible both at confirmation and now may move."""
    current = selected_cache_files(rows, choice["caches"])
    agreed = choice["cache_files"]
    return {name: seen for name, seen in current.items() if name in agreed}, len(agreed ^ current.keys())


class DesktopChanged(Exception):
    """The backup can no longer be used as the list of files to move."""


def _verify(part, path, scan, goes, cleared=False):
    if str(path) != part["source"]:
        raise DesktopChanged
    current = scan(path)
    known = part["files"]
    remaining = {name for name in known if not goes(name)} if cleared else known.keys()
    if (current["links"] != part["links"] or current["files"].keys() != remaining
            or any(seen != known[name][:2] for name, seen in current["files"].items())):
        raise DesktopChanged
    return {name: seen for name, seen in current["files"].items() if goes(name)}


def desktop_batches(roots, read_paths, scan, goes):
    """Check all folders before starting, then each later folder just before moving it."""
    expected = {slot: part for slot, part in roots.items() if slot.startswith("desktop-")}
    paths = read_paths()
    if paths.keys() != expected.keys():
        raise DesktopChanged
    plan = {slot: _verify(expected[slot], path, scan, goes) for slot, path in paths.items()}
    if not any(plan.values()):
        raise DesktopChanged
    for index, (slot, path) in enumerate(paths.items()):
        files = _verify(expected[slot], path, scan, goes) if index else plan[slot]
        yield slot, path, files
    # Late writes must not be mistaken for a complete cleanup or go along with uninstall.
    if read_paths() != paths:
        raise DesktopChanged
    for slot, path in paths.items():
        _verify(expected[slot], path, scan, goes, cleared=True)
