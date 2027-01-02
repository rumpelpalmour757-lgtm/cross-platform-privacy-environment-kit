"""Compare pending cleanup with the verified backup without reading user file contents."""


def selected_cache_files(rows, selected):
    """Use the same eligible files for the confirmation count and the final check."""
    return {name: seen for row in rows if row["id"] in selected for name, seen in row["files"].items()}


def confirmed_caches(rows, choice):
    """Only files eligible both at confirmation and now may move."""
    current = selected_cache_files(rows, choice["caches"])
    agreed = choice["cache_files"]
    return {name: seen for name, seen in current.items() if name in agreed}, len(agreed ^ current.keys())


def desktop_files(roots, paths, scan, goes):
    """Check all desktop locations before the first move. Never mix two different inventories."""
    expected = {slot: part for slot, part in roots.items() if slot.startswith("desktop-")}
    if paths.keys() != expected.keys():
        return None
    planned = {}
    for slot, path in paths.items():
        part = expected[slot]
        if str(path) != part["source"]:
            return None
        current = scan(path)
        known = part["files"]
        if (current["links"] != part["links"] or current["files"].keys() != known.keys()
                or any(seen != known[name][:2] for name, seen in current["files"].items())):
            return None
        planned[slot] = {name: seen for name, seen in current["files"].items() if goes(name)}
    return planned
