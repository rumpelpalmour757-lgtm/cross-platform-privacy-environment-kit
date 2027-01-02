"""Fixed, top-level Claude Code account metadata. This module has no filesystem access."""
import re

# suyuan2022/suyuan-skill, claude-cleanup/scripts/claude_cleanup.py, blob 9cedfc11907e.
ACCOUNT_CACHE_KEYS = frozenset({
    'additionalModelCostsCache', 'additionalModelOptionsCache', 'anonymousId', 'autoCompactWindowsCache',
    'cachedChromeExtensionInstalled', 'cachedDynamicConfigs', 'cachedExperimentData', 'cachedExperimentFeatures',
    'cachedExtraUsageDisabledReason', 'cachedGrowthBookFeatures', 'cachedGrowthBookFeaturesAt', 'cachedStatsigGates',
    'clientDataCache', 'clientDataCacheSlots', 'feedbackSurveyState', 'groveConfigCache', 'metricsStatusCache',
    'modelAccessCache', 'oauthAccount', 'orgModelDefaultCache', 'passesEligibilityCache', 's1mAccessCache',
})
_SPACE = re.compile(r'\s*')


def _unchanged(before, after):
    """JSON booleans must not compare equal to 0 or 1, even inside another object."""
    if type(before) is not type(after):
        return False
    if isinstance(before, dict):
        return before.keys() == after.keys() and all(_unchanged(v, after[k]) for k, v in before.items())
    if isinstance(before, list):
        return len(before) == len(after) and all(_unchanged(a, b) for a, b in zip(before, after))
    return before == after


def only_cache_removed(before, after):
    """Logout may remove fields. Never accept an added or changed account or unrelated edit."""
    removed = before.keys() - after.keys()
    return removed <= ACCOUNT_CACHE_KEYS and _unchanged({k: v for k, v in before.items() if k not in removed}, after)


def without_cache(text, decoder, data):
    """Remove runs of listed members in a validated JSON object, preserving all other value bytes."""
    if not data.keys() & ACCOUNT_CACHE_KEYS:
        return text
    parts = []
    copy_from = 0
    pos = text.index('{') + 1
    skip = last_kept = None
    for key in data:
        start = text.index('"', pos)
        _, end = decoder.raw_decode(text, start)
        value = _SPACE.match(text, text.index(':', end) + 1).end()
        _, pos = decoder.raw_decode(text, value)
        if key in ACCOUNT_CACHE_KEYS:
            if skip is None:
                skip = start
            continue
        if skip is not None:
            # Keep the separator before this run. Drop its trailing comma.
            parts.append(text[copy_from:skip])
            copy_from = start
            skip = None
        last_kept = pos
    if skip is not None:
        # A trailing run has no following comma. Drop the preceding one instead.
        parts.append(text[copy_from:last_kept or skip])
        copy_from = pos
    parts.append(text[copy_from:])
    return ''.join(parts)
