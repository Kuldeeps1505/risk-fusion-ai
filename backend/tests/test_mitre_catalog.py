"""
Tests for the dynamic MITRE ATT&CK catalog.

Runs offline against the cached catalog (or the built-in seed if no cache), so
it is CI-safe. The critical property under test is **no regression**: the
legacy hardcoded actions must resolve exactly as they did before the catalog
was introduced.
"""

import pytest

from app.mitre_catalog import (
    MitreCatalog,
    TACTIC_WEIGHTS,
    ACTION_ALIASES,
    ACTION_WEIGHT_OVERRIDES,
)


@pytest.fixture(scope="module")
def catalog():
    return MitreCatalog()


# ── no-regression: legacy actions keep their exact technique + weight ────────
@pytest.mark.parametrize("action,technique_id", list(ACTION_ALIASES.items()))
def test_legacy_actions_map_to_same_technique(catalog, action, technique_id):
    r = catalog.lookup_action(action)
    assert r is not None, f"{action} must still resolve"
    assert r["id"] == technique_id
    assert r["match"] == "alias"


@pytest.mark.parametrize("action,weight", list(ACTION_WEIGHT_OVERRIDES.items()))
def test_legacy_weights_preserved(catalog, action, weight):
    r = catalog.lookup_action(action)
    assert r["weight"] == pytest.approx(weight)


# ── the catalog actually loaded something usable ────────────────────────────
def test_catalog_loads(catalog):
    s = catalog.stats()
    assert s["source"] in ("stix", "cache", "seed")
    assert s["technique_count"] > 0
    assert catalog.by_id, "id index must be populated"


def test_every_tactic_has_a_weight(catalog):
    """No technique may silently fall to the default weight because a tactic
    name (e.g. ATT&CK's newer 'stealth') is missing from the rubric."""
    unknown = [t for t in catalog.stats()["tactics"] if t not in TACTIC_WEIGHTS]
    assert unknown == [], f"tactics missing from TACTIC_WEIGHTS rubric: {unknown}"


def test_weights_are_in_range(catalog):
    for t in catalog.techniques:
        w = catalog.weight_for(t)
        assert 0.0 < w <= 1.0


# ── behaviour on unknown input ──────────────────────────────────────────────
def test_unresolvable_action_returns_none(catalog):
    """Gibberish must NOT be given a confident mapping."""
    assert catalog.lookup_action("zzzz_qqq_not_a_real_action_xyz123") is None


def test_empty_action_returns_none(catalog):
    assert catalog.lookup_action("") is None
    assert catalog.lookup_action(None) is None


# ── integration with the detector (no regression there either) ──────────────
def test_detector_legacy_actions_unchanged():
    from app.detection import SimpleDetector
    d = SimpleDetector()
    r = d.get_mitre_info("failed_login")
    assert r["id"] == "T1110"
    assert r["weight"] == pytest.approx(0.70)
    assert r["match_method"] == "exact"


def test_detector_resolves_previously_unknown_action():
    """Actions outside the curated ~18 used to return T0000/Unknown."""
    from app.detection import SimpleDetector
    d = SimpleDetector()
    r = d.get_mitre_info("process_injection")
    # With a full catalog this resolves; with only the seed it may not —
    # accept either, but never a bogus confident answer.
    if r["id"] != "T0000":
        assert r["id"].startswith("T")
        assert r["match_method"].startswith("catalog:")
        assert 0.0 < r["weight"] <= 1.0


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
