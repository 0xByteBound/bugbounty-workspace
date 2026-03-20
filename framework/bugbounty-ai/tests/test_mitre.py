"""tests/test_mitre.py"""
from framework.utils.mitre import get_tactics, get_tactic_names, enrich_with_mitre


def test_known_category():
    assert "TA0002" in get_tactics("rce")
    assert "Execution" in get_tactic_names("rce")


def test_unknown_category_returns_empty():
    assert get_tactics("nonexistent") == []


def test_case_insensitive():
    assert get_tactics("RCE") == get_tactics("rce")


def test_enrich_with_mitre_mutates_dict():
    d = {"attack_category": "sqli"}
    result = enrich_with_mitre(d)
    assert "mitre_tactics" in result
    assert "mitre_tactic_names" in result
    assert result is d   # mutates in-place
