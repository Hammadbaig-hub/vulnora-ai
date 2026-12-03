"""Phase 2: scope import parsers."""

import json

from scope_manager.parsers import parse_scope


def labels(result):
    return {(p.rule.rule_type.value, p.rule.target_type.value, p.rule.value) for p in result.rules}


def test_text_with_sections_and_prefixes():
    content = """
    # Example program
    In scope:
    *.example.com     Main apps
    - api.example.com
    https://shop.example.net/store
    Out of scope:
    blog.example.com
    + extra.example.org
    !/logout
    """
    result = parse_scope(content, "text")
    assert labels(result) == {
        ("in_scope", "wildcard", "*.example.com"),
        ("in_scope", "domain", "api.example.com"),
        ("in_scope", "url", "https://shop.example.net/store"),
        ("out_of_scope", "domain", "blog.example.com"),
        ("in_scope", "domain", "extra.example.org"),
        ("out_of_scope", "path", "/logout"),
    }
    notes = {p.rule.value: p.notes for p in result.rules}
    assert notes["*.example.com"] == "Main apps"


def test_text_bad_entries_become_warnings():
    result = parse_scope("*.example.*\nvalid.example.com\n", "text")
    assert len(result.rules) == 1
    assert any("line 1" in w for w in result.warnings)


def test_conflict_and_empty_warnings():
    result = parse_scope("a.example.com\n!a.example.com\n", "text")
    assert any("both in and out" in w for w in result.warnings)
    assert any("no in-scope" in w for w in parse_scope("!x.example.com", "text").warnings)


H1_CSV = """identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement
*.example.com,WILDCARD,All subdomains,true,true,
"api.example.com,www.example.com",URL,,true,true,
legacy.example.com,URL,Do not test,false,false,
com.example.app,GOOGLE_PLAY_APP_ID,,true,true,
203.0.113.0/24,CIDR,,true,true,
"""


def test_hackerone_csv_auto_detected():
    result = parse_scope(H1_CSV)
    assert result.format == "hackerone_csv"
    assert labels(result) == {
        ("in_scope", "wildcard", "*.example.com"),
        ("in_scope", "domain", "api.example.com"),
        ("in_scope", "domain", "www.example.com"),
        ("out_of_scope", "domain", "legacy.example.com"),
        ("in_scope", "cidr", "203.0.113.0/24"),
    }
    assert any("GOOGLE_PLAY_APP_ID" in w for w in result.warnings)


def test_hackerone_json():
    data = {
        "data": [
            {"attributes": {"asset_identifier": "app.example.com", "asset_type": "URL", "eligible_for_submission": True}},
            {"attributes": {"asset_identifier": "old.example.com", "asset_type": "URL", "eligible_for_submission": False}},
        ]
    }
    result = parse_scope(json.dumps(data))
    assert result.format == "hackerone_json"
    assert labels(result) == {("in_scope", "domain", "app.example.com"), ("out_of_scope", "domain", "old.example.com")}


def test_generic_json_for_bugcrowd():
    data = {
        "in_scope": ["*.example.com", {"target": "https://api.example.com/v2", "notes": "API"}],
        "out_of_scope": [{"target": "status.example.com"}],
    }
    result = parse_scope(json.dumps(data))
    assert result.format == "json"
    assert ("in_scope", "url", "https://api.example.com/v2") in labels(result)
    assert ("out_of_scope", "domain", "status.example.com") in labels(result)


def test_invalid_json_explicit_format_warns():
    result = parse_scope("{not json", "json")
    assert result.rules == [] and any("invalid JSON" in w for w in result.warnings)
