"""Phase 2: scope matching rules, including bypass attempts."""

import pytest

from scope_manager.rules import InvalidRule, InvalidTarget, classify, evaluate, make_rule, normalize_path, parse_target

IN, OUT = "in_scope", "out_of_scope"


def rules(*specs):
    return [make_rule(rt, tt, v) for rt, tt, v in specs]


SCOPE = rules(
    (IN, "wildcard", "*.example.com"),
    (IN, "domain", "example.com"),
    (IN, "url", "https://shop.partner.test/store"),
    (IN, "cidr", "203.0.113.0/24"),
    (OUT, "domain", "admin.example.com"),
    (OUT, "wildcard", "*.internal.example.com"),
    (OUT, "path", "/logout"),
    (OUT, "url", "https://example.com/private"),
)


@pytest.mark.parametrize(
    "target",
    [
        "https://example.com",
        "https://app.example.com/login",
        "http://a.b.c.example.com/",
        "APP.EXAMPLE.COM",                     # case-insensitive host
        "app.example.com.",                    # trailing dot
        "https://shop.partner.test/store/item/1",
        "https://shop.partner.test/store",
        "https://203.0.113.10/",
        "https://app.example.com:443/x",
    ],
)
def test_allowed(target):
    decision = evaluate(target, SCOPE)
    assert decision.allowed, decision


@pytest.mark.parametrize(
    "target,reason",
    [
        ("https://other.com", "default deny"),
        ("https://example.com.evil.com", "default deny"),          # suffix trick
        ("https://evilexample.com", "default deny"),               # no dot boundary
        ("https://admin.example.com/", "out-of-scope"),
        ("https://ADMIN.example.com/", "out-of-scope"),
        ("https://x.internal.example.com/", "out-of-scope"),
        ("https://app.example.com/logout", "out-of-scope"),
        ("https://app.example.com/LOGOUT", "out-of-scope"),         # case trick
        ("https://app.example.com/a/../logout", "out-of-scope"),    # traversal
        ("https://app.example.com//logout", "out-of-scope"),
        ("https://app.example.com/%6cogout", "out-of-scope"),       # encoding
        ("https://app.example.com/%252e%252e/logout", "out-of-scope"),  # double encoding
        ("https://app.example.com/logout;jsessionid=1", "out-of-scope"),
        ("https://example.com/private/data", "out-of-scope"),
        ("https://example.com:8443/private", "out-of-scope"),       # port does not dodge exclusions
        ("https://shop.partner.test/storefront", "default deny"),   # prefix must end on a segment
        ("https://shop.partner.test/", "default deny"),
        ("https://app.example.com:8080/", "default deny"),          # non-web port not in scope
        ("https://198.51.100.1/", "default deny"),
        ("https://example.com@evil.com/", "credentials"),           # userinfo trick
        ("ftp://app.example.com/", "scheme"),
        ("javascript:alert(1)", "invalid"),
        ("https://app.example.com\\@evil.com", "backslash"),
        ("https://app.example.com/ x", "spaces"),
        ("", "empty"),
    ],
)
def test_blocked(target, reason):
    decision = evaluate(target, SCOPE)
    assert not decision.allowed
    assert reason.split()[0] in decision.reason or reason in decision.reason, decision.reason


def test_wildcard_does_not_include_apex():
    only_wild = rules((IN, "wildcard", "*.example.com"))
    assert not evaluate("https://example.com", only_wild).allowed
    assert evaluate("https://www.example.com", only_wild).allowed


def test_no_in_scope_rules_means_blocked():
    decision = evaluate("https://example.com", rules((OUT, "domain", "x.example.com")))
    assert not decision.allowed and "authorization unclear" in decision.reason
    assert not evaluate("https://example.com", []).allowed


def test_url_rule_with_explicit_port():
    scope = rules((IN, "url", "https://api.example.com:8443/v1"))
    assert evaluate("https://api.example.com:8443/v1/users", scope).allowed
    assert not evaluate("https://api.example.com/v1/users", scope).allowed


def test_idn_hostnames_are_normalised():
    scope = rules((IN, "domain", "bücher.example"))
    assert evaluate("https://xn--bcher-kva.example/", scope).allowed


@pytest.mark.parametrize(
    "rule_type,target_type,value",
    [
        (IN, "wildcard", "*example.com"),
        (IN, "wildcard", "*.com"),
        (IN, "wildcard", "a.*.example.com"),
        (IN, "path", "/admin"),            # paths are exclusions only
        (OUT, "path", "/"),
        (IN, "cidr", "10.0.0.0/8"),        # too broad
        (IN, "domain", "not a host"),
        (IN, "url", "https://*.example.com/x"),
        (IN, "domain", ""),
    ],
)
def test_invalid_rules_rejected(rule_type, target_type, value):
    with pytest.raises(InvalidRule):
        make_rule(rule_type, target_type, value)


@pytest.mark.parametrize(
    "entry,expected",
    [
        ("*.example.com", "wildcard"),
        ("https://*.example.com", "wildcard"),
        ("api.example.com", "domain"),
        ("https://www.example.com", "domain"),
        ("https://www.example.com/app", "url"),
        ("example.com:8443", "url"),
        ("10.1.2.0/24", "cidr"),
        ("10.1.2.3", "ip"),
        ("/admin", "path"),
    ],
)
def test_classify(entry, expected):
    assert classify(entry)[0] == expected


def test_classify_rejects_ambiguous_wildcards():
    with pytest.raises(InvalidRule):
        classify("*.example.*")


def test_normalize_path():
    assert normalize_path("/a/./b/../c//d") == "/a/c/d"
    assert normalize_path("/%2e%2e/%2e%2e/etc") == "/etc"
    assert normalize_path("") == "/"


def test_parse_target_details():
    t = parse_target("https://App.Example.com:8443/x/../y?q=1")
    assert (t.scheme, t.host, t.port, t.path) == ("https", "app.example.com", 8443, "/y")
    with pytest.raises(InvalidTarget):
        parse_target("https://example.com:99999/")
