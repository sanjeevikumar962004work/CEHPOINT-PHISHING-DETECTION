"""Unit tests for backend.app.features.extract_url_features."""

from __future__ import annotations

import math
from collections import Counter

import pytest

from backend.app.features import FEATURE_NAMES, extract_url_features


def _expected_shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return 0.0 if entropy <= 0.0 else entropy


def _assert_feature_schema(features: dict[str, int | float]) -> None:
    assert tuple(features.keys()) == FEATURE_NAMES
    assert len(features) == 18
    for key, value in features.items():
        if key == "url_entropy":
            assert type(value) is float
            assert value >= 0.0
        else:
            assert type(value) is int
            assert value >= 0
    for binary_key in (
        "has_https",
        "has_ip_address",
        "has_punycode",
        "suspicious_tld",
        "brand_impersonation_indicator",
    ):
        assert features[binary_key] in (0, 1)


def test_normal_https_url() -> None:
    url = "https://www.python.org/downloads/release/?version=313&os=windows"
    features = extract_url_features(url)
    _assert_feature_schema(features)

    assert features["url_length"] == len(url)
    assert features["hostname_length"] == len("www.python.org")
    assert features["path_length"] == len("/downloads/release/")
    assert features["query_length"] == len("version=313&os=windows")
    assert features["dot_count"] == 2
    assert features["hyphen_count"] == 0
    assert features["at_symbol_count"] == 0
    assert features["digit_count"] == 3
    assert features["subdomain_count"] == 1
    assert features["has_https"] == 1
    assert features["has_ip_address"] == 0
    assert features["suspicious_keyword_count"] == 0
    assert math.isclose(features["url_entropy"], _expected_shannon_entropy(url))
    assert features["has_punycode"] == 0
    assert features["suspicious_tld"] == 0
    assert features["query_parameter_count"] == 2
    assert features["special_character_count"] == 12
    assert features["brand_impersonation_indicator"] == 0


def test_suspicious_looking_url() -> None:
    url = (
        "http://paypal.com.secure-login-verify.xyz/account/update"
        "?session=9981&redirect=true@evil"
    )
    features = extract_url_features(url)
    _assert_feature_schema(features)

    assert features["url_length"] == len(url)
    assert features["hostname_length"] == len("paypal.com.secure-login-verify.xyz")
    assert features["path_length"] == len("/account/update")
    assert features["query_length"] == len("session=9981&redirect=true@evil")
    assert features["dot_count"] == 3
    assert features["hyphen_count"] == 2
    assert features["at_symbol_count"] == 1
    assert features["digit_count"] == 4
    assert features["subdomain_count"] == 2
    assert features["has_https"] == 0
    assert features["has_ip_address"] == 0
    assert features["suspicious_keyword_count"] == 5
    assert math.isclose(features["url_entropy"], _expected_shannon_entropy(url))
    assert features["has_punycode"] == 0
    assert features["suspicious_tld"] == 1
    assert features["query_parameter_count"] == 2
    assert features["brand_impersonation_indicator"] == 1


def test_ip_based_url() -> None:
    url = "http://192.168.1.10:8080/admin/login?next=/home"
    features = extract_url_features(url)
    _assert_feature_schema(features)

    assert features["hostname_length"] == len("192.168.1.10")
    assert features["dot_count"] == 3
    assert features["digit_count"] == 13
    assert features["subdomain_count"] == 0
    assert features["has_https"] == 0
    assert features["has_ip_address"] == 1
    assert features["suspicious_tld"] == 0
    assert features["suspicious_keyword_count"] == 1
    assert features["query_parameter_count"] == 1
    assert features["brand_impersonation_indicator"] == 0


@pytest.mark.parametrize(
    "url,expected_host_len",
    [
        ("https://[2001:db8::1]:8443/verify", len("2001:db8::1")),
        ("http://2130706433/login", len("2130706433")),
        ("http://0x7f000001/", len("0x7f000001")),
        ("http://127.1/", len("127.1")),
    ],
)
def test_ipv6_and_obfuscated_ip_urls(url: str, expected_host_len: int) -> None:
    features = extract_url_features(url)
    _assert_feature_schema(features)
    assert features["has_ip_address"] == 1
    assert features["hostname_length"] == expected_host_len
    assert features["subdomain_count"] == 0
    assert features["suspicious_tld"] == 0


def test_punycode_url() -> None:
    # xn--80ak6aa92e.com decodes to Cyrillic homograph "аррӏе.com" (apple).
    url = "https://xn--80ak6aa92e.com/signin"
    features = extract_url_features(url)
    _assert_feature_schema(features)

    assert features["has_https"] == 1
    assert features["has_punycode"] == 1
    assert features["has_ip_address"] == 0
    assert features["hostname_length"] == len("xn--80ak6aa92e.com")
    assert features["subdomain_count"] == 0
    assert features["suspicious_keyword_count"] == 1
    assert features["brand_impersonation_indicator"] == 1


@pytest.mark.parametrize(
    "url",
    [
        "http://[invalid-ipv6/login?a=1",
        "://missing-scheme.com/path",
        "not a valid url",
        "http:///no-host/path",
        "http://exa mple.com/login",
        "http://user:pass@/",
    ],
)
def test_malformed_urls_handled_safely(url: str) -> None:
    features = extract_url_features(url)
    _assert_feature_schema(features)

    assert features["url_length"] == len(url)
    assert features["hostname_length"] == 0
    assert features["subdomain_count"] == 0
    assert features["has_ip_address"] == 0
    assert features["has_punycode"] == 0
    assert features["suspicious_tld"] == 0
    assert features["brand_impersonation_indicator"] == 0
    assert math.isclose(features["url_entropy"], _expected_shannon_entropy(url))


def test_invalid_ipv4_octets_not_flagged_as_ip() -> None:
    url = "http://999.999.999.999/"
    features = extract_url_features(url)
    _assert_feature_schema(features)

    assert features["hostname_length"] == len("999.999.999.999")
    assert features["has_ip_address"] == 0
    assert features["subdomain_count"] == 0
    assert features["suspicious_tld"] == 0
    assert features["brand_impersonation_indicator"] == 0


def test_benign_punycode_does_not_trigger_brand_impersonation() -> None:
    # xn--bcher-kva.example decodes to "bücher.example".
    features = extract_url_features("https://xn--bcher-kva.example/")
    _assert_feature_schema(features)
    assert features["has_punycode"] == 1
    assert features["brand_impersonation_indicator"] == 0


@pytest.mark.parametrize("bad_input", ["", "   ", "\t\n  ", None, 12345, ["url"]])
def test_empty_and_invalid_inputs_return_zero_defaults(bad_input: object) -> None:
    features = extract_url_features(bad_input)  # type: ignore[arg-type]
    _assert_feature_schema(features)

    for key, value in features.items():
        if key == "url_entropy":
            assert value == 0.0
        else:
            assert value == 0


def test_legitimate_brand_domains_not_flagged_as_impersonation() -> None:
    for url in (
        "https://www.paypal.com/signin",
        "https://accounts.google.com/ServiceLogin",
        "https://www.apple.com/iphone/",
        "https://github.com/login",
        "https://www.google.com/search?q=paypal",
        "https://www.purchase.com/orders",
        "https://www.cloud.com/storage",
        "https://www.gitlab.com/explore",
        "https://example.com/articles/apple-review",
    ):
        features = extract_url_features(url)
        _assert_feature_schema(features)
        assert features["brand_impersonation_indicator"] == 0, url


def test_brand_impersonation_lookalikes_and_userinfo() -> None:
    for url in (
        "https://paypa1.com/login",
        "https://arnazon.com/account",
        "https://pay-pal-support.example.com/",
        "https://paypal.com@evil.example/login",
        "https://xn--pypal-4ve.com/verify",
    ):
        features = extract_url_features(url)
        _assert_feature_schema(features)
        assert features["brand_impersonation_indicator"] == 1, url


def test_determinism_and_schemeless_url_support() -> None:
    url = "www.google.co.uk/search?q=test&lang=en"
    first = extract_url_features(url)
    second = extract_url_features(url)
    assert first == second
    _assert_feature_schema(first)
    assert first["has_https"] == 0
    assert first["hostname_length"] == len("www.google.co.uk")
    assert first["subdomain_count"] == 1
    assert first["query_parameter_count"] == 2
    assert first["brand_impersonation_indicator"] == 0


def test_shannon_entropy_repeated_chars_is_zero() -> None:
    features = extract_url_features("aaaaaa")
    _assert_feature_schema(features)
    assert features["url_entropy"] == 0.0
    assert features["hostname_length"] == 0


def test_punycode_only_checked_in_hostname() -> None:
    features = extract_url_features("https://example.com/xn--not-a-host")
    _assert_feature_schema(features)
    assert features["has_punycode"] == 0


def test_suspicious_keyword_token_boundaries_and_bigrams() -> None:
    benign = extract_url_features("https://example.com/author/command/reclaim")
    assert benign["suspicious_keyword_count"] == 0

    bigram = extract_url_features("https://example.com/sign-in?step=log-in")
    assert bigram["suspicious_keyword_count"] == 2
