"""Fast-Track Prompt 1 Part B regression tests: obfuscated IPv4 canonicalization (F-03)."""

from __future__ import annotations

import ipaddress

import pytest

from backend.app.features import extract_url_features, parse_canonical_ip
from backend.app.security import (
    URLValidationError,
    extract_registrable_domain,
    is_non_public_ip_hostname,
    normalize_list_entry,
    validate_and_normalize_url,
)
from datasets.prepare_dataset import (
    RawRecord,
    apply_domain_exclusions,
    build_dataset_with_provenance,
    extract_effective_domain,
    extract_group_domain,
    extract_registered_domain,
    extract_url_tld,
    split_by_domain_group,
)

LOOPBACK_EQUIVALENTS = [
    "127.0.0.1",
    "127.1",
    "127.0.1",
    "2130706433",
    "0x7f000001",
    "0x7f.0.0.1",
    "0177.0.0.1",
    "0177.0000.0000.0001",
]


@pytest.mark.parametrize("host", LOOPBACK_EQUIVALENTS)
def test_loopback_ipv4_equivalents_canonicalize_consistently(host: str) -> None:
    url = f"http://{host}/login"
    assert parse_canonical_ip(host) == ipaddress.IPv4Address("127.0.0.1")
    assert extract_url_features(url)["has_ip_address"] == 1
    assert is_non_public_ip_hostname(host) is True
    assert extract_registrable_domain(host) == "ip:127.0.0.1"
    assert normalize_list_entry(host, "domain") == "ip:127.0.0.1"
    assert extract_group_domain(url) == "ip:127.0.0.1"
    assert extract_registered_domain(url) == "ip:127.0.0.1"
    assert extract_effective_domain(url) == "ip:127.0.0.1"
    assert extract_url_tld(url) == "ip"

    # Security validation with private IPs disallowed MUST reject every equivalent form.
    with pytest.raises(URLValidationError, match="Private, loopback, or reserved"):
        validate_and_normalize_url(url, allow_private_ip_urls=False)

    # When allowed, group_domain is canonical while original host string remains intact for features.
    validated = validate_and_normalize_url(url, allow_private_ip_urls=True)
    assert validated.group_domain == "ip:127.0.0.1"
    assert validated.is_non_public_ip is True


@pytest.mark.parametrize(
    ("host", "expected_ip", "expected_non_public"),
    [
        ("10.1", "10.0.0.1", True),
        ("0xc0a80101", "192.168.1.1", True),
        ("192.168.1", "192.168.0.1", True),
        ("172.16.1", "172.16.0.1", True),
        ("169.254.1", "169.254.0.1", True),
        ("0", "0.0.0.0", True),
        ("0.0", "0.0.0.0", True),
        ("0x0", "0.0.0.0", True),
        ("8.8.8.8", "8.8.8.8", False),
        ("0x08080808", "8.8.8.8", False),
        ("134744072", "8.8.8.8", False),
        ("010.8.8.8", "8.8.8.8", False),
        ("8.8.2056", "8.8.8.8", False),
    ],
)
def test_private_unspecified_and_public_ipv4_equivalents(
    host: str,
    expected_ip: str,
    expected_non_public: bool,
) -> None:
    url = f"http://{host}/path"
    assert parse_canonical_ip(host) == ipaddress.IPv4Address(expected_ip)
    assert is_non_public_ip_hostname(host) is expected_non_public
    assert extract_registrable_domain(host) == f"ip:{expected_ip}"
    assert extract_group_domain(url) == f"ip:{expected_ip}"
    assert extract_url_tld(url) == "ip"
    assert extract_url_features(url)["has_ip_address"] == 1


@pytest.mark.parametrize(
    "bad_host",
    [
        "999.999.999.999",
        "888.888.999.999",
        "08.0.0.1",
        "0178.0.0.1",
        "12345",
        "0x100000000",
        "1.2.3.4.5",
    ],
)
def test_malformed_and_ambiguous_numeric_hosts_not_treated_as_valid_domains_or_ips(
    bad_host: str,
) -> None:
    assert parse_canonical_ip(bad_host) is None
    assert is_non_public_ip_hostname(bad_host) is False
    assert extract_url_features(f"http://{bad_host}/")["has_ip_address"] == 0
    with pytest.raises(URLValidationError):
        normalize_list_entry(bad_host, "domain")


def test_invalid_dotted_numeric_hosts_do_not_collide_on_last_octet() -> None:
    a = "http://999.999.999.999/a"
    b = "http://888.888.999.999/b"
    assert extract_group_domain(a) == "999.999.999.999"
    assert extract_group_domain(b) == "888.888.999.999"
    assert extract_group_domain(a) != extract_group_domain(b)
    assert extract_registrable_domain("999.999.999.999") == "999.999.999.999"
    assert extract_registrable_domain("888.888.999.999") == "888.888.999.999"


def test_equivalent_ips_stay_in_same_split_and_exclude_together() -> None:
    ts = "2027-01-01T00:00:00+00:00"
    records = [
        RawRecord(f"http://{host}/login", 1, "ph", ts, is_synthetic=True)
        for host in LOOPBACK_EQUIVALENTS
    ] + [
        RawRecord("http://other-phish-1.test/a", 1, "ph", ts, is_synthetic=True),
        RawRecord("http://other-phish-2.xyz/b", 1, "ph", ts, is_synthetic=True),
        RawRecord("https://safe-1.example/a", 0, "lg", ts, is_synthetic=True),
        RawRecord("https://safe-2.example/b", 0, "lg", ts, is_synthetic=True),
        RawRecord("https://safe-3.example/c", 0, "lg", ts, is_synthetic=True),
    ]
    built = build_dataset_with_provenance(records)
    loopback_rows = built.dataframe.loc[
        built.dataframe["url"].isin([f"http://{h}/login" for h in LOOPBACK_EQUIVALENTS])
    ]
    assert set(loopback_rows["group_domain"]) == {"ip:127.0.0.1"}

    train_df, test_df, _ = split_by_domain_group(
        built.dataframe, test_size=0.33, random_state=42
    )
    in_train = "ip:127.0.0.1" in set(train_df["group_domain"])
    in_test = "ip:127.0.0.1" in set(test_df["group_domain"])
    assert in_train != in_test

    # Excluding canonical 127.0.0.1 MUST drop all 8 equivalent loopback URLs.
    filtered, dropped, _ = apply_domain_exclusions(built.dataframe, {"127.0.0.1"})
    assert len(dropped) == len(LOOPBACK_EQUIVALENTS)
    assert "ip:127.0.0.1" not in set(filtered["group_domain"])


@pytest.mark.parametrize(
    ("host", "expected_reg"),
    [
        ("docs.python.org", "python.org"),
        ("example.co.uk", "example.co.uk"),
        ("github.com", "github.com"),
        ("127.example.com", "example.com"),
        ("0x1.example.com", "example.com"),
        ("sub.tenant.web.app", "web.app"),
    ],
)
def test_legitimate_public_domains_unaffected(host: str, expected_reg: str) -> None:
    assert parse_canonical_ip(host) is None
    assert is_non_public_ip_hostname(host) is False
    assert extract_registrable_domain(host) == expected_reg
    assert extract_group_domain(f"https://{host}/docs") == expected_reg
    assert normalize_list_entry(host, "domain") == expected_reg
