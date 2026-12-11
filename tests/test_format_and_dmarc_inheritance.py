"""Cover the record formatter and the DMARC inheritance getters.

These pin the format_list helper and exercise the RFC 7489 fallback where a
subdomain without its own DMARC value inherits the base domain subdomain
policy, aggregate URIs and forensic URIs.
"""

# Third-Party Libraries
import pytest

# cisagov Libraries
from trustymail import trustymail
from trustymail.domain import format_list


@pytest.fixture
def domains(monkeypatch):
    """Create real domain objects without fetching DNS or public suffix data."""
    monkeypatch.setattr("trustymail.domain.get_public_suffix", lambda _: "example.test")
    monkeypatch.setattr(trustymail.Domain, "base_domains", {})
    options = {
        "timeout": 5,
        "smtp_timeout": 5,
        "smtp_localhost": "localhost",
        "smtp_ports": [25],
        "smtp_cache": {},
        "dns_hostnames": [],
    }
    parent = trustymail.Domain("example.test", **options)
    trustymail.Domain.base_domains["example.test"] = parent
    child = trustymail.Domain("sub.example.test", **options)
    return parent, child


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, None),
        ([], None),
        (["one"], "one"),
        (["one", "two"], "one, two"),
        (["a", "b", "c"], "a, b, c"),
    ],
)
def test_format_list(value, expected):
    """Join a list for CSV output and return None for an empty list."""
    assert format_list(value) == expected


def test_subdomain_inherits_policy_when_absent(domains):
    """A subdomain with no policy inherits the base domain subdomain policy."""
    parent, child = domains
    parent.dmarc_subdomain_policy = "reject"
    child.dmarc_policy = None
    assert child.get_dmarc_policy() == "reject"


def test_subdomain_keeps_its_own_valid_policy(domains):
    """A subdomain with a valid policy keeps it rather than inheriting."""
    parent, child = domains
    parent.dmarc_subdomain_policy = "none"
    child.dmarc_policy = "quarantine"
    assert child.get_dmarc_policy() == "quarantine"


def test_invalid_policy_falls_back_to_the_base_domain(domains):
    """An unrecognised policy value falls back to the base domain."""
    parent, child = domains
    parent.dmarc_subdomain_policy = "reject"
    child.dmarc_policy = "bogus"
    assert child.get_dmarc_policy() == "reject"


def test_subdomain_policy_inheritance(domains):
    """A subdomain with no subdomain policy inherits the base domain value."""
    parent, child = domains
    parent.dmarc_subdomain_policy = "quarantine"
    child.dmarc_subdomain_policy = None
    assert child.get_dmarc_subdomain_policy() == "quarantine"


def test_aggregate_uri_inheritance(domains):
    """A subdomain with no aggregate URIs inherits the base domain URIs."""
    parent, child = domains
    parent.dmarc_aggregate_uris = ["mailto:agg@example.test"]
    child.dmarc_aggregate_uris = []
    assert child.get_dmarc_aggregate_uris() == ["mailto:agg@example.test"]


def test_forensic_uri_inheritance(domains):
    """A subdomain with no forensic URIs inherits the base domain URIs."""
    parent, child = domains
    parent.dmarc_forensic_uris = ["mailto:ruf@example.test"]
    child.dmarc_forensic_uris = []
    assert child.get_dmarc_forensic_uris() == ["mailto:ruf@example.test"]


def test_own_aggregate_uris_are_kept(domains):
    """A subdomain with its own aggregate URIs does not inherit."""
    parent, child = domains
    parent.dmarc_aggregate_uris = ["mailto:parent@example.test"]
    child.dmarc_aggregate_uris = ["mailto:child@example.test"]
    assert child.get_dmarc_aggregate_uris() == ["mailto:child@example.test"]
