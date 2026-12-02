"""Accept the RFC 9091 np (non-existent subdomain policy) DMARC tag."""

# Standard Python Libraries
from unittest.mock import Mock

# Third-Party Libraries
import pytest

# cisagov Libraries
from trustymail import trustymail


@pytest.fixture
def domain(monkeypatch):
    """Create a base domain object without fetching DNS or public suffix data."""
    monkeypatch.setattr("trustymail.domain.get_public_suffix", lambda _: "example.test")
    monkeypatch.setattr(trustymail.Domain, "base_domains", {})
    monkeypatch.setattr(trustymail, "check_dnssec", lambda *_: False)
    return trustymail.Domain(
        "example.test",
        timeout=5,
        smtp_timeout=5,
        smtp_localhost="localhost",
        smtp_ports=[25],
        smtp_cache={},
        dns_hostnames=[],
    )


def scan(domain, record_text):
    """Run dmarc_scan against a single TXT record for _dmarc.example.test."""

    class TxtRecord:
        def to_text(self):
            return '"' + record_text + '"'

    def query(name, record_type, tcp):
        if name == "_dmarc.example.test" and record_type == "TXT":
            return [TxtRecord()]
        # Reporting domains are on the same organizational domain, but answer
        # the MX lookup anyway in case it is made.
        return [Mock()]

    resolver = Mock()
    resolver.query.side_effect = query
    trustymail.dmarc_scan(resolver, domain)


@pytest.mark.parametrize("np_policy", ["none", "quarantine", "reject"])
def test_np_tag_is_valid(domain, np_policy):
    """A record with a valid np tag is valid DMARC."""
    scan(
        domain,
        "v=DMARC1;p=reject;sp=none;np=%s;rua=mailto:dmarc@example.test" % np_policy,
    )
    assert domain.valid_dmarc
    assert domain.dmarc_policy == "reject"
    assert not any("np" in error for error in domain.syntax_errors)


def test_np_tag_with_unknown_policy_is_invalid(domain):
    """An np tag with a value other than none, quarantine or reject is an error."""
    scan(domain, "v=DMARC1;p=reject;np=deny;rua=mailto:dmarc@example.test")
    assert not domain.valid_dmarc
    assert any(
        "non-existent subdomain policy deny" in error for error in domain.syntax_errors
    )
