"""Prevent local DMARC records from inheriting parent reporting URIs."""

# Standard Python Libraries
from unittest.mock import Mock

# Third-Party Libraries
import dns.resolver
import pytest

# cisagov Libraries
from trustymail import trustymail

PARENT_RECORD = (
    "v=DMARC1; p=reject; pct=50; "
    "rua=mailto:aggregate@example.test; ruf=mailto:failure@example.test"
)


class _TxtRecord:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return '"' + self.text + '"'


@pytest.fixture
def scan_pair(monkeypatch):
    """Build a parent and subdomain scanned against fixed DNS TXT fixtures."""
    monkeypatch.setattr(
        "trustymail.domain.get_public_suffix", lambda _: "example.test"
    )
    monkeypatch.setattr(trustymail.Domain, "base_domains", {})
    monkeypatch.setattr(trustymail, "check_dnssec", lambda *_: False)

    options = {
        "timeout": 5,
        "smtp_timeout": 5,
        "smtp_localhost": "localhost",
        "smtp_ports": [25],
        "smtp_cache": {},
        "dns_hostnames": [],
    }

    def _scan(child_record, parent_record=PARENT_RECORD):
        parent = trustymail.Domain("example.test", **options)
        trustymail.Domain.base_domains["example.test"] = parent
        child = trustymail.Domain("mail.example.test", **options)
        records = {"_dmarc.example.test": parent_record}
        if child_record is not None:
            records["_dmarc.mail.example.test"] = child_record

        def query(name, record_type, tcp):
            assert record_type == "TXT"
            assert tcp is True
            if name not in records:
                raise dns.resolver.NXDOMAIN()
            return [_TxtRecord(records[name])]

        resolver = Mock()
        resolver.query.side_effect = query
        trustymail.dmarc_scan(resolver, parent)
        trustymail.dmarc_scan(resolver, child)
        return parent, child

    return _scan


def test_local_policy_without_reporting_tags_does_not_inherit(scan_pair):
    """Do not inherit rua or ruf when the subdomain defines its own policy."""
    _, child = scan_pair("v=DMARC1; p=none")
    results = child.generate_results()

    assert child.has_dmarc() is True
    assert child.valid_dmarc is True
    assert results["DMARC Policy"] == "none"
    assert results["DMARC Has Aggregate Report URI"] is False
    assert results["DMARC Has Forensic Report URI"] is False
    assert results["DMARC Aggregate Report URIs"] is None
    assert results["DMARC Forensic Report URIs"] is None


def test_aggregate_only_local_policy_does_not_inherit_forensic(scan_pair):
    """Keep explicit local rua without pulling parent ruf."""
    _, child = scan_pair("v=DMARC1; p=none; rua=mailto:agg-sub@example.test")
    results = child.generate_results()

    assert results["DMARC Has Aggregate Report URI"] is True
    assert (
        results["DMARC Aggregate Report URIs"] == "mailto:agg-sub@example.test"
    )
    assert results["DMARC Has Forensic Report URI"] is False
    assert results["DMARC Forensic Report URIs"] is None


def test_forensic_only_local_policy_does_not_inherit_aggregate(scan_pair):
    """Keep explicit local ruf without pulling parent rua."""
    _, child = scan_pair("v=DMARC1; p=none; ruf=mailto:ruf-sub@example.test")
    results = child.generate_results()

    assert results["DMARC Has Aggregate Report URI"] is False
    assert results["DMARC Aggregate Report URIs"] is None
    assert results["DMARC Has Forensic Report URI"] is True
    assert (
        results["DMARC Forensic Report URIs"] == "mailto:ruf-sub@example.test"
    )


def test_missing_local_record_still_inherits_parent_policy_and_reporting(
    scan_pair,
):
    """Preserve whole-policy fallback when no local DMARC record exists."""
    _, child = scan_pair(None)
    results = child.generate_results()

    assert child.has_dmarc() is False
    assert results["DMARC Policy"] == "reject"
    assert results["DMARC Policy Percentage"] == 50
    assert results["DMARC Has Aggregate Report URI"] is True
    assert results["DMARC Has Forensic Report URI"] is True
    assert (
        results["DMARC Aggregate Report URIs"]
        == "mailto:aggregate@example.test"
    )
    assert (
        results["DMARC Forensic Report URIs"] == "mailto:failure@example.test"
    )
