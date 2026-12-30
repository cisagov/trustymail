"""Exercise the selected DNS backend without external DNS or SMTP queries."""

# Standard Python Libraries
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

# Third-Party Libraries
import dns.exception
import dns.resolver
import pytest
import spf

# cisagov Libraries
from trustymail import trustymail


def test_spf_uses_dnspython(monkeypatch):
    """Preserve SPF lookups using the already preferred dnspython backend."""
    query = Mock(return_value=[SimpleNamespace(address="192.0.2.1")])
    monkeypatch.setattr(spf.dns.resolver, "query", query)
    assert spf.DNSLookup is spf.DNSLookup_dnspython
    assert spf.DNSLookup("example.test", "A", timeout=7) == [
        (("example.test", "A"), "192.0.2.1")
    ]
    query.assert_called_once_with("example.test", "A", lifetime=7)


def test_spf_dns_timeout_remains_temporary(monkeypatch):
    """Continue translating a DNS timeout to the SPF temporary-error API."""
    monkeypatch.setattr(
        spf.dns.resolver, "query", Mock(side_effect=dns.exception.Timeout)
    )
    with pytest.raises(spf.TempError):
        spf.DNSLookup("example.test", "TXT", timeout=7)


def test_scan_preserves_explicit_resolver_settings(monkeypatch):
    """Retain custom server and timeout settings without the legacy backend."""
    domain = Mock(is_live=True)
    monkeypatch.setattr(trustymail, "Domain", Mock(return_value=domain))
    scan = Mock()
    monkeypatch.setattr(trustymail, "mx_scan", scan)
    result = trustymail.scan(
        "example.test",
        7,
        5,
        "localhost",
        [25],
        {},
        {"mx": True, "starttls": False, "spf": False, "dmarc": False},
        ["192.0.2.53"],
    )
    assert result is domain
    scan.assert_called_once()
    resolver, scanned_domain = scan.call_args[0]
    assert scanned_domain is domain
    assert resolver.timeout == resolver.lifetime == 7.0
    assert resolver.nameservers == ["192.0.2.53"]
    assert resolver.retry_servfail is False
    assert trustymail.DNS_RESOLVERS == ["192.0.2.53"]
    assert trustymail.DNS_TIMEOUT == 7


def _custom_resolver(nameserver="192.0.2.53", lifetime=7.0):
    """Build a resolver with settings distinct from any host default."""
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [nameserver]
    resolver.timeout = lifetime
    resolver.lifetime = lifetime
    return resolver


def test_check_spf_record_uses_scan_resolver_and_timeout(monkeypatch):
    """Evaluate SPF through the scan's resolver, bounded by its lifetime."""
    resolver = _custom_resolver()
    previous_resolver = _custom_resolver("192.0.2.54", 3.0)
    monkeypatch.setattr(dns.resolver, "default_resolver", previous_resolver)
    observed = {}

    def fake_query(*args, **kwargs):
        observed["kwargs"] = kwargs
        query = Mock()

        def check(spf=None):
            observed["default_resolver"] = dns.resolver.default_resolver
            return ("fail", 250, "sender SPF not authorized")

        query.check.side_effect = check
        return query

    monkeypatch.setattr(trustymail.spf, "query", fake_query)
    domain = Mock(domain_name="example.test")
    trustymail.check_spf_record(
        "v=spf1 include:_spf.example.test -all", domain, resolver=resolver
    )
    assert observed["default_resolver"] is resolver
    assert observed["kwargs"]["timeout"] == 7.0
    assert dns.resolver.default_resolver is previous_resolver
    assert domain.valid_spf is True


def test_check_spf_record_restores_default_resolver_on_error(monkeypatch):
    """Restore the previous default resolver even if evaluation raises."""
    previous_resolver = _custom_resolver("192.0.2.54", 3.0)
    monkeypatch.setattr(dns.resolver, "default_resolver", previous_resolver)
    query = Mock()
    query.check.side_effect = RuntimeError("evaluation failed")
    monkeypatch.setattr(trustymail.spf, "query", Mock(return_value=query))
    domain = Mock(domain_name="example.test")
    with pytest.raises(RuntimeError):
        trustymail.check_spf_record("v=spf1 -all", domain, resolver=_custom_resolver())
    assert dns.resolver.default_resolver is previous_resolver


def test_concurrent_spf_evaluations_do_not_share_resolvers(monkeypatch):
    """Serialize evaluations so scans never see each other's resolver."""
    entered = []
    observed = {}
    first_entered = threading.Event()
    release_first = threading.Event()

    def fake_query(ip, sender, helo, **kwargs):
        domain_name = helo
        query = Mock()

        def check(spf=None):
            entered.append(domain_name)
            observed[domain_name] = dns.resolver.default_resolver
            if domain_name == "first.example.test":
                first_entered.set()
                assert release_first.wait(timeout=5)
            return ("fail", 250, "sender SPF not authorized")

        query.check.side_effect = check
        return query

    monkeypatch.setattr(trustymail.spf, "query", fake_query)
    resolvers = {
        "first.example.test": _custom_resolver("192.0.2.53", 7.0),
        "second.example.test": _custom_resolver("192.0.2.54", 3.0),
    }
    threads = [
        threading.Thread(
            target=trustymail.check_spf_record,
            args=("v=spf1 -all", Mock(domain_name=name)),
            kwargs={"resolver": resolver},
        )
        for name, resolver in resolvers.items()
    ]
    threads[0].start()
    assert first_entered.wait(timeout=5)
    threads[1].start()
    # Give the second evaluation every chance to (incorrectly) enter
    # while the first still holds its resolver installed.
    time.sleep(0.2)
    assert entered == ["first.example.test"]
    release_first.set()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert observed == resolvers


def test_spf_scan_carries_resolver_to_evaluation(monkeypatch):
    """Pass the scan's resolver through spf_scan to check_spf_record."""
    resolver = _custom_resolver()
    monkeypatch.setattr(
        trustymail,
        "get_spf_record_text",
        Mock(side_effect=["v=spf1 -all", "v=spf1 -all"]),
    )
    check = Mock()
    monkeypatch.setattr(trustymail, "check_spf_record", check)
    domain = Mock(domain_name="example.test", spf=[])
    trustymail.spf_scan(resolver, domain)
    check.assert_called_once_with("v=spf1 -all", domain, resolver=resolver)
