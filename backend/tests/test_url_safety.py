import pytest
from app.scanner.url_safety import normalize_url, resolve_public_ips, mask_url, UnsafeTarget


def test_adds_https_when_scheme_is_missing():
    assert normalize_url("example.com") == "https://example.com/"


def test_normalizes_case_and_removes_fragment():
    assert normalize_url("HTTPS://ExAmPlE.com/a#section") == "https://example.com/a"


@pytest.mark.parametrize("url", [
    "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)",
    "https://user:pass@example.com", "https://example.com:8443/path", "https://example.com/a b", "https://example.com\\path",
    "http://example.com:443/path", "https://example.com:8080/path",
])
def test_rejects_unsupported_url_forms(url):
    with pytest.raises(UnsafeTarget):
        normalize_url(url)


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.1", "192.168.1.2", "169.254.10.20", "::1", "fc00::1"])
def test_blocks_non_public_ip_addresses(host):
    with pytest.raises(UnsafeTarget):
        resolve_public_ips(host, 443)


def test_masks_query_and_path_values_before_storage():
    masked = mask_url("https://example.com/reset/secret-token?email=a%40b.com&code=123#x")
    assert "secret-token" not in masked
    assert "a%40b.com" not in masked
    assert "code=123" not in masked
    assert "[path hidden]" in masked
