"""URL 正規化の検証。実 DB は不要。"""

from __future__ import annotations

import pytest

from app.services.errors import InvalidTargetUrlError
from app.services.target_normalizer import normalize_host, normalize_path, normalize_target


def test_http_default_port_removed() -> None:
    target = normalize_target("http://example.com:80/a")

    assert target.normalized_url == "http://example.com/a"
    assert target.target_port is None
    assert target.effective_port == 80


def test_https_default_port_removed() -> None:
    assert normalize_target("https://example.com:443/").target_port is None


def test_non_default_port_kept() -> None:
    target = normalize_target("https://example.com:8443/")

    assert target.normalized_url == "https://example.com:8443/"
    assert target.target_port == 8443


def test_scheme_is_lowercased() -> None:
    assert normalize_target("HTTPS://example.com/").scheme == "https"


def test_host_is_lowercased() -> None:
    assert normalize_target("https://EXAMPLE.com/").target_host == "example.com"


def test_trailing_dot_removed() -> None:
    assert normalize_target("https://example.com./").target_host == "example.com"


def test_idna_unicode_host() -> None:
    assert normalize_target("https://bücher.example/").target_host == "xn--bcher-kva.example"


def test_valid_a_label_roundtrips() -> None:
    target = normalize_target("https://xn--bcher-kva.example/")

    assert target.target_host == "xn--bcher-kva.example"


def test_idna2003_maps_sharp_s() -> None:
    assert normalize_target("https://faß.example/").target_host == "fass.example"


def test_idna2008_label_rejected() -> None:
    # IDNA2003 では fass に写像されるため往復一致しない
    with pytest.raises(InvalidTargetUrlError):
        normalize_target("https://xn--fa-hia.example/")


@pytest.mark.parametrize("label", ["xn--", "xn--a"])
def test_invalid_punycode_rejected(label: str) -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target(f"https://{label}.example/")


def test_ipv4_normalized() -> None:
    assert normalize_target("https://192.168.0.1/").target_host == "192.168.0.1"


def test_ipv6_normalized_and_bracketed() -> None:
    target = normalize_target("https://[2001:DB8::1]/a")

    assert target.target_host == "2001:db8::1"
    assert target.normalized_url == "https://[2001:db8::1]/a"


def test_ipv6_loopback() -> None:
    assert normalize_target("http://[::1]/").target_host == "::1"


def test_userinfo_rejected() -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target("https://user:pass@example.com/")


def test_fragment_removed() -> None:
    assert normalize_target("https://example.com/a#frag").normalized_url == "https://example.com/a"


def test_query_preserved() -> None:
    assert normalize_target("https://example.com/a?b=1&c=2").normalized_url == (
        "https://example.com/a?b=1&c=2"
    )


def test_empty_query_dropped() -> None:
    assert normalize_target("https://example.com/a?").normalized_url == "https://example.com/a"


@pytest.mark.parametrize("url", ["", "   ", "ftp://example.com/", "example.com", "https://"])
def test_invalid_urls(url: str) -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target(url)


@pytest.mark.parametrize(
    "host",
    ["exa_mple.com", "1.2.3.999", "a..b", "-bad.example", "bad-.example", "a" * 64 + ".com"],
)
def test_invalid_hosts(host: str) -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target(f"https://{host}/")


@pytest.mark.parametrize("port", ["0", "65536", "abc", "+80"])
def test_invalid_ports(port: str) -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target(f"https://example.com:{port}/")


def test_control_character_rejected() -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target("https://example.com/a\nb")


def test_backslash_rejected() -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target("https://example.com/a\\b")


def test_unbracketed_ipv6_rejected() -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target("https://2001:db8::1/")


def test_zone_id_rejected() -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target("https://[fe80::1%25eth0]/")


@pytest.mark.parametrize(
    "url",
    ["https://example.com/a//b", "https://example.com//a", "https://example.com/a/..//b"],
)
def test_duplicate_slash_rejected(url: str) -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target(url)


def test_trailing_slash_preserved() -> None:
    assert normalize_target("https://example.com/a/").path == "/a/"
    assert normalize_target("https://example.com/a").path == "/a"


def test_empty_path_becomes_root() -> None:
    assert normalize_target("https://example.com").path == "/"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com/a/./b", "/a/b"),
        ("https://example.com/a/b/../c", "/a/c"),
        ("https://example.com/a/..", "/"),
        ("https://example.com/../../a", "/a"),
        ("https://example.com/a/b/../../..", "/"),
    ],
)
def test_dot_segments(url: str, expected: str) -> None:
    assert normalize_target(url).path == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com/a%2Fb", "/a%2Fb"),
        ("https://example.com/a%3Fb", "/a%3Fb"),
        ("https://example.com/a%23b", "/a%23b"),
        ("https://example.com/a%5Cb", "/a%5Cb"),
        ("https://example.com/a%252Fb", "/a%252Fb"),
        ("https://example.com/a%2fb", "/a%2Fb"),
        ("https://example.com/%61dmin", "/admin"),
        ("https://example.com/a%2eb", "/a.b"),
        ("https://example.com/a%2E%2E/b", "/a../b"),
        ("https://example.com/a/b/%2E%2E", "/a"),
        ("https://example.com/あ", "/%E3%81%82"),
        ("https://example.com/a b", "/a%20b"),
        ("https://example.com/a[b]", "/a%5Bb%5D"),
    ],
)
def test_path_canonicalization(url: str, expected: str) -> None:
    assert normalize_target(url).path == expected


@pytest.mark.parametrize("path", ["/a%zz", "/a%2", "/a%"])
def test_invalid_escapes(path: str) -> None:
    with pytest.raises(InvalidTargetUrlError):
        normalize_target(f"https://example.com{path}")


def test_query_with_encoded_slash_preserved() -> None:
    assert normalize_target("https://example.com/?a=%2F").normalized_url == (
        "https://example.com/?a=%2F"
    )


def test_normalize_host_ipv6_brackets() -> None:
    assert normalize_host("[2001:DB8::1]") == "2001:db8::1"


def test_normalize_host_empty() -> None:
    with pytest.raises(ValueError):
        normalize_host("")


def test_normalize_path_root() -> None:
    assert normalize_path("/") == "/"
    assert normalize_path("") == "/"