import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import sec_utils


def test_import_sec_utils():
    assert sec_utils is not None

def test_parse_syslog_ts():
    result = sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026)
    assert result == sec_utils.datetime(2026, 11, 8, 2, 10, 3)



def test_is_private_ip():
    assert sec_utils.is_private_ip("10.20.0.31") is True
    assert sec_utils.is_private_ip("172.31.5.1") is True
    assert sec_utils.is_private_ip("192.168.1.1") is True
    assert sec_utils.is_private_ip("100.64.0.1") is False
    assert sec_utils.is_private_ip("203.0.113.45") is False

def test_defang():
    result = sec_utils.defang("http://a.b.example/x")
    assert result == "hxxp://a[.]b[.]example/x"

def test_shannon_entropy():
    assert sec_utils.shannon_entropy("aaaa") == 0.0
    assert sec_utils.shannon_entropy("ab") == 1.0
    assert sec_utils.shannon_entropy("abcd") == 2.0
    assert sec_utils.shannon_entropy("") == 0.0

def test_roundup():
    assert sec_utils.roundup(4.02) == 4.1
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.51) == 7.6
    assert sec_utils.roundup(4.000000001) == 4.0


def test_cvss_severity():
    assert sec_utils.cvss_severity(0.0) == "None"
    assert sec_utils.cvss_severity(3.9) == "Low"
    assert sec_utils.cvss_severity(4.0) == "Medium"
    assert sec_utils.cvss_severity(6.9) == "Medium"
    assert sec_utils.cvss_severity(7.0) == "High"
    assert sec_utils.cvss_severity(8.9) == "High"
    assert sec_utils.cvss_severity(9.0) == "Critical"
    assert sec_utils.cvss_severity(10.0) == "Critical"


def test_parse_syslog_single_digit_day():
    result = sec_utils.parse_syslog_ts("Nov 8 02:10:03", 2026)
    assert result.day == 8


def test_is_private_ip_boundaries():
    assert sec_utils.is_private_ip("172.15.0.1") is False
    assert sec_utils.is_private_ip("172.16.0.1") is True
    assert sec_utils.is_private_ip("172.32.0.1") is False


def test_defang_domain_and_ip():
    assert sec_utils.defang("example.com") == "example[.]com"
    assert sec_utils.defang("203.0.113.45") == "203[.]0[.]113[.]45"


def test_url_domain():
    assert sec_utils.url_domain(
        "http://Sembaruth1-Portal.example:8080/login.php"
    ) == "sembaruth1-portal.example"


def test_shannon_entropy_mixed():
    assert sec_utils.shannon_entropy("aabb") == 1.0


def test_levenshtein():
    assert sec_utils.levenshtein("kitten", "sitting") == 3
    assert sec_utils.levenshtein("hello", "hello") == 0


def test_sha256_hex():
    assert sec_utils.sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_roundup_boundaries():
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.5) == 7.5