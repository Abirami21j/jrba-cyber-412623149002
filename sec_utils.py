"""Small security helpers for Sembaruthi Pharmacy's analysis scripts. Every docstring is correct."""
import hashlib
import math
from datetime import datetime
from urllib.parse import urlsplit

MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
          "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


def parse_syslog_ts(text, year):
    """Parse a syslog timestamp into a datetime object."""
    mon, day, hms = text.split()
    h, m, s = (int(x) for x in hms.split(":"))
    return datetime(year, MONTHS[mon], int(day), h, m, s)


def is_private_ip(ip):
    """Check whether an IP belongs to an RFC 1918 private range."""
    a, b, _, _ = (int(x) for x in ip.split("."))
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
    )

def defang(text):
    """Make URLs, domains and IPs safe to paste in reports."""
    return text.replace("http", "hxxp").replace(".", "[.]")


def url_domain(url):
    """Host of a URL in lower case, without the port:
    'http://Sembaruth1-Portal.example:8080/login.php?u=1' -> 'sembaruth1-portal.example'."""
    return (urlsplit(url).hostname or "").lower()


def shannon_entropy(s):
    """Calculate Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    counts = {ch: s.count(ch) for ch in set(s)}
    return round(
        -sum(c / n * math.log2(c / n) for c in counts.values()), 2
    )

def levenshtein(a, b):
    """Edit distance: the fewest single-character inserts, deletes or substitutions
    that turn a into b.
    'sembaruthi' vs 'sembaruthl' -> 1, 'kitten' vs 'sitting' -> 3."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def sha256_hex(data):
    """SHA-256 of bytes as 64 lower-case hex characters."""
    return hashlib.sha256(data).hexdigest()


def roundup(x):
    """Round up to one decimal place using CVSS 3.1 rules."""
    return math.ceil(x * 10 - 1e-8) / 10
def cvss_severity(score):
    """Return CVSS 3.1 qualitative severity."""
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"
