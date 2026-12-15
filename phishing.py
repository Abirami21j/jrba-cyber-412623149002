
import csv
from email.parser import BytesParser
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
import re
import os
import sys

from sec_utils import url_domain, sha256_hex, levenshtein, defang

TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"


def load_email(path):
    with open(path, "rb") as file:
        return BytesParser(policy=policy.default).parse(file)


def auth_results(msg):
    results = {
        "spf": "none",
        "dkim": "none",
        "dmarc": "none"
    }

    headers = msg.get_all("Authentication-Results", [])

    for header in headers:
        for name, value in re.findall(
            r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)",
            str(header),
            re.IGNORECASE
        ):
            results[name.lower()] = value.lower()

    return results


def sender_domains(msg):
    domains = {}

    headers = {
        "from": "From",
        "return_path": "Return-Path",
        "reply_to": "Reply-To"
    }

    for key, header in headers.items():
        value = msg.get(header)

        if value:
            address = parseaddr(str(value))[1]
            if "@" in address:
                domains[key] = address.rsplit("@", 1)[1].lower()
            else:
                domains[key] = None
        else:
            domains[key] = None

    return domains


def body_texts(msg):
    plain_texts = []
    html_texts = []

    for part in msg.walk():
        if part.get_content_disposition() == "attachment":
            continue

        content_type = part.get_content_type()

        if content_type not in ("text/plain", "text/html"):
            continue

        try:
            content = part.get_content()
        except Exception:
            continue

        if content_type == "text/plain":
            plain_texts.append(str(content))
        else:
            html_texts.append(str(content))

    return plain_texts, html_texts


def extract_urls(msg):
    plain_texts, html_texts = body_texts(msg)

    urls = set()

    for text in plain_texts + html_texts:
        found = re.findall(r"https?://[^\s\"'<>]+", text)

        for url in found:
            url = url.rstrip(".,)")
            urls.add(url)

    return sorted(urls)


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current_href = None
        self.current_text = ""

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.current_href = dict(attrs).get("href")
            self.current_text = ""

    def handle_data(self, data):
        if self.current_href:
            self.current_text += data

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.current_href:
            self.links.append((self.current_text.strip(), self.current_href))
            self.current_href = None
            self.current_text = ""


def link_mismatches(msg):
    _, html_texts = body_texts(msg)
    mismatches = []

    for html in html_texts:
        parser = LinkParser()
        parser.feed(html)

        for visible, href in parser.links:
            if visible.lower().startswith("http"):
                visible_domain = url_domain(visible)
                actual_domain = url_domain(href)

                if visible_domain and actual_domain and visible_domain != actual_domain:
                    mismatches.append((visible, href))

    return mismatches




def attachments(msg):
    results = []

    for part in msg.walk():
        filename = part.get_filename()

        if filename:
            data = part.get_payload(decode=True) or b""

            results.append({
                "filename": filename,
                "size": len(data),
                "sha256": sha256_hex(data)
            })

    return results


def originating_ip(msg):
    received_headers = msg.get_all("Received", [])

    if not received_headers:
        return None

    last_received = str(received_headers[-1])

    match = re.search(r"\[([0-9a-fA-F:.]+)\]", last_received)

    if match:
        return match.group(1)

    return None


def is_lookalike(domain):
    if not domain:
        return False

    domain = domain.lower().strip(".")
    labels = domain.split(".")

    if len(labels) < 2:
        return False

    registered_domain = ".".join(labels[-2:])

    if registered_domain == TRUSTED:
        return False

    first_label = labels[0]

    for part in first_label.split("-"):
        if part and levenshtein(part, BRAND) <= 2:
            return True

    return False


def score_email(msg):
    score = 0
    reasons = []

    def add(points, reason):
        nonlocal score
        score += points
        reasons.append(reason)

    auth = auth_results(msg)
    domains = sender_domains(msg)

    if auth["spf"] != "pass":
        add(2, "SPF did not pass")

    if auth["dkim"] != "pass":
        add(1, "DKIM did not pass")

    if auth["dmarc"] == "fail":
        add(2, "DMARC failed")

    from_domain = domains["from"]

    if domains["reply_to"] and domains["reply_to"] != from_domain:
        add(2, "Reply-To differs from From")

    if domains["return_path"] and domains["return_path"] != from_domain:
        add(1, "Return-Path differs from From")

    if is_lookalike(from_domain):
        add(3, "Sender domain is a lookalike")

    if link_mismatches(msg):
        add(3, "Visible link differs from actual link")

    urls = extract_urls(msg)

    if any(is_lookalike(url_domain(url)) for url in urls):
        add(2, "URL uses a lookalike domain")

    if any(url.lower().startswith("http://") for url in urls):
        add(1, "URL uses insecure HTTP")

    risky_extensions = (".html", ".htm", ".exe", ".js", ".zip",
                        ".iso", ".scr", ".vbs")

    if any(item["filename"].lower().endswith(risky_extensions)
           for item in attachments(msg)):
        add(2, "Risky attachment")

    subject = str(msg.get("Subject", "")).lower()

    urgent_words = (
        "urgent", "suspend", "overdue", "immediately", "verify",
        "won", "winner", "prize", "gift", "today", "confidential"
    )

    if any(word in subject for word in urgent_words):
        add(1, "Urgent or suspicious subject")

    plain_texts, html_texts = body_texts(msg)
    body = " ".join(plain_texts + html_texts).lower()

    risky_phrases = ("bank transfer", "wire transfer", "gift card", "upi")

    if any(phrase in body for phrase in risky_phrases):
        add(2, "Requests suspicious payment")

    if score >= 6:
        verdict = "phishing"
    elif score >= 3:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return score, verdict, reasons


def analyse(path):
    msg = load_email(path)

    score, verdict, reasons = score_email(msg)

    return {
        "file": os.path.basename(path),
        "from": str(msg.get("From", "")),
        "subject": str(msg.get("Subject", "")),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict,
        "reasons": reasons
    }


def iocs(path):
    msg = load_email(path)
    rows = []

    # Originating IP
    ip = originating_ip(msg)
    if ip:
        rows.append({
            "type": "ip",
            "value": defang(ip),
            "source": os.path.basename(path)
        })

    # Sender and link domains
    domains = set(sender_domains(msg).values())

    for url in extract_urls(msg):
        domain = url_domain(url)
        if domain:
            domains.add(domain)

    for domain in sorted(d for d in domains if d):
        if domain and "." in domain:
            registered = ".".join(domain.split(".")[-2:])
            if registered != TRUSTED:
                rows.append({
                    "type": "domain",
                    "value": defang(domain),
                    "source": os.path.basename(path)
                })

    # URLs
    for url in extract_urls(msg):
        domain = url_domain(url)
        if domain and "." in domain:
            registered = ".".join(domain.split(".")[-2:])
            if registered != TRUSTED:
                rows.append({
                    "type": "url",
                    "value": defang(url),
                    "source": os.path.basename(path)
                })

    # Attachment hashes
    for item in attachments(msg):
        rows.append({
            "type": "sha256",
            "value": item["sha256"],
            "source": os.path.basename(path)
        })

    return rows


def write_iocs(rows, path="out/iocs.csv"):
    os.makedirs(os.path.dirname(path), exist_ok=True)

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["type", "value", "source"]
        )
        writer.writeheader()
        writer.writerows(rows)

def main(argv=None):
    email_dir = "data/emails"
    all_iocs = []

    for filename in sorted(os.listdir(email_dir)):
        if not filename.lower().endswith(".eml"):
            continue

        path = os.path.join(email_dir, filename)

        result = analyse(path)
        auth = result["auth"]

        print(
            f'{result["file"]}: score {result["score"]} '
            f'-> {result["verdict"]} '
            f'(spf={auth["spf"]} dkim={auth["dkim"]} '
            f'dmarc={auth["dmarc"]})'
        )

        if result["verdict"] == "phishing":
            all_iocs.extend(iocs(path))

    write_iocs(all_iocs)
    print(f"IOCs: {len(all_iocs)} saved to out/iocs.csv")

    return 0


if __name__ == "__main__":
    sys.exit(main())