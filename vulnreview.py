import csv
import os
import sys

from sec_utils import roundup, cvss_severity


def parse_vector(vector):
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("Invalid CVSS version")

    parts = vector.split("/")[1:]
    metrics = {}

    for part in parts:
        if ":" not in part:
            raise ValueError("Invalid metric")

        key, value = part.split(":", 1)

        if key in metrics:
            raise ValueError("Duplicate metric")

        metrics[key] = value

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

    if set(metrics) != required:
        raise ValueError("Missing or invalid CVSS metrics")

    allowed = {
        "AV": ["N", "A", "L", "P"],
        "AC": ["L", "H"],
        "PR": ["N", "L", "H"],
        "UI": ["N", "R"],
        "S": ["U", "C"],
        "C": ["H", "L", "N"],
        "I": ["H", "L", "N"],
        "A": ["H", "L", "N"]
    }

    for key, value in metrics.items():
        if value not in allowed[key]:
            raise ValueError("Invalid CVSS metric value")

    return metrics


def cvss31_base_score(vector):
    metrics = parse_vector(vector)

    av_weights = {
        "N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20
    }

    ac_weights = {
        "L": 0.77, "H": 0.44
    }

    ui_weights = {
        "N": 0.85, "R": 0.62
    }

    impact_weights = {
        "H": 0.56, "L": 0.22, "N": 0.0
    }

    pr_weights = {
        "U": {"N": 0.85, "L": 0.62, "H": 0.27},
        "C": {"N": 0.85, "L": 0.68, "H": 0.50}
    }

    av = av_weights[metrics["AV"]]
    ac = ac_weights[metrics["AC"]]
    pr = pr_weights[metrics["S"]][metrics["PR"]]
    ui = ui_weights[metrics["UI"]]

    c = impact_weights[metrics["C"]]
    i = impact_weights[metrics["I"]]
    a = impact_weights[metrics["A"]]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)

    if metrics["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui

    if metrics["S"] == "U":
        score = min(impact + exploitability, 10)
    else:
        score = min(1.08 * (impact + exploitability), 10)

    return roundup(score)


def parse_sshd_config(text):
    settings = {}

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        parts = line.split(None, 1)

        if len(parts) != 2:
            continue

        key = parts[0].lower()
        value = parts[1].strip()

        if key not in settings:
            settings[key] = value

    return settings


def nginx_directives(text):
    directives = []

    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()

        if not line or not line.endswith(";"):
            continue

        line = line[:-1].strip()
        parts = line.split(None, 1)

        if len(parts) == 2:
            directives.append((parts[0].lower(), parts[1].strip()))

    return directives



def audit_sshd(text):
    settings = parse_sshd_config(text)
    findings = []

    checks = [
        ("SSH-1", "permitrootlogin", "prohibit-password",
         "no", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
         lambda value: value.lower() not in ("no", "prohibit-password")),

        ("SSH-2", "passwordauthentication", "yes",
         "no", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
         lambda value: value.lower() != "no"),

        ("SSH-3", "maxauthtries", "6",
         "4 or less", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
         lambda value: int(value.split()[0]) > 4),

        ("SSH-4", "permitemptypasswords", "no",
         "no", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         lambda value: value.lower() != "no"),

        ("SSH-5", "x11forwarding", "no",
         "no", "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
         lambda value: value.lower() != "no"),

        ("SSH-6", "allowusers", "not set",
         "AllowUsers with named admin accounts",
         "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
         lambda value: value == "not set")
    ]

    for finding_id, key, default, recommended, vector, is_weak in checks:
        actual = settings.get(key, default)

        if is_weak(actual):
            score = cvss31_base_score("CVSS:3.1/" + vector)

            findings.append({
                "id": finding_id,
                "asset": "sshd",
                "setting": key,
                "found": actual,
                "recommended": recommended,
                "vector": "CVSS:3.1/" + vector,
                "score": score,
                "severity": cvss_severity(score)
            })

    return findings




def audit_nginx(text):
    directives = nginx_directives(text)
    findings = []

    def add_finding(finding_id, setting, found, recommended, vector):
        full_vector = "CVSS:3.1/" + vector
        score = cvss31_base_score(full_vector)

        findings.append({
            "id": finding_id,
            "asset": "nginx",
            "setting": setting,
            "found": found,
            "recommended": recommended,
            "vector": full_vector,
            "score": score,
            "severity": cvss_severity(score)
        })

    # WEB-1: Directory listing
    autoindex_values = [
        value for name, value in directives
        if name == "autoindex"
    ]

    if any(value.lower() == "on" for value in autoindex_values):
        add_finding(
            "WEB-1", "autoindex", "on", "off",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        )

    # WEB-2: Server version exposure
    server_tokens = [
        value for name, value in directives
        if name == "server_tokens"
    ]

    if not server_tokens or server_tokens[0].lower() != "off":
        add_finding(
            "WEB-2", "server_tokens",
            server_tokens[0] if server_tokens else "on (default)",
            "off",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        )

    # WEB-3: Missing request limits
    limit_req = [
        value for name, value in directives
        if name == "limit_req"
    ]

    if not limit_req:
        add_finding(
            "WEB-3", "limit_req", "missing",
            "limit_req on /api/login",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
        )

    # WEB-4: Old TLS versions
    ssl_protocols = [
        value for name, value in directives
        if name == "ssl_protocols"
    ]

    if ssl_protocols:
        protocols = ssl_protocols[0].split()

        if any(version in protocols for version in ("TLSv1", "TLSv1.1")):
            add_finding(
                "WEB-4", "ssl_protocols",
                ssl_protocols[0], "TLSv1.2 TLSv1.3",
                "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
            )

    # WEB-5: Missing HSTS header
    hsts = [
        value for name, value in directives
        if name == "add_header"
        and value.lower().startswith("strict-transport-security")
    ]

    if not hsts:
        add_finding(
            "WEB-5", "Strict-Transport-Security",
            "missing", "max-age=31536000",
            "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
        )

    return findings



def audit_application():
    findings = []

    checks = [
        {
            "id": "APP-1",
            "asset": "shop web app",
            "setting": "/search?q=",
            "found": "Script input reflected in HTTP 200 response",
            "recommended": "Encode output and add Content Security Policy",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        },
        {
            "id": "APP-2",
            "asset": "shop web app",
            "setting": "/product?id=",
            "found": "SQL injection input causes HTTP 500",
            "recommended": "Use parameterized SQL queries and validate product ID",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        }
    ]

    for item in checks:
        score = cvss31_base_score(item["vector"])

        findings.append({
            **item,
            "score": score,
            "severity": cvss_severity(score)
        })

    return findings




def risk_register(sshd_text, nginx_text):
    findings = []

    findings.extend(audit_sshd(sshd_text))
    findings.extend(audit_nginx(nginx_text))
    findings.extend(audit_application())

    findings.sort(key=lambda item: (-item["score"], item["id"]))

    return findings


def write_register(rows, path="out/risk_register.csv"):
    os.makedirs(os.path.dirname(path), exist_ok=True)

    fieldnames = [
        "id", "asset", "setting", "found",
        "recommended", "vector", "score", "severity"
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)



def main(argv=None):
    with open("config/sshd_config", "r", encoding="utf-8") as file:
        sshd_text = file.read()

    with open("config/nginx.conf", "r", encoding="utf-8") as file:
        nginx_text = file.read()

    findings = risk_register(sshd_text, nginx_text)

    write_register(findings)

    print(
        f"Findings: {len(findings)} "
        f"(Critical {sum(f['severity'] == 'Critical' for f in findings)}, "
        f"High {sum(f['severity'] == 'High' for f in findings)}, "
        f"Medium {sum(f['severity'] == 'Medium' for f in findings)}, "
        f"Low {sum(f['severity'] == 'Low' for f in findings)})"
    )

    print("Top 3 findings:")

    for finding in findings[:3]:
        print(
            f"{finding['id']} | {finding['setting']} | "
            f"{finding['score']} | {finding['severity']}"
        )

    print("Report saved to out/risk_register.csv")

    return 0


if __name__ == "__main__":
    sys.exit(main())
