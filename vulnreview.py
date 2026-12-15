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

        keyword = parts[0].lower()
        value = parts[1].strip()

        if keyword not in settings:
            settings[keyword] = value

    return settings


def review_sshd(settings):
    findings = []

    checks = {
        "permitrootlogin": ("no", "Root login should be disabled"),
        "passwordauthentication": ("no", "Password authentication should be disabled"),
        "pubkeyauthentication": ("yes", "Public key authentication should be enabled"),
        "x11forwarding": ("no", "X11 forwarding should be disabled")
    }

    for key, (expected, message) in checks.items():
        actual = settings.get(key, "default").lower()

        if actual != expected:
            findings.append({
                "setting": key,
                "current": actual,
                "expected": expected,
                "finding": message
            })

    return findings


def review_file(path):
    with open(path, "r", encoding="utf-8") as file:
        content = file.read()

    settings = parse_sshd_config(content)
    findings = review_sshd(settings)

    return {
        "file": os.path.basename(path),
        "findings": findings,
        "total_findings": len(findings)
    }


def write_report(results, path="out/vulnreview.csv"):
    os.makedirs(os.path.dirname(path), exist_ok=True)

    with open(path, "w", newline="", encoding="utf-8") as file:
        fieldnames = ["file", "setting", "current", "expected", "finding"]

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for result in results:
            for finding in result["findings"]:
                writer.writerow({
                    "file": result["file"],
                    **finding
                })


def main(argv=None):
    config_dir = "config"
    results = []

    for filename in sorted(os.listdir(config_dir)):
        if filename.lower() != "sshd_config":
            continue

        path = os.path.join(config_dir, filename)

        result = review_file(path)
        results.append(result)

        print(
            f'{result["file"]}: '
            f'{result["total_findings"]} findings'
        )

    write_report(results)

    print("Report saved to out/vulnreview.csv")

    return 0


if __name__ == "__main__":
    sys.exit(main())
