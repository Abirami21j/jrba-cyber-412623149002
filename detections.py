import sys
import csv
import os

from triage import load_auth, load_access
RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}

WEB_PATTERNS = [
    "../",
    "/etc/passwd",
    "' or '1'='1",
    "union select",
    "<script",
    "/.env",
    "/.git/",
    "/wp-admin",
    "/wp-login",
    "/backup/",
]

def max_in_window(times, minutes):
    if not times:
        return 0

    times = sorted(times)
    left = 0
    maximum = 0

    for right in range(len(times)):
        while (times[right] - times[left]).total_seconds() > minutes * 60:
            left += 1

        count = right - left + 1
        maximum = max(maximum, count)

    return maximum

def detect_bruteforce(events, threshold=10, minutes=5):
    grouped = {}

    for event in events:
        if event["event"] == "failed":
            ip = event["ip"]
            grouped.setdefault(ip, []).append(event)

    alerts = []

    for ip, failures in grouped.items():
        times = [event["ts"] for event in failures]

        if max_in_window(times, minutes) >= threshold:
            alerts.append({
                "rule": "SSH_BRUTE_FORCE",
                "technique": RULES["SSH_BRUTE_FORCE"][0],
                "severity": RULES["SSH_BRUTE_FORCE"][1],
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(failures),
            })

    return sorted(alerts, key=lambda alert: alert["ip"])

def detect_password_spray(events, min_users=10, minutes=60):
    grouped = {}

    for event in events:
        if event["event"] == "failed" and event["ip"]:
            grouped.setdefault(event["ip"], []).append(event)

    alerts = []

    for ip, failures in grouped.items():
        failures.sort(key=lambda e: e["ts"])

        times = [e["ts"] for e in failures]
        users = {e["user"] for e in failures if e["user"]}

        detected = False

        for start in range(len(failures)):
            window_users = set()

            for end in range(start, len(failures)):
                difference = (
                    failures[end]["ts"] - failures[start]["ts"]
                ).total_seconds()

                if difference > minutes * 60:
                    break

                window_users.add(failures[end]["user"])

                if len(window_users) >= min_users:
                    detected = True
                    break

            if detected:
                break

        if detected:
            alerts.append({
                "rule": "SSH_PASSWORD_SPRAY",
                "technique": RULES["SSH_PASSWORD_SPRAY"][0],
                "severity": RULES["SSH_PASSWORD_SPRAY"][1],
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(users),
            })

    return sorted(alerts, key=lambda alert: alert["ip"])

def detect_login_after_bruteforce(events, min_failures=5):
    from triage import compromised_logins

    compromised = compromised_logins(
        events,
        min_failures=min_failures
    )

    alerts = []

    for login in compromised:
        alerts.append({
            "rule": "LOGIN_AFTER_BRUTE_FORCE",
            "technique": RULES["LOGIN_AFTER_BRUTE_FORCE"][0],
            "severity": RULES["LOGIN_AFTER_BRUTE_FORCE"][1],
            "ip": login["ip"],
            "user": login["user"],
            "first": login["ts"],
            "last": login["ts"],
            "count": login["failures_before"],
        })

    return alerts

def detect_new_account(events):
    alerts = []

    for event in events:
        if event["event"] == "new_user":
            alerts.append({
                "rule": "NEW_LOCAL_ACCOUNT",
                "technique": RULES["NEW_LOCAL_ACCOUNT"][0],
                "severity": RULES["NEW_LOCAL_ACCOUNT"][1],
                "ip": None,
                "user": event["user"],
                "first": event["ts"],
                "last": event["ts"],
                "count": 1,
            })

    return alerts


def detect_credential_stuffing(requests, threshold=10, minutes=10):
    grouped = {}

    for request in requests:
        if (
            request["method"] == "POST"
            and request["path"] == "/api/login"
            and request["status"] == 401
        ):
            grouped.setdefault(request["ip"], []).append(request)

    alerts = []

    for ip, failures in grouped.items():
        times = [request["ts"] for request in failures]

        if max_in_window(times, minutes) >= threshold:
            alerts.append({
                "rule": "WEB_CREDENTIAL_STUFFING",
                "technique": RULES["WEB_CREDENTIAL_STUFFING"][0],
                "severity": RULES["WEB_CREDENTIAL_STUFFING"][1],
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(failures),
            })

    return sorted(alerts, key=lambda alert: alert["ip"])


def stuffing_successes(requests, ips):
    successes = []

    for request in requests:
        if (
            request["ip"] in ips
            and request["method"] == "POST"
            and request["path"] == "/api/login"
            and request["status"] == 200
        ):
            successes.append((request["ts"], request["ip"]))

    return successes


from urllib.parse import unquote


def is_attack_path(path):
    decoded_path = unquote(path).lower()

    return any(
        pattern in decoded_path
        for pattern in WEB_PATTERNS
    )


def detect_web_attacks(requests):
    grouped = {}

    for request in requests:
        if is_attack_path(request["path"]):
            grouped.setdefault(request["ip"], []).append(request)

    alerts = []

    for ip, matches in grouped.items():
        times = [request["ts"] for request in matches]

        alerts.append({
            "rule": "WEB_ATTACK_PATTERN",
            "technique": RULES["WEB_ATTACK_PATTERN"][0],
            "severity": RULES["WEB_ATTACK_PATTERN"][1],
            "ip": ip,
            "user": None,
            "first": min(times),
            "last": max(times),
            "count": len(matches),
        })

    return sorted(alerts, key=lambda alert: alert["ip"])


def run_all(auth_events, web_requests):
    alerts = []

    alerts.extend(detect_bruteforce(auth_events))
    alerts.extend(detect_password_spray(auth_events))
    alerts.extend(detect_login_after_bruteforce(auth_events))
    alerts.extend(detect_new_account(auth_events))
    alerts.extend(detect_credential_stuffing(web_requests))
    alerts.extend(detect_web_attacks(web_requests))

    return sorted(
        alerts,
        key=lambda alert: (alert["first"], alert["rule"])
    )


def load_truth(path="data/ground_truth.csv"):
    truth = {}

    with open(path, "r", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            activity = row["activity"]
            ip = row["ip"]

            truth.setdefault(activity, set()).add(ip)

    return truth

def evaluate(alert_ips, truth_ips):
    alert_ips = set(alert_ips)
    truth_ips = set(truth_ips)

    tp = len(alert_ips & truth_ips)
    fp = len(alert_ips - truth_ips)
    fn = len(truth_ips - alert_ips)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 2),
        "recall": round(recall, 2),
    }

def threshold_table(events, truth_ips, thresholds=(3, 5, 10, 20)):
    results = []

    for threshold in thresholds:
        alerts = detect_bruteforce(
            events,
            threshold=threshold
        )

        alert_ips = [alert["ip"] for alert in alerts]

        result = {
            "threshold": threshold,
            **evaluate(alert_ips, truth_ips)
        }

        results.append(result)

    return results

def write_alerts(alerts, path="out/alerts.csv"):
    os.makedirs(os.path.dirname(path), exist_ok=True)

    columns = [
        "first", "last", "rule", "technique",
        "severity", "ip", "user", "count"
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for alert in alerts:
            row = alert.copy()

            for key in ("first", "last"):
                row[key] = row[key].strftime("%Y-%m-%d %H:%M:%S")

            for key in ("ip", "user"):
                if row[key] is None:
                    row[key] = "-"

            writer.writerow(row)

    return path









def main(argv=None):
    auth_events = load_auth()
    web_requests = load_access()

    alerts = run_all(auth_events, web_requests)

    print(f"Alerts: {len(alerts)}")

    for rule_name, (technique, severity) in RULES.items():
        rule_alerts = [
            alert for alert in alerts
            if alert["rule"] == rule_name
        ]

        names = []

        if rule_name in ("LOGIN_AFTER_BRUTE_FORCE", "NEW_LOCAL_ACCOUNT"):
            names = [alert["user"] for alert in rule_alerts]
        elif len(rule_alerts) in (1, 2):
            names = [alert["ip"] for alert in rule_alerts]

        line = (
            f"  {rule_name} ({technique}): "
            f"{len(rule_alerts)}"
        )

        if names:
            line += " - " + ", ".join(names)

        print(line)

    truth = load_truth()

    brute_truth = set()
    for activity, ips in truth.items():
        if "brute" in activity.lower():
            brute_truth.update(ips)

    print("Brute-force threshold (5 min): TP FP FN precision recall")

    for row in threshold_table(auth_events, brute_truth):
        print(
            f"  {row['threshold']:>2}: "
            f"{row['tp']} {row['fp']} {row['fn']} "
            f"{row['precision']:.2f} {row['recall']:.2f}"
        )

    stuffing_alerts = [
        alert for alert in alerts
        if alert["rule"] == "WEB_CREDENTIAL_STUFFING"
    ]

    stuffing_ips = {alert["ip"] for alert in stuffing_alerts}

    stuffing_truth = set()
    for activity, ips in truth.items():
        if "credential" in activity.lower() or "stuff" in activity.lower():
            stuffing_truth.update(ips)

    stuffing_result = evaluate(stuffing_ips, stuffing_truth)
    successes = stuffing_successes(web_requests, stuffing_ips)
    successful_ips = sorted({ip for ts, ip in successes})

    print(
        f"Credential stuffing: {len(stuffing_ips)} IPs "
        f"(precision {stuffing_result['precision']:.2f}, "
        f"recall {stuffing_result['recall']:.2f}), "
        f"{len(successes)} logins succeeded: "
        f"{', '.join(successful_ips)}"
    )

    path = write_alerts(alerts)
    print(f"Saved {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())