
import sys
import csv
import os
import re
from datetime import datetime
from sec_utils import parse_syslog_ts


def parse_auth_line(line, year=2026):
    line = line.rstrip("\r\n")

    pattern = (
        r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) "
        r"(\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$"
    )

    match = re.match(pattern, line)

    if not match:
        return None

    time_text, host, process, pid, message = match.groups()

    event = None
    user = None
    ip = None
    port = None
    method = None
    invalid_user = False
    command = None

    failed = re.search(
        r"Failed password for (invalid user )?(\S+) from (\S+) port (\d+) ssh2",
        message
    )

    accepted = re.search(
        r"Accepted (password|publickey) for (\S+) from (\S+) port (\d+) ssh2",
        message
    )

    sudo = re.search(
        r"^\s*(\S+)\s*:\s*.*?COMMAND=(.+)$",
        message
    )

    new_user = re.search(
        r"new user: name=(\S+),",
        message
    )

    if failed:
        event = "failed"
        invalid_user = bool(failed.group(1))
        user = failed.group(2)
        ip = failed.group(3)
        port = int(failed.group(4))
        method = "password"

    elif accepted:
        event = "accepted"
        method = accepted.group(1)
        user = accepted.group(2)
        ip = accepted.group(3)
        port = int(accepted.group(4))

    elif sudo:
        event = "sudo"
        user = sudo.group(1)
        command = sudo.group(2)

    elif new_user:
        event = "new_user"
        user = new_user.group(1)

    else:
        return None

    return {
        "ts": parse_syslog_ts(time_text, year),
        "host": host,
        "process": process,
        "event": event,
        "user": user,
        "ip": ip,
        "port": port,
        "method": method,
        "invalid_user": invalid_user,
        "command": command
    }


def load_auth(path="data/auth.log", year=2026):
    events = []

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            event = parse_auth_line(line, year)

            if event is not None:
                events.append(event)

    return events


def parse_access_line(line):
    pattern = (
        r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" '
        r'(\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$'
    )

    match = re.match(pattern, line.strip())

    if not match:
        return None

    ip, time_text, method, path, status, size, referrer, agent = match.groups()

    timestamp = datetime.strptime(
        time_text.split()[0],
        "%d/%b/%Y:%H:%M:%S"
    )

    return {
        "ts": timestamp,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status),
        "size": 0 if size == "-" else int(size),
        "referrer": referrer,
        "agent": agent
    }


def load_access(path="data/access.log"):
    requests = []

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            request = parse_access_line(line)

            if request is not None:
                requests.append(request)

    return requests

def auth_summary(events):
    failed = [e for e in events if e["event"] == "failed"]
    accepted = [e for e in events if e["event"] == "accepted"]

    invalid_user = [
        e for e in failed if e["invalid_user"]
    ]

    ip_counts = {}

    for event in failed:
        ip = event["ip"]

        if ip:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

    top_failed_ips = sorted(
        ip_counts.items(),
        key=lambda x: (-x[1], x[0])
    )[:5]

    return {
        "failed": len(failed),
        "accepted": len(accepted),
        "invalid_user": len(invalid_user),
        "failed_ips": len(ip_counts),
        "top_failed_ips": top_failed_ips
    }

import ipaddress


def compromised_logins(events, min_failures=5):
    failure_counts = {}
    compromised = []

    events = sorted(events, key=lambda e: e["ts"])

    for event in events:
        ip = event["ip"]

        if not ip:
            continue

        if ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"):
            continue

        if event["event"] == "failed":
            failure_counts[ip] = failure_counts.get(ip, 0) + 1

        elif event["event"] == "accepted" and event["method"] == "password":
            failures = failure_counts.get(ip, 0)

            if failures >= min_failures:
                compromised.append({
                    "ts": event["ts"],
                    "ip": ip,
                    "user": event["user"],
                    "failures_before": failures
                })

    return compromised

def web_summary(requests):
    status_counts = {}

    for request in requests:
        status = request["status"]
        status_counts[status] = status_counts.get(status, 0) + 1

    unique_ips = set(request["ip"] for request in requests)

    client_errors = sum(
        1 for request in requests
        if 400 <= request["status"] <= 499
    )

    server_errors = sum(
        1 for request in requests
        if request["status"] >= 500
    )

    ip_counts = {}

    for request in requests:
        if request["status"] == 404:
            ip = request["ip"]
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

    top_404_ips = sorted(
        ip_counts.items(),
        key=lambda x: (-x[1], x[0])
    )[:3]

    return {
        "requests": len(requests),
        "unique_ips": len(unique_ips),
        "status_counts": dict(sorted(status_counts.items())),
        "client_errors": client_errors,
        "server_errors": server_errors,
        "top_404_ips": top_404_ips
    }


def incident_timeline(auth_events, web_requests, ips):
    rows = []

    for event in auth_events:
        if event["ip"] in ips or event["event"] in ("sudo", "new_user"):
            rows.append({
                "time": event["ts"],
                "source": "auth",
                "ip": event["ip"] or "-",
                "activity": event["event"],
                "detail": event["command"] if event["event"] == "sudo" else event["user"]
            })

    for request in web_requests:
        if request["ip"] in ips:
            rows.append({
                "time": request["ts"],
                "source": "web",
                "ip": request["ip"],
                "activity": f'{request["method"]} {request["status"]}',
                "detail": request["path"]
            })

    rows.sort(key=lambda x: (x["time"], 0 if x["source"] == "auth" else 1))

    grouped = []

    for row in rows:
        if (
            grouped
            and grouped[-1]["source"] == row["source"]
            and grouped[-1]["ip"] == row["ip"]
            and grouped[-1]["activity"] == row["activity"]
        ):
            grouped[-1]["last"] = row["time"]
            grouped[-1]["count"] += 1
        else:
            grouped.append({
                "first": row["time"],
                "last": row["time"],
                "source": row["source"],
                "ip": row["ip"],
                "activity": row["activity"],
                "count": 1,
                "detail": row["detail"]
            })

    return grouped

def write_timeline(rows, path="out/timeline.csv"):
    os.makedirs(os.path.dirname(path), exist_ok=True)

    columns = [
        "first", "last", "source", "ip",
        "activity", "count", "detail"
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for row in rows:
            formatted_row = row.copy()

            formatted_row["first"] = row["first"].strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            formatted_row["last"] = row["last"].strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            writer.writerow(formatted_row)

    return path
def main(argv=None):
    events = load_auth()
    requests = load_access()

    auth = auth_summary(events)
    web = web_summary(requests)

    print(
        f"Auth events: {len(events)} "
        f"(failed {auth['failed']}, accepted {auth['accepted']}, "
        f"invalid-user tries {auth['invalid_user']})"
    )

    top = auth["top_failed_ips"][:3]
    print("Top failed IPs:", ", ".join(
        f"{ip} ({count})" for ip, count in top
    ))

    compromised = compromised_logins(events)

    for login in compromised:
        print(
            f"Compromised: {login['user']} from {login['ip']} "
            f"at {login['ts']:%Y-%m-%d %H:%M:%S} "
            f"(after {login['failures_before']} failures)"
        )

    print(
        f"Web requests: {web['requests']} from {web['unique_ips']} IPs; "
        f"4xx {web['client_errors']}, 5xx {web['server_errors']}"
    )

    top_404 = web["top_404_ips"][0]
    print(f"Top 404 IP: {top_404[0]} ({top_404[1]})")

    ips = ["203.0.113.45", "203.0.113.77"]
    timeline = incident_timeline(events, requests, ips)

    path = write_timeline(timeline)

    print(f"Timeline: {len(timeline)} rows saved to {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())