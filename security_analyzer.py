
from collections import Counter, defaultdict
from datetime import datetime

LOG_FILE = "sample_logs.txt"
REPORT_FILE = "security_report.txt"

BRUTE_FORCE_THRESHOLD = 5

EVENT_DEFINITIONS = {
    "FAILED_LOGIN": (
        "Failed Login",
        "Someone attempted to log in but authentication failed.",
        "Check the source IP, username and login frequency."
    ),
    "SUCCESS_LOGIN": (
        "Successful Login",
        "A user successfully authenticated to the system.",
        "Verify that the login was expected and authorized."
    ),
    "PRIVILEGE_ESCALATION": (
        "Privilege Escalation",
        "A user or process attempted to obtain higher permissions.",
        "Check the user, command and authorization."
    )
}


def read_logs():
    """Read and parse security log entries."""

    logs = []

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            for line in file:
                parts = line.strip().split()

                if len(parts) < 3:
                    continue

                try:
                    timestamp = datetime.strptime(
                        parts[0] + " " + parts[1],
                        "%Y-%m-%d %H:%M:%S"
                    )
                except ValueError:
                    continue

                details = {}

                for item in parts[3:]:
                    if "=" in item:
                        key, value = item.split("=", 1)
                        details[key] = value

                logs.append({
                    "timestamp": timestamp,
                    "event": parts[2],
                    "details": details
                })

    except FileNotFoundError:
        print("[ERROR] Log file not found!")
        return []

    return logs


def analyze_ip_addresses(logs):
    """Analyze login attempts grouped by source IP."""

    ip_data = defaultdict(list)

    for log in logs:
        if log["event"] in ("FAILED_LOGIN", "SUCCESS_LOGIN"):
            ip = log["details"].get("src_ip", "Unknown")
            ip_data[ip].append(log)

    results = []

    for ip, events in ip_data.items():

        failed = [
            e for e in events
            if e["event"] == "FAILED_LOGIN"
        ]

        successful = [
            e for e in events
            if e["event"] == "SUCCESS_LOGIN"
        ]

        timestamps = [
            e["timestamp"] for e in events
        ]

        first = min(timestamps)
        last = max(timestamps)

        duration = last - first

        results.append({
            "ip": ip,
            "failed": len(failed),
            "successful": len(successful),
            "total": len(events),
            "first": first,
            "last": last,
            "duration": str(duration),
            "users": sorted({
                e["details"].get("user", "Unknown")
                for e in events
            })
        })

    return results


def detect_brute_force(ip_results):
    """Detect IPs with repeated failed login attempts."""

    alerts = []

    for result in ip_results:

        if result["failed"] >= BRUTE_FORCE_THRESHOLD:

            alerts.append({
                "severity": "HIGH",
                "type": "BRUTE FORCE ATTACK",
                "ip": result["ip"],
                "description": (
                    f"{result['failed']} failed login attempts "
                    f"were recorded from this IP."
                ),
                "recommendation": (
                    "Investigate the IP, review affected accounts "
                    "and apply appropriate access protections."
                )
            })

    return alerts


def detect_privilege_escalation(logs):
    """Detect privilege escalation events."""

    alerts = []

    for log in logs:

        if log["event"] == "PRIVILEGE_ESCALATION":

            user = log["details"].get("user", "Unknown")
            command = log["details"].get("command", "Unknown")
            ip = log["details"].get("src_ip", "Unknown")

            alerts.append({
                "severity": "MEDIUM",
                "type": "PRIVILEGE ESCALATION",
                "ip": ip,
                "description": (
                    f"User '{user}' executed or attempted "
                    f"privileged command: {command}"
                ),
                "recommendation": (
                    "Verify whether the user was authorized "
                    "to perform this action."
                )
            })

    return alerts


def generate_report(logs, ip_results, alerts):
    """Generate a detailed human-readable security report."""

    report = []

    add = report.append

    failed_total = sum(
        1 for log in logs
        if log["event"] == "FAILED_LOGIN"
    )

    success_total = sum(
        1 for log in logs
        if log["event"] == "SUCCESS_LOGIN"
    )

    add("=" * 65)
    add("             SECURITY LOG ANALYSIS REPORT")
    add("=" * 65)

    add(f"Report generated : {datetime.now()}")
    add(f"Total log entries: {len(logs)}")
    add(f"Unique login IPs : {len(ip_results)}")

    add("\n" + "=" * 65)
    add("1. LOGIN ACTIVITY SUMMARY")
    add("=" * 65)

    add(f"Total failed logins     : {failed_total}")
    add(f"Total successful logins : {success_total}")

    add("\n" + "=" * 65)
    add("2. SOURCE IP ADDRESS INVESTIGATION")
    add("=" * 65)

    if not ip_results:
        add("No login IP information found.")

    for index, result in enumerate(ip_results, 1):

        risk = (
            "HIGH - SUSPICIOUS"
            if result["failed"] >= BRUTE_FORCE_THRESHOLD
            else "NORMAL - REVIEW IF NEEDED"
        )

        add(f"\nIP INVESTIGATION #{index}")
        add("-" * 65)

        add(f"Source IP Address : {result['ip']}")
        add(f"Total Attempts    : {result['total']}")
        add(f"Failed Logins     : {result['failed']}")
        add(f"Successful Logins : {result['successful']}")
        add(f"First Attempt     : {result['first']}")
        add(f"Last Attempt      : {result['last']}")
        add(f"Activity Duration : {result['duration']}")
        add(f"Associated Users  : {', '.join(result['users'])}")
        add(f"Risk Assessment   : {risk}")

        if result["failed"] >= BRUTE_FORCE_THRESHOLD:
            add("Detection         : Possible brute-force attack")
        else:
            add("Detection         : Threshold not reached")

    add("\n" + "=" * 65)
    add("3. SECURITY ALERTS")
    add("=" * 65)

    if not alerts:
        add("No suspicious activity detected by current rules.")

    for index, alert in enumerate(alerts, 1):

        add(f"\nALERT #{index}")
        add("-" * 65)
        add(f"Severity      : {alert['severity']}")
        add(f"Activity      : {alert['type']}")
        add(f"Source IP     : {alert['ip']}")
        add(f"Explanation   : {alert['description']}")
        add(f"Recommended   : {alert['recommendation']}")

    add("\n" + "=" * 65)
    add("4. SECURITY ACTIVITY DEFINITIONS")
    add("=" * 65)

    for event, definition in EVENT_DEFINITIONS.items():

        name, explanation, action = definition

        count = sum(
            1 for log in logs
            if log["event"] == event
        )

        add(f"\nActivity : {name}")
        add(f"Detected : {count} time(s)")
        add(f"Meaning  : {explanation}")
        add(f"Action   : {action}")

    add("\n" + "=" * 65)
    add("5. FINAL ANALYST ASSESSMENT")
    add("=" * 65)

    if alerts:
        add(f"{len(alerts)} security alert(s) require investigation.")
        add("Review the affected IP addresses and user accounts.")
    else:
        add("No alerts were triggered by the configured rules.")

    add(
        "\nIMPORTANT: This report is based only on the "
        "provided log data and detection rules."
    )

    add("=" * 65)
    add("             ANALYSIS COMPLETED")
    add("=" * 65)

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        file.write("\n".join(report))

    print("\n".join(report))
    print(f"\n[+] Report saved to {REPORT_FILE}")


def main():

    print("[*] Starting Security Log Analyzer...")

    logs = read_logs()

    if not logs:
        print("[!] No valid log entries found.")
        return

    print(f"[+] Parsed {len(logs)} log entries")

    print("[*] Analyzing source IP addresses...")

    ip_results = analyze_ip_addresses(logs)

    print("[*] Detecting suspicious activities...")

    alerts = detect_brute_force(ip_results)

    alerts.extend(
        detect_privilege_escalation(logs)
    )

    print("[*] Generating detailed report...")

    generate_report(logs, ip_results, alerts)


if __name__ == "__main__":
    main()
