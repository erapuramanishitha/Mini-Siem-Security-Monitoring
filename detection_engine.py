
import json
from collections import defaultdict

LOG_FILE = "logs/auth.log"
ALERT_THRESHOLD = 3


def detect_failed_logins(log_file=LOG_FILE, threshold=ALERT_THRESHOLD):

    failed_attempts = defaultdict(int)
    alerted_ips = set()
    alerts = []

    try:
        with open(log_file, "r", encoding="utf-8") as file:
            for line in file:
                try:
                    event = json.loads(line)

                    if not isinstance(event, dict):
                        continue

                    username = event.get("username", "Unknown")
                    source_ip = event.get("source_ip", "Unknown")
                    status = str(event.get("status", "")).lower()

                    if status == "failed":
                        failed_attempts[source_ip] += 1

                        attempts = failed_attempts[source_ip]

                        if attempts >= threshold and source_ip not in alerted_ips:

                            if attempts >= 10:
                                severity = "HIGH"
                            elif attempts >= 5:
                                severity = "MEDIUM"
                            else:
                                severity = "LOW"

                            alerts.append({
                                "source_ip": source_ip,
                                "username": username,
                                "failed_attempts": attempts,
                                "severity": severity
                            })

                            alerted_ips.add(source_ip)

                except (json.JSONDecodeError, TypeError):
                    continue

    except FileNotFoundError:
        return [], {}

    return alerts, dict(failed_attempts)


if __name__ == "__main__":

    print("SIEM Detection Engine Started")

    alerts, failed_attempts = detect_failed_logins()

    print("\n--- Security Alerts ---")

    for alert in alerts:
        print("\nALERT: Multiple failed login attempts!")
        print("Source IP:", alert["source_ip"])
        print("Username:", alert["username"])
        print("Failed attempts:", alert["failed_attempts"])
        print("Severity:", alert["severity"])

    print("\n--- Failed Login Summary ---")

    for ip, count in sorted(
        failed_attempts.items(),
        key=lambda item: item[1],
        reverse=True
    ):
        print(f"IP: {ip} | Failed attempts: {count}")

    print("\nDetection scan completed.")
