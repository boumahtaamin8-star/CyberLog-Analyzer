from collections import Counter

def detect_repeated_failed_logins(events: list[dict], threshold: int = 5) -> list[dict]:
    """Flag IPs with at least `threshold` failed-login events in the loaded file."""
    failed_by_ip = Counter(
        event["ip"] for event in events
        if event["event_type"] == "Failed Login" and event["ip"] != "N/A"
    )
    alerts = []
    for ip, count in failed_by_ip.items():
        if count >= threshold:
            alerts.append({
                "timestamp": "File summary",
                "ip": ip,
                "event_type": "Repeated Failed Logins",
                "severity": "CRITICAL",
                "message": f"{count} failed-login events observed from {ip} (threshold: {threshold}).",
                "line": "-",
            })
    return alerts
