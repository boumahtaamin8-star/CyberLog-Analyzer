from collections import Counter

def build_summary(events: list[dict]) -> dict:
    severities = Counter(event["severity"] for event in events)
    event_types = Counter(event["event_type"] for event in events)
    unique_ips = {event["ip"] for event in events if event["ip"] != "N/A"}
    return {
        "total": len(events),
        "high": severities.get("HIGH", 0),
        "critical": severities.get("CRITICAL", 0),
        "medium": severities.get("MEDIUM", 0),
        "unique_ips": len(unique_ips),
        "event_types": event_types,
    }
