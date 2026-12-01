import re
from datetime import datetime

# Supports common Linux auth.log / syslog-like lines and a simple demo format.
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TIMESTAMP_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
ISO_TIMESTAMP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")

def parse_line(line: str) -> dict:
    raw = line.rstrip("\n")
    timestamp = None

    match = ISO_TIMESTAMP_RE.search(raw)
    if match:
        timestamp = match.group(1)
    else:
        match = TIMESTAMP_RE.search(raw)
        if match:
            timestamp = match.group(1)

    ip_match = IP_RE.search(raw)
    ip = ip_match.group(0) if ip_match else "N/A"

    lower = raw.lower()
    if any(term in lower for term in ("failed password", "authentication failure", "login failed", "failed login")):
        event_type, severity = "Failed Login", "HIGH"
    elif any(term in lower for term in ("accepted password", "session opened", "login successful")):
        event_type, severity = "Successful Login", "INFO"
    elif any(term in lower for term in ("sudo:", "user=root")):
        event_type, severity = "Privilege Activity", "MEDIUM"
    elif any(term in lower for term in ("error", "denied", "blocked", "invalid user")):
        event_type, severity = "Suspicious/Error", "MEDIUM"
    else:
        event_type, severity = "General Event", "INFO"

    return {
        "timestamp": timestamp or "Unknown",
        "ip": ip,
        "event_type": event_type,
        "severity": severity,
        "message": raw,
    }

def parse_file(path: str) -> list[dict]:
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            if line.strip():
                event = parse_line(line)
                event["line"] = line_number
                events.append(event)
    return events
