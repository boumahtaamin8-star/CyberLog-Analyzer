import csv

FIELDS = ["timestamp", "ip", "event_type", "severity", "message", "line"]

def export_csv(events: list[dict], destination: str) -> None:
    with open(destination, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(events)
