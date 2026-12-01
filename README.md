# CyberLog Analyzer

A Python desktop application for defensive security log analysis. It parses common Linux authentication/syslog-style entries, classifies events, highlights repeated failed-login activity, and exports findings to CSV.

## Features

- Load `.log` and `.txt` files through a desktop GUI
- Parse timestamps, IPv4 addresses, event types, and severity
- Identify failed and successful login events
- Flag IP addresses with repeated failed logins (default threshold: 5)
- Dashboard counters for total events, severity levels, and unique IPs
- Search and severity filtering
- Export analysis results to CSV
- Unit test for the repeated failed-login detector

## Requirements

- Python 3.11 or newer
- Tkinter (usually included with standard Python installations)

No third-party Python packages are required.

## Run locally

```bash
git clone https://github.com/boumahtaamin8-star/CyberLog-Analyzer.git
cd CyberLog-Analyzer
python main.py
```

On some Linux distributions, install Tkinter with your package manager if it is not included (for example, `python3-tk`).

## Try the sample data

1. Start the application.
2. Select **Open Log File**.
3. Open `data/sample.log`.
4. Review the event table and dashboard counters.
5. Export the report with **Export CSV**.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Detection logic and limitations

The initial parser uses keyword and regular-expression matching. The repeated failed-login detector counts matching events in the loaded file and creates a CRITICAL summary alert when an IP reaches the configured threshold.

This is a learning and defensive-analysis tool, not a production SIEM. It does not validate whether an IP is malicious, correlate events across machines, understand every vendor-specific log format, or perform real-time monitoring. Detection results require analyst review and may include false positives or miss events whose log wording is unsupported.

## Safe use

Use this tool only on log files you own or are authorized to analyze. The sample file uses documentation-only IP address ranges and synthetic events.

## Roadmap

- Configurable detection thresholds
- Support for Windows Event Logs and web server access logs
- Date/time parsing and time-window correlation
- GeoIP enrichment through a trusted offline dataset
- SQLite event storage
- Charts and alert details
- Structured JSON logging and richer test coverage

## License

MIT. See `LICENSE` if you add one before publishing.
