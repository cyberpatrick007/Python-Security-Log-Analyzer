# Security Log Analyzer

A beginner-friendly Python project that parses authentication and security event logs, groups login activity by source IP address, detects repeated failed logins, and generates a readable investigation report.

> **Project status:** Learning project / Version 2.0  
> **Environment:** Kali Linux, Python 3  
> **Dependencies:** Python standard library only

## Features

- Parses timestamped security log entries from a text file.
- Groups failed and successful login events by source IP address.
- Counts total, failed, and successful login attempts for each IP.
- Records the first and last observed login times.
- Calculates the time span between the first and last observed login.
- Flags IP addresses that meet the configurable failed-login threshold.
- Identifies privilege-escalation events.
- Adds plain-language explanations and recommended investigation steps.
- Saves a human-readable report as `security_report.txt`.

## Project structure

```text
security-log-analyzer/
├── security_analyzer.py
├── sample_logs.txt
└── security_report.txt    # generated when the program runs
```

## Requirements

- Python 3.8 or later
- Kali Linux or another operating system with Python installed

No third-party Python packages are required.

Check your Python version:

```bash
python3 --version
```

## Setup and run

1. Clone the repository:

   ```bash
   git clone https://github.com/cyberpatrick007/security-log-analyzer.git
   cd security-log-analyzer
   ```

2. Put `security_analyzer.py` and `sample_logs.txt` in the same directory.

3. Run the analyzer:

   ```bash
   python3 security_analyzer.py
   ```

4. Read the generated report:

   ```bash
   cat security_report.txt
   ```

## Log format

Each log entry must contain a date, time, event name, and optional `key=value` fields:

```text
YYYY-MM-DD HH:MM:SS EVENT_NAME src_ip=IP_ADDRESS user=USERNAME
```

Example:

```text
2026-11-26 09:10:00 FAILED_LOGIN src_ip=192.168.1.105 user=admin
2026-11-26 09:10:30 FAILED_LOGIN src_ip=192.168.1.105 user=admin
2026-11-26 09:11:00 SUCCESS_LOGIN src_ip=192.168.1.105 user=admin
2026-11-26 09:20:00 SUCCESS_LOGIN src_ip=192.168.1.110 user=javid
2026-11-26 09:30:00 PRIVILEGE_ESCALATION src_ip=192.168.1.110 user=javid command=sudo
```

Supported event names in this version:

| Event | Meaning |
|---|---|
| `FAILED_LOGIN` | A login attempt failed |
| `SUCCESS_LOGIN` | A login attempt succeeded |
| `PRIVILEGE_ESCALATION` | A privilege-related event was recorded |

## Detection configuration

The default brute-force threshold is five failed login attempts from the same source IP.

In `security_analyzer.py`:

```python
BRUTE_FORCE_THRESHOLD = 5
```

Change this value to suit your lab exercise. The threshold is a simple detection rule, not proof that an attack occurred.

## What the report contains

1. Login activity totals.
2. Per-IP investigation details.
3. Failed and successful login counts.
4. First and last observed timestamps.
5. Activity duration.
6. Security alerts and severity labels.
7. Plain-language event definitions.
8. Suggested investigation actions.

## Important interpretation notes

- The activity duration is the difference between the earliest and latest login event observed for an IP in the input file. It is not necessarily the duration of a continuous attack.
- A successful login after failed attempts is worth investigating, but does not by itself prove account compromise.
- A source IP identifies the address recorded in the log. It does not automatically identify a person or device owner.
- The analyzer only detects the event types and patterns implemented in its rules. No alert does not mean a system is completely safe.
- The sample logs are synthetic training data, not real attack evidence.

## Safe and authorized use

Use this project with sample data or logs from systems you own or are explicitly authorized to monitor. Protect logs because they may contain usernames, IP addresses, and other sensitive operational information. Do not publish real organization or user logs in a public repository.

## Learning objectives

- Python file handling and text parsing
- Dictionaries, lists, and `collections`
- Timestamp parsing with `datetime`
- Grouping events by source IP
- Basic detection logic and alert severity
- Generating readable incident reports
- Introductory SOC and security-log analysis concepts

## Future improvements

- CSV export for spreadsheet analysis
- Support for real Linux authentication-log formats
- More robust parsing and input validation
- Login timelines and event correlation
- Interactive dashboard and visualizations
- Unit tests and configurable detection rules

## Author

**CyberPatrick**

- GitHub: https://github.com/cyberpatrick007
- Portfolio: https://javidahamed.vercel.app/

---

This project is developed for educational purposes as a beginner cybersecurity / SOC analyst portfolio project.
