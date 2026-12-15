# Cybersecurity Analyst Project

## Project Overview

This project focuses on cybersecurity analysis, threat detection, phishing investigation, vulnerability assessment, and security testing using Python.

## Technologies Used

- Python 3
- Pytest
- YAML
- Git and GitHub
- GitHub Actions

## Project Modules

1. **Log Analysis and Incident Triage** – Analyzes authentication and web server logs and generates an incident timeline.
2. **Threat Detection** – Detects suspicious activities using Sigma-style YAML rules and MITRE ATT&CK mapping.
3. **Phishing Analysis** – Examines suspicious emails and extracts indicators of compromise (IOCs).
4. **Vulnerability Assessment** – Identifies security weaknesses in SSH, Nginx, and web applications.
5. **Debugging and Testing** – Fixes security utility bugs and validates the code using automated tests.

## How to Run the Project

Run these commands from the project root directory:

| Module | Command |
|---|---|
| Log Analysis | `python triage.py` |
| Threat Detection | `python detections.py` |
| Phishing Analysis | `python phishing.py` |
| Vulnerability Assessment | `python vulnreview.py` |
| Run Tests | `python -m pytest -v` |

## Output Files

Generated reports are stored in the `out/` directory:

- `timeline.csv`
- `alerts.csv`
- `iocs.csv`
- `risk_register.csv`

## Testing

Run the following command to execute the automated test suite:

`python -m pytest -v`

The project test suite contains 15 tests.

## Continuous Integration

GitHub Actions automatically runs the Python test suite when changes are pushed to the main branch.

## Documentation

- `INCIDENT_REPORT.md` – Cybersecurity incident analysis.
- `BUGS.md` – Bug descriptions and fixes.
- `AI_USAGE_LOG.md` – AI usage documentation.
- `CYBER_412623149002_Report.md` – Final project report.

## Author

Cybersecurity Analyst Project – JRBA
