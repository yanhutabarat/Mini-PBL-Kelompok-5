
<<<<<<< HEAD
Safe Download Advisor
=====================

Command-line tool that checks a URL or local file for basic risk indicators.
It can query VirusTotal and Google Safe Browsing when API keys are configured,
and keeps a local audit history of completed scans.

Run with Python:

    py Main.py

Run in Linux with Python:

```bash

py3 Main.py

```
The program uses only the Python standard library. Set API keys in the API
settings menu, or use `VIRUSTOTAL_API_KEY` and
`GOOGLE_SAFE_BROWSING_API_KEY` environment variables.

For URL checks, enter a domain such as `google.com` or a complete URL. A
domain without a scheme is checked using HTTPS by default. Local file checks
report file size, extension, SHA-256, risk score, and any available VirusTotal
results.

Choose **Riwayat Audit** in the main menu to review scans. The append-only
JSON Lines log is stored at `~/.safe_download_advisor_audit.jsonl` and includes
the scan time, input, score, status, findings, and reputation-check results.
=======
>>>>>>> cb9d760e9a2e1de27ecd1a1b844ee810a786f8d3
