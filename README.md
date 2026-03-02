# Security Log Analyzer (Mini SIEM)

A lightweight Python CLI that parses security-relevant logs and flags suspicious behavior (brute force attempts, password spraying, scanning via 404 spikes, and requests to sensitive endpoints). Outputs a JSON report and optional CSV of flagged events.

## Supported logs
- Linux auth logs (SSH-style lines similar to `/var/log/auth.log`)
- Apache access logs (common/combined-ish format)

## Run the demo
```bash
python analyzer.py --type auth --log logs/sample_auth.log --out report_auth.json
python analyzer.py --type apache --log logs/sample_access.log --out report_apache.json --csv flagged.csv
