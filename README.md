
# Ticket Triage Helper

Classify ticket text into categories (network/security/access) using rules.
Exports a CSV with a new 'category' column.

## Quick Start
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m ticket_triage --input tickets.csv --output tagged.csv
```
