# IDT2 Pro SOC Auth Log Analyzer

A Python-based SOC log analysis dashboard for detecting authentication attacks and critical endpoint/network security events. It includes a modern `customtkinter` GUI, threat scoring, dashboard charts, investigation timeline, remediation playbooks, optional GeoIP enrichment, PDF report export, and optional local Ollama AI incident summaries.

## Key Features

- SSH brute-force detection
- Username enumeration detection
- Rapid failed login detection
- Suspicious successful login after repeated failures
- Optional GeoIP / impossible-travel style detection
- Suspicious file download detection
- Suspicious SHA256/MD5 hash detection
- Bad-reputation IP access detection
- File deletion and log-clearing detection
- File rewrite/modification followed by execution
- IP/port scan detection
- Privileged group membership change detection
- Suspicious sudo/root activity detection
- Dashboard cards, bar chart, line chart, pie chart, Top 10 risk table
- AI Summary panel split into rule-based prompt and Ollama-generated summary
- Investigation Timeline tab
- Remediation Playbooks tab
- Exportable SOC PDF report

## Project Structure

```text
idt2-pro-soc-analyzer/
├── idt2_pro_soc_analyzer.py
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
├── .env.example
├── sample_logs/
│   └── test_log_file.log
├── outputs/
│   └── .gitkeep
├── geoip/
│   └── README.md
└── docs/
    ├── usage.md
    ├── detections.md
    └── ollama_setup.md
```

## Installation

```bash
git clone https://github.com/your-username/idt2-pro-soc-analyzer.git
cd idt2-pro-soc-analyzer
python -m venv .venv
```

Windows:

```powershell
.venv\Scripts\activate
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the App

```bash
python idt2_pro_soc_analyzer.py
```

Recommended first test:

1. Click **Browse Log**
2. Select `sample_logs/test_log_file.log`
3. Select an output folder
4. Click **Run Analysis**

## Ollama Local AI Summary

Ollama is optional. The app works without it using the rule-based summary.

Install/pull a model:

```bash
ollama pull llama3.2:3b
```

Optional warm-up:

```bash
ollama run llama3.2:3b
```

Use these GUI settings:

```text
Model: llama3.2:3b
Ollama API URL: http://localhost:11434/api/generate
```

## Output Files

The app can generate:

- `report.csv`
- `alerts.txt`
- `blacklist.txt`
- `critical_alerts.csv`
- `investigation_timeline.csv`
- `remediation_playbooks.txt`
- `ai_incident_summary.txt`
- SOC PDF report

## Security Notes

This project is intended for educational, lab, and portfolio use.

Do not upload sensitive production logs, credentials, API keys, customer data, or licensed GeoIP databases to a public GitHub repository.

## License

MIT License. See `LICENSE`.
