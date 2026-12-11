# SentinelAI — Synthetic Investigation Dataset

SentinelAI is an autonomous multi-agent system that investigates cybersecurity alerts.
This repository contains the **synthetic dataset** it is tested on: a small simulated
company, two weeks of activity, several hidden investigation cases, and a separate
answer key for evaluation.

> ⚠️ **All data is simulated.** IP addresses use reserved documentation ranges
> (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and private `10.x.x.x`
> addresses. Domains use the reserved `.example` TLD (RFC 2606). The threat-intelligence
> records are fabricated and are **not** real-world indicators.

---

## Folder structure

```
SentinelAI/
├── data/                         # evidence the agents MAY read
│   ├── users.csv                 # employees and their normal location
│   ├── devices.csv               # registered devices
│   ├── auth_logs.csv             # logins, MFA, logouts, failures
│   ├── user_activity.csv         # file / app / admin actions per session
│   ├── security_alerts.csv       # detection-rule alerts
│   ├── threat_intelligence.json  # SIMULATED IP / domain / hash reputation
│   └── historical_incidents.json # past cases (also used for RAG)
├── evaluation/                   # answer key — agents must NEVER read this
│   ├── evaluation_ground_truth.json
│   └── evaluate_log_agent.py
├── database/
│   ├── database_schema.sql       # table definitions and rules
│   └── sentinel.db               # generated SQLite database
├── agents/
│   ├── tools.py                  # read-only database tools for agents
│   ├── test_tools.py
│   └── log_investigation_agent.py
├── scripts/
│   ├── setup_database.py         # create an empty database and self-test
│   ├── generate_data.py          # build all data files (fixed seed)
│   ├── load_database.py          # load /data into sentinel.db
│   └── query.py                  # run SQL from the command line
└── README.md
```

## Quick start (Windows)

Requires Python 3.10+. No extra packages are needed for the dataset.

```
cd C:\Users\<you>\OneDrive\Desktop\SentinelAI
python scripts\generate_data.py
python scripts\load_database.py
python -m agents.test_tools
python -m agents.log_investigation_agent USR-1042 2026-11-25T00:00:00Z 2026-11-26T23:59:59Z
python -m evaluation.evaluate_log_agent
```

Use `py` instead of `python` if `python` is not recognised.

## Dataset summary

| File | Records | Key relationships |
|---|---|---|
| users.csv | 20 | `user_id` is referenced by every log table |
| devices.csv | 30 | `assigned_user_id → users.user_id` |
| auth_logs.csv | 404 | `user_id → users`, `device_id → devices`, `session_id` links to activity |
| user_activity.csv | 431 | `session_id` ties each action to its login |
| security_alerts.csv | 12 | `associated_event_ids` → auth / activity IDs (unpacked into `alert_evidence`) |
| threat_intelligence.json | 24 | matched to logs by IP / domain value (no match = *unknown*, not *safe*) |
| historical_incidents.json | 10 | standalone knowledge for the RAG agent |

Period: 14–27 November 2026. All timestamps are UTC (`YYYY-MM-DDTHH:MM:SSZ`);
the simulated company works in India time (UTC+05:30).

## Investigation cases

The data contains three main cases and three decoys (alerts that look suspicious
but have an innocent explanation). Case details and expected answers are in
`evaluation/evaluation_ground_truth.json` only.

| ID | Starting point given to SentinelAI |
|---|---|
| S1 | Review activity of USR-1007 on 2026-11-25 |
| S2 | Investigate alerts for USR-1023 on 2026-11-24 |
| S3 | Investigate overnight alerts on 2026-11-25 involving USR-1042 and 203.0.113.77 |
| D1–D3 | Investigate alerts ALR-0001, ALR-0002, ALR-0003 |

The evidence is intentionally ambiguous in places. A good investigation separates
**confirmed facts** (what the logs prove) from **possibilities** (what they suggest).

## Keeping the answer key hidden

- `load_database.py` reads only `/data`. The answer key never enters `sentinel.db`.
- Agents access data only through `agents/tools.py`, which opens the database **read-only**.
- Do **not** index this README or the `/evaluation` folder into the RAG vector store.

## Regenerating the data

`generate_data.py` uses `SEED = 42`, so every run produces identical files.
Change the seed for a different but equally consistent dataset, then re-run
`load_database.py`.

## Tech stack (full project)

Python · SQLite · LangGraph · Gemini API · ChromaDB · Sentence Transformers · MCP · Streamlit
