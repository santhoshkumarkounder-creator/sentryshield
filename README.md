# 🛡️ SentryShield

**A web-based intrusion-detection dashboard.**

> Built by **Santhoshkumar** — [github.com/santhoshkumarkounder-creator](https://github.com/santhoshkumarkounder-creator)

SentryShield turns raw server logs into a live security console. You log in,
upload a Linux SSH auth log or an Apache/Nginx access log, and the app parses
it, runs a detection engine over it, stores the findings in a database, and
shows you a dashboard of alerts — severity breakdown, top offending IPs, and a
searchable history of everything it has seen.

It's the web-application evolution of my CLI tool
[SentryLog](https://github.com/santhoshkumarkounder-creator/sentrylog): the same
detection engine, now wrapped in a Flask backend, a SQLite database, user
authentication, and a browser UI.

![SentryShield dashboard](docs/dashboard.png)

## What it demonstrates

| Area | In this project |
|------|-----------------|
| Backend web development | Flask app with routing, sessions, file uploads |
| Databases | SQLite schema (users, uploads, events, alerts) with parameterised SQL |
| Authentication | Login/logout, salted password hashing (never plaintext), protected routes |
| Security engineering | Six detection rules for brute-force, spraying, compromise, web scans |
| Frontend | Server-rendered templates, Chart.js visualisations, client-side filtering |

## Detections

Brute-force SSH, password spraying, **successful login after a brute-force
burst** (a compromise indicator, flagged critical), web directory enumeration,
sensitive-path probing (`.env`, `.git`, `/wp-admin`…), and statistical traffic
outliers.

## Quick start

```bash
# 1. Install the one dependency
pip install flask

# 2. Create the database and a default admin account
python seed.py                 # -> username: admin  password: admin123

# 3. Run the server
python app.py                  # http://127.0.0.1:5000
```

Open the URL, log in with `admin` / `admin123`, then click **Load demo** to fill
the dashboard with pre-built attack logs — or **Upload log** to analyse your own.

Set your own credentials instead: `python seed.py yourname yourpassword`.

## Project structure

```
sentryshield/
├── app.py              # Flask routes: login, dashboard, upload, results, demo
├── seed.py             # create DB + default user
├── db.py               # SQLite schema and query helpers
├── detection/          # detection engine (parsers + rules, reused from SentryLog)
│   ├── parsers.py
│   └── detectors.py
├── templates/          # Jinja2 pages (base, login, dashboard, upload, results)
├── static/style.css    # dark security-console theme
└── sample_logs/        # demo logs with embedded attacks
```

## How it works

An uploaded file is decoded and streamed through `detection.parse_lines`, which
turns each recognised log line into a structured event. Those events flow into
the rule functions in `detection/detectors.py`, each a pure `events -> alerts`
function. The app writes the events and alerts to SQLite via `db.save_analysis`,
then every dashboard view is a read query against that database — so history
persists across sessions and restarts.

## Security notes

Passwords are stored only as salted hashes (Werkzeug's `generate_password_hash`).
All SQL uses parameterised queries, so uploaded content can't inject. Uploads are
capped at 8 MB and analysed in memory — nothing is executed and nothing leaves
your machine. The bundled dev server and default password are for local demo use;
a real deployment would use a WSGI server, a secret key from the environment, and
per-user registration.

## License

MIT — see [LICENSE](LICENSE).
