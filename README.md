# SENTRA Lite - Basic Cybersecurity Log Analyzer

A small web application for a BCA final-year mini-project. An administrator uploads
security log files, the app finds repeated failed logins with a fixed rule, and a
dashboard shows the results.

> All sample data is **synthetic**. Names and IP addresses in `sample_logs/` are fictional.
> Only test this app on your own computer.

## Features (version 1)

1. Administrator login with hashed passwords, sessions and CSRF protection
2. Security log upload (`.log` / `.txt`, max 2 MB) with validation
3. Line-by-line parsing and validation of every log entry
4. Rule-based detection: **5 or more failed logins from one IP within 10 minutes** creates an alert
5. Dashboard with statistics and three Chart.js charts
6. Alert list with filters and status management (Open / Reviewed / Closed)
7. SQLite database

Not included on purpose (future scope): AI/ML anomaly detection, advanced URL risk
analysis, threat-intelligence feeds, real-time monitoring, automated reports and notifications.

## Technology

| Part | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript, Chart.js |
| Backend | Python 3, Flask |
| Database | SQLite |
| Version control | Git and GitHub |

## Project structure

```
sentra-lite/
├── app.py                  routes (web pages) and security helpers
├── config.py               settings: paths, upload limits, detection rule
├── db.py                   opens the database, creates tables
├── create_admin.py         command-line tool that creates the admin account
├── requirements.txt        Python packages
├── database/schema.sql     table design (sentra.db is created from this)
├── services/
│   ├── log_parser.py       reads and validates log lines
│   ├── detector.py         the failed-login detection rule
│   ├── upload_validator.py checks file type, size, encoding
│   └── repository.py       every database query
├── templates/              HTML pages (Jinja)
├── static/css, static/js   styling and JavaScript (dashboard charts)
├── sample_logs/            synthetic demo logs and the script that makes them
├── tests/                  automated tests
└── uploads/                saved copies of uploaded logs (not committed)
```

## Set up on Windows (PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

# download Chart.js once (needed for the dashboard charts)
Invoke-WebRequest -Uri "https://cdn.jsdelivr.net/npm/chart.js" -OutFile "static\js\chart.umd.js"

python create_admin.py        # choose a username and a password of 8+ characters
python app.py
```

Open http://127.0.0.1:5000 and log in.

## Try it

1. Log in, open **Upload Logs**, upload `sample_logs\sample_attack.log`.
2. Open **Alerts**: three alerts appear (High, Medium, Low). Change a status.
3. Open **Dashboard**: statistics and charts.
4. Upload `sample_logs\sample_normal.log`: no alerts are created.

## Run the tests

```powershell
python -m unittest discover tests -v
```

## Security measures

- Passwords hashed with scrypt and a random salt (Werkzeug)
- Parameterized SQL queries everywhere (no SQL injection)
- CSRF token on every form; Jinja auto-escaping (no XSS from log content)
- Upload checks: extension, size, UTF-8 text, no binary data, line limit, random stored name
- Admin pages protected by `login_required`; sessions cleared on login and logout
- Safe error pages (no technical details shown)
- Security headers: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, no-store caching

## Limitations

- One administrator role and no password reset
- No login attempt limit on the admin login page
- Detection rule is fixed (not learned) and reports one alert per IP per file
- Only the two event types LOGIN_SUCCESS and LOGIN_FAILED are understood
- SQLite supports only one writer at a time, so it is not meant for many users
- Flask's built-in server is for development only
