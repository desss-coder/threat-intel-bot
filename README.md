# Automated Threat Intelligence Enrichment Bot for Alert Triage

**Developed by:** Desmond  
**Version:** 1.0  
**Date:** 2026

---

## Project Overview

The **Automated Threat Intelligence Enrichment Bot for Alert Triage** is a professional Security Operations Center (SOC) platform that receives Indicators of Compromise (IOCs) — including IP addresses, domains, URLs, hostnames, and file hashes (MD5, SHA1, SHA256) — and automatically enriches them using live Threat Intelligence APIs (VirusTotal and AbuseIPDB). The system generates analyst-friendly reports with threat scores, risk levels, AI analyst summaries, and actionable recommendations to help security analysts quickly triage alerts.

---

## Features

- **Real-time Threat Intelligence Enrichment** — Queries VirusTotal and AbuseIPDB APIs
- **Automated Threat Score Calculation** — Composite scoring engine (0–100 scale)
- **IOC Type Detection** — Automatic classification of IPs, domains, URLs, hashes
- **AI Analyst Summary Generation** — SOC-style natural language analysis
- **Interactive Dashboard** — Charts, gauges, maps, and statistics
- **ThreatBot Chat Assistant** — Conversational IOC analysis with commands
- **Batch CSV Analysis** — Upload and analyze hundreds of IOCs at once
- **Interactive Geolocation Map** — Leaflet.js world map with threat markers
- **Risk Gauge Speedometer** — Animated needle display for threat scores
- **Analyst Notes** — Add, edit, delete notes on each IOC analysis
- **Report Export** — PDF, CSV, and JSON downloadable reports
- **API Health Monitoring** — Real-time API status and response time tracking
- **Search History** — Filter, search, sort, and export lookup history
- **Analytics Dashboard** — Multiple chart types with threat trend visualization
- **Dark/Light Theme** — Configurable interface themes
- **Professional Login** — Animated cybersecurity-themed authentication page
- **Input Validation & Security** — XSS, SQL Injection, CSRF protection

---

## Technology Stack

| Category | Technologies |
|----------|-------------|
| Backend | Python, Flask, SQLAlchemy, SQLite |
| Frontend | HTML5, CSS3, Bootstrap 5, JavaScript, Jinja2 |
| Charts | Chart.js, Leaflet.js |
| APIs | VirusTotal v3, AbuseIPDB v2 |
| Libraries | Font Awesome, SweetAlert2, Animate.css, DataTables |
| Reports | ReportLab (PDF), CSV, JSON |
| Security | Input sanitization, parameterized queries, session-based auth |

---

## Folder Structure

```
threat-intel-bot/
├── app.py                  # Main application entry point
├── config.py               # Application configuration
├── requirements.txt        # Python dependencies
├── .env                    # Environment variables (API keys)
├── README.md               # This file
├── database/
│   ├── __init__.py         # SQLAlchemy db instance
│   └── threat_intel.db     # SQLite database (auto-created)
├── models/
│   ├── __init__.py         # Model imports
│   ├── user.py             # User model
│   ├── ioc.py              # IOC model
│   ├── note.py             # Analyst Note model
│   ├── search_history.py   # Search History model
│   └── api_log.py          # API Log model
├── routes/
│   ├── __init__.py
│   ├── auth.py             # Authentication routes
│   ├── dashboard.py        # Dashboard routes
│   ├── lookup.py           # IOC lookup routes
│   ├── batch.py            # Batch analysis routes
│   ├── reports.py          # Report generation routes
│   ├── history.py          # Search history routes
│   ├── map.py              # Geolocation map routes
│   ├── analytics.py        # Analytics data routes
│   ├── settings.py         # Settings routes
│   ├── bot.py              # ThreatBot chat routes
│   ├── about.py            # About page
│   └── notes.py            # Analyst notes routes
├── services/
│   ├── __init__.py
│   ├── virustotal.py       # VirusTotal API service
│   ├── abuseipdb.py        # AbuseIPDB API service
│   ├── threat_score.py     # Threat score engine
│   ├── geolocation.py      # Geolocation service
│   ├── report_generator.py # Report generation service
│   ├── ioc_validator.py    # IOC validation & classification
├── utils/
│   ├── __init__.py
│   └── helpers.py          # Utility helper functions
├── templates/
│   ├── base.html           # Base layout template
│   ├── login.html          # Login page
│   ├── dashboard.html      # Dashboard page
│   ├── lookup.html         # Threat Lookup page
│   ├── batch.html          # Batch Analysis page
│   ├── threat_map.html     # Interactive Threat Map
│   ├── bot.html            # ThreatBot Chat page
│   ├── reports.html        # Reports listing page
│   ├── report_detail.html  # Report detail page
│   ├── history.html        # Search History page
│   ├── analytics.html      # Analytics page
│   ├── settings.html       # Settings page
│   ├── about.html          # About page
├── static/
│   ├── css/
│   │   ├── style.css       # Main application styles
│   │   ├── login.css       # Login page styles
│   ├── js/
│   │   ├── main.js         # Main application JS
│   │   ├── login.js        # Login page animations
│   │   ├── lookup.js       # Lookup page JS
│   ├── images/
│   ├── uploads/            # CSV upload directory
│   ├── exports/            # Report export directory
```

---

## Environment Variables

Create a `.env` file in the project root with the following variables:

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
SECRET_KEY=a-random-secure-string
FLASK_ENV=development
DATABASE_PATH=database/threat_intel.db
```

**Important:** Never hardcode API keys. Always load them from the `.env` file.

- **VirusTotal API Key:** Obtain from [VirusTotal](https://www.virustotal.com/gui/sign-up)
- **AbuseIPDB API Key:** Obtain from [AbuseIPDB](https://www.abuseipdb.com/account/api)

---

## Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)
- Valid VirusTotal and AbuseIPDB API keys

### Steps

1. **Clone or download the project:**
   ```bash
   cd threat-intel-bot
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure API keys:**
   Edit the `.env` file and add your VirusTotal and AbuseIPDB API keys.

4. **Run the application:**
   ```bash
   python app.py
   ```

5. **Access the application:**
   Open your browser and navigate to `http://localhost:5000`

6. **Login:**
   Default credentials: `admin` / `admin123`

---

## Running the Project

```bash
# Start the application
python app.py

# The server will start on http://0.0.0.0:5000
```

The database is automatically created on first run. A default admin user is created with username `admin` and password `admin123`.

---

## API Configuration

### VirusTotal (v3 API)

- Endpoint: `https://www.virustotal.com/api/v3`
- Rate Limit: 4 requests per minute (free tier)
- Supports: IP, Domain, URL, File Hash lookups

### AbuseIPDB (v2 API)

- Endpoint: `https://api.abuseipdb.com/api/v2`
- Rate Limit: 1000 requests per day (free tier)
- Supports: IP address lookups only

---

## ThreatBot Commands

The ThreatBot chat interface accepts these commands:

- `analyze 8.8.8.8` — Analyze an IP address
- `check google.com` — Check a domain
- `scan d41d8cd98f00b204e9800998ecf8427e` — Scan a file hash
- `lookup https://example.com` — Look up a URL
- `inspect example.com` — Inspect a hostname
- `help` — Show available commands

---

## Threat Score Engine

The threat score is calculated on a 0–100 scale:

| Score Range | Risk Level | Color |
|-------------|-----------|-------|
| 0–20 | Low Risk | Green |
| 21–50 | Medium | Yellow |
| 51–80 | High | Orange |
| 81–100 | Critical | Red |

Scoring factors:
- VirusTotal malicious detections (0–40 points)
- VirusTotal suspicious detections (0–10 points)
- AbuseIPDB confidence score (0–30 points)
- VirusTotal reputation (0–10 points)
- AbuseIPDB total reports (0–10 points)

---

## Security

The application protects against:
- **SQL Injection** — SQLAlchemy ORM with parameterized queries
- **XSS** — Input sanitization and Jinja2 auto-escaping
- **CSRF** — Session-based authentication
- **Invalid File Uploads** — CSV-only validation
- **API Abuse** — Rate limiting and response time monitoring

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| API returns 401 | Check your API keys in the `.env` file |
| API returns 429 | Rate limit exceeded; wait and retry |
| Database not created | Run `python app.py` to auto-create tables |
| PDF export fails | Ensure `reportlab` is installed (`pip install reportlab`) |
| Charts not rendering | Check browser console for JavaScript errors |
| Login fails | Default credentials are `admin` / `admin123` |

---

## Future Improvements

- Add support for more Threat Intelligence APIs (Shodan, AlienVault OTX, MISP)
- Implement real-time alerting and notifications
- Add multi-user support with role-based access control
- Integrate SIEM systems (Splunk, QRadar, Sentinel)
- Add automated IOC blocking via firewall integration
- Implement ML-based anomaly detection for threat scoring
- Add Docker containerization for deployment
- Implement REST API for external integrations
- Add email/SMS notification system for critical alerts
- Implement webhook-based automated alert triage

---

## Credits

- **Designed & Developed by:** Desmond
- **Cybersecurity Student**
- **Project Owner:** Desmond
- **© 2026 Desmond. All Rights Reserved.**

---

## License

This project is developed as an end-of-semester cybersecurity project by Desmond. All rights reserved © 2026.
