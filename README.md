# AI Digital Footprint Analyzer v2

A full-stack **Flask Cybersecurity Console** that evaluates your digital footprint, detects phishing URLs and emails, audits password strength and breach exposure, inspects domain email spoofing protection (`MX` / `SPF` / `DMARC`), and generates branded executive PDF audit reports.

Built with a unified **Deep Slate SOC Dark UI** and works **out of the box with zero required API keys**.

## Key Features

- **Unified Security Posture Dashboard (`0–100`, Grade `A+`–`F`):** Aggregates risk assessments, password audits, URL scans, breach exposure, and phishing checks into one live score with a prioritized Action Plan.
- **Multi-Engine URL Threat Scanner:** Combines a trained 18-feature `RandomForest` phishing classifier, brand typosquatting/homograph detection, live DNS & SSL/TLS certificate inspection, HTTP security headers grading (`A`–`F`), and optional Google Safe Browsing v4 lookup.
- **Password Auditor & Generator:** Shannon entropy, offline GPU crack-time estimate, weak/pattern detection, privacy-preserving **Have I Been Pwned k-anonymity** check (only sends the first 5 chars of the SHA-1 hash), and cryptographic password generator.
- **Digital Footprint Hub:**
  - Live **MX / SPF / DMARC** email spoofing posture checker (via DNS-over-HTTPS)
  - Passive public **username exposure scanner** across 8 developer & community platforms
- **Email Breach Monitor:** Live XposedOrNot API lookup with local SQLite fallback and recovery steps.
- **Explainable Phishing NLP Analyzer:** Upgraded bigram TF-IDF + LogisticRegression model that highlights social-engineering tactics and automatically scans embedded URLs.
- **Context-Aware AI Assistant:** Reads your real posture score, flagged URLs, and top remediation item from SQLite (optional `GEMINI_API_KEY` upgrade).
- **Executive Audit PDF Report:** Branded multi-section ReportLab PDF with score gauge bar, KPI strip, category breakdown chart, action roadmap, and recent URL scan table.

## Tech Stack

- **Backend:** Python, Flask (Blueprints + Application Factory), SQLite, Werkzeug (`scrypt` password hashing), CSRF protection
- **ML / NLP:** scikit-learn (`RandomForestClassifier`, `RandomForestRegressor`, `TfidfVectorizer`, `LogisticRegression`), pandas, numpy
- **Reporting & UI:** ReportLab, Chart.js, Font Awesome, custom Deep Slate SOC CSS/JS

## Project Structure

```text
app.py                  # Flask application factory & CSRF/security middleware
config.py               # .env loader, SQLite initialization & scan logging
blueprints/             # auth, dashboard, scanners, assistant, reports
services/               # url_scanner, password_auditor, footprint_scanner, phishing_analyzer, posture_engine, assistant, pdf_report
scripts/                # train_url_model.py, train_phishing_v2.py
models/                 # Trained ML/NLP .pkl artifacts
templates/              # Unified SOC UI Jinja2 templates
static/css/soc.css      # Deep Slate SOC Dark design system
static/js/soc.js        # Shared sidebar, toasts, tabs & loading states
```

## Run Locally

```bash
git clone https://github.com/prathamesh-Btech/ai-digital-footprint-analyzer.git
cd ai-digital-footprint-analyzer
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### Optional Environment Variables

Copy `.env.example` to `.env` if you want to customize secrets or connect optional external APIs:

```env
FLASK_SECRET=your_random_secret
GOOGLE_SAFE_BROWSING_API_KEY=your_key   # optional
GEMINI_API_KEY=your_key                 # optional
```

### Retrain ML Models (Optional)

```bash
python scripts/train_url_model.py
python scripts/train_phishing_v2.py
```

## Deploy Live on Render

1. Push this repository to GitHub.
2. Create a new **Web Service** on [Render](https://render.com) connected to your repo.
3. Build command: `pip install -r requirements.txt`
4. Start command: `gunicorn app:app`
5. Add `FLASK_SECRET` in Render's Environment Variables.

> **Disclaimer:** Built for educational and defensive security awareness purposes only. Use only on domains, emails, and handles you own or have permission to check.
