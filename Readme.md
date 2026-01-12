# 🛡️ Eidolon Security Simulator

A unified **Proof-of-Concept (POC)** for consent-based email security simulation. Built using **FastAPI**, it simulates and audits secure email delivery, phishing awareness training, link click tracking, and controlled `.eml` header editing.

---

## 🚀 Features

### ✅ Consent-Based Email Dispatch
- Verifies recipient consent via internal registry
- Composes `.eml` with embedded tracking
- Adds training banners and safe metadata
- Link rewriting with internal redirector (`/c/{campaign}/{recipient}`)

### 🧠 Email Header Analysis
- Upload `.eml` or `.msg` files
- Extracts headers, `SPF`, `DKIM`, `DMARC`
- Flags missing security controls

### ✏️ Header and Body Editor
- Controlled edits to `Subject`, `From`, `Reply-To`, `To`, and others
- Rejects edits to sensitive headers (`DKIM`, `Received`, `Date`, etc.)
- Validates sender domain and recipient consent

### 🔗 Link Click Simulator
- Simulated link click landing page
- Tracks who clicked and when
- Displays educational content, notifies backend

---

## 📦 Installation

### 🔧 Requirements

- Python 3.10+
- [pip](https://pip.pypa.io/en/stable/)

### 📥 Setup

```bash
git clone https://github.com/your-org/eidolon-security-simulator.git
cd eidolon-security-simulator
pip install -r requirements.txt
If you don’t have a requirements.txt, create one:

fastapi
uvicorn
requests
python-multipart
email-validator

🧪 Running the App
uvicorn eidolon_simulator:app --reload --host 0.0.0.0 --port 8000


Optional environment variables:

CONSENT_REGISTRY_URL — Consent registry base URL (default: http://localhost:8000)

LINK_GATEWAY_BASE — Base URL for tracking clicks (default: http://localhost:8003)

OUTBOX_DIR — Directory to store .eml files (default: ./outbox)

ALLOWED_SENDER_DOMAINS — Comma-separated allowed sender domains (default: eidolon.local)

📘 API Overview
Endpoint	Method	Description
/send	POST	Dispatch training emails to recipients
/analyze	POST	Analyze uploaded .eml file for headers and auth results
/edit	POST	Edit allowed headers and body of uploaded .eml
/editable_headers	GET	List of allowed/forbidden headers for editing
/targets	POST	Register new target email with consent
/targets	GET	List all consented emails
/check	GET	Check if email is in consent registry
/c/{campaign}/{recipient}	GET	Simulated click event logger with visual feedback
🧰 Usage Tips

Run locally or containerize with Docker for safe sandbox use

Ideal for Red/Blue team simulations, awareness training, or secure .eml prototyping

All dispatched .eml files are saved to OUTBOX_DIR and can be sent manually if needed

🔐 Security Notes

This is a training and simulation tool, not for production mailing

Editing is restricted by design to prevent misuse

Always ensure outbound mail from .eml files is reviewed and authorized

🛠️ Development

Run with live reload:

uvicorn eidolon_simulator:app --reload


To format:

black eidolon_simulator.py


To lint:

flake8 eidolon_simulator.py

📄 License

MIT — © YourName / Team Eidolon