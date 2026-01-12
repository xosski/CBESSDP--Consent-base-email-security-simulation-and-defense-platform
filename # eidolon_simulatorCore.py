# eidolon_simulator.py - Core POC for Consent-Based Email Security Simulation

from flask import Flask, request, render_template_string, redirect, url_for
from email.parser import BytesParser
from email.policy import default
import os
from datetime import datetime
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr
from typing import Dict
import os
import re
import time
import json
from pathlib import Path
from email.message import EmailMessage
import requests
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr
from fastapi import FastAPI, File, UploadFile, HTTPException
from email import policy
from email.parser import BytesParser
import html
from urllib.parse import urlparse, parse_qs, unquote
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

app = FastAPI(title="Eidolon Link Gateway (POC)")

TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Eidolon Training Click</title>
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' 'unsafe-inline'">
</head>
<body style="font-family: system-ui, sans-serif; margin: 2rem;">
  <div style="padding:10px;background:#e6f7ff;border:1px solid #91d5ff;color:#003a8c;margin-bottom:12px;">
    <strong>[TRAINING]</strong> You clicked a simulated link. No real account or data was affected.
  </div>
  <h2>Why was this a test?</h2>
  <ul>
    <li>To build safe click-detection and awareness muscle memory.</li>
    <li>Review cues: sender, domain, link preview, urgency language.</li>
  </ul>
  <h3>Original URL (for education only)</h3>
  <code>{orig}</code>
  <p style="margin-top: 1rem;">
    Next: read the quick guide on identifying social engineering cues.
  </p>
</body>
</html>
"""

@app.get("/c/{campaign_id}/{recipient}", response_class=HTMLResponse)
async def clicked(campaign_id: str, recipient: str, request: Request):
    # Log to stdout as audit stub; in production, send to Audit Core
    qs = parse_qs(urlparse(str(request.url)).query)
    orig = html.escape(unquote(qs.get("orig", ["unknown"])[0]))
    print({
        "event": "link_click",
        "campaign_id": campaign_id,
        "recipient": recipient,
        "original_url": orig
    })
    return HTMLResponse(TEMPLATE.format(orig=orig))

app = FastAPI(title="Eidolon Header Analyzer (POC)")

def parse_auth_results(val: str) -> dict:
    # Minimal parsing for SPF/DKIM/DMARC hints from Authentication-Results
    out = {}
    if not val:
        return out
    parts = [p.strip() for p in val.split(";")]
    for p in parts:
        if p.lower().startswith("spf="):
            out["spf"] = p.split("=", 1)[1]
        if p.lower().startswith("dkim="):
            out["dkim"] = p.split("=", 1)[1]
        if p.lower().startswith("dmarc="):
            out["dmarc"] = p.split("=", 1)[1]
    return out

@app.post("/analyze")
async def analyze(file: UploadFile = File(...)):
    if not file.filename.lower().endswith((".eml", ".txt", ".msg")):
        raise HTTPException(status_code=400, detail="Upload a raw RFC822 .eml/.msg")
    content = await file.read()
    try:
        msg = BytesParser(policy=policy.default).parsebytes(content)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Parse error: {e}")

    headers = {k: v for (k, v) in msg.items()}
    received = msg.get_all("Received", [])
    authres_all = msg.get_all("Authentication-Results", []) or []
    auth = {}
    for ar in authres_all:
        auth.update(parse_auth_results(ar))

    return {
        "subject": msg.get("Subject"),
        "from": msg.get("From"),
        "to": msg.get("To"),
        "date": msg.get("Date"),
        "received_hops": received,
        "authentication_results": auth,
        "suspicion_signals": {
            "missing_spf": "spf" not in auth,
            "missing_dkim": "dkim" not in auth,
            "missing_dmarc": "dmarc" not in auth,
        }
    }
CONSENT_URL = os.getenv("CONSENT_REGISTRY_URL", "http://localhost:8000")
OUTBOX_DIR = Path(os.getenv("OUTBOX_DIR", "./outbox"))
LINK_GATEWAY = os.getenv("LINK_GATEWAY_BASE", "http://localhost:8003")

OUTBOX_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Eidolon Email Dispatcher (POC)")

class DispatchRequest(BaseModel):
    recipients: list[EmailStr]
    subject: str
    html_body: str
    campaign_id: str = "demo-campaign"
    template_name: str = "demo-template"

WATERMARK_BANNER = """
<div style="padding:10px;background:#fffae6;border:1px solid #f0d000;color:#6b5600;font-family:sans-serif;margin-bottom:12px;">
<strong>[TRAINING]</strong> This is a simulated security-awareness message. No action will affect real accounts.
</div>
"""

A_TAG_PATTERN = re.compile(r'(<a\s[^>]*href=[\'"])([^\'"]+)([\'"][^>]*>)', re.IGNORECASE)

def rewrite_links(html: str, campaign_id: str, recipient: str) -> str:
    def repl(match):
        prefix, original_url, suffix = match.groups()
        # POC: never redirect externally; send to internal training page
        safe_url = f"{LINK_GATEWAY}/c/{campaign_id}/{recipient}"
        # Retain original URL as a query param for display/logging only
        return f'{prefix}{safe_url}?orig={requests.utils.quote(original_url, safe="")}{suffix}'
    return A_TAG_PATTERN.sub(repl, html)

def build_email(req: DispatchRequest, recipient: str) -> EmailMessage:
    msg = EmailMessage()
    subj = req.subject if req.subject.strip().startswith("[TRAINING]") else f"[TRAINING] {req.subject}"
    msg["Subject"] = subj
    msg["To"] = recipient
    msg["From"] = "training@eidolon.local"
    safe_html = WATERMARK_BANNER + rewrite_links(req.html_body, req.campaign_id, recipient)
    msg.set_content("This is a training simulation. View in an HTML-capable client.")
    msg.add_alternative(safe_html, subtype="html")
    # Minimal headers to aid analysis education
    msg["X-Eidolon-Template"] = req.template_name
    msg["X-Eidolon-Campaign"] = req.campaign_id
    msg["X-Eidolon-Classification"] = "training"
    return msg

def ensure_consent(email: str):
    r = requests.get(f"{CONSENT_URL}/check", params={"email": email}, timeout=5)
    if r.status_code != 200:
        raise HTTPException(status_code=403, detail=f"Recipient not consented: {email}")

@app.post("/send")
def send(req: DispatchRequest):
    if not req.recipients:
        raise HTTPException(status_code=400, detail="No recipients provided")
    written = []
    for rcpt in req.recipients:
        ensure_consent(rcpt)
        msg = build_email(req, rcpt)
        ts = int(time.time() * 1000)
        path = OUTBOX_DIR / f"{rcpt.replace('@', '_at_')}-{ts}.eml"
        with open(path, "wb") as f:
            f.write(bytes(msg))
        # Log to stdout as audit stub
        print(json.dumps({
            "event": "email_queued",
            "recipient": rcpt,
            "campaign_id": req.campaign_id,
            "template": req.template_name,
            "path": str(path)
        }))
        written.append(str(path))
    return {"status": "ok", "written": written}
app = FastAPI(title="Eidolon Consent Registry (POC)")

class TargetIn(BaseModel):
    email: EmailStr
    active: bool = True

class TargetOut(BaseModel):
    email: EmailStr
    consented_at: str
    active: bool

# In-memory consent store (POC). Replace with DB in production.
CONSENTS: Dict[str, TargetOut] = {}

@app.post("/targets", response_model=TargetOut)
def add_target(target: TargetIn):
    now = datetime.utcnow().isoformat() + "Z"
    record = TargetOut(email=target.email, consented_at=now, active=target.active)
    CONSENTS[target.email.lower()] = record
    return record

@app.get("/targets", response_model=list[TargetOut])
def list_targets():
    return list(CONSENTS.values())

@app.get("/check", response_model=TargetOut)
def check(email: EmailStr):
    rec = CONSENTS.get(email.lower())
    if not rec or not rec.active:
        raise HTTPException(status_code=404, detail="Not consented/active")
    return rec
app = Flask(__name__)

# Simulated consent registry
CONSENTED_EMAILS = {"alice@example.com", "bob@secure.org"}

# HTML Template for displaying email headers
HTML_TEMPLATE = '''
<!doctype html>
<title>Email Header Analyzer</title>
<h2>Parsed Email Headers</h2>
<table border=1 cellpadding=5>
  {% for k, v in headers.items() %}
    <tr><th align="left">{{ k }}</th><td>{{ v }}</td></tr>
  {% endfor %}
</table>
<a href="/">Upload Another</a>
'''

@app.route('/')
def index():
    return '''
    <h1>Eidolon Email Header Analyzer</h1>
    <form method="POST" action="/analyze" enctype="multipart/form-data">
        <label>Select .eml file:</label><br>
        <input type="file" name="email_file" required><br><br>
        <input type="submit" value="Analyze Email">
    </form>
    '''

@app.route('/analyze', methods=['POST'])
def analyze_email():
    uploaded_file = request.files['email_file']
    if uploaded_file.filename.endswith('.eml'):
        msg = BytesParser(policy=default).parse(uploaded_file.stream)
        headers = dict(msg.items())
        return render_template_string(HTML_TEMPLATE, headers=headers)
    return 'Invalid file format. Please upload a .eml file.', 400

if __name__ == '__main__':
    app.run(debug=True, port=5000)
