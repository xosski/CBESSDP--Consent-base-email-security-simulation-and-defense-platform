# eidolon_simulator.py - Unified POC for Consent-Based Email Security Simulation

from fastapi import FastAPI, UploadFile, File, HTTPException, Request
from pydantic import BaseModel, EmailStr
from fastapi.responses import HTMLResponse
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
from urllib.parse import urlparse, parse_qs, unquote
from pathlib import Path
import html
import requests
import re
import time
import json
import os
from typing import Dict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import quote
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr

import requests
from fastapi import FastAPI, File, UploadFile, HTTPException, Form
from fastapi.responses import JSONResponse

app = FastAPI(title="Eidolon Header Editor (POC)")

# Environment / configuration
CONSENT_URL = os.getenv("CONSENT_REGISTRY_URL", "http://localhost:8000")
OUTBOX_DIR = Path(os.getenv("OUTBOX_DIR", "./outbox"))
LINK_GATEWAY = os.getenv("LINK_GATEWAY_BASE", "http://localhost:8003")
ALLOWED_SENDER_DOMAINS = set(
    d.strip().lower() for d in os.getenv("ALLOWED_SENDER_DOMAINS", "eidolon.local").split(",")
)

OUTBOX_DIR.mkdir(parents=True, exist_ok=True)

# Guardrails: only allow edits to these headers
ALLOWED_EDIT_HEADERS = {
    "Subject",
    "From",
    "Reply-To",
    "To",
    "X-Eidolon-Template",
    "X-Eidolon-Campaign",
    "X-Eidolon-Classification",
    "List-Unsubscribe",
    "X-Training-Note"
}

# Headers we explicitly forbid editing
FORBIDDEN_HEADERS = {
    "Received",
    "Return-Path",
    "DKIM-Signature",
    "Authentication-Results",
    "Message-ID",
    "Date",
    "Sender",
    "Resent-From",
    "Resent-To",
    "Resent-Date",
    "Bcc",
    "Cc"  # keep scope tight for POC
}

WATERMARK_BANNER = """
<div style="padding:10px;background:#fffae6;border:1px solid #f0d000;color:#6b5600;font-family:sans-serif;margin-bottom:12px;">
<strong>[TRAINING]</strong> This is a simulated security-awareness message. No action will affect real accounts.
</div>
"""

A_TAG_PATTERN = re.compile(r'(<a\s[^>]*href=[\'"])([^\'"]+)([\'"][^>]*>)', re.IGNORECASE)

def rewrite_links(html: str, campaign_id: str, recipient: str) -> str:
    def repl(match):
        prefix, original_url, suffix = match.groups()
        safe_url = f"{LINK_GATEWAY}/c/{campaign_id}/{recipient}"
        return f'{prefix}{safe_url}?orig={quote(original_url, safe="")}{suffix}'
    return A_TAG_PATTERN.sub(repl, html)

def ensure_training_subject(subject: str) -> str:
    subject = subject or ""
    return subject if subject.strip().startswith("[TRAINING]") else f"[TRAINING] {subject}"

def require_sender_domain(addr: str):
    name, email = parseaddr(addr or "")
    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="Invalid From address")
    domain = email.split("@", 1)[1].lower()
    if domain not in ALLOWED_SENDER_DOMAINS:
        raise HTTPException(
            status_code=400,
            detail=f"From domain '{domain}' not permitted. Allowed: {', '.join(sorted(ALLOWED_SENDER_DOMAINS))}"
        )

def ensure_consent_for_recipients(header_val: str):
    # Validate each recipient against Consent Registry
    addrs = [email for _, email in getaddresses([header_val or ""]) if email]
    if not addrs:
        raise HTTPException(status_code=400, detail="No valid recipient addresses found")
    for rcpt in addrs:
        r = requests.get(f"{CONSENT_URL}/check", params={"email": rcpt}, timeout=5)
        if r.status_code != 200:
            raise HTTPException(status_code=403, detail=f"Recipient not consented/active: {rcpt}")

def apply_allowed_header_edits(msg: EmailMessage, edits: Dict[str, str]) -> List[Dict[str, str]]:
    edit_log = []
    for hdr, new_val in (edits or {}).items():
        if hdr in FORBIDDEN_HEADERS:
            raise HTTPException(status_code=400, detail=f"Editing header '{hdr}' is forbidden")
        if hdr not in ALLOWED_EDIT_HEADERS:
            raise HTTPException(status_code=400, detail=f"Header '{hdr}' cannot be edited in POC")
        old_val = msg.get(hdr)

        # Per-header validations
        if hdr == "From":
            require_sender_domain(new_val)
        if hdr == "To":
            ensure_consent_for_recipients(new_val)
        if hdr == "List-Unsubscribe":
            # Force internal gateway only
            if "http" in (new_val or "").lower() and LINK_GATEWAY not in new_val:
                raise HTTPException(status_code=400, detail="List-Unsubscribe must point to internal Link Gateway")

        # Apply edit
        if hdr == "Subject":
            msg.replace_header("Subject", ensure_training_subject(new_val) if old_val is not None else ensure_training_subject(new_val))
        else:
            if old_val is None:
                msg[hdr] = new_val
            else:
                msg.replace_header(hdr, new_val)

        edit_log.append({"header": hdr, "old": old_val, "new": new_val})

    # Always enforce classification marker
    existing_class = msg.get("X-Eidolon-Classification")
    if existing_class != "training":
        if existing_class is None:
            msg["X-Eidolon-Classification"] = "training"
        else:
            msg.replace_header("X-Eidolon-Classification", "training")
        edit_log.append({"header": "X-Eidolon-Classification", "old": existing_class, "new": "training"})

    # Ensure Subject watermark if no Subject edit supplied
    if "Subject" not in (edits or {}):
        subj = msg.get("Subject")
        if not subj or not subj.strip().startswith("[TRAINING]"):
            new_subj = ensure_training_subject(subj or "")
            if subj is None:
                msg["Subject"] = new_subj
            else:
                msg.replace_header("Subject", new_subj)
            edit_log.append({"header": "Subject", "old": subj, "new": new_subj})

    return edit_log

def update_body(msg: EmailMessage, body_text: str | None, body_html: str | None) -> Tuple[bool, bool]:
    text_changed = False
    html_changed = False

    if body_text is None and body_html is None:
        return text_changed, html_changed

    # Extract campaign and recipient for link rewriting context
    campaign_id = msg.get("X-Eidolon-Campaign") or "edited-campaign"
    # The "To" header is used to derive recipient context for link rewrite
    _, recipient_email = parseaddr(msg.get("To") or "")

    if body_html is not None:
        safe_html = WATERMARK_BANNER + rewrite_links(body_html, campaign_id, recipient_email or "recipient")
        # Replace or add HTML alternative
        if msg.is_multipart():
            # Find and replace HTML part; if not found, add one
            found = False
            for part in msg.iter_parts():
                ctype = part.get_content_type()
                if ctype == "text/html":
                    part.set_content(safe_html, subtype="html")
                    found = True
                    break
            if not found:
                msg.add_alternative(safe_html, subtype="html")
        else:
            # Build multipart alternative with text + html
            base_text = body_text or "This is a training simulation. View in an HTML-capable client."
            msg.set_content(base_text)
            msg.add_alternative(safe_html, subtype="html")
        html_changed = True

    if body_text is not None:
        # If multipart, update the text/plain part; else set content
        if msg.is_multipart():
            found = False
            for part in msg.iter_parts():
                if part.get_content_type() == "text/plain":
                    part.set_content(body_text)
                    found = True
                    break
            if not found:
                # add a text alternative ahead of html if exists
                msg.set_content(body_text)
        else:
            msg.set_content(body_text)
        text_changed = True

    return text_changed, html_changed

def add_edit_markers(msg: EmailMessage, edit_log: List[Dict[str, str]]):
    msg["X-Eidolon-Edited"] = "true"
    # Truncate log to keep headers small; full log printed to stdout
    log_str = json.dumps(edit_log, ensure_ascii=False)
    if len(log_str) > 512:
        log_str = log_str[:509] + "...}"
    msg["X-Eidolon-Edit-Log"] = log_str

@app.get("/editable_headers")
def editable_headers():
    return {
        "allowed": sorted(ALLOWED_EDIT_HEADERS),
        "forbidden": sorted(FORBIDDEN_HEADERS),
        "notes": {
            "From": f"Must be in allowed sender domains: {', '.join(sorted(ALLOWED_SENDER_DOMAINS))}",
            "To": "All recipients must exist and be active in Consent Registry",
            "Subject": "Automatically prepended with [TRAINING] if absent",
            "List-Unsubscribe": "Must point only to internal Link Gateway",
            "X-Eidolon-Classification": "Forced to 'training'",
        }
    }

@app.post("/edit")
async def edit_eml(
    file: UploadFile = File(...),
    headers_json: str = Form(default="{}"),
    body_text: str = Form(default=None),
    body_html: str = Form(default=None)
):
    if not file.filename.lower().endswith((".eml", ".txt", ".msg")):
        raise HTTPException(status_code=400, detail="Upload a raw RFC822 .eml/.msg")
    content = await file.read()
    try:
        msg = BytesParser(policy=policy.default).parsebytes(content)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Parse error: {e}")

    try:
        edits = json.loads(headers_json or "{}")
        if not isinstance(edits, dict):
            raise ValueError("headers_json must be an object")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid headers_json: {e}")

    # Apply safe header edits
    edit_log = apply_allowed_header_edits(msg, edits)

    # Update body with safety controls
    txt_changed, html_changed = update_body(msg, body_text, body_html)
    if txt_changed or html_changed:
        edit_log.append({"body_text_changed": txt_changed, "body_html_changed": html_changed})

    # Add edit markers
    add_edit_markers(msg, edit_log)

    # Write to outbox
    ts = int(time.time() * 1000)
    out_path = OUTBOX_DIR / f"edited-{file.filename.replace('@', '_at_')}-{ts}.eml"
    with open(out_path, "wb") as f:
        f.write(bytes(msg))

    # Audit to stdout (stub)
    print(json.dumps({
        "event": "eml_edited",
        "source_filename": file.filename,
        "out_path": str(out_path),
        "edits": edit_log
    }))

    return JSONResponse({
        "status": "ok",
        "written": str(out_path),
        "summary": {
            "headers_changed": [e for e in edit_log if "header" in e],
            "body_text_changed": txt_changed,
            "body_html_changed": html_changed
        }
    })
# === CONFIGURATION ===
CONSENT_REGISTRY_URL = os.getenv("CONSENT_REGISTRY_URL", "http://localhost:8000")
OUTBOX_DIR = Path(os.getenv("OUTBOX_DIR", "./outbox"))
LINK_GATEWAY = os.getenv("LINK_GATEWAY_BASE", "http://localhost:8003")
OUTBOX_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Eidolon Security Simulator")

# === MODULE: HEADER ANALYZER ===

def parse_auth_results(val: str) -> dict:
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

# === MODULE: LINK CLICK SIMULATOR ===

LINK_TEMPLATE = """
<!doctype html><html><head><meta charset="utf-8" />
<title>Eidolon Training Click</title></head>
<body style="font-family: system-ui; margin: 2rem;">
<div style="padding:10px;background:#e6f7ff;border:1px solid #91d5ff;color:#003a8c;">
<strong>[TRAINING]</strong> You clicked a simulated link.
</div>
<h2>Why was this a test?</h2>
<ul>
<li>To build safe awareness muscle memory.</li>
<li>Review cues: sender, domain, urgency.</li>
</ul>
<code>{orig}</code>
</body></html>
"""

@app.get("/c/{campaign_id}/{recipient}", response_class=HTMLResponse)
async def clicked(campaign_id: str, recipient: str, request: Request):
    qs = parse_qs(urlparse(str(request.url)).query)
    orig = html.escape(unquote(qs.get("orig", ["unknown"])[0]))
    print({"event": "link_click", "recipient": recipient, "original_url": orig})
    return HTMLResponse(LINK_TEMPLATE.format(orig=orig))

# === MODULE: EMAIL DISPATCHER ===

class DispatchRequest(BaseModel):
    recipients: list[EmailStr]
    subject: str
    html_body: str
    campaign_id: str = "demo-campaign"
    template_name: str = "demo-template"

WATERMARK_BANNER = """
<div style="padding:10px;background:#fffae6;border:1px solid #f0d000;color:#6b5600;">
<strong>[TRAINING]</strong> Simulated security-awareness message.
</div>
"""

A_TAG_PATTERN = re.compile(r'(<a\s[^>]*href=[\'"])([^\'"]+)([\'"][^>]*>)', re.IGNORECASE)

def rewrite_links(html: str, campaign_id: str, recipient: str) -> str:
    def repl(match):
        prefix, original_url, suffix = match.groups()
        safe_url = f"{LINK_GATEWAY}/c/{campaign_id}/{recipient}"
        return f'{prefix}{safe_url}?orig={requests.utils.quote(original_url)}{suffix}'
    return A_TAG_PATTERN.sub(repl, html)

def build_email(req: DispatchRequest, recipient: str) -> EmailMessage:
    msg = EmailMessage()
    subj = req.subject if req.subject.startswith("[TRAINING]") else f"[TRAINING] {req.subject}"
    msg["Subject"] = subj
    msg["To"] = recipient
    msg["From"] = "training@eidolon.local"
    safe_html = WATERMARK_BANNER + rewrite_links(req.html_body, req.campaign_id, recipient)
    msg.set_content("This is a training simulation. View in HTML.")
    msg.add_alternative(safe_html, subtype="html")
    msg["X-Eidolon-Template"] = req.template_name
    msg["X-Eidolon-Campaign"] = req.campaign_id
    msg["X-Eidolon-Classification"] = "training"
    return msg

def ensure_consent(email: str):
    r = requests.get(f"{CONSENT_REGISTRY_URL}/check", params={"email": email}, timeout=5)
    if r.status_code != 200:
        raise HTTPException(status_code=403, detail=f"Not consented: {email}")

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
        print(json.dumps({"event": "email_queued", "rcpt": rcpt, "path": str(path)}))
        written.append(str(path))
    return {"status": "ok", "written": written}

# === MODULE: CONSENT REGISTRY (IN-MEMORY) ===

class TargetIn(BaseModel):
    email: EmailStr
    active: bool = True

class TargetOut(BaseModel):
    email: EmailStr
    consented_at: str
    active: bool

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