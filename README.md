<p align="center">
  <img src="assets/baitcheck-banner.svg" alt="Baitcheck" width="720">
</p>

<p align="center">
  Catches the phishing Gmail lets through — a <b>Chrome extension</b> that learns who normally emails you<br>
  <b>on your device</b>, explains what each email is asking you to do, and scores risk with a <b>Python API</b>.
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.141-009688?logo=fastapi&logoColor=white">
  <img alt="Chrome MV3" src="https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white">
  <img alt="Status" src="https://img.shields.io/badge/status-active%20development-2dd4bf">
</p>

---

---

## Why Baitcheck is different

Every email Baitcheck sees has **already passed Gmail's filter**, so re-running link and blocklist checks alone adds little. Baitcheck focuses on what filters miss:

- **On-device sender history** — learns, privately in your browser, who normally emails you. Flags a familiar name on an unfamiliar address (*"Jane Smith usually emails you from jane@acme.com"*) — the core of business-email-compromise, which usually has **no bad link or attachment**. The history never leaves the device.
- **"What this email asks you to do"** — names the request (change bank details, buy gift cards, pay, sign in, scan a QR code, keep it secret) with the safe way to verify it. Works on link-free scams.
- **Explained verdicts** — every score comes with ranked, plain-language reasons.

---

## How it works

```
Gmail (open email)
   │  content.js extracts sender, subject, body, links
   │  sender_history.js checks the sender against the on-device history
   │     → sends only the resulting signals (never the history or display name)
   ▼
Background service worker  ── POST /analyze
   ▼
FastAPI backend
   ├─ Local heuristics   urgency, domain mismatch, lookalike/homograph, raw-IP links,
   │                     Reply-To mismatch, URL entropy
   ├─ Requested action   bank-detail change, gift cards, payment, credentials, QR, secrecy
   ├─ Reputation         Google Safe Browsing, OpenPhish + URLhaus feeds,
   │                     domain age (RDAP), redirect-chain expansion
   ├─ ML models          LightGBM URL model · TF-IDF + LogReg email-text model
   └─ Client signals     on-device sender checks (whitelisted + weight-capped)
   │  → grouped scoring → score + verdict + reasons
   ▼
Banner in Gmail (green / amber / red) with a "What this email asks you to do" box
```

The backend returns a **risk score (0–100)**, a **verdict** (`Safe` / `Suspicious` / `Dangerous`) and the **signals** explaining why. A failing check is logged and skipped; it never blocks the verdict, and its name is listed in `skipped_checks` so a "Safe" verdict is not mistaken for a full scan.

---

## Project structure

```
baitcheck/
├── backend/
│   ├── app/
│   │   ├── main.py            /analyze + /health, rule wiring, client-signal whitelist
│   │   ├── schemas.py         EmailIn (incl. client_signals), Signal, AnalyzeResponse
│   │   ├── heuristics.py      Local detection rules
│   │   ├── asks.py            "What does this email ask you to do?"
│   │   ├── reputation.py      Safe Browsing, domain age, redirects
│   │   ├── feeds.py           Phishing blocklist feeds
│   │   ├── ml_url.py          LightGBM URL model (ml_model.txt)
│   │   ├── ml_email.py        Email-text model (ml_email_model.joblib)
│   │   ├── scoring.py         Grouped, diminishing-returns scoring
│   │   └── config.py          Settings from .env
│   ├── ml/                    Training scripts
│   └── tests/                 pytest suite
├── extension/                 Chrome extension (Manifest V3)
│   ├── manifest.json
│   ├── sender_history.js      On-device sender history (private)
│   ├── sender_history.test.js Node unit tests
│   ├── content.js             Reads Gmail, renders the banner
│   ├── background.js          Calls the backend
│   ├── popup.html / popup.js  Toggle, stats, backend status
│   └── styles.css
├── docs/DETECTION_ROADMAP.md
└── README.md
```

---

## Detection signals

Signals are combined **per evidence group**: each rule counts once per email (its strongest hit), the strongest rule in a group counts fully, others in the group at half weight, and groups add up. **ML signals need corroboration**: if no non-ML rule fired, `ml_url`/`ml_email` count at 30%, so the models alone can't flag an email.

| Group | Signal | Weight | What it catches |
|---|---|:-:|---|
| Impersonation | `sender_name_impersonation` *(on-device)* | 25–40 | Known contact's name from a new address/domain |
| | `sender_first_contact` *(on-device)* | 10 | First email from this address (after 25 senders learned) |
| | `brand_in_domain` | 35 | Brand name inside a fake domain (`chase-secure-alerts.net`) |
| | `domain_mismatch` | 35 | Sender domain ≠ linked domain (ignores email platforms and same-company domains) |
| | `lookalike` / `homograph` | 40 / 35 | Typosquatting, punycode/mixed-script domains |
| | `reply_to_mismatch` | 25 | Reply-To differs from sender |
| Request | `ask_bank_change` / `ask_gift_cards` | 35 | Change bank details / pay in gift cards |
| | `ask_secrecy` | 20 | "Keep this confidential", "can't talk" |
| | `ask_payment` / `ask_credentials` / `ask_qr_code` | 15 | Send money / sign in / scan a QR code |
| Content | `urgency`, `ml_email` | 20, 20–40 | Pressure language, email-text model |
| Reputation | `safe_browsing`, `blocklist`, `ml_url` | up to 50 | Known-bad or model-flagged URLs |
| Technical | `ip_url`, `high_entropy`, `redirect`, `new_domain` | 15–30 | Raw IPs, random domains, redirects, young domains |

**Verdicts:** `< 30` Safe · `30–69` Suspicious · `≥ 70` Dangerous.

---

## Setup

### Prerequisites
- Python 3.11+ (tested on 3.12) · Node.js (for extension tests) · Google Chrome
- On Windows, an up-to-date **Microsoft Visual C++ Redistributable** — LightGBM crashes on old versions (14.29); 14.52 works.
- Optional: Google Safe Browsing API key

### Backend

```bash
python -m venv .venv
.venv/Scripts/activate                      # Windows
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
cd backend
uvicorn app.main:app --reload
```

`backend/.env`:
```
SAFE_BROWSING_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=
```

Docs: <http://localhost:8000/docs> · health: <http://localhost:8000/health>

### Extension

1. `chrome://extensions` → enable **Developer mode** → **Load unpacked** → `extension/`
2. Open Gmail and click an email — the banner appears above the message.

The extension uses the deployed backend on Render by default; switch `BACKEND_URL` in `background.js` to `http://localhost:8000/analyze` for local development.

---

## API

### `GET /health` → `{"status": "ok"}`

### `POST /analyze`

```json
{
  "sender": "jane.smith@acme-payments.co",
  "subject": "Invoice update",
  "body_text": "Please use our new bank details. Keep this between us for now.",
  "urls": [],
  "client_signals": [
    { "code": "sender_name_impersonation",
      "message": "\"Jane Smith\" usually emails you from jane@acme.com",
      "weight": 40, "severity": "high" }
  ]
}
```

Response: `{ "score": 85, "verdict": "Dangerous", "signals": [ ... ] }`

Only `sender_name_impersonation` (max 40) and `sender_first_contact` (max 10) are accepted in `client_signals`; anything else is dropped.

---

## Testing

```bash
.venv/Scripts/python -m pytest -q     # backend: 69 tests
node --test extension/                # extension: 7 tests
.venv/Scripts/python backend/ml/evaluate.py   # accuracy on the labeled email set
```

### Accuracy (labeled set, `backend/ml/eval/emails.jsonl`, 35 legit / 25 phish)

| | False-positive rate | Recall | Precision |
|---|:-:|:-:|:-:|
| Before tuning | 60% | 92% | 52% |
| Now | **2.9%** | **100%** | **96%** |

The set is small, hand-written and was used to tune the rules, so treat these as directional; real-inbox numbers will be lower. Add new hard cases to the set whenever a mistake is found.

---

## Progress

**Done**
- [x] Heuristics engine, Google Safe Browsing, blocklist feeds, domain age, redirect expansion
- [x] LightGBM URL model + email-text model, grouped scoring
- [x] Chrome extension: Gmail banner, popup dashboard, notifications
- [x] Backend deployed on Render
- [x] Renamed PhishGuard → **Baitcheck** (the old name is used by Cloudflare and several extensions)
- [x] Fixed ML model loading on Windows (CRLF line endings; `.gitattributes` keeps the model byte-exact)
- [x] Fault-tolerant `/analyze` (a failing check is skipped) + `/health` endpoint
- [x] On-device sender history (impersonation + first contact)
- [x] "What this email asks you to do" detection and banner section
- [x] Popup: learned-senders count, learning state, "Clear sender history"
- [x] Labeled evaluation set + `evaluate.py`; false positives cut from 60% to 2.9%
- [x] Brand-in-domain impersonation check

**Next**
- [ ] Verify the new features in live Gmail (display-name extraction, banner layout)
- [ ] Redeploy the Render backend (needed for `/health` and `client_signals`)
- [ ] QR-code image scanning (quishing)
- [ ] Grow the evaluation set with real (anonymized) inbox mail; retrain the ML models, which still over-score first-party links
- [ ] Learned, calibrated scoring (see `docs/DETECTION_ROADMAP.md`)

---

## Security & privacy

- The sender history and display names stay in `chrome.storage.local`; only derived signals are sent.
- The server whitelists and caps client signals, so a tampered client can't inflate scores.
- Email subject, body and links **are** sent to the backend for analysis — a fully local mode is a future goal.
- Secrets live in `.env` (git-ignored) and are used server-side only.
- CORS is open (`*`); restrict it to the extension's origin.
