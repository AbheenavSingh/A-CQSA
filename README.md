# A-CQSA — Automated Code Quality and Security Auditor

> An intelligent, AI-augmented security auditing platform that goes beyond static analysis to deliver adaptive false-positive learning, context-aware risk scoring, and AI-generated secure code fixes.

---

## Overview

**A-CQSA** is a full-stack security auditing system that combines traditional static analysis tools (Bandit, Semgrep) with Google Gemini AI to build an *adaptive* auditor — one that learns from developer feedback, prioritises findings by real-world risk, and automatically generates production-ready secure fixes.

This platform was built as a major project contribution to demonstrate that AI can enhance, not just describe, security analysis.

---

## ✨ Key Features

### 🔬 Core Auditing
| Feature | Description |
|---------|-------------|
| **Polyglot Static Analysis** | Python, JavaScript, Java, Go, C++ via Bandit + Semgrep |
| **GitHub Repository Scanning** | Clone and scan any public repo automatically |
| **Live Progress (WebSocket)** | Real-time scan status: cloning → scanning → scoring → done |
| **AI Security Insights** | Gemini explains every vulnerability with real-world attack scenarios |
| **Audit History** | Persistent audit trail with JSON/HTML report export |

### 🧬 Innovation Features (Research Contributions)

#### 1. False Positive Learning Engine
- Scores every finding with a **true-positive confidence** (0–100%)
- Learning formula: `Confidence = 0.25×Severity + 0.35×LLM Verdict + 0.25×Historical TP Rate + 0.15×Developer Feedback`
- Developers submit 👍/👎 feedback per finding → system learns over time
- Dashboard shows confirmed TP/FP counts, false positive rate, average confidence

#### 2. Context-Aware Risk Scoring
- Replaces naive severity counting with a multi-factor formula:
  ```
  Risk = SeverityWeight × TPConfidence × ExposureFactor × FileCriticality
  ```
- Auth/payment/config files score 2× higher (file criticality)
- Entry-point files (main, views, routes) score 1.5× higher (exposure)
- Produces: repo-wide risk score, Top 5 Risky Files leaderboard, Top 5 Urgent Issues

#### 3. AI Auto-Fix with Patch Diff
- One-click **Auto-Fix** on any vulnerability card
- Returns structured JSON: `before_code`, `after_code`, `fix_summary`, `cwe_id`, `confidence`
- Rendered as a **side-by-side diff** (red = vulnerable, green = secure)
- "Copy Secure Code" button for immediate use

#### 4. Risk Heatmap Dashboard
- **OWASP Top 10 Radar Chart** — maps every finding to A01–A10 categories
- **Security Score Trend** — line chart of scores across all historical audits
- **Top Risky Files** — ranked leaderboard with animated risk bars
- **FP Learning Stats** — live metrics panel of the learning engine

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────┐
│              Client Layer                    │
│  Web Dashboard  │  Repo URL Input  │  Chat   │
└─────────────────────┬───────────────────────┘
                      │ HTTP / WebSocket
┌─────────────────────▼───────────────────────┐
│            FastAPI Backend                   │
│  /scan  /generate-fix  /feedback  /chat      │
│  /dashboard/trends  /findings/stats  etc.    │
└──────────────────────┬──────────────────────┘
          ┌────────────┼────────────┐
          ▼            ▼            ▼
   Bandit Scanner   Semgrep    Gemini AI
         │            │            │
         └────────────┴────────────┘
                      │
         ┌────────────▼────────────┐
         │    Processing Layer      │
         │  FP Learning Engine      │
         │  Context Risk Scorer     │
         │  Fix Generator           │
         │  OWASP Mapper            │
         └────────────┬────────────┘
                      │
         ┌────────────▼────────────┐
         │       MySQL DB           │
         │  audit_records           │
         │  finding_history  ← NEW  │
         └─────────────────────────┘
```

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | FastAPI, SQLAlchemy, GitPython, Uvicorn |
| **AI** | Google GenAI SDK — Gemini 2.0 Flash (with fallback to Flash-Lite, 2.5 Flash) |
| **Static Analysis** | Bandit (Python), Semgrep (polyglot) |
| **Database** | MySQL (via PyMySQL) |
| **Frontend** | Vanilla JS (ES6+), Chart.js, Marked.js, Font Awesome |
| **Real-time** | WebSocket (FastAPI native) |

---

## 🚀 Getting Started

### Prerequisites
- Python 3.10+
- MySQL running locally (`acqsa_db` database)
- Gemini API key ([get one free](https://aistudio.google.com))
- Bandit and Semgrep installed

### Installation

```bash
# 1. Clone the repo
git clone https://github.com/your-username/A-CQSA.git
cd A-CQSA

# 2. Create virtual environment
cd backend
python -m venv venv
venv\Scripts\activate       # Windows
# source venv/bin/activate  # Linux/Mac

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Add your GEMINI_API_KEY to .env

# 5. Start the server
python -m uvicorn app.main:app --reload --port 8000
```

Open **http://localhost:8000** in your browser.

---

## 📋 API Endpoints

### Core
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/scan` | Scan code snippet or GitHub repo |
| `WS` | `/ws/scan` | Scan with live WebSocket progress |
| `POST` | `/chat` | AI Security Assistant chat |
| `GET` | `/history` | Get all audit records |
| `DELETE` | `/history/{id}` | Delete an audit record |

### Innovation Endpoints
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/generate-fix-json` | Generate AI secure fix with diff |
| `POST` | `/feedback` | Submit TP/FP feedback for a finding |
| `GET` | `/findings/stats` | FP Learning Engine statistics |
| `GET` | `/findings/{audit_id}` | Findings with confidence scores |
| `GET` | `/risk-profile/{audit_id}` | Context-aware risk profile |
| `GET` | `/dashboard/trends` | Historical score trend data |
| `GET` | `/dashboard/owasp/{audit_id}` | OWASP Top 10 mapping |

---

## 🧪 Test Cases for Demo

### Multi-Vulnerability Python (Best Demo)
```python
import hashlib, sqlite3, subprocess, pickle

SECRET_KEY = "mysecretkey123"
DB_PASS = "root"

def login(user, pwd):
    conn = sqlite3.connect("app.db")
    conn.execute("SELECT * FROM users WHERE user='" + user + "' AND pwd='" + pwd + "'")

def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()  # weak hash

def run(cmd):
    subprocess.call(cmd, shell=True)  # command injection

def load_data(data):
    return pickle.loads(data)  # insecure deserialization
```

**Expected:** Score ~30/100, 4+ HIGH/MEDIUM issues, OWASP A02+A03 lit up in radar

### GitHub Repository
```
https://github.com/mpirnat/lets-be-bad-guys   ← Python, intentionally vulnerable
https://github.com/adeyosemanputra/pygoat      ← OWASP Python (Django)
```

---

## 📊 Research Contribution

This system demonstrates three novel contributions over baseline SAST tools:

1. **Adaptive False Positive Reduction** — combining LLM verification with historical TP rates reduces noise in repeated scans
2. **Context-Aware Multi-Factor Risk Prioritisation** — produces better developer triage vs. severity-only ranking
3. **AI-Generated Structured Remediation** — structured `before/after` patch with CWE mapping, beyond plain-text suggestions

---

## 📁 Project Structure

```
A-CQSA/
├── backend/
│   ├── app/
│   │   ├── main.py            ← FastAPI app, all endpoints
│   │   ├── models.py          ← SQLAlchemy models (AuditRecord, FindingHistory)
│   │   ├── schemas.py         ← Pydantic DTOs
│   │   ├── llm_engine.py      ← Gemini integration + auto-fix generation
│   │   ├── fp_learning.py     ← False Positive Learning Engine ★
│   │   ├── risk_scorer.py     ← Context-Aware Risk Scorer ★
│   │   ├── scanners.py        ← Bandit + Semgrep scanner strategy
│   │   ├── database.py        ← SQLAlchemy session
│   │   ├── cache.py           ← In-memory scan cache
│   │   └── report_generator.py← HTML + JSON report generation
│   ├── tests/
│   └── requirements.txt
└── frontend/
    ├── index.html             ← Single-page dashboard
    ├── script.js              ← All frontend logic + chart rendering
    └── style.css              ← Dark glassmorphism theme
```

---

## 🔑 Environment Variables

```env
GEMINI_API_KEY=your_key_here
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
