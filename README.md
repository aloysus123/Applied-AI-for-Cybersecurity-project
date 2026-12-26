# SentinelCode — Local AI-Assisted Hybrid Code Vulnerability Scanner

> **IT2527 Applied AI for Cybersecurity** — Proof-of-Concept (PoC)  
> An air-gapped, defense-in-depth vulnerability triage and remediation platform combining deterministic SAST (`Bandit`), grounded offline Retrieval-Augmented Generation (`ChromaDB`), and local LLM reasoning (`Qwen 2.5 Coder` via `Ollama`).

---

## Table of Contents
- [Problem Statement](#problem-statement)
- [Proposed Solution](#proposed-solution)
- [System Architecture & Pipeline](#system-architecture--pipeline)
- [Technology Stack](#technology-stack)
- [Defense-in-Depth Security Controls](#defense-in-depth-security-controls)
- [Prerequisites](#prerequisites)
- [Initial Setup](#initial-setup)
- [Running the Web Application](#running-the-web-application)
- [Using the CLI Tool](#using-the-cli-tool)
- [Running Tests](#running-tests)
- [Team Allocation (Scenario A)](#team-allocation-scenario-a)
- [References](#references)

---

## Problem Statement
Security operations and development teams face severe **alert fatigue** when relying on traditional Static Application Security Testing (SAST) tools. While deterministic scanners detect surface-level flaws, they frequently generate high volumes of false positives without providing actionable remediation context.

Conversely, while cloud-based Large Language Models (LLMs) excel at analyzing code semantics and generating fixes, uploading proprietary corporate source code to third-party cloud APIs violates strict data privacy policies and creates an unacceptable risk of **intellectual property (IP) leakage**.

---

## Proposed Solution
SentinelCode delivers a completely **air-gapped, hybrid vulnerability scanner** that pairs deterministic SAST screening with a local AI reasoning engine—operating 100% on local hardware to guarantee **zero IP leakage**.

1. **Deterministic SAST Screening (`Bandit`):** Scans target Python source code (snippets, single `.py` files, or entire project folders) locally to pinpoint exact line numbers, CWE classifications, and baseline severity/confidence ratings without guesswork.
2. **Grounded Knowledge Retrieval (`ChromaDB` 3-Tier RAG):** Cross-references Bandit's findings against curated **OWASP Top 10** guidelines, **OWASP Cheat Sheets**, **MITRE CWE**, **NVD CVE** records, and verified Python remediation patch pairs using offline ONNX embeddings (`all-MiniLM-L6-v2`).
3. **Local AI Triage & Verified Remediation (`Qwen 2.5 Coder` via `Ollama`):** Feeds delimiter-isolated SAST findings and retrieved security context into a locally hosted `qwen2.5-coder` model. The model filters false positives, estimates CVSS v3.1 risk, generates context-aware code patches, and runs an automated **AST syntax + Bandit re-scan verification loop** (up to 2 bounded retries).

---

## System Architecture & Pipeline

```text
[ Developer / Analyst Browser ]          [ CLI (run_e2e_scan.py --user ...) ]
              │                                           │
              ▼                                           ▼
[ SentinelCode Web Server (Uvicorn ASGI + React SPA) ] ◄──┴──► [ SQLite (app.db) ]
  • bcrypt + HMAC-SHA256 HttpOnly Session Auth
  • Per-user/IP Rate Limiting & Path/Input Sanitization
              │
              ├──► 1. [ Bandit SAST Engine ] ──► Flags CWE, Line Numbers & Baseline Severity
              │
              ├──► 2. [ ChromaDB (Offline ONNX) ] ──► 3-Tier OWASP / MITRE CWE / NVD / Patch RAG
              │
              └──► 3. [ Local Ollama (qwen2.5-coder) ] ──► Delimiter-Isolated Triage,
                                                          CVSS Risk & AST+Bandit Patch Verification
```

---

## Technology Stack

| Component | Technology | Purpose |
| :--- | :--- | :--- |
| **Static Analysis (SAST)** | Bandit | Deterministic Python AST-based vulnerability scanning |
| **Local AI Engine** | Ollama (`qwen2.5-coder:7b` / `3b`) | Local semantic triage, CVSS risk contextualization, patch generation, and security chat |
| **Vector Database (RAG)** | ChromaDB + ONNX (`all-MiniLM-L6-v2`) | 100% offline semantic store for OWASP Top 10, Cheat Sheets, MITRE CWE, NVD, and Python patches |
| **Backend API & Persistence** | Python ASGI (`Uvicorn`), SQLite, `bcrypt` | Modular REST API (`ai_scanner/app/routes/`), background scan jobs, RBAC auth, and per-user history |
| **Web Frontend** | React, TypeScript, Vite, Tailwind CSS v4 | SentinelCode "Obsidian Lens" UI served directly by `ai_scanner/run.py` |
| **Security & Infrastructure** | Prompt Isolation, Rate Limiting, Nginx/Docker | Defense-in-depth application, data, and network hardening |

---

## Defense-in-Depth Security Controls
To protect the local AI pipeline against adversarial threats and unauthorized access, security controls are enforced across three architectural layers:

### 1. Application Layer
* **Prompt Injection Defense:** Input sanitization (`ai_scanner/app/security/sanitizer.py`) strips invisible/bidi control characters, neutralizes delimiter/ChatML breakout tokens, and isolates untrusted code inside `[UNTRUSTED_CODE_SNIPPET]...[/UNTRUSTED_CODE_SNIPPET]` tags.
* **Air-Gapped Endpoint Enforcement:** `OllamaConfig` validates that Ollama requests stay on loopback/private/Docker-internal hosts only.
* **Access & Abuse Controls:** `bcrypt` password hashing, HMAC-SHA256 signed `HttpOnly` session cookies, row-level SQLite user isolation, path-traversal blocking on folder uploads, and sliding-window rate limiting.
* **HTTP Hardening:** Responses enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin`.

### 2. Data & Storage Layer
* **Encryption at Rest Hook:** Coordinated `StorageSecurityHook` (`CHROMA_ENCRYPTION_KEY`) and AES-256 storage protection for local ChromaDB datasets.
* **Secret Management:** Runtime signing keys via `SENTINEL_SECRET_KEY` (or local `0600` key file) without hardcoded credentials.
* **Log Privacy:** Masked application logging (`mask_sensitive_text`) preventing raw source code snippets or inline credentials from leaking into logs.

### 3. System & Network Layer
* **Container Hardening:** Multi-container deployment running with least-privilege, non-root container users.
* **TLS Enforcement:** Nginx reverse proxy terminating local HTTPS/TLS connections.
* **Network Isolation:** Internal Docker bridge networking restricting Ollama API access exclusively to the backend service.

---

## Prerequisites
* **Operating System:** Windows, Linux (or WSL2), or macOS
* **Python:** Python **3.12+**
* **Node.js:** Node.js **18+** (with `npm`) for building the React frontend
* **Local AI Runtime:** [Ollama](https://ollama.com/) with `qwen2.5-coder:7b` (6GB+ VRAM recommended) or `qwen2.5-coder:3b` (4GB VRAM):
  ```bash
  ollama serve
  ollama pull qwen2.5-coder:7b   # or: ollama pull qwen2.5-coder:3b
  ```

---

## Initial Setup

### 1. Clone the Repository
```bash
git clone <your-repo-url>
cd Applied-AI-for-Cybersecurity-project
```

### 2. Set Up the Python Virtual Environment & Dependencies
**Windows (PowerShell):**
```powershell
python -m venv ai_scanner\venv
ai_scanner\venv\Scripts\python.exe -m pip install -r ai_scanner\requirements.txt
```

**Linux / macOS:**
```bash
python3 -m venv ai_scanner/venv
ai_scanner/venv/bin/python -m pip install -r ai_scanner/requirements.txt
```

### 3. Build / Index the Local ChromaDB RAG Knowledge Base
Preprocessed OWASP Top 10, Cheat Sheet, MITRE CWE, NVD CVE, and Python patch datasets are stored in `ai_scanner/data/processed/` (regenerated from raw datasets via `ai_scanner/scripts/ingest_dataset.py` if needed). To build or rebuild the local ChromaDB vector store (`ai_scanner/data/chroma_db`):

**Windows (PowerShell):**
```powershell
cd ai_scanner
.\venv\Scripts\python.exe -m app.core.rag_engine --build --reset
.\venv\Scripts\python.exe -m app.core.rag_engine --stats
cd ..
```

**Linux / macOS:**
```bash
cd ai_scanner
./venv/bin/python -m app.core.rag_engine --build --reset
./venv/bin/python -m app.core.rag_engine --stats
cd ..
```

### 4. Build the React Frontend
```bash
cd ai_scanner/frontend
npm install
npm run build
cd ../..
```

> **Frontend Development Mode (optional):** To run Vite with hot-module reload alongside the backend API on port `5000`, run `npm run dev` inside `ai_scanner/frontend` and open `http://localhost:5173` (CORS + cookies are preconfigured for `localhost:5173`).

---

## Running the Web Application

### Start the Server
Make sure Ollama is running (`ollama serve`) if you want live AI triage, patch verification, and chat, then launch the SentinelCode web server:

**Windows (PowerShell):**
```powershell
ai_scanner\venv\Scripts\python.exe ai_scanner\run.py --host 127.0.0.1 --port 5000
```

**Linux / macOS:**
```bash
ai_scanner/venv/bin/python ai_scanner/run.py --host 127.0.0.1 --port 5000
```

Open **`http://127.0.0.1:5000`** in your browser.

### Web App Feature Walkthrough
1. **Register & Sign In:** Create a local account (stored in `ai_scanner/data/app.db` with `bcrypt` password hashing) and sign in with an `HttpOnly` signed session cookie.
2. **New Scan:**
   * **Single File / Paste:** Paste Python code directly into the line-numbered editor or upload/drag-and-drop a `.py` file.
   * **Recursive Folder Scan:** Click **Select folder** (or drag-and-drop a project folder) to recursively scan up to 200 `.py` files (automatically excluding `venv/`, `.venv/`, `node_modules/`, `__pycache__/`, `.git/`, `dist/`, and `build/`).
   * Configure per-scan options (Ollama model, RAG `top_k`, max findings, proximity grouping, and AST+Bandit patch verification) and monitor real-time 5-stage progress during execution.
3. **Findings & Remediation:**
   * Browse any historical scan from the **All Scans** picker.
   * Inspect real Bandit rule IDs, CWE/OWASP classifications, relative file paths for directory scans, CVSS v3.1 score + expandable vector toggle, ChromaDB RAG citations, and AST+Bandit patch verification badges.
   * Review remediations in the sticky **Secure Patch** panel (unified or split line-by-line diff) and export any scan as structured JSON (`/api/scans/{id}/export`).
4. **Security Assistant:** Ask general AppSec questions or click **Ask about this issue** on any finding to attach its code, patch, and ChromaDB RAG references into a persisted local Ollama conversation (with inline **Clear chat**).
5. **Security Overview:** Track your `7d` / `30d` / `90d` security posture score, vulnerability trend chart, risk distribution, top CWEs, and recent scans (single-file and folder/CLI scans).
6. **Settings:** Persist default scan preferences, check live **Bandit / ChromaDB / Ollama / SQLite** health diagnostics, and run direct ChromaDB RAG knowledge lookups by CWE or snippet.

> **Graceful Offline Behavior:** If Ollama is stopped or the configured model is not pulled, SentinelCode never falls back to fake or mocked findings—deterministic **Bandit SAST** and **ChromaDB RAG** references still execute, save to SQLite, and display with a clear status banner; Security Assistant chat returns a clear offline notice alongside retrieved RAG references.

---

## Using the CLI Tool

You can run the full hybrid pipeline (**Bandit SAST → ChromaDB RAG → Local Ollama `qwen2.5-coder`**) directly from the terminal using `ai_scanner/scripts/run_e2e_scan.py`, and optionally **sync CLI scan results directly into the Web UI database** (`ai_scanner/data/app.db`).

### Common Commands

```bash
# 1. Scan a single Python file
ai_scanner/venv/Scripts/python.exe ai_scanner/scripts/run_e2e_scan.py --target ai_scanner/tests/sample_vuln_code/sqli_example.py

# 2. Recursively scan an entire project folder
ai_scanner/venv/Scripts/python.exe ai_scanner/scripts/run_e2e_scan.py --target vulnerable_apps/breakableflask-master --max-findings 5

# 3. Scan an inline Python snippet
ai_scanner/venv/Scripts/python.exe ai_scanner/scripts/run_e2e_scan.py --code "import subprocess; subprocess.Popen('ls', shell=True)"

# 4. List registered Web UI users in ai_scanner/data/app.db
ai_scanner/venv/Scripts/python.exe ai_scanner/scripts/run_e2e_scan.py --list-users

# 5. Scan a file or folder AND save results directly into the Web UI for a user
ai_scanner/venv/Scripts/python.exe ai_scanner/scripts/run_e2e_scan.py --target vulnerable_apps/breakableflask-master --user your_username

# 6. Use a lighter 3B model, emit JSON, or test offline without Ollama running
ai_scanner/venv/Scripts/python.exe ai_scanner/scripts/run_e2e_scan.py --model qwen2.5-coder:3b --target ai_scanner/tests/sample_vuln_code/hardcoded_secrets.py
ai_scanner/venv/Scripts/python.exe ai_scanner/scripts/run_e2e_scan.py --json --show-prompt
ai_scanner/venv/Scripts/python.exe ai_scanner/scripts/run_e2e_scan.py --mock-llm --user your_username
```
*(On Linux/macOS, replace `ai_scanner/venv/Scripts/python.exe` with `ai_scanner/venv/bin/python`.)*

### CLI Options Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--target <path>` | `ai_scanner/tests/sample_vuln_code/cmdi_example.py` | Python file or directory to scan |
| `--code`, `-c <code>` | `None` | Inline Python snippet to scan instead of a file/directory |
| `--user <username_or_email>` | `None` | Save the completed scan into `app.db` for this Web UI user (prints `scan_id` and `http://127.0.0.1:5000`) |
| `--user-id <int>` | `None` | Save the completed scan into `app.db` for this numeric user ID |
| `--db <path>` | `ai_scanner/data/app.db` | Override the SQLite database path used by `--user` / `--list-users` |
| `--list-users` | `False` | List registered users (`id`, `username`, `email`, `role`) in `app.db` and exit |
| `--model <tag>` | `qwen2.5-coder:7b` | Local Ollama model tag to use for triage and patch generation |
| `--base-url <url>` | `http://127.0.0.1:11434` | Local/private Ollama API endpoint (enforces air-gapped hosts) |
| `--top-k <int>` | `5` | Number of ChromaDB RAG reference chunks retrieved per finding |
| `--max-findings <int>` | `None` | Cap the maximum number of grouped Bandit findings sent to the LLM |
| `--show-prompt` | `False` | Print the delimiter-isolated prompts sent to the model |
| `--json` | `False` | Emit the full triage report as structured JSON |
| `--mock-llm` | `False` | Simulate local Ollama responses offline using retrieved ChromaDB patches |

---

## Running Tests

### Backend Test Suite
Runs all unit and API integration tests (`test_bandit_rag.py`, `test_database.py`, `test_llm_orchestrator.py`, `test_web_api.py`):

**Windows (PowerShell):**
```powershell
ai_scanner\venv\Scripts\python.exe -m unittest discover -s ai_scanner\tests -v
```

**Linux / macOS:**
```bash
ai_scanner/venv/bin/python -m unittest discover -s ai_scanner/tests -v
```

### Frontend Verification
```bash
cd ai_scanner/frontend
npm run typecheck
npm run lint
npm run build
```

---

## Team Allocation (Scenario A)

| Member | Role | Core Responsibilities |
| :--- | :--- | :--- |
| **Aloysius** | Local AI Solution Lead | Web UI, Bandit integration, Ollama orchestration, and RAG pipeline |
| **Kieran** | Application Security Specialist | RBAC authentication, prompt injection sanitization, output encoding, and rate limiting |
| **Seth** | Data & Storage Security Specialist | ChromaDB AES-256 encryption at rest, secret management, and masked logging |
| **Jayden** | System & Network Security Specialist | Dockerization (non-root), Nginx TLS reverse proxy, and internal network isolation |

---

## References
* [Qwen2.5-Coder-7B Model Card (Hugging Face)](https://huggingface.co/Qwen/Qwen2.5-Coder-7B)
* [NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/general)
* [Bandit Python SAST Documentation](https://bandit.readthedocs.io/)
