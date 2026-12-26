"""
Offline RAG Engine using ChromaDB and local embeddings.

Builds a curated, CWE-indexed security knowledge base from preprocessed
MITRE CWE, OWASP Top 10, OWASP Cheat Sheets, Python CVEs, and aligned
vulnerable/fixed Python code pairs, and provides deterministic CWE-filtered
context retrieval (`retrieve_context`) for downstream local LLM triage.

All operations run 100% locally with ChromaDB telemetry disabled and log-privacy
masking enforced (no raw source snippets or secret keys are logged).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import logging
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Protocol

logger = logging.getLogger(__name__)

# Base paths inside ai_scanner/
_AI_SCANNER_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PROCESSED_DIR = _AI_SCANNER_ROOT / "data" / "processed"
DEFAULT_CHROMA_DB_DIR = _AI_SCANNER_ROOT / "data" / "chroma_db"
DEFAULT_COLLECTION_NAME = "vuln_knowledge_base"
DEFAULT_EMBEDDING_BACKEND = "onnx"
DEFAULT_EMBEDDING_MODEL = "all-MiniLM-L6-v2"
DEFAULT_OLLAMA_EMBED_MODEL = "nomic-embed-text"
DEFAULT_SEMANTIC_DISTANCE_THRESHOLD = 0.6

TIER_1_CWE = "tier_1_cwe"
TIER_2_SEMANTIC = "tier_2_semantic"
TIER_3_ZERO_SHOT = "tier_3_zero_shot"

# Target CWEs aligned with Bandit SAST coverage (ingest_dataset.py + B113 CWE-400)
BANDIT_CORE_CWES: set[str] = {
    "CWE-20",
    "CWE-22",
    "CWE-78",
    "CWE-79",
    "CWE-89",
    "CWE-94",
    "CWE-95",
    "CWE-250",
    "CWE-259",
    "CWE-295",
    "CWE-319",
    "CWE-327",
    "CWE-330",
    "CWE-338",
    "CWE-377",
    "CWE-400",
    "CWE-502",
    "CWE-605",
    "CWE-611",
    "CWE-703",
    "CWE-732",
}

# Deterministic mapping from relevant OWASP Cheat Sheets to Bandit target CWEs
CHEATSHEET_TO_CWES: dict[str, list[str]] = {
    "OS_Command_Injection_Defense_Cheat_Sheet.md": ["CWE-78"],
    "SQL_Injection_Prevention_Cheat_Sheet.md": ["CWE-89"],
    "Injection_Prevention_Cheat_Sheet.md": ["CWE-78", "CWE-89", "CWE-94", "CWE-95"],
    "Secrets_Management_Cheat_Sheet.md": ["CWE-259"],
    "Password_Storage_Cheat_Sheet.md": ["CWE-259", "CWE-327"],
    "Cryptographic_Storage_Cheat_Sheet.md": ["CWE-327", "CWE-330", "CWE-338"],
    "Deserialization_Cheat_Sheet.md": ["CWE-502"],
    "Cross_Site_Scripting_Prevention_Cheat_Sheet.md": ["CWE-79"],
    "DOM_based_XSS_Prevention_Cheat_Sheet.md": ["CWE-79"],
    "XSS_Filter_Evasion_Cheat_Sheet.md": ["CWE-79"],
    "XML_External_Entity_Prevention_Cheat_Sheet.md": ["CWE-611"],
    "XML_Security_Cheat_Sheet.md": ["CWE-611"],
    "Transport_Layer_Security_Cheat_Sheet.md": ["CWE-295", "CWE-319"],
    "Input_Validation_Cheat_Sheet.md": ["CWE-20"],
    "Path_Traversal_Prevention_Cheat_Sheet.md": ["CWE-22"],
    "File_Upload_Cheat_Sheet.md": ["CWE-22", "CWE-732"],
    "Error_Handling_Cheat_Sheet.md": ["CWE-703"],
    "Server_Side_Template_Injection_Prevention_Cheat_Sheet.md": ["CWE-94", "CWE-95", "CWE-79"],
    "Django_Security_Cheat_Sheet.md": ["CWE-79", "CWE-89", "CWE-259", "CWE-502"],
    "FastAPI_Security_Cheat_Sheet.md": ["CWE-20", "CWE-89", "CWE-259"],
}

# Section titles to skip when splitting OWASP Cheat Sheets by H2 headings
_SKIPPED_SECTION_PATTERNS = (
    "references",
    "related articles",
    "related cheat sheets",
    "archive statement",
    "c/c++",
    "coldfusion",
    "java",
    "java code snippets",
    ".net",
    "ios",
    "php",
    "ruby",
    "golang",
)

# Supplemental guidance for Bandit target CWEs omitted from MITRE 699.csv
SUPPLEMENTAL_CWE_GUIDANCE: dict[str, dict[str, str]] = {
    "CWE-20": {
        "name": "Improper Input Validation",
        "description": (
            "The application receives input or untrusted structured data without validating "
            "type, format, range, or schema. In Python, relying on `assert` statements for "
            "security validation (Bandit B101) fails silently when run with `python -O`, and "
            "unsafe parsers such as `yaml.load` (B506) accept arbitrary input structures."
        ),
        "mitigations": (
            "• Never use `assert` for security checks, authorization, or input validation; "
            "use explicit `if` statements that raise `ValueError` or `PermissionError`.\n"
            "• Enforce strict allowlist/schema validation (e.g., Pydantic, regex allowlists, "
            "type checks) at trust boundaries.\n"
            "• Reject or sanitize unexpected inputs before passing them to parsers or sinks."
        ),
    },
    "CWE-95": {
        "name": "Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')",
        "description": (
            "The application passes externally controlled strings into dynamic Python code "
            "execution sinks such as `eval()` (Bandit B307) or `exec()` (Bandit B102), "
            "allowing attackers to execute arbitrary Python statements and OS commands."
        ),
        "mitigations": (
            "• Remove `eval()` and `exec()` on any untrusted or formatted input.\n"
            "• Use `ast.literal_eval()` when parsing literal Python values (dicts, lists, "
            "strings, numbers) or `json.loads()` for structured data.\n"
            "• For mathematical expressions or rules, use a strict AST whitelist or dedicated "
            "expression parser instead of Python code evaluation."
        ),
    },
    "CWE-259": {
        "name": "Use of Hard-coded Password",
        "description": (
            "Embedding plaintext passwords, API keys, tokens, or cryptographic secrets directly "
            "in Python source code (Bandit B105, B106, B107) exposes credentials to anyone with "
            "repository or artifact access and blocks secret rotation."
        ),
        "mitigations": (
            "• Remove all hardcoded passwords, tokens, and secret keys from source code.\n"
            "• Load secrets at runtime from environment variables (`os.environ.get`), "
            "Docker/Kubernetes secrets, or a dedicated secrets manager.\n"
            "• Rotate any exposed credentials immediately and scrub them from version history."
        ),
    },
    "CWE-327": {
        "name": "Use of a Broken or Risky Cryptographic Algorithm",
        "description": (
            "Using broken hashes (`MD5`, `SHA-1`; Bandit B303/B324), deprecated ciphers/modes "
            "(`DES`, `RC4`, ECB mode; B304/B305), short keys (B505), or unmaintained libraries "
            "(`pycrypto`; B413) weakens confidentiality, integrity, and collision resistance."
        ),
        "mitigations": (
            "• Replace `MD5`/`SHA-1` with `hashlib.sha256` or `sha512` for integrity checks "
            "(and `argon2`/`bcrypt`/`scrypt` for password hashing).\n"
            "• Replace `pycrypto` with `cryptography` (`AESGCM` or `Fernet`), avoiding ECB mode.\n"
            "• Enforce modern key lengths (AES-256, RSA >= 2048/3072, ECDSA P-256+)."
        ),
    },
    "CWE-330": {
        "name": "Use of Insufficiently Random Values",
        "description": (
            "Python's `random` module (Bandit B311) uses a deterministic Mersenne Twister PRNG "
            "whose internal state can be recovered after observing outputs, making tokens, "
            "session IDs, CSRF nonces, or passwords predictable."
        ),
        "mitigations": (
            "• Replace `random` with Python's `secrets` module (`secrets.token_urlsafe`, "
            "`secrets.token_hex`, `secrets.choice`, `secrets.randbelow`) for any security-sensitive "
            "token, salt, key, OTP, or session identifier."
        ),
    },
    "CWE-377": {
        "name": "Insecure Temporary File",
        "description": (
            "Hardcoding predictable paths in `/tmp` or `/var/tmp` (Bandit B108) or calling "
            "`tempfile.mktemp()` (Bandit B306) introduces race-condition (TOCTOU) symlink "
            "attacks and unintended cross-user data disclosure."
        ),
        "mitigations": (
            "• Replace hardcoded `/tmp/...` paths and `mktemp()` with `tempfile.NamedTemporaryFile()`, "
            "`tempfile.TemporaryFile()`, or `tempfile.TemporaryDirectory()`.\n"
            "• Let the standard library create unique files atomically with `0600` permissions."
        ),
    },
    "CWE-400": {
        "name": "Uncontrolled Resource Consumption",
        "description": (
            "Performing outbound network requests with `requests` without a `timeout` parameter "
            "(Bandit B113) or parsing unbounded untrusted inputs can hang worker threads "
            "indefinitely, enabling Denial-of-Service (DoS) and worker exhaustion."
        ),
        "mitigations": (
            "• Always pass an explicit numeric or `(connect, read)` `timeout` tuple to "
            "`requests.get/post/request` and HTTP clients (e.g., `timeout=(3.05, 10)`).\n"
            "• Enforce payload size limits, pagination bounds, and upload quotas."
        ),
    },
    "CWE-703": {
        "name": "Improper Check or Handling of Exceptional Conditions",
        "description": (
            "Swallowing exceptions silently via bare `try ... except: pass` or `continue` "
            "(Bandit B110, B112) hides security check failures, masks operational errors, "
            "and can cause applications to fail open."
        ),
        "mitigations": (
            "• Catch specific exception classes rather than bare `except:`.\n"
            "• Log failures safely (without leaking secrets or stack traces to end users) "
            "and fail closed by raising or returning an explicit error response."
        ),
    },
    "CWE-732": {
        "name": "Incorrect Permission Assignment for Critical Resource",
        "description": (
            "Setting overly permissive file permissions via `os.chmod` (e.g., `0o777`, `0o666`, "
            "or group/world-writable modes; Bandit B103) allows unauthorized local users or "
            "processes to read or tamper with sensitive files, keys, or executables."
        ),
        "mitigations": (
            "• Enforce least-privilege permissions: `0o600` for private files/keys, `0o700` for "
            "private directories, or `0o644`/`0o755` only when read access is intentionally public.\n"
            "• Never assign world-writable (`o+w` / `0o777`) permissions."
        ),
    },
}

# Canonical Python before/after remediation patches for all 21 Bandit target CWEs
CURATED_PYTHON_PATCHES: dict[str, list[dict[str, str]]] = {
    "CWE-78": [
        {
            "title": "Eliminate shell=True in subprocess calls",
            "vulnerable": (
                "import subprocess\n"
                "def ping_host(host: str):\n"
                "    cmd = f'ping -c 1 {host}'\n"
                "    return subprocess.Popen(cmd, shell=True)"
            ),
            "fixed": (
                "import ipaddress, subprocess\n"
                "def ping_host(host: str):\n"
                "    ip = str(ipaddress.ip_address(host))  # strict allowlist validation\n"
                "    return subprocess.run(['ping', '-c', '1', ip], shell=False, check=True, timeout=10)"
            ),
        },
        {
            "title": "Replace os.popen / os.system with list-argument subprocess.run",
            "vulnerable": (
                "import os\n"
                "output = os.popen(f'nslookup {address}').read()"
            ),
            "fixed": (
                "import re, subprocess\n"
                "if not re.fullmatch(r'[A-Za-z0-9.-]{1,253}', address):\n"
                "    raise ValueError('Invalid hostname')\n"
                "res = subprocess.run(['nslookup', address], shell=False, capture_output=True, text=True, check=True, timeout=10)\n"
                "output = res.stdout"
            ),
        },
    ],
    "CWE-89": [
        {
            "title": "Use parameterized SQLite/DB-API queries instead of f-strings",
            "vulnerable": (
                "query = f\"SELECT * FROM users WHERE username = '{username}'\"\n"
                "cursor.execute(query)"
            ),
            "fixed": (
                "query = 'SELECT * FROM users WHERE username = ?'\n"
                "cursor.execute(query, (username,))"
            ),
        },
        {
            "title": "Validate column/table identifiers against allowlist alongside bound parameters",
            "vulnerable": (
                "sql = \"SELECT * FROM public_stuff WHERE category = '{}'\".format(category)\n"
                "cursor.execute(sql)"
            ),
            "fixed": (
                "sql = 'SELECT * FROM public_stuff WHERE category = %s'  # or '?' for sqlite3\n"
                "cursor.execute(sql, (category,))"
            ),
        },
    ],
    "CWE-259": [
        {
            "title": "Load secrets from environment variables instead of hardcoding",
            "vulnerable": (
                "DB_PASSWORD = 'SuperSecretPassword2026!'\n"
                "AWS_SECRET_KEY = 'AKIAIOSFODNN7EXAMPLE'"
            ),
            "fixed": (
                "import os\n"
                "DB_PASSWORD = os.environ['DB_PASSWORD']\n"
                "AWS_SECRET_KEY = os.environ['AWS_SECRET_KEY']"
            ),
        },
    ],
    "CWE-327": [
        {
            "title": "Replace MD5/SHA1 with SHA-256 and PyCrypto with cryptography AES-GCM",
            "vulnerable": (
                "import hashlib\n"
                "from Crypto.Cipher import AES\n"
                "digest = hashlib.md5(data).hexdigest()\n"
                "cipher = AES.new(key, AES.MODE_ECB)"
            ),
            "fixed": (
                "import hashlib, os\n"
                "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
                "digest = hashlib.sha256(data).hexdigest()\n"
                "nonce = os.urandom(12)\n"
                "ciphertext = AESGCM(key).encrypt(nonce, data, None)"
            ),
        },
    ],
    "CWE-502": [
        {
            "title": "Replace pickle.loads on untrusted cookies/data with JSON or signed tokens",
            "vulnerable": (
                "import pickle, base64\n"
                "data = pickle.loads(base64.b64decode(cookie_val))"
            ),
            "fixed": (
                "import json\n"
                "from itsdangerous import URLSafeTimedSerializer\n"
                "serializer = URLSafeTimedSerializer(secret_key)\n"
                "data = serializer.loads(cookie_val, max_age=3600)"
            ),
        },
        {
            "title": "Replace unsafe yaml.load with yaml.safe_load",
            "vulnerable": (
                "import yaml\n"
                "config = yaml.load(raw_yaml, Loader=yaml.Loader)"
            ),
            "fixed": (
                "import yaml\n"
                "config = yaml.safe_load(raw_yaml)"
            ),
        },
    ],
    "CWE-95": [
        {
            "title": "Replace eval() with ast.literal_eval() or safe parsing",
            "vulnerable": (
                "result = eval(user_expression)"
            ),
            "fixed": (
                "import ast\n"
                "result = ast.literal_eval(user_expression)"
            ),
        },
    ],
    "CWE-94": [
        {
            "title": "Avoid exec() and dynamic template code execution",
            "vulnerable": (
                "exec(f'value = {user_input}')\n"
                "return render_template_string(f'Hello {name}')"
            ),
            "fixed": (
                "from flask import render_template\n"
                "# Pass untrusted input purely as template context variables\n"
                "return render_template('greeting.html', name=name)"
            ),
        },
    ],
    "CWE-79": [
        {
            "title": "Enable Jinja2 autoescape and escape untrusted HTML outputs",
            "vulnerable": (
                "from jinja2 import Environment\n"
                "env = Environment(autoescape=False)\n"
                "html_out = f'<p>Hello {user_name}</p>'"
            ),
            "fixed": (
                "from jinja2 import Environment, select_autoescape\n"
                "from markupsafe import escape\n"
                "env = Environment(autoescape=select_autoescape(['html', 'xml']))\n"
                "html_out = f'<p>Hello {escape(user_name)}</p>'"
            ),
        },
    ],
    "CWE-611": [
        {
            "title": "Use defusedxml or disable entity/DTD resolution in lxml",
            "vulnerable": (
                "from lxml import etree\n"
                "parser = etree.XMLParser(no_network=False, load_dtd=True, resolve_entities=True)\n"
                "doc = etree.fromstring(xml_bytes, parser)"
            ),
            "fixed": (
                "import defusedxml.ElementTree as DefusedET\n"
                "doc = DefusedET.fromstring(xml_bytes, forbid_dtd=True, forbid_entities=True)"
            ),
        },
    ],
    "CWE-295": [
        {
            "title": "Enforce TLS certificate verification in HTTP clients",
            "vulnerable": (
                "import requests\n"
                "resp = requests.get('https://api.internal/data', verify=False)"
            ),
            "fixed": (
                "import requests\n"
                "resp = requests.get('https://api.internal/data', verify=True, timeout=10)"
            ),
        },
    ],
    "CWE-319": [
        {
            "title": "Enforce HTTPS instead of cleartext HTTP transport",
            "vulnerable": (
                "url = 'http://auth.example.com/api/login'\n"
                "requests.post(url, json=credentials)"
            ),
            "fixed": (
                "url = 'https://auth.example.com/api/login'\n"
                "requests.post(url, json=credentials, verify=True, timeout=10)"
            ),
        },
    ],
    "CWE-22": [
        {
            "title": "Canonicalize and verify path containment against base directory",
            "vulnerable": (
                "import os\n"
                "target = os.path.join(UPLOAD_DIR, filename)\n"
                "with open(target, 'rb') as f: return f.read()"
            ),
            "fixed": (
                "from pathlib import Path\n"
                "base = Path(UPLOAD_DIR).resolve()\n"
                "target = (base / Path(filename).name).resolve()\n"
                "if not target.is_relative_to(base):\n"
                "    raise PermissionError('Path traversal blocked')\n"
                "with open(target, 'rb') as f: return f.read()"
            ),
        },
    ],
    "CWE-20": [
        {
            "title": "Replace assert security checks with explicit exceptions",
            "vulnerable": (
                "assert user.is_admin, 'Admin required'"
            ),
            "fixed": (
                "if not user.is_admin:\n"
                "    raise PermissionError('Admin privileges required')"
            ),
        },
    ],
    "CWE-330": [
        {
            "title": "Use secrets instead of random for tokens and security identifiers",
            "vulnerable": (
                "import random, string\n"
                "token = ''.join(random.choice(string.ascii_letters) for _ in range(32))"
            ),
            "fixed": (
                "import secrets\n"
                "token = secrets.token_urlsafe(32)"
            ),
        },
    ],
    "CWE-338": [
        {
            "title": "Replace pseudo-random generator with CSPRNG secrets module",
            "vulnerable": (
                "import random\n"
                "otp = random.randint(100000, 999999)"
            ),
            "fixed": (
                "import secrets\n"
                "otp = 100000 + secrets.randbelow(900000)"
            ),
        },
    ],
    "CWE-377": [
        {
            "title": "Use tempfile.NamedTemporaryFile instead of hardcoded /tmp paths",
            "vulnerable": (
                "tmp_path = '/tmp/scan_output.py'\n"
                "with open(tmp_path, 'w') as f: f.write(code)"
            ),
            "fixed": (
                "import tempfile\n"
                "with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=True) as f:\n"
                "    f.write(code)"
            ),
        },
    ],
    "CWE-400": [
        {
            "title": "Add explicit timeout bounds to requests calls",
            "vulnerable": (
                "import requests\n"
                "resp = requests.get(service_url)"
            ),
            "fixed": (
                "import requests\n"
                "resp = requests.get(service_url, timeout=(3.05, 10))"
            ),
        },
    ],
    "CWE-703": [
        {
            "title": "Avoid silent except-pass; catch specific exceptions and fail closed",
            "vulnerable": (
                "try:\n"
                "    verify_signature(payload)\n"
                "except Exception:\n"
                "    pass"
            ),
            "fixed": (
                "import logging\n"
                "try:\n"
                "    verify_signature(payload)\n"
                "except ValueError as exc:\n"
                "    logging.warning('Signature verification failed: %s', type(exc).__name__)\n"
                "    raise"
            ),
        },
    ],
    "CWE-732": [
        {
            "title": "Restrict file permissions to owner-only instead of 0o777",
            "vulnerable": (
                "import os\n"
                "os.chmod(secret_file, 0o777)"
            ),
            "fixed": (
                "import os\n"
                "os.chmod(secret_file, 0o600)"
            ),
        },
    ],
    "CWE-605": [
        {
            "title": "Bind internal services to loopback instead of all interfaces (0.0.0.0)",
            "vulnerable": (
                "app.run(host='0.0.0.0', port=8080)"
            ),
            "fixed": (
                "import os\n"
                "bind_host = os.environ.get('APP_BIND_HOST', '127.0.0.1')\n"
                "app.run(host=bind_host, port=8080)"
            ),
        },
    ],
    "CWE-250": [
        {
            "title": "Drop unnecessary root/elevated privileges instead of running as UID 0",
            "vulnerable": (
                "import os\n"
                "os.setuid(0)\n"
                "run_worker()"
            ),
            "fixed": (
                "import os\n"
                "# Run container/service under a dedicated unprivileged UID\n"
                "if os.geteuid() == 0:\n"
                "    raise RuntimeError('Refusing to run worker as root')\n"
                "run_worker()"
            ),
        },
    ],
}


class StorageSecurityHook(Protocol):
    """
    Coordination contract for Seth's Data & Storage AES-256 module.

    If Seth implements `ai_scanner/app/security/storage_crypto.py` (or passes
    a custom hook object into `ChromaStorageConfig.storage_hook`), it may expose:
      - `prepare_chroma_dir(db_dir: Path, key: Optional[str]) -> None`
      - `seal_chroma_dir(db_dir: Path, key: Optional[str]) -> None`
    """

    def prepare_chroma_dir(self, db_dir: Path, key: Optional[str]) -> None: ...
    def seal_chroma_dir(self, db_dir: Path, key: Optional[str]) -> None: ...


@dataclass
class ChromaStorageConfig:
    """
    Configuration for ChromaDB persistence, offline embeddings, and Seth's
    Data & Storage encryption coordination.

    Raw encryption keys are read dynamically from `os.environ[encryption_key_env]`
    when needed and are never stored on the instance or included in logs/`repr`.
    """

    db_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("CHROMA_DB_DIR", str(DEFAULT_CHROMA_DB_DIR)))
    )
    collection_name: str = field(
        default_factory=lambda: os.environ.get("CHROMA_COLLECTION_NAME", DEFAULT_COLLECTION_NAME)
    )
    embedding_backend: str = field(
        default_factory=lambda: os.environ.get("RAG_EMBEDDING_BACKEND", DEFAULT_EMBEDDING_BACKEND).strip().lower()
    )
    embedding_model: str = field(
        default_factory=lambda: os.environ.get("RAG_EMBEDDING_MODEL", "").strip()
    )
    semantic_distance_threshold: float = field(
        default_factory=lambda: float(
            os.environ.get("RAG_SEMANTIC_DISTANCE_THRESHOLD", str(DEFAULT_SEMANTIC_DISTANCE_THRESHOLD))
        )
    )
    encryption_key_env: str = "CHROMA_ENCRYPTION_KEY"
    storage_hook: Optional[Any] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.db_dir = Path(self.db_dir)
        if not self.embedding_model:
            if self.embedding_backend == "ollama":
                self.embedding_model = DEFAULT_OLLAMA_EMBED_MODEL
            else:
                self.embedding_model = DEFAULT_EMBEDDING_MODEL

    @property
    def has_encryption_key(self) -> bool:
        """Return True when a non-empty encryption key exists in the environment."""
        return bool(os.environ.get(self.encryption_key_env, "").strip())


def normalize_cwe_id(cwe_id: Any) -> str:
    """Normalize any CWE representation (e.g., 78, 'cwe-078', 'CWE-78') to 'CWE-78'."""
    if cwe_id is None:
        return "CWE-UNKNOWN"
    match = re.search(r"(\d+)", str(cwe_id).strip())
    if not match:
        return "CWE-UNKNOWN"
    return f"CWE-{int(match.group(1))}"


def _slugify(value: str, max_len: int = 48) -> str:
    """Build a short deterministic ASCII identifier slug."""
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", value).strip("_").lower()
    if len(cleaned) > max_len:
        digest = hashlib.sha1(value.encode("utf-8", errors="ignore")).hexdigest()[:8]
        cleaned = f"{cleaned[:max_len - 9]}_{digest}"
    return cleaned or "item"


def _truncate_text(text: str, max_chars: int) -> str:
    """Trim whitespace and cap chunk length cleanly without breaking mid-word when possible."""
    text = text.strip()
    if len(text) <= max_chars:
        return text
    cutoff = text.rfind("\n", 0, max_chars)
    if cutoff < max_chars // 2:
        cutoff = text.rfind(" ", 0, max_chars)
    if cutoff < max_chars // 2:
        cutoff = max_chars
    return text[:cutoff].rstrip() + "..."


def _resolve_storage_hook(config: ChromaStorageConfig) -> Optional[Any]:
    """Return configured storage hook or auto-discover Seth's storage_crypto module if present."""
    if config.storage_hook is not None:
        return config.storage_hook
    try:
        return importlib.import_module("app.security.storage_crypto")
    except ImportError:
        return None


class _LocalOllamaEmbeddingFunction:
    """Offline ChromaDB embedding adapter for local Ollama (e.g., nomic-embed-text)."""

    def __init__(self, model_name: str = DEFAULT_OLLAMA_EMBED_MODEL, base_url: Optional[str] = None):
        self.model_name = model_name
        self.base_url = (base_url or os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434")).rstrip("/")

    def name(self) -> str:
        return f"ollama:{self.model_name}"

    def _embed_single(self, text: str) -> list[float]:
        payload = json.dumps({"model": self.model_name, "prompt": text}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/embeddings",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"Local Ollama embedding request failed at {self.base_url}: {exc}"
            ) from exc

        embedding = data.get("embedding")
        if not isinstance(embedding, list) or not embedding:
            raise RuntimeError(f"Ollama returned invalid embedding payload for model {self.model_name}")
        return embedding

    def __call__(self, input: list[str]) -> list[list[float]]:
        return [self._embed_single(doc) for doc in input]


def _build_embedding_function(config: ChromaStorageConfig) -> Any:
    """
    Create the configured local embedding function.

    Defaults to ChromaDB's built-in ONNXMiniLM_L6_V2 (`all-MiniLM-L6-v2`)
    for fast, zero-cloud-API offline vector embeddings.
    """
    from chromadb.utils import embedding_functions

    backend = config.embedding_backend
    if backend == "onnx":
        if hasattr(embedding_functions, "ONNXMiniLM_L6_V2"):
            return embedding_functions.ONNXMiniLM_L6_V2()
        return embedding_functions.DefaultEmbeddingFunction()

    if backend == "sentence_transformers":
        return embedding_functions.SentenceTransformerEmbeddingFunction(
            model_name=config.embedding_model,
            local_files_only=os.environ.get("HF_HUB_OFFLINE", "1") == "1",
        )

    if backend == "ollama":
        return _LocalOllamaEmbeddingFunction(model_name=config.embedding_model)

    raise ValueError(
        f"Unsupported RAG_EMBEDDING_BACKEND '{backend}'. Expected 'onnx', 'sentence_transformers', or 'ollama'."
    )


def _split_markdown_h2_sections(content: str, max_chars: int = 1200, max_sections: int = 6) -> list[tuple[str, str]]:
    """Split an OWASP Cheat Sheet by H2 (`## `) sections, dropping boilerplate and non-Python sections."""
    lines = content.splitlines()
    sections: list[tuple[str, list[str]]] = []
    current_title = "Overview"
    current_lines: list[str] = []

    for line in lines:
        if line.startswith("## "):
            if current_lines:
                sections.append((current_title, current_lines))
            current_title = line[3:].strip()
            current_lines = []
        elif not line.startswith("# "):
            current_lines.append(line)

    if current_lines:
        sections.append((current_title, current_lines))

    kept: list[tuple[str, str]] = []
    for title, sec_lines in sections:
        title_lower = title.lower().strip()
        if any(
            title_lower == skip or title_lower.startswith(skip + " ") or skip in title_lower
            for skip in _SKIPPED_SECTION_PATTERNS
        ):
            continue

        body = "\n".join(sec_lines).strip()
        if len(body) < 80:
            continue

        kept.append((title, _truncate_text(body, max_chars)))
        if len(kept) >= max_sections:
            break

    return kept


def _load_json_list(path: Path) -> list[dict[str, Any]]:
    """Load a JSON list from disk, returning [] cleanly if missing."""
    if not path.is_file():
        logger.warning("Processed knowledge file missing: %s", path.name)
        return []
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, list) else []


def _make_chunk(
    chunk_id: str,
    document: str,
    cwe_id: str,
    doc_type: str,
    source: str,
    title: str,
    section: str = "",
    cvss_score: float = 0.0,
) -> dict[str, Any]:
    """Construct a Chroma-safe record with purely scalar metadata."""
    return {
        "id": chunk_id,
        "document": document.strip(),
        "metadata": {
            "cwe_id": normalize_cwe_id(cwe_id),
            "doc_type": str(doc_type),
            "source": str(source),
            "title": str(title)[:200],
            "section": str(section)[:200],
            "cvss_score": float(cvss_score or 0.0),
        },
    }


def _collect_cwe_guidance_chunks(processed_dir: Path) -> list[dict[str, Any]]:
    """Collect MITRE CWE definitions + supplemental guidance for missing Bandit CWEs."""
    chunks: list[dict[str, Any]] = []
    seen_cwes: set[str] = set()

    for item in _load_json_list(processed_dir / "cwe_mitre.json"):
        cwe_id = normalize_cwe_id(item.get("cwe_id"))
        if cwe_id not in BANDIT_CORE_CWES or cwe_id in seen_cwes:
            continue
        seen_cwes.add(cwe_id)
        name = item.get("name", cwe_id)
        text = (
            f"[{cwe_id}] {name}\n"
            f"Description: {item.get('description', '')}\n"
            f"Consequences: {item.get('common_consequences', '')}\n"
            f"Mitigations:\n{item.get('potential_mitigations', '')}"
        )
        chunks.append(
            _make_chunk(
                chunk_id=f"cwe_guidance::{cwe_id}",
                document=_truncate_text(text, 1600),
                cwe_id=cwe_id,
                doc_type="cwe_guidance",
                source="MITRE_CWE",
                title=f"{cwe_id}: {name}",
            )
        )

    for cwe_id, info in sorted(SUPPLEMENTAL_CWE_GUIDANCE.items()):
        if cwe_id in seen_cwes:
            continue
        seen_cwes.add(cwe_id)
        name = info["name"]
        text = (
            f"[{cwe_id}] {name}\n"
            f"Description: {info['description']}\n"
            f"Mitigations:\n{info['mitigations']}"
        )
        chunks.append(
            _make_chunk(
                chunk_id=f"cwe_guidance::{cwe_id}",
                document=_truncate_text(text, 1600),
                cwe_id=cwe_id,
                doc_type="cwe_guidance",
                source="CWE_Supplemental_Python",
                title=f"{cwe_id}: {name}",
            )
        )

    return chunks


def _collect_owasp_top10_chunks(processed_dir: Path) -> list[dict[str, Any]]:
    """Collect OWASP Top 10 chunks mapped per Bandit target CWE."""
    chunks: list[dict[str, Any]] = []
    for item in _load_json_list(processed_dir / "owasp_top10.json"):
        cat_id = item.get("category_id", "OWASP")
        title = item.get("title", cat_id)
        cwes = [normalize_cwe_id(c) for c in item.get("bandit_target_cwes", [])]
        body = (
            f"{title}\n"
            f"Description: {item.get('description', '')}\n"
            f"How to Prevent:\n{item.get('how_to_prevent', '')}"
        )
        truncated = _truncate_text(body, 1600)
        for cwe_id in cwes:
            if cwe_id not in BANDIT_CORE_CWES:
                continue
            chunks.append(
                _make_chunk(
                    chunk_id=f"owasp_top10::{_slugify(cat_id)}::{cwe_id}",
                    document=truncated,
                    cwe_id=cwe_id,
                    doc_type="owasp_top10",
                    source="OWASP_Top_10",
                    title=title,
                    section=cat_id,
                )
            )
    return chunks


def _collect_cheatsheet_chunks(processed_dir: Path, max_sections_per_sheet: int = 6) -> list[dict[str, Any]]:
    """Collect section-chunked OWASP Cheat Sheets tagged to Bandit target CWEs."""
    chunks: list[dict[str, Any]] = []
    for sheet in _load_json_list(processed_dir / "cheatsheets.json"):
        filename = sheet.get("filename", "")
        mapped_cwes = CHEATSHEET_TO_CWES.get(filename) or [
            normalize_cwe_id(c)
            for c in sheet.get("associated_bandit_cwes", [])
            if normalize_cwe_id(c) in BANDIT_CORE_CWES
        ]
        if not mapped_cwes:
            continue

        title = sheet.get("title") or filename
        sections = _split_markdown_h2_sections(
            sheet.get("content", ""),
            max_chars=1200,
            max_sections=max_sections_per_sheet,
        )
        sheet_slug = _slugify(Path(filename).stem, max_len=36)

        for idx, (sec_title, sec_body) in enumerate(sections):
            doc_text = f"OWASP Cheat Sheet: {title}\nSection: {sec_title}\n\n{sec_body}"
            sec_slug = _slugify(f"{idx}_{sec_title}", max_len=32)
            for cwe_id in mapped_cwes:
                chunks.append(
                    _make_chunk(
                        chunk_id=f"owasp_cheatsheet::{sheet_slug}::{sec_slug}::{cwe_id}",
                        document=doc_text,
                        cwe_id=cwe_id,
                        doc_type="owasp_cheatsheet",
                        source="OWASP_Cheat_Sheet",
                        title=title,
                        section=sec_title,
                    )
                )
    return chunks


def _collect_code_patch_chunks(processed_dir: Path, max_cvefixes_per_cwe: int = 2) -> list[dict[str, Any]]:
    """Collect curated Python patches plus concise real-world Python CVEfixes patches."""
    chunks: list[dict[str, Any]] = []

    for cwe_id, examples in sorted(CURATED_PYTHON_PATCHES.items()):
        for idx, ex in enumerate(examples):
            doc_text = (
                f"[{cwe_id}] Python Remediation Example: {ex['title']}\n"
                f"Vulnerable Code:\n```python\n{ex['vulnerable']}\n```\n"
                f"Fixed Code:\n```python\n{ex['fixed']}\n```"
            )
            chunks.append(
                _make_chunk(
                    chunk_id=f"code_patch::curated_{idx}_{_slugify(ex['title'], 28)}::{cwe_id}",
                    document=doc_text,
                    cwe_id=cwe_id,
                    doc_type="code_patch",
                    source="Curated_Python_Patch",
                    title=ex["title"],
                    section="Python_Before_After",
                )
            )

    pairs_by_cwe: dict[str, list[dict[str, Any]]] = {}
    for pair in _load_json_list(processed_dir / "code_pairs.json"):
        cwe_id = normalize_cwe_id(pair.get("cwe_id"))
        if cwe_id not in BANDIT_CORE_CWES:
            continue
        filename = str(pair.get("filename", ""))
        if "test" in filename.lower():
            continue
        vuln_code = str(pair.get("vulnerable_code", "")).strip()
        fixed_code = str(pair.get("fixed_code", "")).strip()
        combined_len = len(vuln_code) + len(fixed_code)
        if not vuln_code or not fixed_code or combined_len < 40 or combined_len > 1200:
            continue
        pairs_by_cwe.setdefault(cwe_id, []).append(pair)

    for cwe_id, candidates in sorted(pairs_by_cwe.items()):
        # Prefer concise, readable patches first
        candidates.sort(key=lambda p: len(p.get("vulnerable_code", "")) + len(p.get("fixed_code", "")))
        for idx, pair in enumerate(candidates[:max_cvefixes_per_cwe]):
            cve_id = pair.get("cve_id", "CVE-UNKNOWN")
            filename = pair.get("filename", "module.py")
            context = pair.get("enclosing_context", "")
            doc_text = (
                f"[{cwe_id}] Real-World Python Fix ({cve_id} - {filename})\n"
                + (f"Context: {context}\n" if context else "")
                + f"Vulnerable Code:\n```python\n{pair['vulnerable_code']}\n```\n"
                + f"Fixed Code:\n```python\n{pair['fixed_code']}\n```"
            )
            chunks.append(
                _make_chunk(
                    chunk_id=f"code_patch::cvefixes_{idx}_{_slugify(cve_id, 20)}::{cwe_id}",
                    document=_truncate_text(doc_text, 1600),
                    cwe_id=cwe_id,
                    doc_type="code_patch",
                    source="CVEfixes_Python",
                    title=f"{cve_id} ({filename})",
                    section=context or filename,
                )
            )

    return chunks


def _collect_cve_reference_chunks(processed_dir: Path, max_cves_per_cwe: int = 3) -> list[dict[str, Any]]:
    """Collect highest-CVSS Python CVE records per Bandit target CWE."""
    cves_by_cwe: dict[str, list[dict[str, Any]]] = {}
    for cve in _load_json_list(processed_dir / "cve_nvd.json"):
        for raw_cwe in cve.get("target_cwes", []):
            cwe_id = normalize_cwe_id(raw_cwe)
            if cwe_id in BANDIT_CORE_CWES:
                cves_by_cwe.setdefault(cwe_id, []).append(cve)

    chunks: list[dict[str, Any]] = []
    for cwe_id, records in sorted(cves_by_cwe.items()):
        records.sort(
            key=lambda r: (-float(r.get("cvss_score") or 0.0), str(r.get("cve_id", ""))),
        )
        seen_cve_ids: set[str] = set()
        kept = 0
        for cve in records:
            cve_id = str(cve.get("cve_id", "CVE-UNKNOWN"))
            if cve_id in seen_cve_ids:
                continue
            seen_cve_ids.add(cve_id)

            score = float(cve.get("cvss_score") or 0.0)
            severity = cve.get("cvss_severity", "UNKNOWN")
            products = ", ".join(cve.get("affected_products", [])[:5]) or "Python ecosystem"
            doc_text = (
                f"[{cwe_id}] {cve_id} (CVSS {score} {severity})\n"
                f"Affected Products: {products}\n"
                f"Vector: {cve.get('cvss_vector', '')}\n"
                f"Description: {cve.get('description', '')}"
            )
            if cve.get("solution"):
                doc_text += f"\nSolution: {cve['solution']}"

            chunks.append(
                _make_chunk(
                    chunk_id=f"cve_reference::{_slugify(cve_id, 24)}::{cwe_id}",
                    document=_truncate_text(doc_text, 1400),
                    cwe_id=cwe_id,
                    doc_type="cve_reference",
                    source="NVD_CVE_List_V5",
                    title=f"{cve_id} ({severity})",
                    section=products[:120],
                    cvss_score=score,
                )
            )
            kept += 1
            if kept >= max_cves_per_cwe:
                break

    return chunks


def _prepare_knowledge_chunks(
    processed_dir: Path,
    max_sections_per_sheet: int = 6,
    max_cvefixes_per_cwe: int = 2,
    max_cves_per_cwe: int = 3,
) -> list[dict[str, Any]]:
    """Assemble and deduplicate all curated RAG chunks from processed datasets."""
    raw_chunks = (
        _collect_cwe_guidance_chunks(processed_dir)
        + _collect_owasp_top10_chunks(processed_dir)
        + _collect_cheatsheet_chunks(processed_dir, max_sections_per_sheet=max_sections_per_sheet)
        + _collect_code_patch_chunks(processed_dir, max_cvefixes_per_cwe=max_cvefixes_per_cwe)
        + _collect_cve_reference_chunks(processed_dir, max_cves_per_cwe=max_cves_per_cwe)
    )

    deduped: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for chunk in raw_chunks:
        cid = chunk["id"]
        if cid in seen_ids or not chunk["document"]:
            continue
        seen_ids.add(cid)
        deduped.append(chunk)
    return deduped


class RAGEngine:
    """
    Offline ChromaDB RAG Engine for CWE-filtered security knowledge retrieval.
    """

    def __init__(self, config: Optional[ChromaStorageConfig] = None):
        import chromadb
        from chromadb.config import Settings

        self.config = config or ChromaStorageConfig()
        self.config.db_dir.mkdir(parents=True, exist_ok=True)

        self._storage_hook = _resolve_storage_hook(self.config)
        if self._storage_hook and hasattr(self._storage_hook, "prepare_chroma_dir"):
            key = os.environ.get(self.config.encryption_key_env)
            self._storage_hook.prepare_chroma_dir(self.config.db_dir, key)

        self._embedding_fn = _build_embedding_function(self.config)
        self._client = chromadb.PersistentClient(
            path=str(self.config.db_dir),
            settings=Settings(anonymized_telemetry=False),
        )
        self._collection = self._client.get_or_create_collection(
            name=self.config.collection_name,
            embedding_function=self._embedding_fn,
            metadata={"hnsw:space": "cosine"},
        )

    def close(self) -> None:
        """Invoke Seth's optional seal hook when shutting down."""
        if self._storage_hook and hasattr(self._storage_hook, "seal_chroma_dir"):
            key = os.environ.get(self.config.encryption_key_env)
            self._storage_hook.seal_chroma_dir(self.config.db_dir, key)

    def index_processed_data(
        self,
        processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
        reset: bool = False,
        batch_size: int = 64,
        max_sections_per_sheet: int = 6,
        max_cvefixes_per_cwe: int = 2,
        max_cves_per_cwe: int = 3,
    ) -> dict[str, Any]:
        """
        Index processed security knowledge datasets into the local ChromaDB collection.
        """
        processed_path = Path(processed_dir)
        if reset:
            try:
                self._client.delete_collection(name=self.config.collection_name)
            except Exception:
                pass
            self._collection = self._client.get_or_create_collection(
                name=self.config.collection_name,
                embedding_function=self._embedding_fn,
                metadata={"hnsw:space": "cosine"},
            )

        chunks = _prepare_knowledge_chunks(
            processed_dir=processed_path,
            max_sections_per_sheet=max_sections_per_sheet,
            max_cvefixes_per_cwe=max_cvefixes_per_cwe,
            max_cves_per_cwe=max_cves_per_cwe,
        )

        for start in range(0, len(chunks), batch_size):
            batch = chunks[start : start + batch_size]
            self._collection.upsert(
                ids=[c["id"] for c in batch],
                documents=[c["document"] for c in batch],
                metadatas=[c["metadata"] for c in batch],
            )

        cwes_indexed = sorted({c["metadata"]["cwe_id"] for c in chunks})
        by_type: dict[str, int] = {}
        for c in chunks:
            dt = c["metadata"]["doc_type"]
            by_type[dt] = by_type.get(dt, 0) + 1

        logger.info(
            "Indexed %d chunks across %d CWEs into collection '%s' (encryption_key_configured=%s).",
            len(chunks),
            len(cwes_indexed),
            self.config.collection_name,
            self.config.has_encryption_key,
        )

        return {
            "total_chunks": len(chunks),
            "collection_count": self._collection.count(),
            "cwes_indexed": cwes_indexed,
            "by_doc_type": by_type,
            "db_dir": str(self.config.db_dir),
            "collection_name": self.config.collection_name,
        }

    def get_stats(self) -> dict[str, Any]:
        """Return summary statistics of the indexed ChromaDB knowledge base."""
        count = self._collection.count()
        if count == 0:
            return {
                "total_chunks": 0,
                "collection_name": self.config.collection_name,
                "db_dir": str(self.config.db_dir),
                "by_cwe": {},
                "by_doc_type": {},
            }

        data = self._collection.get(include=["metadatas"])
        by_cwe: dict[str, int] = {}
        by_doc_type: dict[str, int] = {}
        for meta in data.get("metadatas") or []:
            if not meta:
                continue
            cwe = str(meta.get("cwe_id", "CWE-UNKNOWN"))
            dt = str(meta.get("doc_type", "unknown"))
            by_cwe[cwe] = by_cwe.get(cwe, 0) + 1
            by_doc_type[dt] = by_doc_type.get(dt, 0) + 1

        return {
            "total_chunks": count,
            "collection_name": self.config.collection_name,
            "db_dir": str(self.config.db_dir),
            "by_cwe": dict(sorted(by_cwe.items())),
            "by_doc_type": dict(sorted(by_doc_type.items())),
        }

    def _query_collection(
        self,
        query_text: str,
        n_results: int,
        where: Optional[dict[str, Any]] = None,
    ) -> list[dict[str, Any]]:
        """Execute a bounded ChromaDB query without exceeding available matching documents."""
        if n_results <= 0:
            return []

        if where is not None:
            existing = self._collection.get(where=where, include=[])
            available = len(existing.get("ids") or [])
        else:
            available = self._collection.count()

        if available <= 0:
            return []

        bounded_n = min(n_results, available)
        kwargs: dict[str, Any] = {
            "query_texts": [query_text],
            "n_results": bounded_n,
            "include": ["documents", "metadatas", "distances"],
        }
        if where is not None:
            kwargs["where"] = where

        raw = self._collection.query(**kwargs)
        ids = (raw.get("ids") or [[]])[0]
        docs = (raw.get("documents") or [[]])[0]
        metas = (raw.get("metadatas") or [[]])[0]
        dists = (raw.get("distances") or [[]])[0]

        results: list[dict[str, Any]] = []
        for idx, chunk_id in enumerate(ids):
            meta = metas[idx] if idx < len(metas) and metas[idx] else {}
            results.append({
                "id": chunk_id,
                "doc_type": meta.get("doc_type", ""),
                "source": meta.get("source", ""),
                "cwe_id": meta.get("cwe_id", "CWE-UNKNOWN"),
                "title": meta.get("title", ""),
                "section": meta.get("section", ""),
                "distance": round(float(dists[idx]), 4) if idx < len(dists) and dists[idx] is not None else 0.0,
                "content": docs[idx] if idx < len(docs) else "",
                "metadata": meta,
            })
        return results

    @staticmethod
    def _format_context_block(
        cwe_id: str,
        chunks: list[dict[str, Any]],
        retrieval_tier: str = TIER_1_CWE,
        zero_shot_guardrail: bool = False,
        semantic_threshold: float = DEFAULT_SEMANTIC_DISTANCE_THRESHOLD,
    ) -> str:
        """Format retrieved chunks into a structured context prompt block for local LLM triage."""
        if zero_shot_guardrail or not chunks:
            return (
                f"### Zero-Shot Guardrail Active for {cwe_id} (Tier 3 Fallback)\n"
                f"No grounded OWASP 2025, NVD CVSS, or Python CVEfixes references matched this finding "
                f"within the semantic similarity threshold (< {semantic_threshold:.2f} cosine distance).\n"
                "NO-INVENTED-CVSS GUARDRAIL: Rely strictly on the deterministic Bandit SAST finding "
                "and verified Python security principles. Do NOT invent or fabricate a CVSS score, "
                'CVSS vector, or CVE ID—set "cvss_estimate" to null and "cvss_vector" to "".'
            )

        tier_label = (
            "Tier 1: Exact CWE Match"
            if retrieval_tier == TIER_1_CWE
            else f"Tier 2: Semantic Fallback (< {semantic_threshold:.2f} cosine distance)"
        )
        lines = [f"### Grounded Security Context for {cwe_id} ({len(chunks)} references | {tier_label})"]
        for idx, chunk in enumerate(chunks, start=1):
            header = f"[{idx}] ({chunk['doc_type']} | {chunk['source']} | {chunk['cwe_id']})"
            if chunk.get("title"):
                header += f" {chunk['title']}"
            if chunk.get("section") and chunk["section"] != chunk.get("title"):
                header += f" — {chunk['section']}"
            lines.append(header)
            lines.append(chunk["content"])
            lines.append("")
        return "\n".join(lines).strip()

    def retrieve_context(
        self,
        cwe_id: str,
        code_snippet: str,
        top_k: int = 5,
        balanced: bool = True,
        semantic_threshold: Optional[float] = None,
    ) -> dict[str, Any]:
        """
        3-Tier ChromaDB RAG retrieval for a CWE and Python code snippet:
          - Tier 1 (`tier_1_cwe`): Exact CWE metadata match (`where={"cwe_id": cwe_id}`).
          - Tier 2 (`tier_2_semantic`): Unfiltered semantic search keeping only chunks
            with cosine distance `< semantic_threshold` (default `< 0.6`).
          - Tier 3 (`tier_3_zero_shot`): Zero-shot guardrail fallback when unmapped or
            no semantic match satisfies `< semantic_threshold` (activates no-invented-CVSS guardrail).
        """
        norm_cwe = normalize_cwe_id(cwe_id)
        snippet_clean = (code_snippet or "").strip()
        threshold = (
            self.config.semantic_distance_threshold
            if semantic_threshold is None
            else float(semantic_threshold)
        )

        if top_k <= 0 or self._collection.count() == 0:
            return {
                "cwe_id": norm_cwe,
                "retrieval_tier": TIER_3_ZERO_SHOT,
                "filter_applied": False,
                "semantic_threshold": threshold,
                "zero_shot_guardrail": True,
                "total_matches": 0,
                "chunks": [],
                "formatted_context": self._format_context_block(
                    norm_cwe,
                    [],
                    retrieval_tier=TIER_3_ZERO_SHOT,
                    zero_shot_guardrail=True,
                    semantic_threshold=threshold,
                ),
            }

        query_text = (
            f"Python security vulnerability {norm_cwe} remediation:\n{snippet_clean}"
            if snippet_clean
            else f"Python security vulnerability {norm_cwe} mitigation and secure coding pattern"
        )

        # Log only safe metadata (never log raw user code snippets)
        logger.debug(
            "RAG query cwe_id=%s snippet_len=%d top_k=%d threshold=%.2f",
            norm_cwe,
            len(snippet_clean),
            top_k,
            threshold,
        )

        chunks: list[dict[str, Any]] = []
        filter_applied = False
        retrieval_tier = TIER_3_ZERO_SHOT
        zero_shot_guardrail = True

        # Tier 1: Exact CWE metadata match
        if norm_cwe != "CWE-UNKNOWN":
            cwe_where: dict[str, Any] = {"cwe_id": norm_cwe}
            matching_meta = self._collection.get(where=cwe_where, include=[])
            has_cwe_docs = len(matching_meta.get("ids") or []) > 0

            if has_cwe_docs:
                filter_applied = True
                if balanced and top_k >= 3:
                    selected_ids: set[str] = set()
                    buckets: list[tuple[dict[str, Any], int]] = [
                        ({"$and": [{"cwe_id": norm_cwe}, {"doc_type": "cwe_guidance"}]}, 1),
                        (
                            {
                                "$and": [
                                    {"cwe_id": norm_cwe},
                                    {"doc_type": {"$in": ["owasp_cheatsheet", "owasp_top10"]}},
                                ]
                            },
                            2,
                        ),
                        ({"$and": [{"cwe_id": norm_cwe}, {"doc_type": "code_patch"}]}, 2),
                        ({"$and": [{"cwe_id": norm_cwe}, {"doc_type": "cve_reference"}]}, 1),
                    ]
                    for where_filter, limit in buckets:
                        if len(chunks) >= top_k:
                            break
                        for item in self._query_collection(query_text, n_results=limit, where=where_filter):
                            if item["id"] not in selected_ids:
                                selected_ids.add(item["id"])
                                chunks.append(item)
                                if len(chunks) >= top_k:
                                    break

                    if len(chunks) < top_k:
                        backfill = self._query_collection(query_text, n_results=top_k * 2, where=cwe_where)
                        backfill.sort(key=lambda c: c["distance"])
                        for item in backfill:
                            if item["id"] not in selected_ids:
                                selected_ids.add(item["id"])
                                chunks.append(item)
                                if len(chunks) >= top_k:
                                    break
                else:
                    chunks = self._query_collection(query_text, n_results=top_k, where=cwe_where)

                if chunks:
                    retrieval_tier = TIER_1_CWE
                    zero_shot_guardrail = False

        # Tier 2: Semantic search fallback gated by cosine distance < threshold (default 0.6)
        if not chunks:
            filter_applied = False
            semantic_query = snippet_clean if snippet_clean else query_text
            semantic_candidates = self._query_collection(semantic_query, n_results=top_k, where=None)
            qualified = [c for c in semantic_candidates if float(c.get("distance", 1.0)) < threshold]
            if qualified:
                chunks = qualified
                retrieval_tier = TIER_2_SEMANTIC
                zero_shot_guardrail = False
            else:
                # Tier 3: Zero-shot fallback with no-invented-CVSS guardrail
                chunks = []
                retrieval_tier = TIER_3_ZERO_SHOT
                zero_shot_guardrail = True

        return {
            "cwe_id": norm_cwe,
            "retrieval_tier": retrieval_tier,
            "filter_applied": filter_applied,
            "semantic_threshold": threshold,
            "zero_shot_guardrail": zero_shot_guardrail,
            "total_matches": len(chunks),
            "chunks": chunks,
            "formatted_context": self._format_context_block(
                norm_cwe,
                chunks,
                retrieval_tier=retrieval_tier,
                zero_shot_guardrail=zero_shot_guardrail,
                semantic_threshold=threshold,
            ),
        }

    def retrieve_for_findings(
        self,
        findings: list[dict[str, Any]],
        top_k: int = 5,
        balanced: bool = True,
        semantic_threshold: Optional[float] = None,
    ) -> list[dict[str, Any]]:
        """Enrich Bandit SAST findings with `rag_context` without mutating caller dicts."""
        enriched: list[dict[str, Any]] = []
        for finding in findings:
            item = dict(finding)
            item["rag_context"] = self.retrieve_context(
                cwe_id=finding.get("cwe_id", "CWE-UNKNOWN"),
                code_snippet=finding.get("code_snippet", ""),
                top_k=top_k,
                balanced=balanced,
                semantic_threshold=semantic_threshold,
            )
            enriched.append(item)
        return enriched


_ENGINE_CACHE: dict[tuple[str, str, str, str], RAGEngine] = {}


def get_rag_engine(db_dir: Optional[str | Path] = None) -> RAGEngine:
    """Return a cached RAGEngine instance keyed by resolved storage & embedding settings."""
    cfg = ChromaStorageConfig(db_dir=Path(db_dir)) if db_dir is not None else ChromaStorageConfig()
    cache_key = (
        str(cfg.db_dir.resolve()),
        cfg.collection_name,
        cfg.embedding_backend,
        cfg.embedding_model,
    )
    if cache_key not in _ENGINE_CACHE:
        _ENGINE_CACHE[cache_key] = RAGEngine(config=cfg)
    return _ENGINE_CACHE[cache_key]


def build_knowledge_base(
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    db_dir: Optional[str | Path] = None,
    reset: bool = False,
) -> dict[str, Any]:
    """Convenience wrapper to index processed JSON datasets into ChromaDB."""
    engine = get_rag_engine(db_dir=db_dir)
    return engine.index_processed_data(processed_dir=processed_dir, reset=reset)


def retrieve_context(
    cwe_id: str,
    code_snippet: str,
    top_k: int = 5,
    db_dir: Optional[str | Path] = None,
    balanced: bool = True,
    semantic_threshold: Optional[float] = None,
) -> dict[str, Any]:
    """Retrieve 3-tier ChromaDB security context for a SAST finding."""
    engine = get_rag_engine(db_dir=db_dir)
    return engine.retrieve_context(
        cwe_id=cwe_id,
        code_snippet=code_snippet,
        top_k=top_k,
        balanced=balanced,
        semantic_threshold=semantic_threshold,
    )


def retrieve_for_findings(
    findings: list[dict[str, Any]],
    top_k: int = 5,
    db_dir: Optional[str | Path] = None,
    balanced: bool = True,
    semantic_threshold: Optional[float] = None,
) -> list[dict[str, Any]]:
    """Enrich a list of Bandit SAST findings with retrieved RAG context."""
    engine = get_rag_engine(db_dir=db_dir)
    return engine.retrieve_for_findings(
        findings=findings,
        top_k=top_k,
        balanced=balanced,
        semantic_threshold=semantic_threshold,
    )


def main() -> None:
    """CLI entrypoint for building, inspecting, and querying the offline RAG store."""
    parser = argparse.ArgumentParser(
        description="Offline ChromaDB RAG Engine for Local AI Vulnerability Scanner."
    )
    parser.add_argument("--db-dir", type=Path, default=None, help="Override ChromaDB storage path.")
    parser.add_argument("--processed-dir", type=Path, default=DEFAULT_PROCESSED_DIR, help="Processed JSON directory.")
    parser.add_argument("--build", action="store_true", help="Index processed datasets into ChromaDB.")
    parser.add_argument("--reset", action="store_true", help="Reset collection before building (use with --build).")
    parser.add_argument("--stats", action="store_true", help="Print ChromaDB collection statistics.")
    parser.add_argument("--cwe", type=str, help="CWE identifier to query (e.g., CWE-78).")
    parser.add_argument("--snippet", type=str, default="", help="Python code snippet for similarity ranking.")
    parser.add_argument("--top-k", type=int, default=5, help="Number of chunks to retrieve (default: 5).")
    parser.add_argument(
        "--semantic-threshold",
        type=float,
        default=None,
        help="Max cosine distance for Tier 2 semantic fallback (default: 0.6).",
    )
    args = parser.parse_args()

    if args.build:
        summary = build_knowledge_base(
            processed_dir=args.processed_dir,
            db_dir=args.db_dir,
            reset=args.reset,
        )
        print(json.dumps(summary, indent=2))

    if args.stats:
        engine = get_rag_engine(db_dir=args.db_dir)
        print(json.dumps(engine.get_stats(), indent=2))

    if args.cwe:
        result = retrieve_context(
            cwe_id=args.cwe,
            code_snippet=args.snippet,
            top_k=args.top_k,
            db_dir=args.db_dir,
            semantic_threshold=args.semantic_threshold,
        )
        print(json.dumps(result, indent=2))

    if not (args.build or args.stats or args.cwe):
        parser.print_help()


if __name__ == "__main__":
    main()
