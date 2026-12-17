"""Map distribution names (what's in requirements.txt) to import names (what's in the code).

`PyYAML` is imported as `yaml`, `Pillow` as `PIL`, `beautifulsoup4` as `bs4` ... Getting this wrong
turns every alert for those packages into a false "unreachable", so we use three layers:

1. installed metadata (top_level.txt / RECORD) when a site-packages dir or interpreter is available,
2. a curated table of well-known mismatches,
3. name normalisation heuristics as a last resort.
"""

from __future__ import annotations

import importlib.metadata as md
import json
import subprocess
from pathlib import Path

from ..models import normalize_name

KNOWN_IMPORT_NAMES: dict[str, set[str]] = {
    "pyyaml": {"yaml", "_yaml"},
    "ruamel-yaml": {"ruamel"},
    "pillow": {"PIL"},
    "beautifulsoup4": {"bs4"},
    "pyjwt": {"jwt"},
    "python-jose": {"jose"},
    "opencv-python": {"cv2"},
    "opencv-python-headless": {"cv2"},
    "opencv-contrib-python": {"cv2"},
    "scikit-learn": {"sklearn"},
    "scikit-image": {"skimage"},
    "python-dateutil": {"dateutil"},
    "pycryptodome": {"Crypto"},
    "pycryptodomex": {"Cryptodome"},
    "pycrypto": {"Crypto"},
    "pyopenssl": {"OpenSSL"},
    "protobuf": {"google.protobuf"},
    "googleapis-common-protos": {"google.api", "google.rpc", "google.type", "google.longrunning"},
    "google-auth": {"google.auth", "google.oauth2"},
    "google-cloud-storage": {"google.cloud.storage"},
    "google-cloud-bigquery": {"google.cloud.bigquery"},
    "google-api-python-client": {"googleapiclient", "apiclient"},
    "grpcio": {"grpc"},
    "attrs": {"attr", "attrs"},
    "python-dotenv": {"dotenv"},
    "python-magic": {"magic"},
    "python-multipart": {"multipart", "python_multipart"},
    "pyserial": {"serial"},
    "pyzmq": {"zmq"},
    "mysqlclient": {"MySQLdb"},
    "mysql-connector-python": {"mysql"},
    "pymysql": {"pymysql"},
    "psycopg2-binary": {"psycopg2"},
    "psycopg-binary": {"psycopg"},
    "psycopg": {"psycopg"},
    "gitpython": {"git"},
    "python-docx": {"docx"},
    "python-pptx": {"pptx"},
    "pymupdf": {"fitz", "pymupdf"},
    "pynacl": {"nacl"},
    "pysocks": {"socks", "sockshandler"},
    "pywin32": {"win32api", "win32con", "pywintypes", "win32com"},
    "pyusb": {"usb"},
    "python-ldap": {"ldap"},
    "kafka-python": {"kafka"},
    "python-telegram-bot": {"telegram"},
    "discord-py": {"discord"},
    "markdown": {"markdown"},
    "msgpack-python": {"msgpack"},
    "dnspython": {"dns"},
    "email-validator": {"email_validator"},
    "flask-sqlalchemy": {"flask_sqlalchemy"},
    "flask-login": {"flask_login"},
    "flask-wtf": {"flask_wtf"},
    "flask-cors": {"flask_cors"},
    "flask-migrate": {"flask_migrate"},
    "flask-restful": {"flask_restful"},
    "djangorestframework": {"rest_framework"},
    "django-cors-headers": {"corsheaders"},
    "django-filter": {"django_filters"},
    "django-environ": {"environ"},
    "django-redis": {"django_redis"},
    "djangorestframework-simplejwt": {"rest_framework_simplejwt"},
    "python-slugify": {"slugify"},
    "social-auth-core": {"social_core"},
    "social-auth-app-django": {"social_django"},
    "django-allauth": {"allauth"},
    "django-debug-toolbar": {"debug_toolbar"},
    "django-storages": {"storages"},
    "django-celery-beat": {"django_celery_beat"},
    "django-extensions": {"django_extensions"},
    "django-crispy-forms": {"crispy_forms"},
    "django-rq": {"django_rq"},
    "django-mptt": {"mptt"},
    "django-taggit": {"taggit"},
    "django-tables2": {"django_tables2"},
    "graphene-django": {"graphene_django"},
    "strawberry-graphql": {"strawberry"},
    "flask-babel": {"flask_babel"},
    "flask-mail": {"flask_mail"},
    "flask-limiter": {"flask_limiter"},
    "flask-talisman": {"flask_talisman"},
    "flask-caching": {"flask_caching"},
    "flask-restx": {"flask_restx"},
    "flask-session": {"flask_session"},
    "flask-socketio": {"flask_socketio"},
    "flask-jwt-extended": {"flask_jwt_extended"},
    "flask-httpauth": {"flask_httpauth"},
    "flask-moment": {"flask_moment"},
    "flask-admin": {"flask_admin"},
    "flask-principal": {"flask_principal"},
    "flask-bcrypt": {"flask_bcrypt"},
    "pyasn1-modules": {"pyasn1_modules"},
    "beautifulsoup": {"BeautifulSoup"},
    "pycurl": {"pycurl"},
    "python-ldap3": {"ldap3"},
    "ruamel-yaml-clib": {"_ruamel_yaml"},
    "pywavelets": {"pywt"},
    "pyqt5": {"PyQt5"},
    "pyside6": {"PySide6"},
    "scikit-build": {"skbuild"},
    "lxml-stubs": set(),
    "types-requests": set(),
    "pyparsing": {"pyparsing"},
    "setuptools": {"setuptools", "pkg_resources", "_distutils_hack"},
    "typing-extensions": {"typing_extensions"},
    "importlib-metadata": {"importlib_metadata"},
    "websocket-client": {"websocket"},
    "python-socketio": {"socketio"},
    "python-engineio": {"engineio"},
    "py-bcrypt": {"bcrypt"},
    "argon2-cffi": {"argon2"},
    "jinja2": {"jinja2"},
    "markupsafe": {"markupsafe"},
    "werkzeug": {"werkzeug"},
    "itsdangerous": {"itsdangerous"},
    "pytz": {"pytz"},
    "tzdata": {"tzdata"},
    "msal": {"msal"},
    "azure-identity": {"azure.identity"},
    "azure-storage-blob": {"azure.storage.blob"},
    "azure-core": {"azure.core"},
    "aws-requests-auth": {"aws_requests_auth"},
    "elasticsearch": {"elasticsearch"},
    "pyramid": {"pyramid"},
    "zope-interface": {"zope.interface"},
    "ujson": {"ujson"},
    "orjson": {"orjson"},
    "uvloop": {"uvloop"},
    "httptools": {"httptools"},
    "sentry-sdk": {"sentry_sdk"},
    "opentelemetry-api": {"opentelemetry"},
    "pyhcl": {"hcl"},
    "toml": {"toml"},
    "tomli": {"tomli"},
    "llama-index": {"llama_index"},
    "langchain-core": {"langchain_core"},
    "langchain-community": {"langchain_community"},
    "huggingface-hub": {"huggingface_hub"},
    "torch": {"torch"},
    "tensorflow": {"tensorflow"},
    "tf-keras": {"tf_keras"},
    "pydantic-core": {"pydantic_core"},
    "pydantic-settings": {"pydantic_settings"},
    "python-json-logger": {"pythonjsonlogger"},
    "pyopengl": {"OpenGL"},
    "pygobject": {"gi"},
    "lxml-html-clean": {"lxml_html_clean"},
    "twisted": {"twisted"},
    "automat": {"automat"},
    "incremental": {"incremental"},
    "service-identity": {"service_identity"},
    "pyasn1": {"pyasn1"},
    "cffi": {"cffi", "_cffi_backend"},
    "pycparser": {"pycparser"},
    "idna": {"idna"},
    "charset-normalizer": {"charset_normalizer"},
    "chardet": {"chardet"},
    "certifi": {"certifi"},
    "urllib3": {"urllib3"},
    "six": {"six"},
    "wheel": {"wheel"},
    "pip": {"pip"},
}


def guess_import_names(dist: str) -> set[str]:
    """Heuristic import names for a distribution when no metadata is available."""
    n = normalize_name(dist)
    if n in KNOWN_IMPORT_NAMES:
        return set(KNOWN_IMPORT_NAMES[n])
    if n.startswith("types-") or n.endswith("-stubs"):
        return set()  # typing stubs are never imported at runtime
    base = n.replace("-", "_")
    names = {base}
    for prefix in ("python_", "py_"):
        if base.startswith(prefix) and len(base) > len(prefix) + 1:
            names.add(base[len(prefix):])
    if base.endswith("_python"):
        names.add(base[: -len("_python")])
    if base.startswith("django_") or base.startswith("flask_"):
        names.add(base)
    # namespace-style dists: "google-cloud-pubsub" -> "google.cloud.pubsub", "azure-mgmt-x" -> "azure.mgmt.x",
    # "snowflake-connector-python" -> "snowflake.connector"
    parts = [p for p in n.split("-") if p]
    trimmed = parts[:-1] if len(parts) > 2 and parts[-1] in ("python", "py", "sdk", "client", "binary") else parts
    if len(trimmed) >= 2:
        names.add(".".join(trimmed))
        names.add("_".join(trimmed))
    return names


def infer_from_imports(imported: set[str], dists: list[str], known: dict[str, str]) -> dict[str, str]:
    """Map imported module paths that no rule recognised to a dependency by name tokens.

    `import snowflake.connector` -> snowflake-connector-python, `import jose` -> python-jose.
    Returns {imported module path: dist}."""
    out: dict[str, str] = {}
    toks_by_dist = {d: set(d.split("-")) for d in dists}

    def known_dist(mod: str) -> bool:
        parts = mod.split(".")
        return any(".".join(parts[:i]) in known for i in range(len(parts), 0, -1))

    for mod in sorted(imported):
        if known_dist(mod):
            continue
        parts = mod.split(".")
        for k in range(len(parts), 0, -1):
            prefix = parts[:k]
            toks = set(normalize_name("-".join(prefix)).split("-"))
            cands = [d for d, dt in toks_by_dist.items() if toks <= dt]
            if not cands and k == 1:
                cands = [d for d in dists if d.split("-")[0] == normalize_name(prefix[0])
                         or d.replace("-", "") == normalize_name(prefix[0]).replace("-", "")]
            if cands:
                out[".".join(prefix)] = min(cands, key=len)
                break
    return out


def _names_from_distribution(dist: md.Distribution) -> set[str]:
    names: set[str] = set()
    try:
        top = dist.read_text("top_level.txt")
    except Exception:  # noqa: BLE001
        top = None
    if top:
        names |= {ln.strip().replace("/", ".") for ln in top.splitlines() if ln.strip() and not ln.startswith("_")}
    if not names:
        for f in dist.files or []:
            parts = Path(str(f)).parts
            if not parts or parts[0].endswith((".dist-info", ".egg-info", ".data")) or parts[0] in ("..", "bin"):
                continue
            if parts[0].endswith(".py"):
                names.add(parts[0][:-3])
            elif parts[0].endswith((".so", ".pyd")):
                names.add(parts[0].split(".")[0])
            elif len(parts) > 1 and not parts[0].startswith("__"):
                names.add(parts[0])
    return {n for n in names if n and n != "__pycache__"}


class ImportNameMap:
    """dist name -> import names, plus the reverse lookup used when we see `import x.y`."""

    def __init__(self, site_packages: list[Path] | None = None, python: str | None = None):
        self._installed: dict[str, set[str]] = {}
        if site_packages:
            for d in md.distributions(path=[str(p) for p in site_packages]):
                name = d.metadata.get("Name")
                if name:
                    self._installed.setdefault(normalize_name(name), set()).update(_names_from_distribution(d))
        if python:
            self._installed.update(_query_interpreter(python))

    def import_names(self, dist: str) -> set[str]:
        n = normalize_name(dist)
        names = set(self._installed.get(n, set()))
        if not names:
            names = guess_import_names(n)
        return names

    def build_reverse(self, dists: list[str]) -> dict[str, str]:
        """import name (possibly dotted, e.g. 'google.protobuf') -> dist name, for the given dists."""
        rev: dict[str, str] = {}
        for d in dists:
            for imp in self.import_names(d):
                # first writer wins, but prefer exact-name matches (psycopg2 over psycopg2-binary)
                if imp not in rev or normalize_name(imp) == normalize_name(d):
                    rev[imp] = normalize_name(d)
        return rev


_PROBE = r"""
import importlib.metadata as md, json, pathlib
out = {}
for d in md.distributions():
    n = d.metadata.get("Name")
    if not n: continue
    names = set()
    try: top = d.read_text("top_level.txt")
    except Exception: top = None
    if top: names |= {l.strip() for l in top.splitlines() if l.strip()}
    if not names:
        for f in d.files or []:
            p = pathlib.Path(str(f)).parts
            if not p or p[0].endswith((".dist-info", ".egg-info", ".data")) or p[0] in ("..", "bin"): continue
            if p[0].endswith(".py"): names.add(p[0][:-3])
            elif len(p) > 1 and not p[0].startswith("__"): names.add(p[0])
    out.setdefault(n, []).extend(sorted(names))
print(json.dumps(out))
"""


def _query_interpreter(python: str) -> dict[str, set[str]]:
    try:
        res = subprocess.run([python, "-c", _PROBE], capture_output=True, text=True, timeout=60, check=True)
        raw = json.loads(res.stdout)
    except Exception:  # noqa: BLE001
        return {}
    return {normalize_name(k): set(v) for k, v in raw.items()}
