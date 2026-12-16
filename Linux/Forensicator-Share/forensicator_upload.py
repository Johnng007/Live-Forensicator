#!/usr/bin/env python3
"""
Forensicator upload (Linux, macOS, network devices)
====================================================
Sends a finished collection where it is analysed or kept. A port of the Windows collector's
ForensicatorUpload.ps1: the same config.json "upload" block, the same environment variables,
the same manifest, receipt and core-upload-<name>.json record, so a collection behaves the same
from any platform.

Destinations (config.json "upload.destinations", picked with -U <NAME> or upload.enabled +
upload.default_destinations):
  aws         Amazon S3
  cloudflare  Cloudflare R2 (S3 API)
  core        a Forensicator Core installation, through its API: the findings (investigation/)
              become an Investigation and the raw host artifacts (artifacts/LinuxArtifacts or
              artifacts/MacArtifacts, from -A) a Host Artifacts upload, in the token's case
A destination with any other name sets "type" to one of the above.

Only short-lived credentials are accepted, because the host they are used on may be
compromised and whatever Forensicator holds there may be stolen:
  aws, cloudflare  temporary credentials with a session token, made for this one collection by
                   new_upload_credential.py (or New-ForensicatorUploadCredential.ps1) on the
                   analyst's machine
  core             a collection upload token (fut_...) made on the case page in Core
They are never read from config.json: only from FORENSICATOR_UPLOAD_<NAME>_<FIELD> (or
FORENSICATOR_UPLOAD_<FIELD>; AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN for
S3), or asked for, hidden, when the run starts, and kept in the run's memory only.

Python 3.6+ standard library only.

Commands (run by the collector scripts; log lines go to stderr):

  check --config config.json --upload NAMES [--hostname H] [--encrypted] [--resume]
        [--upload-folder PATHS --caller-dir DIR]
      Before collecting: resolves the destinations, asks for missing credentials, and checks
      with each Core that the token is valid, its case open and the token not bound to another
      host. Prints, on stdout, an "export ..." line for each credential it asked for, for the
      shell to eval (it stays in the run's memory, never on disk), and FZ_UPLOAD_CORE=0|1,
      FZ_UPLOAD_STORAGE=0|1. Exit 0 when all is ready, 3 when no upload is asked for, 1 otherwise.

  preflight --config config.json --upload NAMES --case REF --hostname H [--operator NAME]
        --timestamp TS [--encrypted]
      Once the case reference is known, still before collecting: each S3/R2 bucket must answer
      and accept a test upload into this collection's own folder. Exit 0 or 1.

  send --config config.json --upload NAMES --host-folder DIR [--hostname H] [--case REF]
        [--title T] [--operator NAME] [--collector C] [--collector-version V]
        [--collector-path script] [--encrypted] [--resumed]
      After collecting, before encrypting: sends what each Core destination asks for. Parts
      Core already has (recorded in DIR/core-upload-<name>.json) are not sent again. Exit 0
      when everything is in Core (or there is no Core destination), 2 when not.

  store --config config.json --upload NAMES --host-folder DIR --timestamp TS [case options]
        [--archive FILE ...] [--key-file FILE] [--manifest-dir DIR] [--encrypted]
        [--upload-folder PATHS --caller-dir DIR]
      At the end of the run: uploads to each S3/R2 destination one <HOSTNAME>.zip of DIR, or
      with --archive the encrypted archive(s) and the decryption key as a text file, plus any
      additional folders. Every file is hashed into upload-manifest.json / .sha256 (in DIR, or
      --manifest-dir) before anything leaves the host; nothing on the destination is replaced;
      the SHA-256 of upload-manifest.sha256 is the receipt. Exit 0 when complete, 2 when not.

  resume --config config.json --upload NAMES --host-folder DIR [--key-file FILE]
      Finishes an interrupted upload, without collecting: Core gets the parts it does not
      have yet; S3/R2 the files the manifest lists that are not there yet.
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import http.client
import json
import os
import re
import shlex
import socket
import ssl
import stat
import sys
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

TYPES = ("aws", "cloudflare", "core")
STORAGE_TYPES = ("aws", "cloudflare")
SECRET_FIELDS = ("access_key_id", "secret_access_key", "session_token", "upload_token", "api_key")
STAGE_BYTES = 32 * 1024 * 1024
# Core's middleware cuts off request bodies above 600 MB; stay well under.
INLINE_MAX = 400 * 1024 * 1024
FINDINGS_MAX = 100 * 1024 * 1024
BLOCK = 4 * 1024 * 1024
MB = 1024 * 1024
ARTIFACT_FOLDERS = ("LinuxArtifacts", "MacArtifacts", "WindowsArtifacts")
USER_AGENT = "Live-Forensicator"
MANIFEST_FILES = ("upload-manifest.json", "upload-manifest.sha256")
RECEIPT_FILE = "upload-receipt.txt"
DEFAULT_REMOTE_PATH = "forensicator/{case}/{hostname}/{timestamp}"
# Stored without compression in <HOSTNAME>.zip: compressing them gains nothing.
NO_COMPRESS = (".raw", ".img", ".dd", ".vmem", ".dmp", ".lime", ".mem", ".zip", ".gz", ".tgz", ".bz2",
               ".xz", ".zst", ".7z", ".rar", ".mp4", ".mp3", ".jpg", ".jpeg", ".png", ".forensicator", ".enc")

USE_COLOR = sys.stderr.isatty()
COLORS = {"INFO": "36", "SUCCESS": "32", "WARN": "33", "ERROR": "31"}


def log(message, level="INFO", detail=""):
    text = "[UPLOAD] " + message + (" | " + detail if detail else "")
    if USE_COLOR:
        text = "\033[%sm%s\033[0m" % (COLORS.get(level, "0"), text)
    print(text, file=sys.stderr, flush=True)


class UploadError(Exception):
    """An upload failure; no_retry for answers that asking again cannot change (4xx)."""

    def __init__(self, message, no_retry=False, status=0):
        Exception.__init__(self, message)
        self.no_retry = no_retry
        self.status = status


def fmt_size(n):
    if n >= 1024 ** 3:
        return "%.2f GB" % (n / 1024.0 ** 3)
    if n >= 1024 ** 2:
        return "%.1f MB" % (n / 1024.0 ** 2)
    return "%d bytes" % n


def safe_name(value):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", value or "").strip("_.")
    return (s or "unnamed")[:100]


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_timestamp():
    """The run's {timestamp} in remote_path: local time, as the Windows collector writes it."""
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def prop(obj, name, default=None):
    """A key of a JSON object, matched without regard to case; default when missing or empty."""
    if not isinstance(obj, dict):
        return default
    for k, v in obj.items():
        if k.lower() == name.lower():
            if v is None or (isinstance(v, str) and v == ""):
                return default
            return v
    return default


def first_env(names):
    for n in names:
        v = os.environ.get(n)
        if v:
            return v
    return None


def ask_secret(prompt):
    """Hidden input from the terminal, even when stdout is captured by the shell. None when
    there is no terminal to ask on (an unattended run)."""
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
    except OSError:
        return None
    # getpass reads from /dev/tty and writes the prompt there, not to stdout.
    try:
        return getpass.getpass(prompt + ": ")
    except (EOFError, OSError):
        return None


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for buf in iter(lambda: f.read(BLOCK), b""):
            h.update(buf)
    return h.hexdigest()


def md5_b64(data):
    """Content-MD5 for an S3 body, or None where MD5 is disabled (FIPS mode): the body's SHA-256
    is signed into every request anyway."""
    try:
        return base64.b64encode(hashlib.md5(data).digest()).decode()
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def load_config(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except FileNotFoundError:
        raise UploadError("No config.json at %s." % path)
    except ValueError as e:
        raise UploadError("%s is not valid JSON: %s" % (path, e))


def upload_targets(config, requested):
    """The destination names a run uploads to: from --upload, else upload.enabled."""
    upload = prop(config, "upload", {})
    names = []
    if requested and not re.match(r"(?i)^(upload|default|enabled|true)$", requested):
        names = re.split(r"[,;\s]+", requested)
    elif requested or prop(upload, "enabled", False) is True:
        names = list(prop(upload, "default_destinations", []) or [])
        if not names:
            raise UploadError("No destination named: use -U CORE (or AWS, CLOUDFLARE), or set upload.default_destinations in config.json.")
    out = []
    for n in names:
        n = (n or "").strip().lower()
        if n and n not in out:
            out.append(n)
    return out


def env_name(name):
    return re.sub(r"[^A-Za-z0-9]", "_", name).upper()


def dest_type(config, name):
    """A destination's type, without resolving its credentials."""
    cfg = prop(prop(prop(config, "upload", {}), "destinations", {}), name)
    if cfg is None:
        raise UploadError("No destination '%s' in config.json upload.destinations." % name)
    return str(prop(cfg, "type", name)).lower()


def resolve_destination(config, name, prompt=True):
    """A destination's settings, with its credentials from the environment or asked for.
    d["prompted"] lists (variable, value) for each credential that was asked for."""
    upload = prop(config, "upload", {})
    cfg = prop(prop(upload, "destinations", {}), name)
    if cfg is None:
        raise UploadError("No destination '%s' in config.json upload.destinations." % name)
    dtype = str(prop(cfg, "type", name)).lower()
    if dtype not in TYPES:
        raise UploadError("Destination '%s': type '%s' is not supported. Forensicator uploads only to aws, cloudflare and core, the destinations that take short-lived credentials made for one collection." % (name, dtype))
    env = env_name(name)
    # Credentials written into config.json stay on the host (and on the media Forensicator ran
    # from) long after the run, readable by whoever controls it.
    stored = [f for f in SECRET_FIELDS if prop(cfg, f)]
    if stored:
        how = ("make an upload token on the case page in Core" if dtype == "core"
               else "make temporary credentials for this collection with new_upload_credential.py on your own machine")
        raise UploadError("Destination '%s': %s must not be stored in config.json. Leave it empty: %s, and set the lines it gives in this shell (export FORENSICATOR_UPLOAD_%s_...=...), or paste them when Forensicator asks." % (name, ", ".join(stored), how, env))

    def val(field, extra=()):
        f = field.upper()
        v = first_env(["FORENSICATOR_UPLOAD_%s_%s" % (env, f), "FORENSICATOR_UPLOAD_%s" % f] + list(extra))
        return v if v else prop(cfg, field)

    def need(field, value):
        if not value:
            raise UploadError("Destination '%s': '%s' is not set in config.json." % (name, field))
        return str(value)

    d = {
        "name": name,
        "type": dtype,
        "retries": int(prop(cfg, "retries", prop(upload, "retries", 3))),
        "timeout": int(prop(cfg, "timeout_seconds", prop(upload, "timeout_seconds", 900))),
        "prompted": [],
        "pin": None,
    }

    def secret(field, label, extra=(), required=True):
        """A credential: from the environment, else asked for (hidden)."""
        f = field.upper()
        var = "FORENSICATOR_UPLOAD_%s_%s" % (env, f)
        v = first_env([var, "FORENSICATOR_UPLOAD_%s" % f] + list(extra))
        if v:
            return v.strip()
        if not prompt:
            if not required:
                return None
            raise UploadError("Destination '%s': %s is not set (%s)." % (name, label, var))
        v = ask_secret("Upload (%s): %s" % (name, label))
        if v is None:
            raise UploadError("Destination '%s': %s is not set, and there is no terminal to ask on. Set it in this shell first (export %s=...)." % (name, label, var))
        v = v.strip()
        if not v:
            if required:
                raise UploadError("Destination '%s': %s was not given." % (name, label))
            return None
        d["prompted"].append((var, v))
        return v

    if dtype in STORAGE_TYPES:
        d["bucket"] = need("bucket", val("bucket"))
        region = val("region", ("AWS_REGION", "AWS_DEFAULT_REGION"))
        endpoint = val("endpoint")
        if dtype == "cloudflare":
            if not endpoint:
                account = need("account_id", val("account_id"))
                jur = prop(cfg, "jurisdiction")
                endpoint = "https://%s.%sr2.cloudflarestorage.com" % (account, (jur + ".") if jur else "")
            region = region or "auto"
        else:
            region = region or "us-east-1"
            endpoint = endpoint or "https://s3.%s.amazonaws.com" % region
        d["endpoint"] = str(endpoint).rstrip("/")
        d["region"] = str(region)
        # Path style (endpoint/bucket/key) except for AWS, where it is virtual-hosted
        # (bucket.endpoint/key) unless the bucket name has dots (its TLS name would not match).
        ps = prop(cfg, "path_style")
        if ps is None:
            ps = dtype != "aws" or "." in d["bucket"]
        d["path_style"] = bool(ps)
        hint = "from new_upload_credential.py"
        d["access_key_id"] = secret("access_key_id", "access key ID (%s)" % hint, ("AWS_ACCESS_KEY_ID",))
        d["secret_access_key"] = secret("secret_access_key", "secret access key (%s)" % hint, ("AWS_SECRET_ACCESS_KEY",))
        # Long-lived keys have no session token; a temporary credential always has one.
        d["session_token"] = secret("session_token", "session token (%s)" % hint, ("AWS_SESSION_TOKEN",), required=False)
        if not d["session_token"]:
            raise UploadError("Destination '%s' takes only temporary credentials, with a session token: long-lived keys are refused. Make them for this collection with new_upload_credential.py on your own machine." % name)
        d["storage_class"] = prop(cfg, "storage_class")
        d["part_size"] = max(5, int(prop(cfg, "part_size_mb", 64))) * MB
        d["no_read"] = False
        d["no_conditional"] = False
        plain = None if d["endpoint"].lower().startswith("https://") else "its endpoint %s is not HTTPS" % d["endpoint"]
    else:
        d["url"] = need("url", val("url")).rstrip("/")
        # An upload token can only add data to its case, expires, and is bound to one host. An
        # API key (fk_...) is a whole Core account, so it is not accepted.
        d["bearer"] = secret("upload_token", "upload token (fut_..., from Collector Upload Tokens on the case page in Core)")
        if not d["bearer"].startswith("fut_"):
            raise UploadError("Destination '%s': that is not an upload token (fut_...). Core API keys open the whole Core account and are not accepted; make an upload token on the case page in Core (Collector Upload Tokens > New token)." % name)
        d["send_findings"] = bool(prop(cfg, "send_findings", True))
        d["send_host_artifacts"] = bool(prop(cfg, "send_host_artifacts", True))
        if not d["send_findings"] and not d["send_host_artifacts"]:
            raise UploadError("Destination '%s': send_findings and send_host_artifacts are both false; nothing would be sent." % name)
        pin = re.sub(r"[:\s]", "", str(val("certificate_sha256") or "")).upper()
        if pin and not re.match(r"^[0-9A-F]{64}$", pin):
            raise UploadError("Destination '%s': certificate_sha256 must be the 64 hex digits of the server certificate's SHA-256 fingerprint." % name)
        d["pin"] = pin or None
        # Core parses an upload before it answers; give it longer than storage gets.
        if prop(cfg, "timeout_seconds") is None:
            d["timeout"] = max(d["timeout"], 1800)
        plain = None if d["url"].lower().startswith("https://") else "its URL %s is not HTTPS" % d["url"]

    # Encrypted transport only, unless the destination says otherwise.
    if plain:
        if prop(cfg, "allow_insecure", False) is not True:
            raise UploadError("Destination '%s' would send credentials and evidence unencrypted: %s. Use HTTPS, or set \"allow_insecure\": true on it to accept that." % (name, plain))
        log("Destination '%s' sends credentials and evidence unencrypted (%s); allowed by \"allow_insecure\"." % (name, plain), "WARN")
    return d


def key_destination(config, dests, prompt):
    """upload.key_destination, where the decryption key goes instead of with the archive."""
    name = str(prop(prop(config, "upload", {}), "key_destination", "") or "").strip().lower()
    if not name:
        return None
    for d in dests:
        if d["name"] == name:
            return d
    if dest_type(config, name) not in STORAGE_TYPES:
        raise UploadError("upload.key_destination '%s' must be an aws or cloudflare destination." % name)
    return resolve_destination(config, name, prompt=prompt)


def remote_prefix(config, values):
    """Where the files go under each destination: upload.remote_path with {case}, {hostname},
    {timestamp}, {date}, {operator} filled in; each part reduced to safe characters."""
    out = str(prop(prop(config, "upload", {}), "remote_path", DEFAULT_REMOTE_PATH))
    for k, v in values.items():
        out = re.sub(r"(?i)\{%s\}" % re.escape(k), lambda _m, v=v: safe_name(str(v or "")), out)
    return "/".join(safe_name(p) for p in re.split(r"[\\/]+", out) if p and p not in (".", ".."))


def extra_paths(config, requested, base_dir=None):
    """Additional evidence to upload with the collection (disk images, application logs...
    collected outside Forensicator): --upload-folder "a,b" plus upload.additional_folders.
    Raises when a path does not exist, so the run stops before collection."""
    paths = re.split(r"[,;]", requested) if requested else []
    paths += list(prop(prop(config, "upload", {}), "additional_folders", []) or [])
    out = []
    for p in paths:
        p = (p or "").strip().strip('"').strip("'")
        if not p:
            continue
        p = os.path.expanduser(p)
        if not os.path.isabs(p) and base_dir:
            p = os.path.join(base_dir, p)
        p = os.path.abspath(p)
        if p in out:
            continue
        if not os.path.exists(p):
            raise UploadError("Additional upload folder %s does not exist." % p)
        out.append(p)
    return out


def extra_files(paths):
    """The files under those paths, each named additional/<folder name>/<path inside it>. A path
    may also be a single file. Folders keep their structure; nothing is zipped or copied."""
    out, used = [], set()
    for p in paths:
        leaf = safe_name(os.path.basename(p.rstrip("/")))
        base, i = leaf, 2
        while base.lower() in used:
            base, i = "%s_%d" % (leaf, i), i + 1
        used.add(base.lower())
        if os.path.isfile(p):
            out.append({"path": p, "name": "additional/" + base})
            continue
        for root, dirs, names in os.walk(p):
            dirs.sort()
            for n in sorted(names):
                f = os.path.join(root, n)
                if not regular_file(f):
                    continue
                rel = os.path.relpath(f, p)
                out.append({"path": f, "name": "additional/%s/%s" % (base, "/".join(safe_name(s) for s in rel.split(os.sep)))})
    return out


def regular_file(path):
    """A plain file: not a link (which may point anywhere), FIFO or device (which never end)."""
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def _no_proxy(host):
    np = first_env(["NO_PROXY", "no_proxy"]) or ""
    for entry in [e.strip().lower() for e in np.split(",") if e.strip()]:
        if entry == "*" or host.lower() == entry.lstrip(".") or host.lower().endswith("." + entry.lstrip(".")):
            return True
    return False


def open_connection(url, timeout, pin):
    """An HTTP(S) connection to url's host, through HTTPS_PROXY/HTTP_PROXY when set. With pin,
    the server's certificate is accepted only if its SHA-256 is that (self-signed servers)."""
    u = urlsplit(url)
    https = u.scheme == "https"
    host, port = u.hostname, u.port or (443 if https else 80)
    proxy = None if _no_proxy(host) else first_env(["HTTPS_PROXY", "https_proxy"] if https else ["HTTP_PROXY", "http_proxy"])
    if https:
        ctx = ssl.create_default_context()
        if pin:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if proxy:
            p = urlsplit(proxy if "://" in proxy else "http://" + proxy)
            conn = http.client.HTTPSConnection(p.hostname, p.port or 8080, timeout=timeout, context=ctx)
            headers = {}
            if p.username:
                headers["Proxy-Authorization"] = "Basic " + base64.b64encode(("%s:%s" % (p.username, p.password or "")).encode()).decode()
            conn.set_tunnel(host, port, headers)
        else:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        conn.connect()
        if pin:
            der = conn.sock.getpeercert(binary_form=True)
            got = hashlib.sha256(der or b"").hexdigest().upper()
            if got != pin:
                conn.close()
                raise UploadError("the server's certificate (SHA-256 %s) is not the one certificate_sha256 names" % got, no_retry=True)
        return conn
    if proxy:
        p = urlsplit(proxy if "://" in proxy else "http://" + proxy)
        conn = http.client.HTTPConnection(p.hostname, p.port or 8080, timeout=timeout)
        conn._fz_absolute = True  # request the full URL from the proxy
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    conn.connect()
    return conn


def error_message(text):
    """The useful part of an error answer: S3's <Code>: <Message>, or Core's JSON message and
    its first validation issue."""
    m = re.search(r"<Code>([^<]+)</Code>", text)
    if m:
        msg = m.group(1)
        m2 = re.search(r"<Message>([^<]+)</Message>", text)
        return msg + (": " + m2.group(1) if m2 else "")
    msg = text
    if text.lstrip().startswith("{"):
        try:
            j = json.loads(text)
            msg = str(j.get("message") or j.get("error") or text)
            issues = j.get("issues") if isinstance(j.get("issues"), list) else []
            if issues and isinstance(issues[0], dict):
                first = issues[0]
                errs = (first.get("issues") or {}).get("fieldErrors") if isinstance(first.get("issues"), dict) else None
                detail = "; ".join("%s: %s" % (k, ", ".join(v)) for k, v in errs.items()) if errs else str(first.get("message") or "")[:200]
                msg += " First: %s%s%s" % (first.get("path") or "", " - " if detail else "", detail)
                if len(issues) > 1:
                    msg += " (and %d more)" % (len(issues) - 1)
        except (ValueError, AttributeError):
            pass
    return msg


def raw_request(url, method, headers=None, body=None, writer=None, length=None, timeout=900, pin=None,
                allow_status=(), tls_hint=""):
    """One request. body: bytes; or writer(send) with length bytes, for a body streamed from
    disk. Returns (status, headers with lower-case names, text). Raises UploadError on a network
    error or an error status not in allow_status."""
    u = urlsplit(url)
    target = (u.path or "/") + ("?" + u.query if u.query else "")
    try:
        conn = open_connection(url, timeout, pin)
    except UploadError:
        raise
    except ssl.SSLError as e:
        raise UploadError("%s %s: %s%s" % (method, u.hostname, e, tls_hint if not pin else ""), no_retry=True)
    except (OSError, socket.timeout) as e:
        raise UploadError("%s %s: %s" % (method, u.hostname, e))
    try:
        if getattr(conn, "_fz_absolute", False):
            target = url
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        # The Host header is signed into S3 requests: send exactly the URL's authority.
        conn.putheader("Host", u.netloc.rsplit("@", 1)[-1])
        conn.putheader("User-Agent", USER_AGENT)
        for k, v in (headers or {}).items():
            conn.putheader(k, v)
        if writer is not None:
            conn.putheader("Content-Length", str(length))
            conn.endheaders()
            writer(conn.send)
        else:
            data = body or b""
            if data or method in ("POST", "PUT"):
                conn.putheader("Content-Length", str(len(data)))
            conn.endheaders()
            if data:
                conn.send(data)
        resp = conn.getresponse()
        status = resp.status
        rheaders = dict((k.lower(), v) for k, v in resp.getheaders())
        text = resp.read().decode("utf-8", "replace")
    except UploadError:
        raise
    except (OSError, socket.timeout, http.client.HTTPException) as e:
        raise UploadError("%s %s: %s" % (method, u.hostname, e or type(e).__name__))
    finally:
        conn.close()
    if (status < 200 or status >= 300) and status not in allow_status:
        msg = error_message(text)[:600]
        no_retry = 400 <= status < 500 and status not in (408, 429)
        # 501: not supported. 3xx: S3's PermanentRedirect (bucket in another region); asking again changes nothing.
        if status == 501 or 300 <= status < 400:
            no_retry = True
        raise UploadError("HTTP %d from %s: %s" % (status, u.hostname, msg), no_retry=no_retry, status=status)
    return status, rheaders, text


def http_request(dest, method, path, body=None, content_type=None, writer=None, length=None, allow_status=()):
    """A request to a Core destination, with its upload token. Returns (status, text)."""
    headers = {"Authorization": "Bearer " + dest["bearer"], "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    status, _h, text = raw_request(dest["url"] + path, method, headers, body=body, writer=writer, length=length,
                                   timeout=dest["timeout"], pin=dest["pin"], allow_status=allow_status,
                                   tls_hint=" (a self-signed Core certificate needs \"certificate_sha256\" set to its SHA-256 fingerprint)")
    return status, text


def retry(action, tries, what):
    """Runs action up to tries times, waiting 5s, 10s, 20s... An UploadError with no_retry is
    raised at once."""
    tries = max(1, tries)
    i = 1
    while True:
        try:
            return action()
        except UploadError as e:
            if e.no_retry or i >= tries:
                raise
            wait = 5 * 2 ** (i - 1)
            log("%s failed (%s); retrying in %d s (%d/%d)" % (what, e, wait, i, tries), "WARN")
            time.sleep(wait)
            i += 1


class Progress(object):
    """A progress line on the terminal for a long transfer (nothing when not a terminal)."""

    def __init__(self, label, total):
        self.label, self.total, self.done, self.shown = label, total, 0, -1
        self.live = sys.stderr.isatty() and total >= 16 * 1024 * 1024

    def add(self, n):
        self.done += n
        if not self.live:
            return
        pct = int(100 * self.done / self.total) if self.total else 100
        if pct != self.shown:
            self.shown = pct
            sys.stderr.write("\r[UPLOAD] %s: %d%% (%s / %s)   " % (self.label, pct, fmt_size(self.done), fmt_size(self.total)))
            sys.stderr.flush()

    def end(self):
        if self.live and self.shown >= 0:
            sys.stderr.write("\n")
            sys.stderr.flush()


# ---------------------------------------------------------------------------
# S3 (AWS, Cloudflare R2): Signature Version 4
# ---------------------------------------------------------------------------

def uri_encode(value, keep_slash=False):
    """RFC 3986 encoding as SigV4 wants it: unreserved characters kept, the rest %XX (UTF-8)."""
    return quote(value, safe="-_.~/" if keep_slash else "-_.~")


def _hmac(key, data):
    return hmac.new(key, data.encode("utf-8"), hashlib.sha256).digest()


def sigv4_authorization(method, canonical_uri, query, headers, payload_hash, access_key_id, secret_access_key,
                        region, amz_date, service="s3"):
    """The Authorization header for a request. headers holds every header to sign (with host);
    query maps names to (unencoded) values."""
    date = amz_date[:8]
    qa = "&".join("%s=%s" % kv for kv in sorted((uri_encode(k), uri_encode(str(v))) for k, v in query.items()))
    lower = dict((k.lower(), re.sub(r"\s+", " ", str(v).strip())) for k, v in headers.items())
    names = sorted(lower)
    canon_headers = "".join("%s:%s\n" % (n, lower[n]) for n in names)
    signed = ";".join(names)
    canonical = "\n".join([method, canonical_uri, qa, canon_headers, signed, payload_hash])
    scope = "%s/%s/%s/aws4_request" % (date, region, service)
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, sha256_hex(canonical.encode("utf-8"))])
    k = _hmac(("AWS4" + secret_access_key).encode("utf-8"), date)
    k = _hmac(k, region)
    k = _hmac(k, service)
    k = _hmac(k, "aws4_request")
    sig = hmac.new(k, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (access_key_id, scope, signed, sig)


def s3_request(dest, method, key, query=None, body=b"", extra=None, allow_status=()):
    """A signed S3 request on one object. Returns (status, headers, text)."""
    query = query or {}
    body = body or b""
    ep = urlsplit(dest["endpoint"])
    enc_key = uri_encode(key, True)
    if dest["path_style"]:
        authority = ep.netloc
        uri_path = "%s/%s/%s" % (ep.path.rstrip("/"), uri_encode(dest["bucket"]), enc_key)
    else:
        authority = "%s.%s" % (dest["bucket"], ep.netloc)
        uri_path = "/" + enc_key
    amz_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    payload_hash = sha256_hex(body)
    headers = {"host": authority, "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash}
    if dest.get("session_token"):
        headers["x-amz-security-token"] = dest["session_token"]
    for k, v in (extra or {}).items():
        if v is not None:
            headers[k.lower()] = v
    auth = sigv4_authorization(method, uri_path, query, headers, payload_hash, dest["access_key_id"],
                               dest["secret_access_key"], dest["region"], amz_date)
    send = dict((k, v) for k, v in headers.items() if k != "host")
    send["Authorization"] = auth
    qs = "&".join(uri_encode(k) if str(v) == "" else "%s=%s" % (uri_encode(k), uri_encode(str(v))) for k, v in sorted(query.items()))
    url = "%s://%s%s%s" % (ep.scheme, authority, uri_path, ("?" + qs) if qs else "")
    return raw_request(url, method, send, body=body, timeout=dest["timeout"], allow_status=allow_status)


def changed_error(key, now):
    return UploadError("%s changed after it was hashed for the manifest (its content now hashes to %s). It was not uploaded: find out why it changed; a new run makes a new manifest." % (key, now), no_retry=True)


def clash_error(key, where):
    return UploadError("%s already exists on %s with different content. Nothing was replaced: upload to a new remote_path." % (key, where), no_retry=True)


def s3_head(dest, key, known=False):
    """What the bucket holds under key: None for nothing, else {"size", "sha256"} (the SHA-256
    Forensicator stored with it, x-amz-meta-sha256). "unknown" when S3 will not say: the
    credentials may not read objects (then nothing is checked before or after upload), or may
    not list the bucket and the object is missing (If-None-Match still prevents overwriting).
    known: the object is known to exist (just uploaded). S3 answers 403, not 404, for a missing
    object unless the credentials may list the whole bucket, so only a 403 on an object that
    exists shows the credentials cannot read."""
    if dest["no_read"]:
        return "unknown"
    status, h, _ = retry(lambda: s3_request(dest, "HEAD", key, allow_status=(403, 404)), dest["retries"], "Check of " + key)
    if status == 404:
        return None
    if status == 403:
        if not known:
            return "unknown"
        dest["no_read"] = True
        log("Destination '%s' does not allow reading objects: files are uploaded without checking what is already there or verifying them afterwards." % dest["name"], "WARN")
        return "unknown"
    try:
        size = int(h.get("content-length") or -1)
    except ValueError:
        size = -1
    return {"size": size, "sha256": h.get("x-amz-meta-sha256") or ""}


def s3_write(dest, request):
    """Runs an S3 write with If-None-Match: * (refused when the object exists). A store without
    conditional writes (501) gets it again without; the check before each upload still applies."""
    cond = {} if dest["no_conditional"] else {"if-none-match": "*"}
    try:
        return request(cond)
    except UploadError as e:
        if e.status == 501 and not dest["no_conditional"]:
            dest["no_conditional"] = True
            log("Destination '%s' does not support conditional writes: relying on the check before each upload not to replace files." % dest["name"], "WARN")
            return request({})
        raise


def read_full(f, n):
    chunks, got = [], 0
    while got < n:
        b = f.read(n - got)
        if not b:
            break
        chunks.append(b)
        got += len(b)
    return b"".join(chunks)


def s3_send_body(dest, local_path, key, sha256, size, meta):
    """The upload itself: one PUT when the file fits in a part, a multipart upload otherwise.
    Each request carries its body's SHA-256 (signed) and MD5, so the store rejects damaged data;
    the whole file is hashed on the way and must match the manifest before the object is
    created."""
    part = dest["part_size"]
    # S3 allows 10,000 parts: grow the part size for very large files.
    if -(-size // part) > 10000:
        part = -(-size // (9999 * MB)) * MB

    if size <= part:
        with open(local_path, "rb") as f:
            data = f.read()
        now = sha256_hex(data)
        if now != sha256:
            raise changed_error(key, now)
        h = dict(meta)
        h["content-md5"] = md5_b64(data)

        def put(cond):
            hh = dict(h)
            hh.update(cond)
            return retry(lambda: s3_request(dest, "PUT", key, body=data, extra=hh), dest["retries"], "Upload of " + key)

        s3_write(dest, put)
        return

    _, _, text = retry(lambda: s3_request(dest, "POST", key, query={"uploads": ""}, extra=meta), dest["retries"], "Start of multipart upload " + key)
    m = re.search(r"<UploadId>([^<]+)</UploadId>", text)
    if not m:
        raise UploadError("No UploadId in the reply to the multipart upload of %s." % key)
    upload_id = m.group(1)
    etags = []
    whole = hashlib.sha256()
    prog = Progress("Uploading " + os.path.basename(local_path), size)
    try:
        with open(local_path, "rb") as f:
            n = 0
            while True:
                buf = read_full(f, part)
                if not buf:
                    break
                n += 1
                whole.update(buf)
                q = {"partNumber": str(n), "uploadId": upload_id}
                extra = {"content-md5": md5_b64(buf)}
                _, rh, _ = retry(lambda: s3_request(dest, "PUT", key, query=q, body=buf, extra=extra), dest["retries"], "Part %d of %s" % (n, key))
                etags.append(rh.get("etag") or "")
                prog.add(len(buf))
        prog.end()
        now = whole.hexdigest()
        if now != sha256:
            raise changed_error(key, now)
        xml = "<CompleteMultipartUpload>" + "".join(
            "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>" % (i + 1, e.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;"))
            for i, e in enumerate(etags)) + "</CompleteMultipartUpload>"
        body = xml.encode("utf-8")

        def complete(cond):
            def go():
                _, _, t = s3_request(dest, "POST", key, query={"uploadId": upload_id}, body=body, extra=cond)
                # S3 may answer 200 and still fail: the error is then in the body.
                if "<Error>" in t:
                    mm = re.search(r"<Message>([^<]+)</Message>", t)
                    raise UploadError("Multipart upload of %s not completed: %s" % (key, mm.group(1) if mm else t[:300]))
            return retry(go, dest["retries"], "Completion of " + key)

        s3_write(dest, complete)
    except BaseException:
        prog.end()
        try:
            s3_request(dest, "DELETE", key, query={"uploadId": upload_id})
        except Exception:
            pass
        raise


def s3_send_file(dest, local_path, key, sha256):
    """Uploads a file unless the bucket already holds it. Returns "present" (already there,
    identical), "verified" (uploaded, and the bucket reports the right size and SHA-256) or
    "uploaded" (credentials cannot read back). Raises when a different object has that name."""
    size = os.path.getsize(local_path)
    where = "%s (bucket %s)" % (dest["name"], dest["bucket"])
    have = s3_head(dest, key)
    if have and have != "unknown":
        if have["size"] == size and have["sha256"] == sha256:
            return "present"
        raise clash_error(key, where)
    meta = {"x-amz-meta-sha256": sha256}
    if dest["storage_class"]:
        meta["x-amz-storage-class"] = dest["storage_class"]
    try:
        s3_send_body(dest, local_path, key, sha256, size, meta)
    except UploadError as e:
        if e.status != 412:
            raise
        # The object exists now: an earlier try of ours that did arrive, or someone else's.
        have = s3_head(dest, key, known=True)
        if have == "unknown":
            log("%s already exists on %s; these credentials cannot read it to compare, so it was left as it is and is taken as uploaded (the recipient's check against the manifest will tell)" % (key, where), "WARN")
            return "present"
        if have and have["size"] == size and have["sha256"] == sha256:
            return "present"
        raise clash_error(key, where)
    have = s3_head(dest, key, known=True)
    if have == "unknown":
        return "uploaded"
    if not have or have["size"] != size or have["sha256"] != sha256:
        raise UploadError("Verification of %s failed: the bucket holds %s." % (
            key, "%d bytes with SHA-256 '%s'" % (have["size"], have["sha256"]) if have else "nothing"), no_retry=True)
    return "verified"


def preflight(dest, prefix, hostname="", any_host=False):
    """Checked before collection (and before a resumed upload): the endpoint answers, the bucket
    exists in that account and region, the credentials are valid and unexpired, and they may
    write to this collection's folder. A multipart upload is started under prefix and aborted
    at once: that takes the same permission as the upload itself and leaves no object behind -
    nothing to delete with credentials that cannot delete, nothing a retention lock would keep.
    Raises with a message that names the likely cause. any_host: the run files several hosts
    under folders not known yet (network devices), so the credentials must cover the case."""
    if dest["type"] not in STORAGE_TYPES:
        return
    key = "%s/.forensicator-preflight-%s" % (prefix, uuid.uuid4().hex)
    where = "bucket '%s' at %s" % (dest["bucket"], dest["endpoint"])
    try:
        _, _, text = retry(lambda: s3_request(dest, "POST", key, query={"uploads": ""}), dest["retries"], "Check of " + dest["name"])
    except UploadError as e:
        raise UploadError("Destination '%s', %s: %s" % (dest["name"], where, preflight_reason(e, dest, prefix, hostname, any_host)))
    m = re.search(r"<UploadId>([^<]+)</UploadId>", text)
    if not m:
        raise UploadError("Destination '%s', %s: the answer to a test upload had no UploadId; is the endpoint an S3 API?" % (dest["name"], where))
    try:
        retry(lambda: s3_request(dest, "DELETE", key, query={"uploadId": m.group(1)}, allow_status=(404,)), dest["retries"], "Cleanup of the check of " + dest["name"])
    except UploadError as e:
        log("The check of '%s' could not abort its empty test upload (%s): %s. It holds no data; a lifecycle rule for incomplete multipart uploads removes it." % (dest["name"], key, e), "WARN")
    log("[*] Destination '%s': %s is reachable, and these credentials may write to %s/" % (dest["name"], where, prefix), "SUCCESS")


def preflight_reason(e, dest, prefix, hostname, any_host=False):
    """Why a check failed, from the S3 error code: what the operator should look at."""
    msg = str(e)
    m = re.match(r"^HTTP \d+ from [^:]+: ([A-Za-z]+)", msg)
    code = m.group(1) if m else ""
    cf = dest["type"] == "cloudflare"
    if code == "NoSuchBucket":
        hint = ("the bucket does not exist in this account. Check bucket, account_id and jurisdiction in config.json." if cf
                else "the bucket does not exist. Check bucket in config.json.")
    elif code in ("PermanentRedirect", "AuthorizationHeaderMalformed", "IllegalLocationConstraintException", "InvalidRegion"):
        hint = "the bucket is in another region than '%s'. Set region in config.json to the bucket's region." % dest["region"]
    elif code in ("ExpiredToken", "TokenRefreshRequired"):
        hint = "the temporary credentials have expired. Make new ones with new_upload_credential.py."
    elif code in ("InvalidAccessKeyId", "SignatureDoesNotMatch", "InvalidToken", "InvalidSecurity", "Unauthorized"):
        hint = "the credentials are not valid: check that all three lines from new_upload_credential.py were pasted whole, for this destination, in this shell."
    elif code == "AccessDenied" and any_host:
        hint = ("these credentials may not write to %s/. A network run files each device under its own folder, named after the hostname the device reports, so the credentials must cover the whole case: make them with new_upload_credential.py --case <the run's case reference> --any-host, for bucket '%s'%s." % (
            prefix, dest["bucket"], ", and --source-ip, if used, must include the address this host goes out from" if dest["type"] == "aws" else ""))
    elif code == "AccessDenied":
        hint = ("these credentials may not write to %s/. Make them for this run: --case must be the run's case reference and --hostname %s, for bucket '%s'%s." % (
            prefix, ("this host's name (%s)" % hostname) if hostname else "this host's name", dest["bucket"],
            ", and --source-ip, if used, must include the address this host goes out from" if dest["type"] == "aws" else ""))
    elif e.status == 0:
        hint = "it could not be reached. Check that this host can reach it over HTTPS (DNS, firewall, proxy)."
    elif e.status in (301, 307):
        hint = "the bucket is in another region than '%s'. Set region in config.json to the bucket's region." % dest["region"]
    elif e.status == 404:
        hint = "the bucket was not found. Check bucket%s in config.json." % (", account_id and jurisdiction" if cf else " and region")
    elif e.status == 403:
        hint = "access was refused: the credentials may be for another bucket, case or host, or expired."
    else:
        hint = "the test upload failed."
    return "%s (%s)" % (hint, msg)


# ---------------------------------------------------------------------------
# Manifest, upload set, receipt
# ---------------------------------------------------------------------------

def zip_folder(folder, zip_path):
    """<HOSTNAME>.zip of a collection folder, paths relative to it. The zip itself, an earlier
    upload's manifest and receipt are left out; so are links, FIFOs and devices. Formats that
    are already compressed are stored as they are."""
    skip = set([os.path.abspath(zip_path)] + [os.path.join(os.path.abspath(folder), n) for n in MANIFEST_FILES + (RECEIPT_FILE,)])
    tmp = zip_path + ".part"
    count = 0
    with zipfile.ZipFile(tmp, "w", allowZip64=True) as z:
        for root, dirs, names in os.walk(folder):
            dirs.sort()
            for n in sorted(names):
                p = os.path.abspath(os.path.join(root, n))
                if p in skip or p == os.path.abspath(tmp) or not regular_file(p):
                    continue
                rel = os.path.relpath(p, folder).replace(os.sep, "/")
                try:
                    zi = zipfile.ZipInfo.from_file(p, rel)
                    if zi.date_time[0] < 1980:  # zip cannot record earlier times
                        zi.date_time = (1980, 1, 1, 0, 0, 0)
                    zi.compress_type = zipfile.ZIP_STORED if n.lower().endswith(NO_COMPRESS) else zipfile.ZIP_DEFLATED
                    with open(p, "rb") as src, z.open(zi, "w", force_zip64=True) as dst:
                        for buf in iter(lambda: src.read(BLOCK), b""):
                            dst.write(buf)
                    count += 1
                except OSError as e:
                    log("[!] %s left out of %s: %s" % (rel, os.path.basename(zip_path), e), "WARN")
    os.replace(tmp, zip_path)
    return count


def make_manifest(files, prefix, metadata, out_dir):
    """Hashes the files and writes the manifest into out_dir, before anything is uploaded:
      upload-manifest.json    the collection's details and each file's name, size, SHA-256, local path
      upload-manifest.sha256  "<sha256>  <name>" per file plus the JSON: sha256sum -c / rclone check format
    The SHA-256 of upload-manifest.sha256 is the upload's receipt. Returns the JSON's path."""
    total = sum(os.path.getsize(f["path"]) for f in files)
    log("[*] Hashing %d file(s), %s, for the upload manifest" % (len(files), fmt_size(total)))
    entries = []
    for f in files:
        entries.append({"name": f["name"], "size": os.path.getsize(f["path"]), "sha256": file_sha256(f["path"]),
                        "local_path": os.path.abspath(f["path"])})
    m = {"format": "forensicator-upload-manifest/1"}
    m.update(metadata)
    m["remote_path"] = prefix
    m["manifest_created"] = datetime.now(timezone.utc).isoformat()
    m["files"] = entries
    path = os.path.join(out_dir, "upload-manifest.json")
    sums = os.path.join(out_dir, "upload-manifest.sha256")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(m, f, indent=2)
        f.write("\n")
    lines = ["%s  %s" % (e["sha256"], e["name"]) for e in entries] + ["%s  upload-manifest.json" % file_sha256(path)]
    with open(sums, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return path


def read_manifest(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def find_manifest(folder):
    """The manifest a run left for folder: in the folder itself (unencrypted runs), or in
    <folder>_upload beside it (encrypted runs, whose plain folder may be gone). The newer one
    when both exist."""
    base = os.path.abspath(folder).rstrip("/")
    found = [p for p in (os.path.join(base, "upload-manifest.json"), os.path.join(base + "_upload", "upload-manifest.json")) if os.path.isfile(p)]
    return max(found, key=os.path.getmtime) if found else None


def read_key(path):
    """The decryption key in a collector's key file: the first line that is one long token
    (<host>_key.txt holds only the key; the network collector's file has a heading first)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^(?:KEY(?: IS)?:\s*)?([A-Za-z0-9+/=_-]{16,})$", line.strip())
                if m:
                    return m.group(1)
    except OSError:
        pass
    return None


def key_fingerprint(key):
    """Kept in the manifest so a resumed upload can tell whether the key file still holds this
    archive's key. A SHA-256 of a random key reveals nothing."""
    return sha256_hex(key.encode("utf-8"))


def key_file_entry(key, manifest):
    """The decryption key as a text file (in the temp folder; the caller deletes it)."""
    archives = ["%s  SHA256 %s" % (f["name"], f["sha256"]) for f in manifest.get("files", []) if not f["name"].startswith("additional/")]
    first = archives[0].split("  ")[0] if archives else "<archive>"
    plain = re.sub(r"\.(forensicator|enc)$", "", first)
    text = """Forensicator decryption key
===========================

Host       : %s
Case       : %s
Operator   : %s
Collected  : %s
Archive(s) : %s

KEY: %s

To decrypt, with OpenSSL 1.1.1 or later (enter the key above when asked):
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -in %s -out %s
  tar -xzf %s
""" % (manifest.get("hostname"), manifest.get("case"), manifest.get("operator"), manifest.get("collection_start_time") or "unknown",
       "\n             ".join(archives), key, first, plain, plain)
    if first.endswith(".forensicator"):
        text += """or with the collector that made it, the key file beside the archive or the key typed when asked:
  ./Forensicator.sh -d %s     (Linux)
  ./forensicator.sh -d %s     (macOS)
""" % (first, first)
    fd, path = tempfile.mkstemp(prefix="forensicator-key-", suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return {"path": path, "name": "%s_decryption-key.txt" % safe_name(manifest.get("hostname") or "host"),
            "sha256": file_sha256(path), "temporary": True}


def describe(dest):
    return "%s bucket %s" % (dest["type"], dest["bucket"])


def send_set(dest, files, prefix):
    """Uploads files to one destination, in order. Files marked final (the manifest) go only
    once everything before them arrived, so upload-manifest.sha256 on a destination means
    complete."""
    stats = {"verified": 0, "uploaded": 0, "present": 0, "failed": 0}
    for f in files:
        key = "%s/%s" % (prefix, f["name"])
        if f.get("final") and stats["failed"]:
            log("[!] %s not uploaded to %s: not every file arrived" % (f["name"], dest["name"]), "ERROR")
            continue
        t0 = time.time()
        try:
            if not os.path.isfile(f["path"]):
                raise UploadError("%s is no longer there." % f["path"], no_retry=True)
            st = s3_send_file(dest, f["path"], key, f["sha256"])
            stats[st] += 1
            size = fmt_size(os.path.getsize(f["path"]))
            secs = int(max(time.time() - t0, 0))
            if st == "present":
                log("[=] %s is already on %s, identical; not uploaded again" % (f["name"], dest["name"]))
            elif st == "verified":
                log("[+] Uploaded and verified %s" % f["name"], "SUCCESS", "%s in %d s to %s:%s" % (size, secs, dest["name"], key))
            else:
                log("[+] Uploaded %s" % f["name"], "SUCCESS", "%s in %d s to %s:%s; content hash checked while sending" % (size, secs, dest["name"], key))
        except (UploadError, OSError) as e:
            stats["failed"] += 1
            log("[!] Upload of %s to %s failed: %s" % (f["name"], dest["name"], e), "ERROR")
    return stats


def upload_set(dests, key_dest, manifest_path, key_entry=None):
    """Uploads what a manifest lists (by this run or an earlier one): the files, then
    upload-manifest.json and upload-manifest.sha256 last, then the decryption key (key_entry) to
    key_dest or with the files. Files already on a destination, identical, are skipped, so
    running it again resumes an interrupted upload. Appends each destination's outcome to
    upload-receipt.txt next to the manifest, and prints the receipt hash. True when every
    destination has everything."""
    m = read_manifest(manifest_path)
    folder = os.path.dirname(os.path.abspath(manifest_path))
    sums = os.path.join(folder, "upload-manifest.sha256")
    receipt_log = os.path.join(folder, RECEIPT_FILE)
    prefix = m["remote_path"]
    receipt = file_sha256(sums)

    # The manifest must still describe the local files: same size, and the hash of
    # upload-manifest.json must be the one in upload-manifest.sha256.
    files = []
    for e in m.get("files", []):
        if not os.path.isfile(e["local_path"]):
            raise UploadError("%s, listed in the manifest, is missing." % e["local_path"])
        now = os.path.getsize(e["local_path"])
        if now != int(e["size"]):
            raise UploadError("%s is %d bytes; the manifest says %s. It changed after the manifest was made." % (e["local_path"], now, e["size"]))
        files.append({"path": e["local_path"], "name": e["name"], "sha256": e["sha256"]})
    json_hash = file_sha256(manifest_path)
    with open(sums, encoding="utf-8") as f:
        if "%s  upload-manifest.json" % json_hash not in f.read().splitlines():
            raise UploadError("upload-manifest.json no longer matches upload-manifest.sha256: it was edited after it was made.")
    files.append({"path": manifest_path, "name": "upload-manifest.json", "sha256": json_hash, "final": True})
    files.append({"path": sums, "name": "upload-manifest.sha256", "sha256": receipt, "final": True})

    runs = [(d, list(files)) for d in dests]
    if key_entry:
        if key_dest:
            runs.append((key_dest, [key_entry]))
        else:
            for _d, lst in runs:
                lst.append(key_entry)
    all_ok = True
    for d, lst in runs:
        where = describe(d)
        started = datetime.now(timezone.utc)
        log("[*] Uploading %d file(s) to %s (%s) under %s/" % (len(lst), d["name"], where, prefix))
        s = send_set(d, lst, prefix)
        finished = datetime.now(timezone.utc)
        ok = s["failed"] == 0
        all_ok = all_ok and ok
        summary = "verified %d, uploaded %d, already there %d, failed %d" % (s["verified"], s["uploaded"], s["present"], s["failed"])
        if ok:
            log("[+] Upload to %s complete" % d["name"], "SUCCESS", "%s : %s/ (%s)" % (where, prefix, summary))
        else:
            log("[!] Upload to %s incomplete (%s); the files are still on this host" % (d["name"], summary), "ERROR")
        line = "%s  %s  %s  %s/  %s  started %s  finished %s  (%s)  manifest sha256 %s\n" % (
            finished.isoformat(), d["name"], where, prefix, "COMPLETE" if ok else "INCOMPLETE",
            started.isoformat(), finished.isoformat(), summary, receipt)
        try:
            with open(receipt_log, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass

    if all_ok:
        bar = "=" * 78
        for text, level in (("", "INFO"), (bar, "INFO"), ("  UPLOAD RECEIPT", "INFO"),
                            ("  Manifest : %s/upload-manifest.sha256" % prefix, "INFO"),
                            ("             (local copy: %s)" % sums, "INFO"),
                            ("  SHA-256  : %s" % receipt, "SUCCESS"),
                            ("  Confirm this value with the recipient by phone or signed email: it proves", "INFO"),
                            ("  they received exactly the files in the manifest. Keep the manifest and", "INFO"),
                            ("  %s with the case records." % RECEIPT_FILE, "INFO"), (bar, "INFO"), ("", "INFO")):
            print(("\033[%sm%s\033[0m" % (COLORS[level], text)) if USE_COLOR and text else text, file=sys.stderr, flush=True)
    return all_ok


def store_collection(dests, key_dest, config, folder, case_info, metadata, timestamp, archives=None, key_file=None,
                     manifest_dir=None, extras=None):
    """Prepares and uploads one collection to the S3/R2 destinations: <HOSTNAME>.zip of folder,
    or the encrypted archives with the decryption key; additional files; the manifest. True when
    every destination has everything."""
    hostname = case_info["hostname"]
    manifest_dir = os.path.abspath(manifest_dir or folder)
    upload = prop(config, "upload", {})
    key_entry = None
    try:
        os.makedirs(manifest_dir, exist_ok=True)
        # A manifest left by an earlier run must not end up in this run's upload.
        for n in MANIFEST_FILES:
            try:
                os.unlink(os.path.join(manifest_dir, n))
            except OSError:
                pass
        files = []
        if archives:
            for a in archives:
                if not os.path.isfile(a):
                    raise UploadError("the encrypted archive %s is missing." % a)
                files.append({"path": os.path.abspath(a), "name": os.path.basename(a)})
        else:
            if metadata.get("encrypted"):
                raise UploadError("the collection was to be encrypted, but there is no encrypted archive. Nothing was uploaded, so no unencrypted copy left this host.")
            zp = os.path.join(folder, safe_name(hostname) + ".zip")
            log("[*] Archiving %s for upload" % folder)
            n = zip_folder(folder, zp)
            log("[*] %s: %d files, %s" % (os.path.basename(zp), n, fmt_size(os.path.getsize(zp))))
            files.append({"path": zp, "name": os.path.basename(zp)})
        files += extra_files(extras or [])

        key = None
        if metadata.get("encrypted") and prop(upload, "upload_decryption_key", True) is not False:
            key = read_key(key_file) if key_file else None
            if key:
                metadata = dict(metadata, decryption_key_sha256=key_fingerprint(key))
            else:
                log("[!] The decryption key is not uploaded: no key found in %s" % (key_file or "(no key file)"), "WARN")
        prefix = remote_prefix(config, {"case": case_info.get("reference"), "hostname": hostname, "operator": case_info.get("operator"),
                                        "timestamp": timestamp, "date": timestamp[:10] if re.match(r"^\d{4}-\d\d-\d\d", timestamp or "") else datetime.now().strftime("%Y-%m-%d")})
        mpath = make_manifest(files, prefix, metadata, manifest_dir)
        if key:
            key_entry = key_file_entry(key, read_manifest(mpath))
        return upload_set(dests, key_dest, mpath, key_entry)
    except (UploadError, OSError) as e:
        log("[!] Upload failed: %s" % e, "ERROR")
        return False
    finally:
        if key_entry:
            try:
                os.unlink(key_entry["path"])
            except OSError:
                pass


def resume_storage(dests, key_dest, config, manifest_path, key_file=None):
    """Finishes an upload a run prepared: the same files, hashes, remote folder and receipt;
    files already on a destination are skipped."""
    key_entry = None
    try:
        m = read_manifest(manifest_path)
        log("[*] Resuming the upload of %s, case %s, prepared %s" % (m.get("hostname"), m.get("case"), m.get("manifest_created")))
        seen = []
        for d in dests + ([key_dest] if key_dest else []):
            if d["name"] not in seen:
                seen.append(d["name"])
                preflight(d, m["remote_path"], m.get("hostname") or "")
        if m.get("encrypted") and m.get("decryption_key_sha256") and prop(prop(config, "upload", {}), "upload_decryption_key", True) is not False:
            key = read_key(key_file) if key_file else None
            if key and key_fingerprint(key) == m["decryption_key_sha256"]:
                key_entry = key_file_entry(key, m)
            else:
                log("[!] The decryption key is not uploaded: %s does not hold this archive's key" % (key_file or "no key file"), "WARN")
        return upload_set(dests, key_dest, manifest_path, key_entry)
    except (UploadError, OSError, ValueError, KeyError) as e:
        log("[!] Upload not resumed: %s" % e, "ERROR")
        return False
    finally:
        if key_entry:
            try:
                os.unlink(key_entry["path"])
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Forensicator Core
# ---------------------------------------------------------------------------
# Two parts, each optional (send_findings, send_host_artifacts):
#   findings        investigation.zip -> POST /api/investigations/upload: an Investigation
#   host artifacts  artifacts/<Platform>Artifacts -> POST /api/host-artifacts/uploads, files of
#                   32 MB and more staged first in chunks (/api/host-artifacts/uploads/staged)
# both in the case of the upload token. Core needs plain data, so with -e this runs before the
# collection is encrypted. Core hashes what it receives and returns the hashes; each is
# compared with the hash of the bytes sent. A part Core accepted is recorded in
# core-upload-<name>.json in the collection folder, so a resumed upload does not send it twice.

def core_api(dest, method, path, payload=None, allow_status=()):
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    status, text = http_request(dest, method, path, body=body, content_type="application/json" if body is not None else None, allow_status=allow_status)
    data = None
    if text.lstrip()[:1] in ("{", "["):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
    return status, data


def multipart(dest, path, parts, what):
    """A multipart/form-data POST streamed from disk. parts: {"name", "value"} or {"name",
    "path", "filename", "key"}. Returns (answer, {key: sha256 of the bytes sent})."""
    boundary = "----Forensicator" + uuid.uuid4().hex
    segs, length = [], 0
    for p in parts:
        if p.get("path"):
            fn = re.sub(r'["\\\r\n]', "_", p["filename"])
            head = '--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\nContent-Type: application/octet-stream\r\n\r\n' % (boundary, p["name"], fn)
            size = os.path.getsize(p["path"])
        else:
            head = '--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s' % (boundary, p["name"], p["value"])
            size = 0
        hb = head.encode("utf-8")
        length += len(hb) + size + 2
        segs.append((hb, p.get("path"), size, p.get("key")))
    tail = ("--%s--\r\n" % boundary).encode("utf-8")
    length += len(tail)
    hashes = {}
    file_bytes = sum(s[2] for s in segs)

    def writer(send):
        hashes.clear()
        prog = Progress(what, file_bytes)
        for hb, fpath, size, key in segs:
            send(hb)
            if fpath:
                h, sent = hashlib.sha256(), 0
                with open(fpath, "rb") as f:
                    while True:
                        buf = f.read(BLOCK)
                        if not buf:
                            break
                        h.update(buf)
                        send(buf)
                        sent += len(buf)
                        prog.add(len(buf))
                if sent != size:
                    raise UploadError("%s changed size while it was uploaded (%d bytes, was %d)." % (fpath, sent, size), no_retry=True)
                hashes[key] = h.hexdigest()
            send(b"\r\n")
        send(tail)
        prog.end()

    def go():
        return http_request(dest, "POST", path, content_type="multipart/form-data; boundary=" + boundary, writer=writer, length=length)

    status, text = retry(go, dest["retries"], what)
    try:
        data = json.loads(text)
    except ValueError:
        raise UploadError("Core's answer was not JSON: %s" % text[:200], no_retry=True)
    return data, dict(hashes)


def send_staged(dest, local_path, rel_path):
    """One large file into Core's staging area, in the chunk size Core asks for. Returns
    (staged id, sha256 of what was sent)."""
    size = os.path.getsize(local_path)
    _, init = retry(lambda: core_api(dest, "POST", "/api/host-artifacts/uploads/staged/init", {"filename": rel_path, "totalBytes": size}), dest["retries"], "Staging " + rel_path)
    sid = init["stagedId"]
    chunk = int(init.get("chunkSize") or 0)
    if chunk <= 0 or chunk > 256 * 1024 * 1024:
        chunk = 32 * 1024 * 1024
    h = hashlib.sha256()
    prog = Progress("Uploading %s to Core" % rel_path, size)
    with open(local_path, "rb") as f:
        offset = 0
        while offset < size:
            f.seek(offset)
            buf = f.read(chunk)
            if not buf:
                raise UploadError("%s became shorter while it was uploaded." % rel_path, no_retry=True)
            at = offset

            def put():
                return http_request(dest, "PUT", "/api/host-artifacts/uploads/staged/%s/chunk?offset=%d" % (sid, at), body=buf, content_type="application/octet-stream", allow_status=(409,))

            status, text = retry(put, dest["retries"], "Uploading %s at %s" % (rel_path, fmt_size(at)))
            if status == 409:
                # Core already has this chunk when an earlier try's answer was lost.
                try:
                    j = json.loads(text)
                except ValueError:
                    j = {}
                if j.get("error") != "offset_mismatch" or int(j.get("expectedOffset", -1)) != at + len(buf):
                    raise UploadError("Core refused a chunk of %s: %s" % (rel_path, text[:200]), no_retry=True)
            h.update(buf)
            offset += len(buf)
            prog.add(len(buf))
    prog.end()
    retry(lambda: core_api(dest, "POST", "/api/host-artifacts/uploads/staged/%s/complete" % sid), dest["retries"], "Finishing " + rel_path)
    return sid, h.hexdigest()


def case_label(c):
    return 'CASE-%04d "%s"' % (int(c.get("caseSeq") or 0), c.get("title") or "")


def core_session(dest):
    _, data = retry(lambda: core_api(dest, "GET", "/api/collector/session"), dest["retries"], "Checking the upload token")
    if not isinstance(data, dict) or not isinstance(data.get("case"), dict):
        raise UploadError("Core's answer to the token check names no case; is %s a Forensicator Core installation (1.4.24 or later)?" % dest["url"], no_retry=True)
    return data


def check_core(dest, hostname):
    """Core answers, the token is valid, its case can take uploads, and the token is not bound to
    another host."""
    try:
        s = core_session(dest)
    except UploadError as e:
        raise UploadError("Destination '%s': Core at %s did not accept the upload token or did not answer: %s" % (dest["name"], dest["url"], e))
    c = s["case"]
    if c.get("status") == "closed":
        raise UploadError("Destination '%s': the upload token's case %s is closed in Core; reopen it first." % (dest["name"], case_label(c)))
    bound = s.get("boundHostname")
    if hostname and s.get("singleHost") and bound and bound.lower() != hostname.lower():
        raise UploadError("Destination '%s': this upload token is bound to host %s; make a new one for %s on the case page in Core." % (dest["name"], bound, hostname))
    until = s.get("expiresAt") or "?"
    try:
        until = datetime.strptime(until[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        pass
    log("[*] Upload token for case %s, valid until %s%s" % (case_label(c), until, "" if s.get("singleHost") else ", for several hosts"))
    return s


def state_path(folder, dest):
    return os.path.join(folder, "core-upload-%s.json" % safe_name(dest["name"]))


def read_state(folder, dest):
    s = None
    try:
        with open(state_path(folder, dest), encoding="utf-8") as f:
            s = json.load(f)
    except (OSError, ValueError):
        s = None
    if s and s.get("url") != dest["url"]:  # a record of another Core installation does not count
        s = None
    state = {"format": "forensicator-core-upload/1", "url": dest["url"], "case_id": None, "case": None, "findings": None, "host_artifacts": None}
    if s:
        for k in ("case_id", "case", "findings", "host_artifacts"):
            state[k] = s.get(k)
    return state


def save_state(folder, dest, state):
    p = state_path(folder, dest)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
        f.write("\n")
    os.replace(tmp, p)


def inline_only(rel):
    """Hive transaction logs, SQLite -wal/-shm, the $J metadata and the collection manifest:
    Core reads these from the form itself, never from staging."""
    return bool(re.search(r"(?i)(\.log[12]|-wal|-shm)$|(^|/)usnjournal_metadata\.txt$|/CollectionManifest/", rel))


def findings_zip(folder):
    """investigation.zip from the collection, or a temporary one of investigation/ that keeps its
    category folders. Returns (path, is_temporary)."""
    existing = os.path.join(folder, "investigation.zip")
    if os.path.isfile(existing):
        return existing, False
    inv = os.path.join(folder, "investigation")
    files = []
    for root, _dirs, names in os.walk(inv):
        for n in sorted(names):
            p = os.path.join(root, n)
            if os.path.isfile(p):
                files.append(p)
    if not files:
        raise UploadError("no findings to send: %s is empty or missing." % inv)
    fd, tmp = tempfile.mkstemp(prefix="forensicator-investigation-", suffix=".zip")
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            for p in files:
                rel = os.path.relpath(p, inv).replace(os.sep, "/")
                if rel == "metadata.json" and not valid_json(p):
                    log("[!] investigation/metadata.json is not valid JSON; sent without it (the case details still go with the upload)", "WARN")
                    continue
                z.write(p, "investigation/" + rel)
    except Exception:
        os.unlink(tmp)
        raise
    return tmp, True


def valid_json(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            json.load(f)
        return True
    except (OSError, ValueError):
        return False


def send_findings(dest, folder, case_id, case, metadata, state):
    if state.get("findings") and state["findings"].get("investigation_id"):
        log("[=] The findings are already in Core: %s%s" % (dest["url"], state["findings"].get("url") or ""))
        return
    zpath, temporary = findings_zip(folder)
    try:
        size = os.path.getsize(zpath)
        if size > FINDINGS_MAX:
            raise UploadError("the findings archive is %s; Core takes at most 100 MB per investigation." % fmt_size(size))
        parts = [
            {"name": "caseId", "value": case_id},
            {"name": "hostname", "value": case["hostname"]},
            {"name": "metadata", "value": json.dumps(metadata, separators=(",", ":"))},
            {"name": "file", "path": zpath, "filename": "%s-investigation.zip" % safe_name(case["hostname"]), "key": "zip"},
        ]
        t0 = time.time()
        data, hashes = multipart(dest, "/api/investigations/upload", parts, "Uploading the findings to Core")
        inv = (data or {}).get("investigation") or {}
        if not inv.get("id"):
            raise UploadError("Core did not return an investigation: %s" % json.dumps(data)[:300])
        if str(inv.get("archive_sha256")) != hashes.get("zip"):
            raise UploadError("Core stored the findings as investigation %s, but its SHA-256 %s is not that of what was sent (%s). Check it in Core and delete it if it is damaged." % (inv["id"], inv.get("archive_sha256"), hashes.get("zip")))
        state["findings"] = {
            "investigation_id": inv["id"], "url": inv.get("url"), "archive_sha256": inv.get("archive_sha256"),
            "finding_count": inv.get("finding_count"), "uploaded": now_utc(),
        }
        save_state(folder, dest, state)
        log("[+] Findings uploaded and verified: %s findings in investigation %s%s" % (inv.get("finding_count"), dest["url"], inv.get("url") or ""), "SUCCESS",
            "SHA-256 %s, %s in %d s" % (inv.get("archive_sha256"), fmt_size(size), int(time.time() - t0)))
        warnings = [w for w in ((data.get("enrichment") or {}).get("warnings") or []) if w]
        if warnings:
            log("[!] Core's notes on the findings: %s" % "; ".join(str(w) for w in warnings), "WARN")
    finally:
        if temporary:
            try:
                os.unlink(zpath)
            except OSError:
                pass


def send_host_artifacts(dest, folder, case_id, case, metadata, state):
    if state.get("host_artifacts") and state["host_artifacts"].get("upload_id"):
        log("[=] The host artifacts are already in Core (upload %s)" % state["host_artifacts"]["upload_id"])
        return
    root = os.path.join(folder, "artifacts")
    tops = [d for d in ARTIFACT_FOLDERS if os.path.isdir(os.path.join(root, d))]
    if not tops:
        log("[=] No raw host artifacts to send to Core (collected with -A)")
        return
    files = []
    for top in tops:
        for base, _dirs, names in os.walk(os.path.join(root, top)):
            for n in sorted(names):
                p = os.path.join(base, n)
                if os.path.isfile(p) and not os.path.islink(p):
                    rel = os.path.relpath(p, root).replace(os.sep, "/")
                    files.append({"path": p, "rel": rel, "size": os.path.getsize(p), "stage": False})
    if not files:
        raise UploadError("%s is empty." % os.path.join(root, tops[0]))
    # Large files go through staging; then the largest others, until the form is small.
    can_stage = lambda f: f["size"] > 0 and not inline_only(f["rel"])
    for f in files:
        if f["size"] >= STAGE_BYTES and can_stage(f):
            f["stage"] = True
    inline = sum(f["size"] for f in files if not f["stage"])
    for f in sorted([f for f in files if not f["stage"]], key=lambda f: -f["size"]):
        if inline <= INLINE_MAX:
            break
        if can_stage(f):
            f["stage"] = True
            inline -= f["size"]
    if inline > INLINE_MAX:
        raise UploadError("the files Core must receive in one request add up to %s, over the %s it can take." % (fmt_size(inline), fmt_size(INLINE_MAX)))
    total = sum(f["size"] for f in files)
    log("[*] Sending %d raw artifact files (%s) to Core %s" % (len(files), fmt_size(total), dest["url"]))

    t0 = time.time()
    local = {}
    parts = [
        {"name": "caseId", "value": case_id},
        {"name": "hostname", "value": case["hostname"]},
        {"name": "notes", "value": "%s %s collection from %s, case %s, operator %s, collected %s to %s." % (
            metadata.get("collector"), metadata.get("collector_version") or "", case["hostname"], case.get("reference") or "",
            case.get("operator") or "", metadata.get("collection_start_time") or "?", metadata.get("collection_end_time") or "?")},
    ]
    for f in [f for f in files if f["stage"]]:
        sid, sha = send_staged(dest, f["path"], f["rel"])
        local[f["rel"]] = sha
        parts.append({"name": "cfStagedId", "value": sid})
        parts.append({"name": "cfStagedPath", "value": f["rel"]})
    for f in [f for f in files if not f["stage"]]:
        parts.append({"name": "cf", "path": f["path"], "filename": os.path.basename(f["path"]), "key": f["rel"]})
        parts.append({"name": "cfPath", "value": f["rel"]})
    data, hashes = multipart(dest, "/api/host-artifacts/uploads", parts, "Uploading the host artifacts to Core")
    local.update(hashes)
    u = (data or {}).get("upload") or {}
    if not u.get("id"):
        raise UploadError("Core did not return an upload: %s" % json.dumps(data)[:300])
    kept = u.get("files") or []
    bad, integrity = [], {}
    for cf in kept:
        fn = cf.get("filename")
        if fn in local and local[fn] != str(cf.get("sha256")):
            bad.append(fn)
        if cf.get("integrityStatus"):
            integrity[cf["integrityStatus"]] = integrity.get(cf["integrityStatus"], 0) + 1
    state["host_artifacts"] = {"upload_id": u["id"], "files_sent": len(files), "files_parsed": len(kept), "uploaded": now_utc()}
    save_state(folder, dest, state)
    if bad:
        raise UploadError("Core stored upload %s, but %d file(s) hash differently there than what was sent: %s. Check the upload in Core." % (u["id"], len(bad), ", ".join(bad[:5])))
    log("[+] Host artifacts uploaded and verified: %d files queued for parsing in Core" % len(kept), "SUCCESS",
        "upload %s, %s in %d s; %d companion or unparsed files" % (u["id"], fmt_size(total), int(time.time() - t0), len(files) - len(kept)))
    if integrity.get("mismatch"):
        log("[!] Core reports %d file(s) that differ from the collection manifest made when they were collected; see the upload's integrity column in Core" % integrity["mismatch"], "WARN")
    elif integrity.get("verified"):
        log("[+] Core matched %d file(s) against the collection manifest" % integrity["verified"], "SUCCESS")


def core_upload(dest, folder, case, metadata, host_artifacts=True):
    """Sends what the destination asks for from the finished collection in folder. True when
    every part is in Core."""
    state = read_state(folder, dest)
    try:
        # The token names the case. A resumed upload (perhaps with a new token, the first one
        # having expired) must go on in the case the earlier parts went to.
        c = core_session(dest)["case"]
        if state.get("case_id") and state["case_id"] != c["id"] and (state.get("findings") or state.get("host_artifacts")):
            raise UploadError("the earlier parts of this upload went to case %s, but this upload token is for %s. Make the token on %s's page." % (state.get("case"), case_label(c), state.get("case")))
        state["case_id"], state["case"] = c["id"], case_label(c)
        save_state(folder, dest, state)
        log("[*] Uploading to Core %s, case %s" % (dest["url"], state["case"]))
    except UploadError as e:
        log("[!] Nothing uploaded to Core %s: %s" % (dest["url"], e), "ERROR")
        return False
    ok = True
    if dest["send_findings"]:
        try:
            send_findings(dest, folder, c["id"], case, metadata, state)
        except (UploadError, OSError) as e:
            ok = False
            log("[!] Findings not uploaded to Core %s: %s" % (dest["url"], e), "ERROR")
    if dest["send_host_artifacts"] and host_artifacts:
        try:
            send_host_artifacts(dest, folder, c["id"], case, metadata, state)
        except (UploadError, OSError) as e:
            ok = False
            log("[!] Host artifacts not uploaded to Core %s: %s" % (dest["url"], e), "ERROR")
    return ok


def send_folder(dests, folder, case_info, metadata, host_artifacts=True):
    """Sends one collection folder to every Core destination. True when everything is in Core."""
    all_ok = True
    for d in dests:
        try:
            if not core_upload(d, folder, case_info, metadata, host_artifacts=host_artifacts):
                all_ok = False
        except Exception as e:  # never lose the collection's run to an upload bug
            all_ok = False
            log("[!] Upload to Forensicator Core failed: %s" % e, "ERROR")
    return all_ok


# ---------------------------------------------------------------------------
# Collection details
# ---------------------------------------------------------------------------

def collection_details(folder, hostname="", case="", title="", operator="", collector="", collector_version="",
                       collector_path="", encrypted=False, resumed=False):
    """The case details and chain-of-custody record for a collection folder: from its
    investigation/metadata.json (any collector's layout), overridden by what is given."""
    meta = {}
    try:
        with open(os.path.join(folder, "investigation", "metadata.json"), encoding="utf-8-sig") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        meta = {}
    if not isinstance(meta, dict):
        meta = {}
    hostname = hostname or meta.get("hostname") or os.path.basename(os.path.abspath(folder))
    case_info = {
        "reference": case or meta.get("case_reference") or meta.get("case"),
        "title": title or meta.get("title") or meta.get("exhibit_reference"),
        "hostname": hostname,
        "operator": operator or meta.get("operator") or meta.get("examiner_name"),
    }
    net = meta.get("network") if isinstance(meta.get("network"), dict) else {}
    try:
        run_as = getpass.getuser()
    except Exception:
        run_as = None
    collector_sha = None
    if collector_path and os.path.isfile(collector_path):
        try:
            collector_sha = file_sha256(collector_path)
        except OSError:
            pass
    ips = net.get("local_ip")
    metadata = {
        "case": case_info["reference"], "title": case_info["title"], "operator": case_info["operator"], "hostname": hostname,
        "ip_addresses": [ip for ip in ([ips] if isinstance(ips, str) else (ips or [])) if ip],
        "run_as": run_as,
        "collector": collector or meta.get("collector_type") or "Live Forensicator",
        "collector_version": collector_version or meta.get("collector_version") or meta.get("script_version"),
        "collector_sha256": collector_sha,
        # macOS collectors before 4.6.0 wrote start_time/end_time.
        "collection_start_time": meta.get("collection_start_time") or meta.get("start_time"),
        "collection_end_time": meta.get("collection_end_time") or meta.get("end_time"),
        "timezone": time.strftime("%Z"),
        "encrypted": bool(encrypted),
    }
    if resumed:
        metadata["resumed_by"] = run_as
    return case_info, metadata


def encrypted_instead(folder):
    """The encrypted archive that replaced this collection folder, if any."""
    parent = os.path.dirname(os.path.abspath(folder)) or "."
    if os.path.isdir(os.path.join(folder, "investigation")) or not os.path.isdir(parent):
        return None
    base = os.path.basename(os.path.abspath(folder))
    for n in os.listdir(parent):
        if n.startswith(base + "_") and n.endswith(".forensicator"):
            return n
    return None


def default_key_file(folder):
    """The Linux and macOS collectors' key file: <host>_key.txt beside the <host> folder."""
    base = os.path.abspath(folder).rstrip("/")
    return os.path.join(os.path.dirname(base), os.path.basename(base) + "_key.txt")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def destinations(config, requested, prompt, kinds):
    """The named destinations of the given kinds ("core", "storage"), resolved."""
    names = upload_targets(config, requested)
    if not names:
        raise UploadError("No destination: use -U CORE (or AWS, CLOUDFLARE), or set upload.enabled in config.json.")
    out = []
    for n in names:
        kind = "core" if dest_type(config, n) == "core" else "storage"
        if kind in kinds:
            out.append(resolve_destination(config, n, prompt=prompt))
    return out


def cmd_check(args):
    try:
        config = load_config(args.config)
        names = upload_targets(config, args.upload)
        if not names:
            if args.upload_folder:
                raise UploadError("--upload-folder needs a destination: add -U AWS (or CLOUDFLARE), or set upload.enabled in config.json.")
            return 3  # no upload asked for, and upload.enabled is not set
        dests = [resolve_destination(config, n, prompt=True) for n in names]
        core = [d for d in dests if d["type"] == "core"]
        storage = [d for d in dests if d["type"] in STORAGE_TYPES]
        for d in core:
            check_core(d, args.hostname)
            log("[*] Forensicator Core at %s accepted the upload token" % d["url"], "SUCCESS")
        kd = key_destination(config, dests, prompt=True) if (args.encrypted or args.resume) else None
        extras = [] if args.resume else extra_paths(config, args.upload_folder, args.caller_dir)
        if extras and not storage:
            raise UploadError("additional folders (--upload-folder, upload.additional_folders) go to storage destinations only; Forensicator Core does not take them. Add one, e.g. -U CORE,CLOUDFLARE.")
        if extras:
            log("[*] Additional folders to upload with it: %s" % ", ".join(extras), "INFO", "uploaded as they are, not encrypted")
        if storage and not args.resume:
            log("[*] The collection will be uploaded to %s when the run ends" % ", ".join(d["name"].upper() for d in storage))
    except UploadError as e:
        log("[!] Upload is not set up: %s" % e, "ERROR")
        return 1
    for d in dests + ([kd] if kd and kd not in dests else []):
        for var, v in d["prompted"]:
            print("export %s=%s" % (var, shlex.quote(v)))
    print("FZ_UPLOAD_CORE=%d" % (1 if core else 0))
    print("FZ_UPLOAD_STORAGE=%d" % (1 if storage else 0))
    return 0


def cmd_preflight(args):
    try:
        config = load_config(args.config)
        storage = destinations(config, args.upload, False, ("storage",))
        if not storage:
            return 0
        kd = key_destination(config, storage, prompt=False) if args.encrypted else None
        ts = args.timestamp or run_timestamp()
        prefix = remote_prefix(config, {"case": args.case, "hostname": args.hostname, "operator": args.operator,
                                        "timestamp": ts, "date": ts[:10]})
        seen = []
        for d in storage + ([kd] if kd else []):
            if d["name"] not in seen:
                seen.append(d["name"])
                preflight(d, prefix, args.hostname)
    except UploadError as e:
        log("[!] Upload destination check failed: %s" % e, "ERROR")
        return 1
    return 0


def cmd_send(args):
    try:
        config = load_config(args.config)
        dests = destinations(config, args.upload, False, ("core",))
    except UploadError as e:
        log("[!] Nothing uploaded: %s" % e, "ERROR")
        return 1
    if not dests:
        return 0
    folder = os.path.abspath(args.host_folder)
    enc = encrypted_instead(folder)
    if enc:
        log("[!] Not sent to Forensicator Core: the collection is encrypted (%s). Decrypt it (-d), then run --upload-only on the decrypted folder, or upload the findings and the artifacts folder in Core's web interface." % enc, "ERROR")
        return 1
    if not os.path.isdir(folder):
        log("[!] Nothing uploaded: %s is not a folder" % folder, "ERROR")
        return 1
    case_info, metadata = collection_details(
        folder, hostname=args.hostname, case=args.case, title=args.title, operator=args.operator,
        collector=args.collector, collector_version=args.collector_version, collector_path=args.collector_path,
        encrypted=args.encrypted, resumed=args.resumed)
    return 0 if send_folder(dests, folder, case_info, metadata) else 2


def cmd_store(args):
    try:
        config = load_config(args.config)
        storage = destinations(config, args.upload, False, ("storage",))
        if not storage:
            return 0
        kd = key_destination(config, storage, prompt=False) if args.encrypted else None
        extras = extra_paths(config, args.upload_folder, args.caller_dir)
    except UploadError as e:
        log("[!] Nothing uploaded: %s" % e, "ERROR")
        return 1
    folder = os.path.abspath(args.host_folder)
    case_info, metadata = collection_details(
        folder, hostname=args.hostname, case=args.case, title=args.title, operator=args.operator,
        collector=args.collector, collector_version=args.collector_version, collector_path=args.collector_path,
        encrypted=args.encrypted)
    ok = store_collection(storage, kd, config, folder, case_info, metadata, args.timestamp or run_timestamp(),
                          archives=args.archive, key_file=args.key_file, manifest_dir=args.manifest_dir, extras=extras)
    return 0 if ok else 2


def cmd_resume(args):
    folder = os.path.abspath(args.host_folder)
    try:
        config = load_config(args.config)
        core = destinations(config, args.upload, False, ("core",))
        storage = destinations(config, args.upload, False, ("storage",))
        kd = key_destination(config, storage, prompt=False) if storage else None
    except UploadError as e:
        log("[!] Upload not resumed: %s" % e, "ERROR")
        return 1
    ok = True
    if core:
        if os.path.isdir(os.path.join(folder, "investigation")):
            case_info, metadata = collection_details(folder, hostname=args.hostname, collector=args.collector, resumed=True)
            ok = send_folder(core, folder, case_info, metadata) and ok
        else:
            enc = encrypted_instead(folder)
            log("[!] Not sent to Forensicator Core: %s. Decrypt it (-d) and run --upload-only on the decrypted folder, or use Core's web interface." % (
                "the collection is encrypted (%s)" % enc if enc else "there is no collection at %s" % folder), "ERROR")
            ok = False
    if storage:
        mpath = find_manifest(folder)
        if not mpath:
            log("[!] No upload-manifest.json in %s or %s_upload: --upload-only finishes an upload that a run with -U prepared." % (folder, folder), "ERROR")
            ok = False
        else:
            ok = resume_storage(storage, kd, config, mpath, args.key_file or default_key_file(folder)) and ok
    return 0 if ok else 2


def main(argv=None):
    ap = argparse.ArgumentParser(prog="forensicator_upload.py", description="Live Forensicator upload to Forensicator Core, Amazon S3 and Cloudflare R2")
    sub = ap.add_subparsers(dest="command")
    for name in ("check", "preflight", "send", "store", "resume"):
        p = sub.add_parser(name)
        p.add_argument("--config", default="config.json")
        p.add_argument("--upload", default="")
        p.add_argument("--hostname", default="")
        p.add_argument("--encrypted", action="store_true")
        p.add_argument("--upload-folder", default="")
        p.add_argument("--caller-dir", default="")
        p.add_argument("--case", default="")
        p.add_argument("--operator", default="")
        p.add_argument("--timestamp", default="")
        p.add_argument("--collector", default="")
        if name == "check":
            p.add_argument("--resume", action="store_true")
        if name in ("send", "store", "resume"):
            p.add_argument("--host-folder", required=True)
            p.add_argument("--title", default="")
            p.add_argument("--collector-version", default="")
            p.add_argument("--collector-path", default="")
            p.add_argument("--resumed", action="store_true")
            p.add_argument("--archive", action="append", default=[])
            p.add_argument("--key-file", default="")
            p.add_argument("--manifest-dir", default="")
    args = ap.parse_args(argv)
    handler = {"check": cmd_check, "preflight": cmd_preflight, "send": cmd_send, "store": cmd_store, "resume": cmd_resume}.get(args.command)
    if not handler:
        ap.print_help(sys.stderr)
        return 1
    return handler(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log("[!] Upload interrupted; what already arrived is recorded and is not sent again (--upload-only)", "ERROR")
        sys.exit(130)
