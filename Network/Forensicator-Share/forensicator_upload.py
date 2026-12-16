#!/usr/bin/env python3
"""
Forensicator upload (Linux, macOS, network devices)
====================================================
Sends a finished collection where it is analysed: a Forensicator Core installation, through
its API. The findings (investigation/) become an Investigation and the raw host artifacts
(artifacts/LinuxArtifacts or artifacts/MacArtifacts, from -A) a Host Artifacts upload, in the
case of the upload token. A port of the Core part of the Windows collector's
ForensicatorUpload.ps1: the same config.json "upload" block, the same environment variables,
the same core-upload-<name>.json record, so a collection behaves the same from any platform.

Only short-lived credentials are accepted, because the host they are used on may be
compromised: a collection upload token (fut_...) made on the case page in Core. It can only
add data to that one case, expires, and is bound to one host unless made for several. It is
never read from config.json: only from FORENSICATOR_UPLOAD_<NAME>_UPLOAD_TOKEN (or
FORENSICATOR_UPLOAD_UPLOAD_TOKEN), or asked for, hidden, when the run starts.

Python 3.6+ standard library only.

Commands (run by the collector scripts; log lines go to stderr):

  forensicator_upload.py check --config config.json --upload CORE [--hostname H]
      Before collecting: resolves the destinations, asks for missing tokens, and checks with
      each Core that the token is valid, its case open and the token not bound to another host.
      Prints, on stdout, an "export ..." line for each token it asked for, for the shell to
      eval: the token stays in the run's memory, never on disk. Exit 0 when all is ready,
      3 when no upload is asked for (no --upload, upload.enabled not set), 1 otherwise.

  forensicator_upload.py send --config config.json --upload CORE --host-folder <dir>
          [--hostname H] [--case REF] [--title T] [--operator NAME]
          [--collector "Live Forensicator (Linux)"] [--collector-version V]
          [--collector-path script] [--encrypted]
      After collecting (and before encrypting): sends what each Core destination asks for.
      Case details come from <dir>/investigation/metadata.json, overridden by the options.
      A part Core already has (recorded in <dir>/core-upload-<name>.json) is not sent again,
      so running it again finishes an interrupted upload. Exit 0 when everything is in Core.
"""
import argparse
import base64
import getpass
import hashlib
import http.client
import json
import os
import re
import shlex
import socket
import ssl
import sys
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

TYPES = ("core",)
STORAGE_TYPES = ("aws", "cloudflare")
SECRET_FIELDS = ("access_key_id", "secret_access_key", "session_token", "upload_token", "api_key")
STAGE_BYTES = 32 * 1024 * 1024
# Core's middleware cuts off request bodies above 600 MB; stay well under.
INLINE_MAX = 400 * 1024 * 1024
FINDINGS_MAX = 100 * 1024 * 1024
BLOCK = 4 * 1024 * 1024
ARTIFACT_FOLDERS = ("LinuxArtifacts", "MacArtifacts", "WindowsArtifacts")
USER_AGENT = "Live-Forensicator"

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
            raise UploadError("No destination named: use --upload CORE, or set upload.default_destinations in config.json.")
    out = []
    for n in names:
        n = (n or "").strip().lower()
        if n and n not in out:
            out.append(n)
    return out


def resolve_destination(config, name, prompt=True):
    """A destination's settings, with its credentials from the environment or asked for."""
    upload = prop(config, "upload", {})
    cfg = prop(prop(upload, "destinations", {}), name)
    if cfg is None:
        raise UploadError("No destination '%s' in config.json upload.destinations." % name)
    dtype = str(prop(cfg, "type", name)).lower()
    if dtype in STORAGE_TYPES:
        raise UploadError("Destination '%s': %s storage uploads are not available on this platform yet; this collector uploads to Forensicator Core (type core)." % (name, dtype))
    if dtype not in TYPES:
        raise UploadError("Destination '%s': type '%s' is not supported. Forensicator uploads only to destinations that take short-lived credentials made for one collection." % (name, dtype))
    stored = [f for f in SECRET_FIELDS if prop(cfg, f)]
    if stored:
        raise UploadError("Destination '%s': %s must not be stored in config.json. Leave it empty: make an upload token on the case page in Core, and set it in this shell (export FORENSICATOR_UPLOAD_%s_UPLOAD_TOKEN=...) or paste it when Forensicator asks." % (name, ", ".join(stored), env_name(name)))

    env = env_name(name)

    def val(field, extra=()):
        f = field.upper()
        v = first_env(["FORENSICATOR_UPLOAD_%s_%s" % (env, f), "FORENSICATOR_UPLOAD_%s" % f] + list(extra))
        return v if v else prop(cfg, field)

    d = {
        "name": name,
        "type": dtype,
        "retries": int(prop(cfg, "retries", prop(upload, "retries", 3))),
        "timeout": int(prop(cfg, "timeout_seconds", prop(upload, "timeout_seconds", 900))),
        "prompted": None,
    }
    url = val("url")
    if not url:
        raise UploadError("Destination '%s': 'url' is not set in config.json." % name)
    d["url"] = str(url).rstrip("/")
    token_env = "FORENSICATOR_UPLOAD_%s_UPLOAD_TOKEN" % env
    token = first_env([token_env, "FORENSICATOR_UPLOAD_UPLOAD_TOKEN"])
    if not token:
        if not prompt:
            raise UploadError("Destination '%s': the upload token is not set (%s)." % (name, token_env))
        token = ask_secret("Upload (%s): upload token (fut_..., from Collector Upload Tokens on the case page in Core)" % name)
        if not token:
            raise UploadError("Destination '%s': no upload token given. Set it in this shell first (export %s=fut_...) when there is no terminal to ask on." % (name, token_env))
        d["prompted"] = (token_env, token.strip())
    d["bearer"] = token.strip()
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
    if not d["url"].lower().startswith("https://"):
        if prop(cfg, "allow_insecure", False) is not True:
            raise UploadError("Destination '%s' would send the token and evidence unencrypted: its URL %s is not HTTPS. Use HTTPS, or set \"allow_insecure\": true on it to accept that." % (name, d["url"]))
        log("Destination '%s' sends the token and evidence unencrypted (its URL %s is not HTTPS); allowed by \"allow_insecure\"." % (name, d["url"]), "WARN")
    return d


def env_name(name):
    return re.sub(r"[^A-Za-z0-9]", "_", name).upper()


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


def http_request(dest, method, path, body=None, content_type=None, writer=None, length=None, allow_status=()):
    """One request to the destination. body: bytes; or writer(send) with length bytes, for a
    body streamed from disk. Returns (status, text). Raises UploadError on a network error or
    an error status not in allow_status."""
    url = dest["url"] + path
    u = urlsplit(url)
    target = (u.path or "/") + ("?" + u.query if u.query else "")
    try:
        conn = open_connection(url, dest["timeout"], dest["pin"])
    except UploadError:
        raise
    except ssl.SSLError as e:
        hint = " (a self-signed Core certificate needs \"certificate_sha256\" set to its SHA-256 fingerprint)" if not dest["pin"] else ""
        raise UploadError("%s %s: %s%s" % (method, u.hostname, e, hint), no_retry=True)
    except (OSError, socket.timeout) as e:
        raise UploadError("%s %s: %s" % (method, u.hostname, e))
    try:
        if getattr(conn, "_fz_absolute", False):
            target = url
        conn.putrequest(method, target, skip_accept_encoding=True)
        conn.putheader("Authorization", "Bearer " + dest["bearer"])
        conn.putheader("Accept", "application/json")
        conn.putheader("User-Agent", USER_AGENT)
        if content_type:
            conn.putheader("Content-Type", content_type)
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
        text = resp.read().decode("utf-8", "replace")
    except UploadError:
        raise
    except (OSError, socket.timeout, http.client.HTTPException) as e:
        raise UploadError("%s %s: %s" % (method, u.hostname, e or type(e).__name__))
    finally:
        conn.close()
    if (status < 200 or status >= 300) and status not in allow_status:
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
        msg = msg[:600]
        no_retry = 400 <= status < 500 and status not in (408, 429)
        if status == 501 or 300 <= status < 400:
            no_retry = True
        raise UploadError("HTTP %d from %s: %s" % (status, u.hostname, msg), no_retry=no_retry, status=status)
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


# ---------------------------------------------------------------------------
# Forensicator Core
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def destinations(args, prompt):
    config = load_config(args.config)
    names = upload_targets(config, args.upload)
    if not names:
        raise UploadError("No destination: use --upload CORE, or set upload.enabled in config.json.")
    return [resolve_destination(config, n, prompt=prompt) for n in names]


def cmd_check(args):
    try:
        if not upload_targets(load_config(args.config), args.upload):
            return 3  # no upload asked for, and upload.enabled is not set
        dests = destinations(args, prompt=True)
        for d in dests:
            check_core(d, args.hostname)
            log("[*] Forensicator Core at %s accepted the upload token" % d["url"], "SUCCESS")
    except UploadError as e:
        log("[!] Upload is not set up: %s" % e, "ERROR")
        return 1
    for d in dests:
        if d["prompted"]:
            print("export %s=%s" % (d["prompted"][0], shlex.quote(d["prompted"][1])))
    return 0


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for buf in iter(lambda: f.read(BLOCK), b""):
            h.update(buf)
    return h.hexdigest()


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


def send_folder(dests, folder, case_info, metadata, host_artifacts=True):
    """Sends one collection folder to every destination. True when everything is in Core."""
    all_ok = True
    for d in dests:
        try:
            if not core_upload(d, folder, case_info, metadata, host_artifacts=host_artifacts):
                all_ok = False
        except Exception as e:  # never lose the collection's run to an upload bug
            all_ok = False
            log("[!] Upload to Forensicator Core failed: %s" % e, "ERROR")
    return all_ok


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


def cmd_send(args):
    folder = os.path.abspath(args.host_folder)
    enc = encrypted_instead(folder)
    if enc:
        log("[!] Not sent to Forensicator Core: the collection is encrypted (%s). Decrypt it (-d), then run --upload-only on the decrypted folder, or upload the findings and the artifacts folder in Core's web interface." % enc, "ERROR")
        return 1
    if not os.path.isdir(folder):
        log("[!] Nothing uploaded: %s is not a folder" % folder, "ERROR")
        return 1
    try:
        dests = destinations(args, prompt=False)
    except UploadError as e:
        log("[!] Nothing uploaded: %s" % e, "ERROR")
        return 1
    case_info, metadata = collection_details(
        folder, hostname=args.hostname, case=args.case, title=args.title, operator=args.operator,
        collector=args.collector, collector_version=args.collector_version, collector_path=args.collector_path,
        encrypted=args.encrypted, resumed=args.resumed)
    return 0 if send_folder(dests, folder, case_info, metadata) else 2


def main(argv=None):
    ap = argparse.ArgumentParser(prog="forensicator_upload.py", description="Live Forensicator upload to Forensicator Core")
    sub = ap.add_subparsers(dest="command")
    for name in ("check", "send"):
        p = sub.add_parser(name)
        p.add_argument("--config", default="config.json")
        p.add_argument("--upload", default="")
        p.add_argument("--hostname", default="")
        if name == "send":
            p.add_argument("--host-folder", required=True)
            p.add_argument("--case", default="")
            p.add_argument("--title", default="")
            p.add_argument("--operator", default="")
            p.add_argument("--collector", default="")
            p.add_argument("--collector-version", default="")
            p.add_argument("--collector-path", default="")
            p.add_argument("--encrypted", action="store_true")
            p.add_argument("--resumed", action="store_true")
    args = ap.parse_args(argv)
    if args.command == "check":
        return cmd_check(args)
    if args.command == "send":
        return cmd_send(args)
    ap.print_help(sys.stderr)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log("[!] Upload interrupted; what Core already has is recorded and is not sent again", "ERROR")
        sys.exit(130)
