#!/usr/bin/env python3
"""
Makes short-lived credentials for ONE collection's upload: S3/R2 credentials limited to its
folder, or a Forensicator Core upload token limited to its case and host. The Python port of
the Windows collector's New-ForensicatorUploadCredential.ps1.

Run this on your own machine, never on the host being collected. It uses your long-lived
credentials to make temporary ones that:
  * expire after --minutes,
  * can only write (and read back, to verify) under the collection's own folder,
    forensicator/<case>/<hostname>/ by default, and nothing else in the bucket,
  * cannot delete anything (AWS; R2 where its API allows, see below).
Paste the printed lines into the shell on the host before running Forensicator. A host that
turns out to be compromised then exposes only credentials that can add to its own folder, for
a few hours.

  aws         AWS STS AssumeRole with a session policy. Needs a role that may write to the
              bucket and that your credentials may assume. Your credentials: AWS_ACCESS_KEY_ID /
              AWS_SECRET_ACCESS_KEY (/ AWS_SESSION_TOKEN), or asked for.
  cloudflare  R2 temporary access credentials (Cloudflare API). Needs a Cloudflare API token
              (CLOUDFLARE_API_TOKEN, or asked for) and the Access Key ID of an R2 API token with
              Object Read & Write on the bucket (--parent-access-key-id); the temporary
              credentials cannot do more than that token.
  core        A Forensicator Core upload token (the same as Collector Upload Tokens > New token
              on the case page): it can only add findings and host artifacts to one case, is
              bound to --hostname from the start, and expires. Needs your Core API key
              (FORENSICATOR_CORE_API_KEY, or asked for); it stays on your machine.

--hostname is the name the collector files the collection under: what `hostname` prints on a
Linux host or a Mac, the computer name on Windows (with --shell powershell). For a network
device run, which files each device under the hostname it reports, use --any-host instead: the
credentials then cover the whole case.

Examples:
  ./new_upload_credential.py --provider cloudflare --bucket evidence --account-id 0123abcd... \\
      --parent-access-key-id 9f8e... --case IR-2026-031 --hostname web-01 --minutes 240
  ./new_upload_credential.py --provider aws --bucket acme-evidence --region eu-west-1 \\
      --role-arn arn:aws:iam::123456789012:role/ForensicatorUpload --case IR-2026-031 \\
      --hostname web-01 --source-ip 203.0.113.0/24
  ./new_upload_credential.py --provider core --core-url https://core.example.com \\
      --case IR-2026-031 --hostname web-01 --minutes 480

Python 3.6+ standard library only.
"""
import argparse
import json
import math
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "Forensicator-Share"))
import forensicator_upload as fu  # noqa: E402


class Refused(Exception):
    pass


def say(text=""):
    print(text, file=sys.stderr, flush=True)


def secret(env, prompt):
    v = os.environ.get(env)
    if v:
        return v.strip()
    v = fu.ask_secret(prompt)
    if not v:
        raise Refused("%s was not given (set %s, or run this in a terminal to be asked)." % (prompt, env))
    return v.strip()


def request(method, url, headers, payload=None, body=None, pin=None, allow_insecure=False):
    """JSON (payload) or raw body request; returns (status, headers, text)."""
    if not url.lower().startswith("https://") and not allow_insecure:
        raise Refused("%s is not HTTPS: your credentials would travel unencrypted. Use HTTPS, or add --allow-insecure." % url)
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers = dict(headers, **{"Content-Type": "application/json"})
    return fu.raw_request(url, method, headers, body=body, timeout=60, pin=pin)


def collection_prefix(remote_path, case, hostname, operator):
    """The fixed start of remote_path: the parts Forensicator fills in from values known now."""
    values = {"case": case}
    if hostname:
        values["hostname"] = hostname
    if operator:
        values["operator"] = operator
    parts = []
    for p in [p for p in re.split(r"[\\/]+", remote_path) if p and p not in (".", "..")]:
        for k, v in values.items():
            p = re.sub(r"(?i)\{%s\}" % k, lambda _m, v=v: fu.safe_name(v), p)
        if "{" in p:
            break
        parts.append(fu.safe_name(p))
    if not parts:
        raise Refused("remote_path '%s' starts with a value only known during the run, so the credentials cannot be limited to one collection. Start it with fixed parts, e.g. %s." % (remote_path, fu.DEFAULT_REMOTE_PATH))
    return parts


def make_core(a, url, pin):
    key = secret("FORENSICATOR_CORE_API_KEY", "Your Core API key (fk_...)")
    hdr = {"Authorization": "Bearer " + key, "Accept": "application/json"}

    def api(method, path, payload=None):
        _s, _h, text = request(method, url + path, hdr, payload=payload, pin=pin, allow_insecure=a.allow_insecure)
        return json.loads(text) if text.strip() else {}

    cases = api("GET", "/api/cases").get("cases") or []
    if a.core_case:
        m = re.match(r"(?i)^(CASE-?)?0*(\d+)$", a.core_case)
        seq = int(m.group(2)) if m else None
        c = next((c for c in cases if c.get("id") == a.core_case or (seq is not None and int(c.get("caseSeq") or -1) == seq)), None)
        if not c:
            raise Refused("Core has no case %s (archived cases cannot take uploads)." % a.core_case)
    else:
        c = next((c for c in cases if (c.get("title") or "").lower() == a.case.lower() and c.get("status") != "closed"), None)
        if not c:
            if not a.create_case:
                raise Refused("Core has no open case titled '%s'. Name it with --core-case CASE-0012, or add --create-case to create it." % a.case)
            c = api("POST", "/api/cases", {"title": a.case, "description": "Created by new_upload_credential.py for a Live Forensicator collection.", "tags": ["forensicator"]})["case"]
    label = fu.case_label(c)
    if c.get("status") == "closed":
        raise Refused("Core case %s is closed; reopen it first." % label)
    hours = int(min(168, max(1, math.ceil(a.minutes / 60.0))))
    body = {"label": "%s collection" % (a.hostname or "multi-host"), "expiresInHours": hours, "singleHost": bool(a.hostname)}
    if a.hostname:
        body["hostname"] = a.hostname
    t = api("POST", "/api/cases/%s/upload-tokens" % c["id"], body)
    raw = t.get("rawToken")
    if not raw:
        raise Refused("Core did not return a token: %s" % json.dumps(t)[:300])
    expires = (t.get("token") or {}).get("expiresAt") or ""
    what = "add findings and host artifacts to %s, %s; nothing else in Core" % (
        label, "from host %s only" % a.hostname if a.hostname else "from any host (revoke it when the run is done)")
    return {"upload_token": raw}, expires, what


def make_aws(a, prefix):
    if not a.role_arn:
        raise Refused("--role-arn is required for aws: the role the temporary credentials are made from.")
    ak = secret("AWS_ACCESS_KEY_ID", "Your AWS access key ID")
    sk = secret("AWS_SECRET_ACCESS_KEY", "Your AWS secret access key")
    st = os.environ.get("AWS_SESSION_TOKEN")
    objects = "arn:aws:s3:::%s/%s*" % (a.bucket, prefix)
    statements = [{"Effect": "Allow", "Action": ["s3:PutObject", "s3:AbortMultipartUpload"], "Resource": objects}]
    if not a.write_only:
        statements.append({"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": objects})
    if a.source_ip:
        for s in statements:
            s["Condition"] = {"IpAddress": {"aws:SourceIp": a.source_ip}}
    policy = json.dumps({"Version": "2012-10-17", "Statement": statements}, separators=(",", ":"))
    endpoint = (a.sts_endpoint or "https://sts.%s.amazonaws.com" % a.region).rstrip("/")
    session = fu.safe_name("forensicator-%s-%s" % (a.case, a.hostname or "case"))[:64]
    form = [("Action", "AssumeRole"), ("Version", "2011-06-15"), ("RoleArn", a.role_arn), ("RoleSessionName", session),
            ("DurationSeconds", str(a.minutes * 60)), ("Policy", policy)]
    body = "&".join("%s=%s" % (k, quote(v, safe="-_.~")) for k, v in form).encode("utf-8")
    amz_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    authority = re.sub(r"^https?://", "", endpoint).split("/")[0]
    headers = {"host": authority, "x-amz-date": amz_date, "content-type": "application/x-www-form-urlencoded; charset=utf-8"}
    if st:
        headers["x-amz-security-token"] = st
    auth = fu.sigv4_authorization("POST", "/", {}, headers, fu.sha256_hex(body), ak, sk, a.region, amz_date, service="sts")
    send = {"x-amz-date": amz_date, "Authorization": auth, "Content-Type": headers["content-type"]}
    if st:
        send["x-amz-security-token"] = st
    _s, _h, text = request("POST", endpoint + "/", send, body=body, allow_insecure=a.allow_insecure)

    def tag(name):
        m = re.search(r"<%s>([^<]+)</%s>" % (name, name), text)
        if not m:
            raise Refused("AWS did not return credentials: %s" % text[:300])
        return m.group(1)

    out = {"access_key_id": tag("AccessKeyId"), "secret_access_key": tag("SecretAccessKey"), "session_token": tag("SessionToken")}
    what = "s3:PutObject%s on %s/%s* (no delete, no listing)%s" % (
        "" if a.write_only else ", s3:GetObject", a.bucket, prefix, ", only from %s" % ", ".join(a.source_ip) if a.source_ip else "")
    return out, tag("Expiration"), what


def make_cloudflare(a, prefix):
    if not a.account_id:
        raise Refused("--account-id is required for cloudflare.")
    if not a.parent_access_key_id:
        raise Refused("--parent-access-key-id is required for cloudflare: the Access Key ID of an R2 API token with Object Read & Write on the bucket.")
    if a.source_ip:
        say("WARNING: R2 temporary credentials cannot be limited by address; --source-ip is ignored. Use a WAF rule on the bucket if you need that.")
    token = secret("CLOUDFLARE_API_TOKEN", "Cloudflare API token")
    h = {"Authorization": "Bearer " + token}
    if a.jurisdiction:
        h["cf-r2-jurisdiction"] = a.jurisdiction
    url = "%s/accounts/%s/r2/temp-access-credentials" % (a.cloudflare_api.rstrip("/"), a.account_id)
    base = {"bucket": a.bucket, "parentAccessKeyId": a.parent_access_key_id, "prefixes": [prefix], "ttlSeconds": a.minutes * 60}
    # Exact actions, without delete. Cloudflare's documentation says the API may not take
    # "actions" yet; when it refuses them, fall back to object-read-write, which can delete.
    actions = ["PutObject", "CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload", "AbortMultipartUpload"]
    if not a.write_only:
        actions += ["HeadObject", "GetObject"]
    what = "%s under %s/%s (no delete)" % (", ".join(actions), a.bucket, prefix)
    try:
        _s, _h, text = request("POST", url, h, payload=dict(base, actions=actions), allow_insecure=a.allow_insecure)
    except fu.UploadError as e:
        if e.status != 400:
            raise
        say("WARNING: Cloudflare did not take exact actions (%s); using object-read-write, which can also delete under %s. Turn on bucket lock for this bucket so uploaded evidence cannot be deleted." % (e, prefix))
        what = "object read, write and delete under %s/%s (bucket lock keeps uploads from being deleted)" % (a.bucket, prefix)
        _s, _h, text = request("POST", url, h, payload=dict(base, permission="object-read-write"), allow_insecure=a.allow_insecure)
    j = json.loads(text)
    r = j.get("result") or {}
    if not j.get("success") or not r.get("accessKeyId"):
        raise Refused("Cloudflare did not return credentials: %s" % text[:300])
    expires = (datetime.now(timezone.utc) + timedelta(minutes=a.minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"access_key_id": r["accessKeyId"], "secret_access_key": r["secretAccessKey"], "session_token": r["sessionToken"]}, expires, what


def local_time(iso):
    try:
        t = datetime.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        return t.astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso


def main(argv=None):
    ap = argparse.ArgumentParser(prog="new_upload_credential.py", description=__doc__.split("\n\n")[0].strip(),
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog="\n\n".join(__doc__.split("\n\n")[1:]))
    ap.add_argument("--provider", required=True, choices=("aws", "cloudflare", "core"))
    ap.add_argument("--case", required=True, help="The run's case reference, exactly as it will be typed there. For core: the title of the Core case the token is for, unless --core-case names it.")
    ap.add_argument("--hostname", default="", help="The host's name as the collector files it: what `hostname` prints there (Windows: the computer name).")
    ap.add_argument("--any-host", action="store_true", help="Credentials for every host of the case (network device runs; several hosts with one token).")
    ap.add_argument("--operator", default="")
    ap.add_argument("--minutes", type=int, default=240, help="How long they last (15-10080). They must outlive the whole run: collection, analysis and upload. AWS caps this at the role's maximum session duration.")
    ap.add_argument("--bucket", default="")
    ap.add_argument("--remote-path", default=fu.DEFAULT_REMOTE_PATH, help="upload.remote_path; read from --config when given.")
    ap.add_argument("--config", default="", help="The collector's config.json: remote_path, and the destination's url and certificate.")
    ap.add_argument("--destination", default="", help="The destination's name in config.json, for the variable names printed (default: the provider).")
    ap.add_argument("--write-only", action="store_true", help="No reading back: uploads are not checked before or verified after.")
    ap.add_argument("--shell", choices=("posix", "powershell"), default="posix", help="The lines to print: export (Linux, macOS, network) or $env: (Windows).")
    ap.add_argument("--allow-insecure", action="store_true", help="Accept http:// URLs (credentials then travel unencrypted).")
    g = ap.add_argument_group("aws")
    g.add_argument("--role-arn", default="")
    g.add_argument("--region", default="us-east-1")
    g.add_argument("--source-ip", action="append", default=[], help="Address (CIDR) the host uploads from; the credentials work from nowhere else. Repeat for several.")
    g.add_argument("--sts-endpoint", default="")
    g = ap.add_argument_group("cloudflare")
    g.add_argument("--account-id", default="")
    g.add_argument("--parent-access-key-id", default="")
    g.add_argument("--jurisdiction", default="")
    g.add_argument("--cloudflare-api", default="https://api.cloudflare.com/client/v4")
    g = ap.add_argument_group("core")
    g.add_argument("--core-url", default="")
    g.add_argument("--core-case", default="", help="Core's case number (CASE-0012, or 12) or id; without it, the open case titled --case.")
    g.add_argument("--create-case", action="store_true", help="Create the case (titled --case) when Core has no open case with that title.")
    g.add_argument("--certificate-sha256", default="", help="SHA-256 fingerprint of a self-signed Core certificate.")
    a = ap.parse_args(argv)

    try:
        if not 15 <= a.minutes <= 10080:
            raise Refused("--minutes must be between 15 and 10080.")
        if a.any_host and a.hostname:
            raise Refused("give --hostname or --any-host, not both.")
        if not a.any_host and not a.hostname:
            raise Refused("--hostname is required (the host's name as the collector files it), or --any-host for credentials that cover every host of the case.")
        a.source_ip = [p.strip() for s in a.source_ip for p in s.split(",") if p.strip()]
        if a.shell == "powershell":
            a.hostname = a.hostname.upper()
        dest_name = (a.destination or a.provider).lower()
        if a.config:
            cfg = fu.load_config(a.config)
            up = fu.prop(cfg, "upload", {})
            a.remote_path = fu.prop(up, "remote_path", a.remote_path)
            dc = fu.prop(fu.prop(up, "destinations", {}), dest_name, {})
            a.core_url = a.core_url or fu.prop(dc, "url", "")
            a.certificate_sha256 = a.certificate_sha256 or fu.prop(dc, "certificate_sha256", "")
            a.bucket = a.bucket or fu.prop(dc, "bucket", "")
            a.account_id = a.account_id or fu.prop(dc, "account_id", "")
            a.jurisdiction = a.jurisdiction or fu.prop(dc, "jurisdiction", "")
            if a.provider == "aws" and fu.prop(dc, "region"):
                a.region = fu.prop(dc, "region")
        if a.provider != "core" and not a.bucket:
            raise Refused("--bucket is required for %s." % a.provider)

        prefix = None
        if a.provider != "core":
            parts = collection_prefix(a.remote_path, a.case, a.hostname, a.operator)
            prefix = "/".join(parts) + "/"
            if a.hostname and fu.safe_name(a.hostname) not in parts:
                say("WARNING: remote_path '%s' has no {hostname} before its first run-time value: these credentials cover %s, which other hosts of the case may share." % (a.remote_path, prefix))

        if a.provider == "core":
            if not a.core_url:
                raise Refused("--core-url is required for core (or --config with the destination's url).")
            pin = re.sub(r"[:\s]", "", a.certificate_sha256).upper() or None
            out, expires, what = make_core(a, a.core_url.rstrip("/"), pin)
        elif a.provider == "aws":
            out, expires, what = make_aws(a, prefix)
        else:
            out, expires, what = make_cloudflare(a, prefix)
    except (Refused, fu.UploadError, ValueError, KeyError) as e:
        say("No credentials made: %s" % e)
        return 1

    env = fu.env_name(dest_name)
    say()
    say("%s for %s, case %s, %s" % ("Upload token" if a.provider == "core" else "Temporary credentials", dest_name, a.case,
                                    "host %s" % a.hostname if a.hostname else "any host"))
    say("  Allowed : %s" % what)
    say("  Expires : %s (local time)" % local_time(expires))
    if prefix:
        say("  Folder  : %s  (the run must use case %s%s)" % (prefix, a.case, " on %s" % a.hostname if a.hostname else ""))
    say()
    say("Paste into the %s on the host, then run Forensicator %s:" % (
        "PowerShell window" if a.shell == "powershell" else "shell", "in that same window" if a.shell == "powershell" else "from it (sudo -E keeps them)"))
    say()
    for field in (("upload_token",) if a.provider == "core" else ("access_key_id", "secret_access_key", "session_token")):
        var = "FORENSICATOR_UPLOAD_%s_%s" % (env, field.upper())
        if a.shell == "powershell":
            print("$env:%s = '%s'" % (var, out[field].replace("'", "''")))
        else:
            print("export %s=%s" % (var, fu.shlex.quote(out[field])))
    say()
    say("Don't copy these into config.json: Forensicator refuses credentials found there.")
    if a.provider == "core":
        say("To cut them off early: Revoke under Collector Upload Tokens on the case page in Core.")
    elif a.provider == "aws":
        say("To cut them off early: IAM > Roles > %s > Revoke active sessions." % a.role_arn.rsplit("/", 1)[-1])
    else:
        say("To cut them off early: roll or delete the parent R2 API token (it also ends every credential made from it).")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
