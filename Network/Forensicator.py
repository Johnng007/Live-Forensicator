#!/usr/bin/env python3
"""
Live Forensicator — Network Devices module.
Collects read-only state from network devices over SSH (via Netmiko),
runs detection rules against it.

Supports Cisco IOS/IOS-XE, Cisco NX-OS, Arista EOS, Juniper Junos, and
VyOS.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
SHARE_DIR = SCRIPT_DIR / "Forensicator-Share"
# Forensicator-Share can't be imported as a dotted package (its name has a
# hyphen — not a valid Python identifier), so it's added straight onto
# sys.path instead, the same way any directory on PYTHONPATH works. Every
# module under it imports its siblings by plain top-level name.
sys.path.insert(0, str(SHARE_DIR))

import ai_client  # noqa: E402
import archive  # noqa: E402
import case_summary as case_summary_module  # noqa: E402
import findings  # noqa: E402
import forensicator_upload as upload  # noqa: E402
import report  # noqa: E402
import structured_log  # noqa: E402
import threat_intel  # noqa: E402
from collectors import arista_eos, cisco_ios, cisco_nxos, juniper_junos, vyos  # noqa: E402
from collectors.base import NetmikoConnection  # noqa: E402
from rules import engine as rule_engine  # noqa: E402

# Emulates the Windows collector's Write-ForensicLog — every call both
# prints (colored, [timestamp][LEVEL] [Section] Message | Detail) and
# accumulates into a structured log persisted at the end of the run (see
# structured_log.py and main()'s closing structured_log.save() call).
flog = structured_log.log

# device_type -> collector module. Extending vendor support (brief §9
# step 7) means adding an entry here plus a new collectors/<vendor>.py,
# nothing else in this file changes.
COLLECTORS = {
    "cisco_ios": cisco_ios,
    "cisco_ios_xe": cisco_ios,  # same command set/parser family as ios
    "cisco_nxos": cisco_nxos,
    "arista_eos": arista_eos,
    "juniper_junos": juniper_junos,
    "vyos": vyos,
}


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live Forensicator - Network Devices module")
    parser.add_argument("-name", "--name", dest="name", help="Investigator name")
    parser.add_argument("-case", "--case", dest="case", help="Case reference number")
    parser.add_argument("-title", "--title", dest="title", help="Investigation title")
    parser.add_argument("-loc", "--location", dest="location", help="Examination location")
    parser.add_argument("-device", "--device", dest="device_desc", help="Device/environment description")
    parser.add_argument("--config", dest="config_path", default=str(SCRIPT_DIR / "config.json"),
                         help="Path to config.json (default: ./config.json)")
    parser.add_argument("--output-dir", dest="output_dir", default=str(SCRIPT_DIR),
                         help="Directory findings are written under (default: script directory)")
    parser.add_argument("--host", dest="single_host", help="Collect from a single host instead of config.json's devices[] list")
    parser.add_argument("--device-type", dest="single_device_type", default="cisco_ios")
    parser.add_argument("--username", dest="single_username")
    parser.add_argument("--password-env", dest="single_password_env")
    parser.add_argument("--secret-env", dest="single_secret_env",
                         help="Env var holding the enable/privileged-mode secret, if this account needs escalation from user EXEC")
    parser.add_argument("--no-report", dest="no_report", action="store_true", help="Skip HTML report generation")
    parser.add_argument("--max-workers", dest="max_workers", type=int, default=4,
                         help="Max devices to collect from concurrently (default 4)")
    parser.add_argument("--upload", dest="upload", default="",
                        help="Upload when the run ends to destinations in config.json's upload block: CORE (each device's "
                             "findings into a Forensicator Core case), AWS (Amazon S3), CLOUDFLARE (Cloudflare R2), or several "
                             "as CORE,CLOUDFLARE. Short-lived credentials only: an upload token from the case page in Core "
                             "(for several devices, one made for several hosts), S3/R2 credentials from new_upload_credential.py "
                             "made for the whole case (--any-host); export the lines they give, or paste them when asked. "
                             "Checked before anything is collected.")
    parser.add_argument("--upload-only", dest="upload_only", nargs="?", const="", default=None, metavar="DIR",
                        help="Finish an interrupted upload, without collecting: every device folder under DIR "
                             "(default: --output-dir), or DIR itself if it is one device's folder. Use with --upload NAMES.")
    parser.add_argument("--encrypt", dest="encrypt", action="store_true",
                         help="AES-256-CBC encrypt the output directory into a single archive after collection (requires openssl)")
    return parser.parse_args(argv)


def load_config(config_path: str) -> Dict[str, Any]:
    with open(config_path, "r", encoding="utf-8") as f:
        return json.load(f)


def resolve_devices(args: argparse.Namespace, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    if args.single_host:
        return [{
            "host": args.single_host,
            "device_type": args.single_device_type,
            "username": args.single_username,
            "password_env": args.single_password_env,
            "secret_env": args.single_secret_env,
            "port": 22,
            "timeout_seconds": 30,
            "fast_cli": False,
        }]
    return config.get("devices", [])


def resolve_password(device: Dict[str, Any]) -> Optional[str]:
    env_var = device.get("password_env")
    if not env_var:
        return None
    return os.environ.get(env_var)


def resolve_secret(device: Dict[str, Any]) -> str:
    """Enable/privileged-mode secret, read from secret_env if configured.
    Optional and defaults to "" — many accounts already log in at
    privilege 15 and never need enable-mode escalation at all."""
    env_var = device.get("secret_env")
    if not env_var:
        return ""
    return os.environ.get(env_var, "")


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_device(case: str, device: Dict[str, Any], rules_config: Dict[str, bool],
                    expected_users_cfg: Dict[str, Any], output_root: Path, ai_cfg: Dict[str, Any],
                    run_meta: Dict[str, Optional[str]], no_report: bool = False,
                    baselines_cfg: Optional[Dict[str, Any]] = None,
                    threat_intel_data: Optional[Dict[str, Any]] = None
                    ) -> "tuple[Dict[str, Any], List[Dict[str, Any]]]":
    """
    Collects + detects + writes everything for one device.
    """
    host = device["host"]
    device_type = device.get("device_type", "cisco_ios")
    summary: Dict[str, Any] = {"host": host, "device_type": device_type, "ok": False,
                                "findings_written": 0, "error": None}
    device_findings: List[Dict[str, Any]] = []
    degraded_commands: List[str] = []
    collection_start_time = _iso_now()

    ai_counter = 0

    def _run_ai(finding: Dict[str, Any]) -> None:
        nonlocal ai_counter
        if not ai_cfg.get("enabled"):
            return
        ai_counter += 1
        title = finding["summary"]["title"]
        flog(f"[AI {ai_counter}] Analyzing '{title}'...", level="INFO", section="AI", device=host)
        start = datetime.now()
        ai_client.analyze_finding(finding, ai_cfg)
        ms = round((datetime.now() - start).total_seconds() * 1000)
        status = finding["ai_analysis"]["status"]
        if status == "complete":
            flog(f"[AI {ai_counter}] Verdict received ({ms}ms)", level="SUCCESS", section="AI", device=host)
        else:
            flog(f"[AI {ai_counter}] No verdict ({ms}ms)", level="WARN", section="AI", device=host)

    try:
        collector_module = COLLECTORS.get(device_type)
        if collector_module is None:
            summary["error"] = f"unsupported device_type '{device_type}' — supported: {sorted(COLLECTORS)}"
            flog(summary["error"], level="ERROR", section="Collection", device=host)
            return summary, device_findings

        password = resolve_password(device)
        if not password:
            summary["error"] = f"no password available (checked env var {device.get('password_env')!r})"
            flog(summary["error"], level="ERROR", section="Collection", device=host)
            return summary, device_findings

        username = device.get("username")
        if not username:
            summary["error"] = "no username configured for this device"
            flog(summary["error"], level="ERROR", section="Collection", device=host)
            return summary, device_findings

        flog(f"Connecting ({device_type})...", level="INFO", section="Collection", device=host)
        conn = NetmikoConnection(
            host=host, device_type=device_type, username=username, password=password,
            secret=resolve_secret(device),
            port=device.get("port", 22), timeout_seconds=device.get("timeout_seconds", 30),
            fast_cli=device.get("fast_cli", False), global_delay_factor=device.get("global_delay_factor", 1.0),
        )
        connect_error = conn.connect()
        if connect_error:
            summary["error"] = connect_error
            flog(f"Connection failed: {connect_error}", level="ERROR", section="Collection", device=host)
            return summary, device_findings
        flog("Connected", level="SUCCESS", section="Collection", device=host)
        if conn.enable_error:
            flog(conn.enable_error, level="WARN", section="Collection", device=host)

        try:
            collection = collector_module.collect(conn)
        finally:
            conn.disconnect()

        host_info = collector_module.build_host_info(collection.commands)
        host_info["host"] = host
        host_info["device_type"] = device_type

        written = 0
        for artifact_key, result in collection.commands.items():
            if not result.ok:
                flog(f"Command failed: {result.command}", level="WARN", section="Collection", device=host, detail=result.error or "")
                degraded_commands.append(result.command)
                continue
            finding = findings.build_finding(
                case=case, artifact_key=artifact_key, host_info=host_info, command=result.command,
                evidence={"raw": result.raw, "parsed": result.parsed, "collected_at": result.timestamp},
            )
            _run_ai(finding)
            findings.write_finding_json(finding, output_root)
            device_findings.append(finding)
            written += 1

        for finding in rule_engine.evaluate_device(
            case=case, host_info=host_info, collection=collection,
            rules_config=rules_config, expected_users_cfg=expected_users_cfg,
            baselines=baselines_cfg, threat_intel=threat_intel_data,
        ):
            flog(f"{finding['summary']['title']}", level="FINDING", section="Detection", device=host,
                 detail=f"severity={finding['severity']} score={finding['risk']['score']}")
            _run_ai(finding)
            findings.write_finding_json(finding, output_root)
            device_findings.append(finding)
            written += 1

        collection_end_time = _iso_now()
        host_label = host_info.get("hostname") or host_info.get("host") or "unknown-host"
        device_dir = output_root / host_label

        # Reserved for future artifact types (e.g. RAM) — created now so
        # the layout matches the Windows collector's even before this
        # module collects anything into it.
        (device_dir / "artifacts").mkdir(parents=True, exist_ok=True)

        findingtags = sorted({tag for f in device_findings for tag in f.get("findingtags", [])})
        findings.write_metadata_json(
            output_root=output_root, host_label=host_label, host_info=host_info, username=username,
            case=case, title=run_meta.get("title"), operator=run_meta.get("operator"),
            location=run_meta.get("location"), findingtags=findingtags,
            collection_start_time=collection_start_time, collection_end_time=collection_end_time,
            device_findings=device_findings,
        )

        case_summary = case_summary_module.build_case_summary(device_findings, degraded_commands)
        findings.write_case_summary_json(case_summary, output_root, host_label)

        # reports/ is always created (matching the Windows collector's
        # folder layout) even when --no-report skips actually populating it.
        reports_dir = device_dir / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        if not no_report:
            report.generate_html_report(
                device_findings,
                {"case": case, "name": run_meta.get("operator") or "N/A", "generated_at": collection_end_time},
                reports_dir / "index.html",
            )

        archive.create_investigation_archive(device_dir, host_label)

        summary["ok"] = True
        summary["findings_written"] = written
        summary["output_dir"] = str(device_dir)
        return summary, device_findings
    except Exception as exc:
        # Genuinely never raise out of here (brief §8) — a bug in a
        # collector/rule/dependency for ONE device must not abort
        # collection for every other device in the run.
        summary["error"] = f"unexpected error: {exc}"
        flog("Unexpected error during collection", level="CRITICAL", section="Collection", device=host,
             detail=traceback.format_exc())
        return summary, device_findings


# The host name S3/R2 credentials are checked with before collecting: no device has it, so only
# credentials made for the whole case (new_upload_credential.py --any-host) pass. Each device's
# folder is named after the hostname the device reports, known only once it is collected.
PREFLIGHT_HOST = "any-device"
# {hostname} for the one encrypted archive of a run, which holds every device.
ENCRYPTED_HOST = "network"


def upload_destinations(args: argparse.Namespace, device_count: int, check_storage: bool = True) -> Optional[Dict[str, Any]]:
    """The destinations this run uploads to, checked now: each Core's token valid, its case open
    and the token usable for this many devices; each S3/R2 bucket writable for the whole case.
    {"core": [...], "storage": [...], "key": key destination or None, "config": ...}, with empty
    lists when no upload is asked for; None when the upload is asked for but not ready (the run
    must stop before collecting)."""
    try:
        config = upload.load_config(args.config_path)
        names = upload.upload_targets(config, args.upload)
        out: Dict[str, Any] = {"core": [], "storage": [], "key": None, "config": config}
        if not names:
            return out
        dests = [upload.resolve_destination(config, n, prompt=True) for n in names]
        out["core"] = [d for d in dests if d["type"] == "core"]
        out["storage"] = [d for d in dests if d["type"] in upload.STORAGE_TYPES]
        for d in out["core"]:
            session = upload.check_core(d, None)
            if session.get("singleHost") and device_count > 1:
                raise upload.UploadError(
                    "Destination '%s': this upload token is for one host, and this run collects %d devices. Make a token "
                    "on the case page in Core with \"One host only\" turned off, and revoke it when the run is done." % (d["name"], device_count))
            flog(f"Forensicator Core at {d['url']} accepted the upload token", level="SUCCESS", section="Upload")
        if out["storage"] and (args.encrypt or args.upload_only is not None):
            out["key"] = upload.key_destination(config, out["storage"], prompt=True)
        if out["storage"] and check_storage:
            prefix = upload.remote_prefix(config, {"case": args.case or "UNSPECIFIED-CASE", "hostname": PREFLIGHT_HOST,
                                                   "operator": args.name, "timestamp": args.upload_timestamp,
                                                   "date": args.upload_timestamp[:10]})
            seen = []
            for d in out["storage"] + ([out["key"]] if out["key"] else []):
                if d["name"] in seen:
                    continue
                seen.append(d["name"])
                upload.preflight(d, prefix, any_host=True)
            names = ", ".join(d["name"].upper() for d in out["storage"])
            flog(f"The run's encrypted archive and its key will be uploaded to {names} when the run ends" if args.encrypt
                 else f"Each device's collection will be uploaded to {names} when the run ends, as <device>.zip", level="INFO", section="Upload")
        return out
    except upload.UploadError as exc:
        flog(f"Upload is not set up: {exc}", level="ERROR", section="Upload")
        return None


def device_details(folder: str, args: argparse.Namespace, resumed: bool = False):
    return upload.collection_details(
        folder, case=args.case or "", title=args.title or "", operator=args.name or "",
        collector="Live Forensicator (Network)", collector_version=findings.MODULE_VERSION,
        collector_path=str(Path(__file__).resolve()), encrypted=bool(args.encrypt), resumed=resumed)


def upload_devices(dests: List[Dict[str, Any]], folders: List[str], args: argparse.Namespace, resumed: bool = False) -> bool:
    """Sends each device folder's findings to Core. True when everything is there."""
    all_ok = True
    for folder in folders:
        case_info, metadata = device_details(folder, args, resumed)
        flog(f"Sending {case_info['hostname']} to Forensicator Core", level="INFO", section="Upload")
        if not upload.send_folder(dests, folder, case_info, metadata, host_artifacts=False):
            all_ok = False
    return all_ok


def store_devices(up: Dict[str, Any], folders: List[str], args: argparse.Namespace) -> bool:
    """Uploads each device folder to S3/R2 as <device>.zip, under the device's own folder.
    True when every destination has everything."""
    all_ok = True
    for folder in folders:
        case_info, metadata = device_details(folder, args)
        flog(f"Uploading {case_info['hostname']}", level="INFO", section="Upload")
        if not upload.store_collection(up["storage"], None, up["config"], folder, case_info, metadata, args.upload_timestamp):
            all_ok = False
    return all_ok


def store_encrypted(up: Dict[str, Any], output_root: Path, encrypted_path: Path, key_path: Path,
                    args: argparse.Namespace, case: str) -> bool:
    """Uploads the run's encrypted archive (every device) and its key to S3/R2."""
    case_info = {"reference": case, "title": args.title, "hostname": ENCRYPTED_HOST, "operator": args.name}
    _ci, metadata = upload.collection_details(
        str(output_root), hostname=ENCRYPTED_HOST, case=case, title=args.title or "", operator=args.name or "",
        collector="Live Forensicator (Network)", collector_version=findings.MODULE_VERSION,
        collector_path=str(Path(__file__).resolve()), encrypted=True)
    return upload.store_collection(up["storage"], up["key"], up["config"], str(output_root), case_info, metadata,
                                   args.upload_timestamp, archives=[str(encrypted_path)], key_file=str(key_path),
                                   manifest_dir=str(output_root / (upload.safe_name(case) + "_upload")))


def resume_storage(up: Dict[str, Any], root: Path, folders: List[str]) -> bool:
    """Finishes the S3/R2 uploads prepared under root: each device folder's, and the encrypted
    archive's (<case>_upload/). True when every destination has everything."""
    manifests = [m for m in (upload.find_manifest(f) for f in folders) if m]
    if root.is_dir():
        manifests += sorted(str(p / "upload-manifest.json") for p in root.iterdir()
                            if p.is_dir() and p.name.endswith("_upload") and (p / "upload-manifest.json").is_file())
    if not manifests:
        flog(f"No upload-manifest.json under {root}: --upload-only finishes an upload that a run with --upload prepared",
             level="ERROR", section="Upload")
        return False
    keys = sorted(str(p) for p in root.glob("*_ENCRYPTION_KEY.txt")) if root.is_dir() else []
    all_ok = True
    for mpath in manifests:
        key_file = None
        try:
            want = upload.read_manifest(mpath).get("decryption_key_sha256")
        except (OSError, ValueError):
            want = None
        for k in keys:
            key = upload.read_key(k)
            if want and key and upload.key_fingerprint(key) == want:
                key_file = k
                break
        if not upload.resume_storage(up["storage"], up["key"], up["config"], mpath, key_file):
            all_ok = False
    return all_ok


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    args.upload_timestamp = upload.run_timestamp()

    if args.upload_only is not None:
        root = Path(args.upload_only or args.output_dir)
        folders = [str(root)] if (root / "investigation").is_dir() else sorted(
            str(p) for p in root.iterdir() if p.is_dir() and (p / "investigation").is_dir()) if root.is_dir() else []
        if not folders and not (root.is_dir() and any(p.name.endswith("_upload") for p in root.iterdir())):
            flog(f"--upload-only: no device collection under {root}", level="ERROR", section="Upload")
            return 1
        up = upload_destinations(args, len(folders), check_storage=False)
        if up is None:
            return 1
        if not up["core"] and not up["storage"]:
            flog("--upload-only needs a destination: add --upload NAME, or set upload.enabled in config.json", level="ERROR", section="Upload")
            return 1
        flog(f"Finishing the upload of {len(folders)} device collection(s) under {root} (nothing is collected)", level="INFO", section="Upload")
        ok = True
        if up["core"]:
            ok = upload_devices(up["core"], folders, args, resumed=True) and ok
        if up["storage"]:
            ok = resume_storage(up, root, folders) and ok
        return 0 if ok else 2
    run_started_at = datetime.now()

    try:
        config = load_config(args.config_path)
    except FileNotFoundError:
        flog(f"Config file not found: {args.config_path}", level="ERROR", section="Config")
        return 1
    except json.JSONDecodeError as exc:
        flog(f"Config file is not valid JSON: {exc}", level="ERROR", section="Config")
        return 1

    devices = resolve_devices(args, config)
    if not devices:
        flog("No devices to collect from — check config.json's devices[] list or pass --host.", level="ERROR", section="Config")
        return 1

    up = upload_destinations(args, len(devices))
    if up is None:
        flog("Fix the upload setup (config.json, and the credentials set in this shell), or run without --upload. Nothing was collected.",
             level="ERROR", section="Upload")
        return 1
    if up["core"]:
        flog("Each device's findings will be sent to Forensicator Core when the run ends"
             + (", before the output is encrypted" if args.encrypt else ""), level="INFO", section="Upload")

    case = args.case or "UNSPECIFIED-CASE"
    rules_config = config.get("detection_rules", {})
    baselines_cfg = config.get("baselines", {})
    expected_users_cfg = baselines_cfg.get("expected_local_users", {})
    output_root = Path(args.output_dir)

    # Forensicator AI status check — a real reachability probe (not just
    # "enabled in config.json"), printed once up front so the operator
    # knows before collection starts whether findings will get an AI
    # verdict this run. Mirrors the Windows/Linux/macOS collectors' own
    # startup probe. Never blocks/fails the run either way.
    ai_cfg = ai_client.load_ai_config(config)
    probe_result = ai_client.probe(ai_cfg)
    if probe_result == "DISABLED":
        flog("Disabled (set ai.enabled=true in config.json for AI verdicts on findings)", level="INFO", section="AI")
    elif probe_result.startswith("ONLINE"):
        flog(f"{probe_result} — findings will include AI verdicts this run", level="SUCCESS", section="AI")
    else:
        flog("Enabled but unreachable — findings will NOT include AI verdicts this run", level="WARN", section="AI", detail=probe_result)

    # Malicious-IP blocklist for transit-known-malicious-destination — same
    # fetch-with-local-fallback pattern as the Windows collector's
    # hash_source/url_source (see threat_intel.py). Loaded once up front,
    # never blocks or fails the run either way.
    threat_intel_data = threat_intel.load_malicious_ip_set(config, str(SHARE_DIR), flog)
    if threat_intel_data["count"] == 0:
        flog("No malicious-IP blocklist loaded — transit-known-malicious-destination will find nothing this run", level="INFO", section="ThreatIntel")

    run_meta = {"title": args.title, "operator": args.name, "location": args.location}

    flog(f"{len(devices)} device(s) to collect (max {args.max_workers} concurrent)", level="INFO", section="Collection")
    results = []
    max_workers = max(1, min(args.max_workers, len(devices)))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_host = {
            executor.submit(collect_device, case, device, rules_config, expected_users_cfg, output_root,
                             ai_cfg, run_meta, args.no_report, baselines_cfg, threat_intel_data): device["host"]
            for device in devices
        }
        for future in as_completed(future_to_host):
            host = future_to_host[future]
            try:
                result, _device_findings = future.result()
            except Exception as exc:
                # collect_device() already catches everything internally
                # (verified) — this is defense-in-depth against a
                # thread-pool-level failure, so it still can't take down
                # collection for every other device in the run.
                flog("Thread-level failure", level="CRITICAL", section="Collection", device=host, detail=traceback.format_exc())
                result = {"host": host, "device_type": "unknown", "ok": False, "findings_written": 0,
                          "error": f"thread failure: {exc}"}
            results.append(result)
            if result["ok"]:
                flog(f"Done — {result['findings_written']} finding(s) written", level="SUCCESS", section="Collection", device=host)
            else:
                flog(f"Skipped — {result['error']}", level="ERROR", section="Collection", device=host)

    ok_count = sum(1 for r in results if r["ok"])
    total_findings = sum(r["findings_written"] for r in results)
    flog(f"Collection complete: {ok_count}/{len(results)} device(s) succeeded, {total_findings} finding(s) written",
         level="SUCCESS" if ok_count == len(results) else "WARN", section="Collection")
    flog(f"Output under: {output_root}/<hostname-or-ip>/ (artifacts/, investigation/, reports/index.html, investigation.zip, Readme.txt)",
         level="INFO", section="Collection")

    upload_ok = True
    collected = [r["output_dir"] for r in results if r.get("ok") and r.get("output_dir")]
    resume_hint = f"python3 Forensicator.py --upload-only --upload {args.upload or '<destination>'} --output-dir {output_root}"
    if up["core"]:
        sent = collected
        upload_ok = upload_devices(up["core"], sent, args)
        if upload_ok:
            flog(f"{len(sent)} device(s) sent to Forensicator Core", level="SUCCESS", section="Upload")
        else:
            flog("Not everything reached Forensicator Core. To send the rest later (parts already there are not sent again): "
                 + resume_hint, level="ERROR", section="Upload")

    encrypted = None
    if args.encrypt:
        encrypted = archive.encrypt_output(output_root, case)
        if encrypted:
            encrypted_path, key_path = encrypted
            flog(f"Encrypted archive: {encrypted_path}", level="SUCCESS", section="Encryption", detail=f"key: {key_path}")
        else:
            flog("Encryption requested but failed (openssl missing, or the archive/encrypt step errored) — output left unencrypted",
                 level="WARN", section="Encryption", detail=str(output_root))

    # S3/R2, after encryption: each device as <device>.zip, or the encrypted archive and its key.
    if up["storage"] and collected:
        if args.encrypt and not encrypted:
            flog("Nothing uploaded to storage: the output was to be encrypted and is not, so no unencrypted copy leaves this host",
                 level="ERROR", section="Upload")
            store_ok = False
        elif encrypted:
            store_ok = store_encrypted(up, output_root, encrypted[0], encrypted[1], args, case)
        else:
            store_ok = store_devices(up, collected, args)
        if not store_ok:
            upload_ok = False
            flog("Not every upload succeeded; the files are still on this host. To finish it later, without collecting again: "
                 + resume_hint, level="ERROR", section="Upload")

    log_dir = output_root / "LOGS"
    run_label = f"{case}_{run_started_at.strftime('%Y%m%d_%H%M%S')}"
    saved_log = structured_log.save(log_dir, run_label)
    if saved_log:
        flog(f"Structured logs saved to {log_dir}", level="INFO", section="Logging",
             detail=f"{run_label}_structured.json/.csv")

    if ok_count == 0:
        return 1
    return 0 if upload_ok else 2


if __name__ == "__main__":
    sys.exit(main())
