<h1 align="center">🛡️ Forensicator Artifact Collector 🛡️</h1>

<h3 align="center">
Cross-platform Forensic Artifact Collector<br>
Windows | Linux | macOS | Network Devices
</h3>

<p align="center">
Collects forensic artifacts from live systems for analysis in Forensicator Core. Includes a built-in HTML report for quick triage and preliminary findings review.
</p>


<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/user-attachments/assets/22187cf0-5b12-4c44-8644-45405d393109">
  <source media="(prefers-color-scheme: light)" srcset="https://github.com/user-attachments/assets/f30b9752-edd4-491f-b466-40d302e5c73c">
  <img alt="Forensicator Logo" src="https://github.com/user-attachments/assets/22187cf0-5b12-4c44-8644-45405d393109" >
</picture>

---

## 🤔 About

**Live Forensicator** is a cross-platform forensic artifact collector.

It is designed to help forensic investigators and incident responders rapidly collect system and user activity artifacts from a live host or device. The collected artifacts can be uploaded to Forensicator Core for analysis. The collector also bundles a built-in HTML report for quick triage along the way.

Live Forensicator:

* Collects system and user activity artifacts, ready for Forensicator Core upload
* Generates structured, investigation-ready HTML reports
* Performs built-in triage — detects anomalous behavior and suspicious indicators, and highlights potential compromise or misconfiguration, on the spot

---

## 🧩 Forensicator Core

The collector gathers the evidence; **[Forensicator Core](https://github.com/Raptormatics/Forensicator-Core)** is where it gets analyzed. Core is the free, self-hosted DFIR platform that parses what this collector produces into structured, searchable findings, then enriches, correlates, and reports on them.

With Core you can:

* Upload a whole host folder in one step (Host Artifacts). Core routes each file to its parser and verifies its SHA-256 against the collector's CollectionManifest.
* Parse the raw Windows artifacts collected with `-WINARTIFACTS`: registry hives with their transaction logs, Prefetch, $MFT/$UsnJrnl/$LogFile, SRUM, Windows Search, Defender quarantine, WER, BITS, WMI subscriptions, OneDrive logs, and more.
* Parse the raw Linux and macOS artifacts collected with `-A`: accounts, sudoers, shell histories, SSH keys, cron, systemd or launch items, login items, code signatures, TCC privacy grants, downloads, FSEvents, processes and a filesystem timeline — with their logs sent to Log Analysis in the same case.
* Analyze RAM captures (Volatility3), network captures (PCAP), and event logs (raw `.evtx` or the collector's Event XML channel exports).
* Enrich IOCs automatically against VirusTotal, AbuseIPDB, OTX, URLhaus, ThreatFox, and MalwareBazaar.
* Group investigations and hosts under Cases, correlate findings across uploads, and produce executive and technical reports.

Core runs with Docker or on a Linux machine or VM:

```bash
git clone https://github.com/Raptormatics/Forensicator-Core forensicator-core
cd forensicator-core
cp .env.docker.example .env    # set NEXTAUTH_SECRET
docker compose up -d           # then open http://localhost:3000
```

👉 https://github.com/Raptormatics/Forensicator-Core

> ℹ️ Core is source-available under the Business Source License 1.1. Each version converts to Apache 2.0 on its Change Date. See the Core repository's README for installation options and license details.

---

## ⚙️ Platform Support

### 🖳 Windows (PowerShell)

* Raw artifact collection for Core's Host Artifacts (`-WINARTIFACTS`, opt-in) — raw Shimcache/Amcache/Prefetch/UserAssist/BAM/Autoruns/LNK/Jump List/Shellbag/$MFT/$UsnJrnl/SRUM/Defender quarantine/WER/Windows Search database/Recycle Bin/Notifications/BITS/Windows Timeline artifacts, scheduled task XML, PCA, SetupAPI, User Access Logging, raw browser databases with WebCache, RDP bitmap cache, PowerShell transcripts, OpenSSH, hosts/firewall logs, WLAN profiles (keys redacted), SCCM logs, WSL and opt-in thumbcache, plus each registry hive's own `.LOG1`/`.LOG2` transaction logs for Forensicator Core to replay into a more complete hive — all via a Volume Shadow Copy snapshot to reach locked registry hives, $MFT, $UsnJrnl:$J, SRUDB.dat, Windows.edb, wpndatabase.db, and ActivitiesCache.db
* Advanced Event Log collection — every event log channel as raw .evtx (plus archived logs, hashed), plus a configurable, richer channel list (Sysmon, Defender Operational, PowerShell, TaskScheduler, WMI-Activity, BITS-Client, RDP, etc.) exported as Core-ready single-line Event XML for Forensicator-Core's Log Analysis feature
* Windows Defender tamper-protection state and current exclusion configuration, captured as standalone findings
* Browser history extraction with IOC matching
* Investigation archive + structured JSON output for Forensicator Core
* Optional artifact encryption (AES)
* Upload when the run ends (`-UPLOAD`) — to Amazon S3, Cloudflare R2, or straight into a Forensicator Core case, with short-lived per-collection credentials, a chain-of-custody manifest and a receipt hash; buckets and tokens are checked before anything is collected
* Built-in triage: Sigma rule engine (1,400+ community rules, opt-in via `config.json`: `sigma.enabled` — off by default, since it's a real-time scan with meaningful runtime/log-query cost) evaluated against Security/Sysmon Event Logs, known-Event-ID detection, and malware hash matching (e.g., abuse.ch feeds)
* Detection Insight - a summary of the detection, why it matters, the detection logic, what to look for, and its MITRE mapping
* Forensicator AI — optional, per-finding AI verdicts from a local (Ollama) or commercial LLM, shown in the report's tooltip

👉 https://github.com/Johnng007/Live-Forensicator/tree/main/Windows

---

### 🍎 macOS (Shell)

* Raw artifact collection for Core's Host Artifacts (`-A`, opt-in) — Directory Services account records, launch items, login and background items, code signatures of running and persistent programs, TCC privacy databases, quarantine events (downloads), KnowledgeC, install history, XProtect detections, FSEvents, histories, a process table, unified log exports and a filesystem timeline, with a SHA-256 manifest
* Collection of key forensic artifacts (system, user, network, process, file), FileVault/SIP/Gatekeeper/TCC/Signed System Volume integrity state, and browser history
* Investigation archive + structured JSON output for Forensicator Core
* Optional artifact encryption (AES)
* Built-in triage: detection engine covering reverse shells, SIP/Gatekeeper/kext tampering, PATH hijacking, deleted-binary execution, credential timestomping, and more
* Best-effort Sigma rule engine sourced from real SigmaHQ community rules, evaluated against the unified log
* Malware hash matching and browser history IOC matching, with auto-updating abuse.ch/URLhaus feeds
* Application code-signature verification

👉 https://github.com/Johnng007/Live-Forensicator/tree/main/MacOS

> ⚠️ Note: macOS restricts real process-creation telemetry to its Endpoint Security Framework, which a plain script cannot access — so Sigma coverage is narrower here than on Windows/Linux. See the [macOS README](./MacOS/README.md) for specifics.

---

### 🐧 Linux (Bash)

* Cross-distro compatible Bash scripts, no non-native dependencies
* Raw artifact collection for Core's Host Artifacts (`-A`, opt-in) — accounts, sudoers, PAM, login records, every user's histories and SSH files, cron/at, systemd and other persistence, logs with their rotations, a journal export, the process table (deleted executables recovered), sockets, packages, containers and a filesystem timeline, with a SHA-256 manifest
* LUKS disk-encryption status and credential-file tampering timeline collection
* Structured JSON output for Forensicator Core
* Optional artifact encryption (AES)
* Built-in triage: detection engine covering reverse shells, timestomping, PATH hijacking, deleted-binary execution, package integrity, and more
* Sigma rule engine sourced from real SigmaHQ community rules, evaluated against auditd and journald where available
* Malware hash matching and malicious URL matching, with auto-updating abuse.ch/URLhaus feeds

👉 https://github.com/Johnng007/Live-Forensicator/tree/main/Linux

> ⚠️ Note: Linux scripts are designed to avoid non-native utilities (e.g., `net-tools`) for maximum compatibility. Sigma coverage depends on whether `auditd` is already configured on the target box — see the [Linux README](./Linux/README.md).

---

### 🌐 Network Devices (Python)

* SSH-based collection via [Netmiko](https://github.com/ktbyers/netmiko) — Cisco IOS/IOS-XE, Cisco NX-OS, Arista EOS, Juniper Junos, and VyOS
* Read-only by design — every collected command is non-mutating; no configuration changes are ever made to a device
* Per-device error isolation and concurrent multi-device collection — one unreachable device never aborts the rest of the run
* Self-contained HTML report per device
* Optional AES-256-CBC artifact encryption
* Config-driven baselines — device inventory, per-rule toggles, and every rule's expected-value baseline are set in `config.json`, no code changes needed to tune a deployment
* Built-in triage: 21 detection rules covering unauthorized local accounts, insecure management plane (Telnet/weak SNMP/missing AAA), logic-implant persistence (EEM applets, task schedulers), boot-image and config-section tampering, NTP/syslog tampering, brute-force login patterns, unexpected SPAN sessions and tunnel interfaces, loosened ACLs, and device-to-C2 and transit-traffic-to-known-malicious-IP detection
* Detection Insight on every finding — plain-language explanation, MITRE ATT&CK mapping, and recommendations, same knowledge-base pattern as the Windows collector
* Optional Forensicator AI per-finding verdicts (Ollama/OpenAI/Azure OpenAI/Anthropic)

👉 https://github.com/Johnng007/Live-Forensicator/tree/main/Network

> ⚠️ Note: Talks to network infrastructure over SSH rather than running on the host being investigated — needs a reachable device. See the [Network README](./Network/README.md) for exact per-vendor command/rule coverage.

---

## 🔍 Key Features

* Cross-platform forensic artifact collection — Windows, Linux, macOS, and (over SSH) network infrastructure
* Structured HTML reporting (with dashboards)
* Optional artifact encryption (Windows, Linux, macOS, and Network Devices)
* Upload of the collection to Amazon S3, Cloudflare R2 or Forensicator Core when the run ends (Windows) — see the [upload guide](https://docs.forensicator.io/collector/upload/)
* Built-in triage on every platform — detection of suspicious activity and anomalies as artifacts are collected, not just after the fact
* Event Log analysis (Windows)
* Sigma rule integration on the three host platforms — coverage and data source vary by OS; see each platform's section below and its own README. Network Devices uses its own declarative rule engine instead (Sigma's process/event-log model doesn't apply to network-device config auditing) — see its README's Detection Rules section
* Malware hash and IOC matching, with auto-updating threat-intel feeds (host platforms); IP/CIDR threat-intel blocklist matching against device session tables (Network Devices)
* Detection Insight with Mitre Mapping
* Forensicator AI — optional, per-finding AI verdicts from a local (Ollama) or commercial LLM, on every platform

---

## 📊 Output

Forensicator generates:

* Clean, structured HTML report
* Indexed findings for easy navigation
* Extracted artifacts stored locally
* Detection insight into each finding.
* Suspicious activity statistics with Sigma Rules.

This enables fast transition from **data collection → investigation → decision-making**.

---

## ⚠️ Important Notes

* Run scripts with elevated/privileged permissions for best results
* Activity may trigger IDS/IPS alerts — this is expected behavior
* External threat intelligence (hashes, IOCs) may be updated during execution
* Configuration can be customized via `config.json`

---

## 🔐 Artifact Integrity & Encryption

Forensicator supports optional encryption of collected artifacts using AES.

This is useful when:

* Evidence must be transported securely
* Chain-of-custody concerns exist
* Legal integrity of artifacts must be preserved

> ⚠️ Available on Windows, Linux, macOS, and Network Devices
> ⚠️ Not backward compatible prior to v4.1.1

---

## 🤖 Forensicator AI

Off by default. When enabled, each finding is sent to a local or commercial LLM as it's collected, and gets a real, plain-language verdict shown right in the report's tooltip.

**Quick setup (local LLM via Ollama), on every platform:**

```bash
# 1. Install Ollama (https://ollama.com) and pull a model
ollama pull mistral:7b-instruct
```
```jsonc
// 2. Enable it in config.json
"ai": {
  "enabled": true,
  "provider": "ollama",
  "base_url": "http://localhost:11434",
  "model": "mistral:7b-instruct"
}
```

Prefer a commercial API instead (OpenAI, Anthropic, Azure OpenAI, or any OpenAI-compatible endpoint)? Set `provider` accordingly and add your `api_key`.

📘 Full setup guide (all providers, tuning, troubleshooting): <a href="https://docs.forensicator.io">docs.forensicator.io</a>

---

## 🧠 Built-in Triage

On top of collection, Forensicator identifies suspicious activity on the spot through:

* Event Log analysis
* Sigma-based detections
* Malicious hash matching
* IOC-based URL analysis (browser history)
* Network-device configuration auditing (21 rules) — unauthorized accounts, insecure management plane, persistence mechanisms, config tampering/drift, and known-malicious-IP matching against device session tables

---

## 📸 Screenshots

<details>
<summary>Terminal Output</summary>

<img width="765" height="1127" src="https://github.com/user-attachments/assets/8e49146b-a1e4-4c28-8057-6071903baf75" />

<img width="1398" height="390" alt="image" src="https://github.com/user-attachments/assets/c2d573d6-47fd-485f-8cf8-8c4ea082ff5e" />


</details>

<details>
<summary>HTML Dashboard</summary>

<img width="1392" height="913" alt="image" src="https://github.com/user-attachments/assets/60ab5fbb-0a84-4070-a5f1-901773e01096" />
<br>
<img width="1383" height="908" alt="image" src="https://github.com/user-attachments/assets/c916c86f-10d2-4b24-8601-6cbd440baad3" />
<br>
<img width="1387" height="920" alt="image" src="https://github.com/user-attachments/assets/6cd350a4-830e-4513-922c-fc7140d13e71" />
<br>
<img width="1390" height="914" alt="image" src="https://github.com/user-attachments/assets/be3f2d07-1573-4e36-85b5-9b2191c9cfb6" />
<br>
<img width="1382" height="913" alt="image" src="https://github.com/user-attachments/assets/2d39317f-44de-45c6-9d6a-8d328f6ae4b8" />


</details>

<details>
<summary>Terminal Output with Forensicator AI</summary>

<img width="1293" height="762" alt="image" src="https://github.com/user-attachments/assets/2306f048-8a22-4203-92d5-934fb761c62b" />

</details>

<details>
<summary>AI Analysis</summary>

<img width="1731" height="955" alt="image" src="https://github.com/user-attachments/assets/89ab171c-f08d-4add-ad60-33f2e464c1d8" />
<br>
<img width="1730" height="649" alt="image" src="https://github.com/user-attachments/assets/ae56795f-9f2c-4a44-b020-76b16946bce5" />
<br>
<img width="1730" height="862" alt="image" src="https://github.com/user-attachments/assets/5ab5104c-3d3c-43da-8e58-fceddfca7ca0" />
<br>
<img width="1729" height="860" alt="image" src="https://github.com/user-attachments/assets/cc99d059-a69d-4d65-b652-199d7ab1f7be" />
<br>
<img width="1728" height="854" alt="image" src="https://github.com/user-attachments/assets/d9d8721f-3cf9-4196-9404-fa63bd385c51" />
<br>
<img width="1732" height="865" alt="image" src="https://github.com/user-attachments/assets/124dca06-757e-4839-92f1-b9136022fd7c" />
<br>
<img width="1734" height="854" alt="image" src="https://github.com/user-attachments/assets/d7b7e764-40e4-4783-bcc2-4a5dcfd532db" />
<br>
<img width="1730" height="946" alt="image" src="https://github.com/user-attachments/assets/3ca78232-66ca-42ae-adaf-32320b4e47fc" />

</details>

---

## ✨ Changelog

Full changelog:
👉 https://docs.forensicator.io/collector/changelog/

```bash
Linux and macOS: v4.7.0, Network devices: 1.2.0 (December 2026)
- NEW: -U AWS / -U CLOUDFLARE (network: --upload AWS / CLOUDFLARE) upload the collection to Amazon S3 or Cloudflare R2, as Windows' -UPLOAD does: <host>.zip (one per network device) or, with -e, the encrypted archive and its key, with the upload manifest and receipt hash. Buckets are checked with a test upload before anything is collected; nothing is replaced; every file is verified. -UF uploads additional folders (Linux, macOS); --upload-only also finishes S3/R2 uploads.
- NEW: new_upload_credential.py makes the short-lived S3, R2 and Core credentials on the analyst's machine.

Linux and macOS: v4.6.0, Network devices: 1.1.0 (December 2026)
- NEW: -U / --upload CORE (network: --upload CORE) sends the findings and -A artifacts straight into a Forensicator Core case when the run ends (upload token, checked before collecting; one Investigation per network device); --upload-only finishes an interrupted upload.
- FIX: Forensicator Core refused every Linux, macOS and network finding (mitre/timeline/evidence layout); macOS metadata.json now uses the field names Core reads.

Windows: v4.5.0 (December 2026)
- CHANGE: -EVTX exports every event log channel holding events as raw .evtx (named as in winevt\Logs), plus archived logs and an evtx-export-manifest.csv with SHA-256s; the configured channels are still exported as Event XML for Log Analysis. logChannels.export_all_channels=false limits the raw export to the configured list.
- NEW: -WINARTIFACTS collects raw scheduled task XML, Program Compatibility Assistant logs (Windows 11 22H2+), SetupAPI device logs, User Access Logging (Windows Server), and raw browser databases (Chromium-based browsers and Firefox) with the WebCache folder (WebCacheV01.dat). Cookies/autofill only with winArtifacts.collect_browser_sensitive_data; saved passwords never.
- NEW: -WINARTIFACTS also collects the RDP bitmap cache, PowerShell transcripts (policy folder and default locations), OpenSSH server and per-user .ssh files (never private keys), the hosts file and firewall logs, WLAN profiles with stored keys redacted, SCCM/MECM client logs, and WSL evidence (WSL1 histories and account lists, WSL2 disks recorded, wsl-distributions.csv). Thumbcache/IconCache only with winArtifacts.collect_thumbcache.

Windows: v4.4.0 (December 2026)
- NEW: -UPLOAD — sends the collection off the host when the run ends: to Amazon S3, Cloudflare R2, or straight into Forensicator Core (findings as an Investigation, -WINARTIFACTS as a Host Artifacts upload), or several at once (-UPLOAD CORE,CLOUDFLARE).
- NEW: Only short-lived credentials made for one collection are accepted, never from config.json: S3/R2 temporary credentials limited to the collection's folder, or a Core upload token bound to one case and host. New-ForensicatorUploadCredential.ps1 makes them on the analyst's machine.
- NEW: Chain of custody — every file is hashed into upload-manifest.json/.sha256 before upload, verified on the way and after, never overwritten; the run ends with a receipt hash to confirm with the recipient.
- NEW: Destinations are checked before anything is collected: each bucket gets a test upload to the collection's own folder (aborted at once, nothing stored), and Core checks the token. A missing bucket, wrong region, unreachable endpoint, or credentials expired or made for another case or host stop the run at the start.
- NEW: -UPLOADFOLDER uploads additional evidence (disk images, logs) with the collection; -UPLOADONLY finishes an interrupted upload without collecting again.
- REMOVED: -LOG4J. Checks for a single vulnerability age out; Sigma rules, IOC/hash feeds and Core's detection rules cover exploitation behaviour. The flag is still accepted, with a warning.

Windows: v4.3.0 (October 2026)
- NEW: Windows Artifact Analysis collection (-WINARTIFACTS, opt-in) — collects the raw Shimcache/Amcache (SYSTEM hive, Amcache.hve), Prefetch (.pf), UserAssist/BAM (NTUSER.DAT), Registry Autoruns (SYSTEM/SOFTWARE), and LNK/Jump List/Shellbag (.lnk, .automaticDestinations-ms/.customDestinations-ms, UsrClass.dat) artifacts Forensicator's Windows Artifact Analysis feature parses server-side. Locked hives are read via a Volume Shadow Copy snapshot (created and removed automatically), falling back to reg.exe save for whatever's loaded if VSS isn't available.
- NEW: -WINARTIFACTS also collects $MFT and the $UsnJrnl:$J alternate data stream (plus its raw fsutil usn queryjournal metadata) and SRUDB.dat (the SRUM/System Resource Usage Monitor ESE database), along with the HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Extensions registry data needed to interpret it — all raw files/streams for offline analysis, not parsed by this script. $MFT, $UsnJrnl:$J, and SRUDB.dat are read via the same VSS snapshot as the locked registry hives; the journal metadata and SRUM registry data are read live and collected regardless of VSS.
- NEW: -WINARTIFACTS also collects Windows Defender quarantine files (Entries/ResourceData, both RC4-encrypted by Defender itself), WER reports and crash dumps (size-capped via config.json: werCrashDumps.max_dump_size_mb, default 500 MB), the Windows Search database (Windows.edb/Windows.db, read via VSS), Recycle Bin $I metadata files, the Notification platform database (wpndatabase.db/appdb.dat, read via VSS), and the BITS job database (qmgr0.dat/qmgr1.dat/qmgr.db) — all raw, best-effort, not parsed by this script.
- NEW: -EVTX now also exports a richer, analyst-configurable set of event channels (config.json: logChannels.channels — defaults to System/Security/Application plus Sysmon, Defender Operational, PowerShell, TaskScheduler, WMI-Activity, BITS-Client, and RemoteDesktop Operational) as single-line Event XML per line, ready for direct upload into Forensicator-Core's Log Analysis feature. The original raw .evtx export of System/Security/Application is unchanged. A missing channel (e.g. no Sysmon installed) is detected and skipped with a clear warning instead of silently exporting nothing.
- NEW: Windows Defender status check now also captures IsTamperProtected (tamper-protection-disablement evidence) and a separate current-exclusion-configuration finding (Get-MpPreference) — both collected unconditionally, not gated behind -WINARTIFACTS.
- NEW: -WINARTIFACTS also collects each registry hive's own `.LOG1`/`.LOG2` transaction logs (SYSTEM/SOFTWARE/SECURITY/Amcache.hve and the per-profile NTUSER.DAT/UsrClass.dat), alongside the hive — Forensicator Core replays their uncommitted "dirty page" transactions for a more complete/accurate hive before parsing.
- NEW: -WINARTIFACTS also collects the Windows Timeline database (ActivitiesCache.db, one per user profile, under a randomly-named ConnectedDevicesPlatform\<UUID>\ subfolder this globs for) — raw, for Core to interpret.
- CHANGE: Sigma rule scanning is now OFF by default (config.json: `sigma.enabled`) — it's a real-time scan of Security/System/Sysmon event logs against ~1,400 community rules with meaningful runtime/log-query cost, so it now requires an explicit opt-in, same posture as Forensicator AI's own `enabled` flag.

Linux: v4.3.0 (October 2026)
- NEW: -A / --artifacts raw artifact collection for Forensicator Core's Host Artifacts, with a SHA-256 CollectionManifest.
- FIX: -t timeline, -z update, detection tuning and IOC matching fixes; an earlier collection is moved aside, never deleted; -d finds the key file -e writes.

macOS: v4.3.0 (October 2026)
- NEW: -A / --artifacts raw artifact collection for Forensicator Core's Host Artifacts (account records, launch and login items, code signatures, TCC, downloads, KnowledgeC, XProtect, FSEvents, histories, processes, unified log exports, filesystem timeline), with a SHA-256 CollectionManifest.
- FIX: Report and detections no longer break on macOS's bash 3.2; -e now encrypts (and -d decrypts); real user accounts, every user's artifacts and Chrome/Firefox history are collected; RAM capture and Sigma report honestly; detections tuned for stock macOS.

```

---

## 🤝 Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for repo layout, how to add a detection rule on each platform, and testing/PR guidelines. The short version:

* Open an issue to discuss major changes
* Submit pull requests with clear descriptions
* Focus on accuracy, clarity, and usability

Participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md). Found a security vulnerability? Please report it privately — see [SECURITY.md](SECURITY.md) rather than opening a public issue.

---

## 📄 License

Live-Forensicator is open-source software licensed under the **Apache License 2.0**.

Copyright © 2026 [Raptormatics LLC](https://raptormatics.com).

You are free to use, reproduce, modify, and distribute Live-Forensicator in accordance with the terms of the Apache License 2.0.

See the [`LICENSE`](LICENSE) file for the full license text.

### Third-Party Components

Live-Forensicator may include or interact with third-party tools, libraries, scripts, or components that are distributed under their own licenses. Those licenses remain applicable to their respective components.

Users are responsible for complying with the applicable licenses and terms of any third-party components they use with Live-Forensicator.


---

## ☕ Documentation

<a href="https://docs.forensicator.io/collector/changelog/"> Documentation</a>

