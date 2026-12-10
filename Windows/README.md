<h1 align="center">🛡️ Forensicator Artifact Collector (Windows) 🛡️</h1>

<h3 align="center">
PowerShell-based Forensic Artifact Collector
</h3>

<p align="center">
Collects forensic artifacts from live windows systems for analysis in Forensicator Core. Includes a built-in HTML report for quick triage and preliminary findings review.
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/user-attachments/assets/22187cf0-5b12-4c44-8644-45405d393109">
  <source media="(prefers-color-scheme: light)" srcset="https://github.com/user-attachments/assets/f30b9752-edd4-491f-b466-40d302e5c73c">
  <img alt="Forensicator Logo" src="https://github.com/user-attachments/assets/22187cf0-5b12-4c44-8644-45405d393109" >
</picture>

---

## 🤔 About

**Live Forensicator (Windows)** is a PowerShell-based forensic artifact collector — it rapidly gathers the evidence an investigator needs from a live Windows host and packages it for Forensicator Core, with built-in on-host triage along the way.

It enables:

* Rapid artifact collection from compromised/live systems
* Generation of structured, investigation-ready output
* Built-in triage — detection of suspicious behavior via Event Logs, and identification of anomalies and indicators of compromise

Key capabilities include:

* Windows Artifact Analysis collection — raw Shimcache/Amcache/Prefetch/UserAssist/BAM/Autoruns/LNK/Jump List/Shellbag/$MFT/$UsnJrnl/SRUM/Defender quarantine/WER/Windows Search database/Recycle Bin/Notifications/BITS/Windows Timeline artifacts for Forensicator Core, plus each registry hive's own `.LOG1`/`.LOG2` transaction logs for Core to replay into a more complete hive
* Event Log collection (targeted Event IDs), plus a configurable richer channel export (Sysmon, Defender Operational, PowerShell, TaskScheduler, WMI-Activity, BITS-Client, RDP, etc.) ready for Forensicator-Core's Log Analysis feature
* Browser history extraction and IOC matching
* Built-in triage: Sigma rule integration (opt-in, off by default — see `config.json`: `sigma.enabled`) and malware hash matching (e.g., abuse.ch feeds)
* Forensicator AI — optional, per-finding AI verdicts from a local or commercial LLM

---

## 🧩 Analyzing the Output in Forensicator Core

**[Forensicator Core](https://github.com/Raptormatics/Forensicator-Core)** is the free, self-hosted analysis platform for this collector's output. Each part of a run's `<HOSTNAME>\` output folder uploads to its own Core section:

| Collector output | Collected with | Core section |
|---|---|---|
| `artifacts\` (the whole folder) | `-WINARTIFACTS` | **Host Artifacts** → *Upload* → *Collector folder* mode. Each file is routed to its parser by path and verified against the SHA-256 in `WindowsArtifacts\CollectionManifest\`. LOG4J, GPResult, and RAM-triage extras from the same folder are picked up too. |
| `artifacts\EVTX\*.evtx` and `artifacts\EVTX\LogChannels\*.log` | `-EVTX` | **Log Analysis**. Upload either the raw `.evtx` or the single-line Event XML. Built-in decoders cover Security, Sysmon, PowerShell, Defender, Task Scheduler, WMI-Activity, BITS-Client, RDP, and the AD/DNS channels. |
| `artifacts\RAM\<HOSTNAME>.raw` | `-RAM` | **RAM Analysis** (Volatility3) |
| `artifacts\PCAP\<HOSTNAME>.pcapng` | Network tracing | **PCAP Analysis** |
| `investigation.zip` | Every run | **Investigations**. Normalized findings, a timeline, and attack-path reconstruction, rolled into the host's profile. |

Core also enriches IOCs against VirusTotal, AbuseIPDB, OTX, URLhaus, ThreatFox, and MalwareBazaar. It groups uploads under Cases, correlates findings across them, and produces executive and technical reports.

👉 Installation and setup (Docker or a Linux machine or VM): https://github.com/Raptormatics/Forensicator-Core

---

## 🔨 Usage

```powershell
# Clone repository
git clone https://github.com/Johnng007/Live-Forensicator.git

# Execute
.\Forensicator.ps1 <parameters>
```
<a href="https://docs.forensicator.io/">See full Usage</a>
---

## ⚠️ Important Notes

* Run as Administrator for full visibility
* Execution may trigger IDS/IPS alerts
* Configurable via `config.json`

---

## 🔐 Artifact Integrity & Encryption

Artifacts can be encrypted using AES:

* Ensures secure transport
* Preserves evidentiary integrity
* Supports chain-of-custody requirements

```powershell
.\Forensicator.ps1 -ENCRYPTED ENCRYPTED
```

> ⚠️ Not backward compatible before v4.1.1

---

## ☁️ Uploading the Collection

Forensicator can send the collection to Amazon S3, Cloudflare R2 or Forensicator Core when the run ends, after collection, analysis, reports and archives are all done:

```powershell
.\Forensicator.ps1 -UPLOAD CLOUDFLARE
.\Forensicator.ps1 -UPLOAD AWS -ENCRYPTED ENCRYPTED
.\Forensicator.ps1 -UPLOAD CLOUDFLARE,CORE
```

> 🔑 **Only short-lived credentials made for one collection are accepted, and never from `config.json`.** For S3 and R2, make them on your own machine with `New-ForensicatorUploadCredential.ps1` (see [Credentials for one collection](#credentials-for-one-collection)). For Core, make an upload token on the case page or with the same script, `-Provider core` (see [Sending straight to Forensicator Core](#sending-straight-to-forensicator-core)). Forensicator refuses long-lived keys (S3/R2 credentials without a session token, Core API keys) and any credential written into `config.json`. The host you collect from may be compromised, so what Forensicator holds there must be worth almost nothing to anyone who takes it.

Or set `upload.enabled` to `true` in `config.json` to upload to `upload.default_destinations` on every run, without the flag.

| Destination | What it is |
|---|---|
| `AWS` | Amazon S3 |
| `CLOUDFLARE` | Cloudflare R2 |
| `CORE` | A Forensicator Core installation, through its API (see [Sending straight to Forensicator Core](#sending-straight-to-forensicator-core)) |

Each destination is set under `upload.destinations` in `config.json`. Uploads land in `forensicator/<case>/<hostname>/<timestamp>/` by default (`upload.remote_path`), and include:

* `<HOSTNAME>.zip`, the whole output folder. With `-ENCRYPTED`, the encrypted `<HOSTNAME>.zip.forensicator` is uploaded instead.
* `<HOSTNAME>_decryption-key.txt`, with `-ENCRYPTED` only. This file holds the key, and the archive name and SHA-256.
* Any additional folders, under `additional/<folder name>/` (see below).
* `upload-manifest.json`: the chain-of-custody record. It holds the case, operator, host, domain, IP addresses, the account that ran Forensicator, the collector's version and its own SHA-256, and the collection times. For each file it gives the name, size, SHA-256 and local path.
* `upload-manifest.sha256`: each file's SHA-256 in the standard `sha256sum` format, plus a line for `upload-manifest.json`. It is uploaded last, so its presence means the upload is complete.

**The manifest is made first.** Every file is hashed, and the manifest is written to the output folder, before anything is uploaded. It stays there, with `upload-receipt.txt`: a record of each destination, when the upload started and finished, and how it went.

**Receipt.** When the upload completes, Forensicator prints the SHA-256 of `upload-manifest.sha256`. Confirm that value with the recipient by phone or signed email. If theirs matches, they received exactly the files listed. To check every file, they run:

```bash
sha256sum -c upload-manifest.sha256      # in the uploaded folder
```

**Nothing is overwritten.**
* If a file with that name is already on the destination and is identical, it is skipped.
* If it differs, the upload of that file stops with an error and nothing is replaced.
* S3 and R2 uploads also send `If-None-Match: *`, so the store itself refuses to replace an object.

To send corrected files, upload to a new `remote_path`, which is the default for every new run.

**Each file is checked on the way and after.**
* The SHA-256 of what is actually sent is computed during the upload and must match the manifest. A file that changed after it was hashed is not uploaded.
* S3 and R2:
  * each request is signed (AWS Signature V4) and carries its content's SHA-256 and MD5, so the store rejects anything damaged in transit;
  * the file's SHA-256 is stored with the object (`x-amz-meta-sha256`);
  * after the upload, Forensicator reads back the object's size and hash to verify it. This needs read access; with write-only credentials it is skipped, with a warning.
* Large files go up in 64 MB parts (`part_size_mb`).
* Failed requests are retried with backoff. Authentication errors are not retried.

**Finishing an interrupted upload.** If an upload fails, everything stays on the host, and the log shows the command that finishes it without collecting again:

```powershell
.\Forensicator.ps1 -UPLOADONLY UPLOADONLY -UPLOAD AWS
.\Forensicator.ps1 -UPLOADONLY "E:\cases\WS01" -UPLOAD AWS    # an output folder copied from another host
```

It uses the saved manifest, so the remote folder and the receipt stay the same.
* Files already on the destination are skipped.
* A file that changed since the manifest was made is refused.
* With `-ENCRYPTED`, the key is uploaded again only if `key.txt` still holds that archive's key. The manifest keeps a fingerprint of the key (its SHA-256) to check this.

**Additional folders.** Evidence collected outside Forensicator, such as disk images or application logs, can go up with the collection:

```powershell
.\Forensicator.ps1 -UPLOAD AWS -UPLOADFOLDER "D:\Images,E:\AppLogs"
```

You can also list them in `upload.additional_folders` in `config.json`. Single files work too.
* Each folder is uploaded file by file, keeping its structure, under `additional/<folder name>/`. Nothing is zipped or copied first, so a large disk image needs no extra disk space.
* Every file is listed in the manifest with its original path and SHA-256. Hashing them reads large images once before the upload, as well as during it.
* A folder that doesn't exist stops the run at the start.
* These files are uploaded as they are: `-ENCRYPTED` does not encrypt them.

The destination is checked when the run starts, before anything is collected. A missing bucket, host or credential stops the run there, not after an hour of collection.

**Credentials** are never read from `config.json`. A destination with `access_key_id`, `secret_access_key`, `session_token`, `upload_token` or `api_key` written there stops the run, because a credential written there stays on the host, and on the media Forensicator ran from, long after the run. Forensicator takes credentials from:

* environment variables set in the PowerShell window before the run: `FORENSICATOR_UPLOAD_<DESTINATION>_<FIELD>` (or `FORENSICATOR_UPLOAD_<FIELD>`). These are the lines `New-ForensicatorUploadCredential.ps1` prints. For S3, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` also work.
* or, when they aren't set, the prompt (hidden input) at the start of the run. Credentials are kept in memory only.

Destinations must use HTTPS. A destination that would send credentials or evidence in clear text stops the run at the start, unless it sets `"allow_insecure": true`.

**Credentials for one collection.** Assume the host you collect from is compromised. Its attacker can read whatever credential Forensicator holds there: from `config.json`, from an environment variable, or from the prompt through a keylogger. So give Forensicator a credential that is worth almost nothing to anyone else:

* it can only write to this collection's own folder, `forensicator/<case>/<HOSTNAME>/`, and read back what it wrote there, to verify it;
* it can't list, delete or replace anything;
* it expires a few hours later.

`New-ForensicatorUploadCredential.ps1` makes these credentials from your own long-lived ones. Run it **on your own machine, never on the host**, just before the collection:

```powershell
# Cloudflare R2
.\New-ForensicatorUploadCredential.ps1 -Provider cloudflare -Bucket evidence -AccountId <account id> `
    -ParentAccessKeyId <R2 token access key id> -Case IR-2026-031 -HostName WS-FIN-022 -Minutes 240

# Amazon S3
.\New-ForensicatorUploadCredential.ps1 -Provider aws -Bucket acme-evidence -Region eu-west-1 `
    -RoleArn arn:aws:iam::123456789012:role/ForensicatorUpload -Case IR-2026-031 -HostName WS-FIN-022 `
    -SourceIp 203.0.113.0/24
```

It prints three lines to paste into the PowerShell window on the host before running Forensicator there:

```powershell
$env:FORENSICATOR_UPLOAD_CLOUDFLARE_ACCESS_KEY_ID = '...'
$env:FORENSICATOR_UPLOAD_CLOUDFLARE_SECRET_ACCESS_KEY = '...'
$env:FORENSICATOR_UPLOAD_CLOUDFLARE_SESSION_TOKEN = '...'
```

Then run Forensicator in that same window.

* **Case reference.** The run must use the same `-CASE`, because the folder name is built from it. The host name is the computer name, in upper case.
* **Expiry.** The credentials must last until the upload ends. The upload comes after collection and analysis, so allow for the whole run; the default is 4 hours.
* **Not in `config.json`.** Don't copy the values into `config.json`: Forensicator refuses credentials found there.
* **Other options.**
  * `-SourceIp` (AWS only) makes the credentials work only from the site's outgoing address.
  * `-WriteOnly` removes reading back. Uploads still work, but nothing is checked before or verified after upload.
  * `-ConfigPath` reads `upload.remote_path` from a `config.json`.
  * For a separate key destination (`upload.key_destination`), run the script again for that bucket with `-Destination <its name>`.

One-time setup on each side:

* **Cloudflare R2:**
  * An R2 API token with **Object Read & Write** on the evidence bucket only. Keep it on your machine. You need its Access Key ID for `-ParentAccessKeyId`.
  * A Cloudflare API token allowed to edit R2 storage on the account, for the script (`CLOUDFLARE_API_TOKEN`, or asked for).
  * The temporary credentials can't do more than the parent token. Deleting or rolling the parent token ends every credential made from it.
  * Turn on **bucket lock**. If Cloudflare's API doesn't yet take the exact list of allowed actions, the script falls back to "object read & write", which can also delete under the folder, and says so. Bucket lock keeps uploads from being deleted either way.
* **Amazon S3:** a role, for example `ForensicatorUpload`, that the script assumes with your credentials (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, or asked for):
  * The role's **trust policy** allows only your analysts' IAM principals to assume it.
  * Raise its **maximum session duration**, for example to 12 hours, if runs take longer than the 1-hour default.
  * Give it this **permissions policy**. The script narrows it further, to one host's folder, for each collection.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::EVIDENCE-BUCKET/forensicator/*" }
  ]
}
```

* No permission allows deleting or listing. `s3:PutObject` is the only one the upload needs. `GetObject` lets Forensicator verify each upload and recognise its own files when an upload is resumed.
* Without `ListBucket`, S3 reports a file that isn't there yet as "access denied" rather than "not found". Forensicator handles that. It never overwrites, because every upload is conditional (`If-None-Match`).
* To cut the credentials off early, use the role's **Revoke active sessions** in IAM.

If you hand credentials to someone who runs the collection for you, send them separately from the instructions (a password manager or an encrypted message, never plain email).

**Recommended storage setup.** Forensicator doesn't change these settings itself. They are set on the bucket and the credentials, and they decide what happens to the evidence once it is there.

| | Cloudflare R2 | Amazon S3 |
|---|---|---|
| Private | R2 buckets are private unless you enable public access; leave it off | Block Public Access on (the default) |
| Encrypted at rest | Always (AES-256) | Default encryption (SSE-S3 or SSE-KMS) |
| Cannot be deleted or replaced | A bucket lock rule with a retention period, e.g. 90 days | Object Lock in compliance mode with a default retention, e.g. 90 days. It must be enabled when the bucket is created. Forensicator sends the `Content-MD5` that Object Lock requires |
| Credentials | Temporary credentials per collection (above), from a parent R2 token with Object Read & Write on this bucket only | Temporary credentials per collection (above), from the role and policy above |
| Who accessed what | Cloudflare audit logs, and Logpush where your plan has it; watch for use of the parent token outside collections | CloudTrail data events or S3 server access logs; alert on the role's sessions from unexpected addresses |
| Region | Set a jurisdiction (`eu`) or location hint if the data must stay in a region | Pick the bucket's region accordingly |

> ⚠️ With `-ENCRYPTED`, the key uploaded next to the archive lets anyone who can read that location decrypt it. To keep them apart, set `upload.key_destination` to another destination (a different bucket or account). To keep the key off the network entirely, set `upload.upload_decryption_key` to `false`, in which case it stays only in `key.txt`.

### Sending straight to Forensicator Core

`-UPLOAD CORE` sends the collection into a Forensicator Core installation, ready to analyse, instead of as files to storage:

* **The findings** (`investigation.zip`) become an **Investigation**.
* **The raw Windows artifacts** (`artifacts\WindowsArtifacts`, collected with `-WINARTIFACTS`) become a **Host Artifacts** upload. Core parses the hives, $MFT, prefetch, and so on. Files of 32 MB or more are sent in chunks.

Both go into one case: the case of the **upload token** Forensicator is given.

**Upload tokens.** The host you collect from may be compromised, and whatever Forensicator holds there may be stolen. So Forensicator doesn't get an API key, which opens the whole Core account (every case, read and write). It gets an upload token instead:

* An analyst makes it in one of two ways, and it is shown once:
  * on the case page in Core, under **Collector Upload Tokens > New token**;
  * or on their own machine, with the script that makes the S3/R2 credentials. It uses the analyst's Core API key (`FORENSICATOR_CORE_API_KEY`, or asked for), which stays on that machine:

    ```powershell
    .\New-ForensicatorUploadCredential.ps1 -Provider core -CoreUrl https://core.example.com `
        -Case IR-2026-031 -HostName WS-FIN-022 -Minutes 480
    ```

    The case is the open case titled like `-Case`. Use `-CoreCase CASE-0012` to name another, or `-CreateCase` to create it.
* It can only add investigations and host artifacts to that one case. It can't read, list or change anything, and every other Core route refuses it.
* It expires: within 7 days at most. The case page offers 4 hours to 7 days (24 hours by default); the script rounds `-Minutes` up to whole hours.
* It is bound to one host, so a token stolen from one host can't be used to plant data as another. The script binds it to `-HostName` from the start. On the case page you can name the host, or leave it empty and the first host that uploads claims it.
* The case page shows each token's state, host, uses and last address, and **Revoke** stops a token at once. Core's audit log records every use, and every refusal for another host.

Both print the same line. Paste it into the PowerShell window on the host, and run Forensicator in that window (never put the token in `config.json`):

```powershell
$env:FORENSICATOR_UPLOAD_CORE_UPLOAD_TOKEN = "fut_..."
.\Forensicator.ps1 -UPLOAD CORE -CASE IR-2026-031 -WINARTIFACTS WINARTIFACTS
```

Or paste the token when Forensicator asks. Revoke it once the upload is in.

Core API keys (`fk_...`) are refused: one opens the whole Core account. A resumed upload (`-UPLOADONLY`) may use a new token if the first one has expired, but the new token must be for the same case.

```json
"core": {
  "url": "https://core.example.com",
  "send_findings": true,
  "send_host_artifacts": true,
  "certificate_sha256": ""
}
```

```powershell
.\Forensicator.ps1 -UPLOAD CORE,CLOUDFLARE -ENCRYPTED ENCRYPTED    # analysis in Core, evidence copy in R2
```

* **Checked at the start.** The token is checked when the run starts. A wrong, expired or revoked token, a token bound to another host, a closed case, or an unreachable Core stops the run before anything is collected.
* **Self-signed certificate.** Set `certificate_sha256` to the certificate's SHA-256 fingerprint, as your browser shows it (with or without colons). Forensicator then accepts that one certificate and no other. Plain `http://` is refused unless the destination sets `"allow_insecure": true`.
* **Verified.** Core returns the SHA-256 of every file it stores, and each is compared with what was sent. Core also checks the raw artifacts against the collection manifest made when they were collected. If any differ, the run log warns, and the upload's integrity column in Core shows which files.
* **With `-ENCRYPTED`.** Core can't open the encrypted archive, so it gets the plain data over HTTPS before the collection is encrypted. Any storage destinations in the same run still get only the encrypted archive and key.
* **Resuming.** What Core accepted is recorded in `core-upload-<name>.json` in the output folder. `-UPLOADONLY UPLOADONLY -UPLOAD CORE` sends only the parts that are missing. This doesn't work after an `-ENCRYPTED` run, because the plain files are gone by then. Decrypt the archive and use Core's web interface instead.
* **Limits.** Core takes investigations of up to 100 MB. A Host Artifacts upload is limited to 5 GB by default (Core's Settings > General). Additional folders (`-UPLOADFOLDER`) go to storage destinations only. EVTX, PCAP and RAM images are not sent: upload them in Core's Log, PCAP and RAM Analysis pages.

---

## 🤖 Forensicator AI

Off by default. When enabled, each finding is sent to a local or commercial LLM as it's collected, and gets a real, plain-language verdict — shown right in the report's tooltip under **AI Analysis**, alongside the existing detection guidance.

**Quick setup (local LLM via Ollama):**

```powershell
# 1. Install Ollama (https://ollama.com) and pull a model
ollama pull mistral:7b-instruct

# 2. Enable it in config.json
```
```jsonc
"ai": {
  "enabled": true,
  "provider": "ollama",
  "base_url": "http://localhost:11434",
  "model": "mistral:7b-instruct"
}
```

Run Forensicator as usual — no other flags needed. Prefer a commercial API instead (OpenAI, Anthropic, Azure OpenAI, or any OpenAI-compatible endpoint)? Set `provider` accordingly and add your `api_key`.

> ⚠️ Each finding is a real LLM call — enabling this can noticeably extend total run time, especially on a cold-loaded model.

📘 Full setup guide (all providers, tuning, troubleshooting): <a href="https://docs.forensicator.io">docs.forensicator.io</a>

---

## 🧠 Built-in Triage

On top of collection, Forensicator detects suspicious activity on the spot through:

* Event Log correlation
* Sigma-based detections
* Malicious hash matching
* Browser history IOC analysis

---

## 📊 Data Collected

### 👤 User & Account Information

* Current user
* User accounts & groups
* Logon sessions
* Admin accounts

### 💻 System Information

* Installed programs
* OS & environment details
* Hotfixes
* Defender status

### 🌐 Network Information

* Active connections & processes
* DNS cache
* Firewall rules
* RDP history
* SMB sessions & shares

### ⚙️ Processes & Persistence

* Running processes
* Startup items
* Scheduled tasks
* Services
* Registry persistence

### 📜 Event Log Analysis

* Logon events
* Account changes
* Process execution
* Object access
* Suspicious activities

### 🏛️ Active Directory (Domain Controllers only)

Automatically detected and enabled only when the host is a Domain Controller:

* NTDS database integrity & metadata
* SYSVOL/GPO analysis — AD-side GPO inventory, AD/GPT version comparison, recursive policy/script file inventory with SHA-256, bounded collection of SYSVOL files, GPO write-ACL review, and Group Policy Preferences `cpassword` detection (value is not emitted)
* Critical directory-object write-ACL review (domain root, AdminSDHolder, Domain Controllers OU) and AD CS certificate-template ACL/configuration inventory
* Enterprise trust, DNS zone, and `repadmin` replication-health inventories
* Directory Service Access Event 4662 export when generated by configured auditing/SACLs
* AD CS request/issuance/denial audit events (4886–4888) from the local CA's Security log when the Certification Authority service is installed; enterprise CA/template metadata is queried from AD
* Privileged group membership (Domain/Enterprise/Schema Admins, Operators)
* KRBTGT account age
* Service Principal Names — Kerberoasting exposure
* Kerberos delegation (unconstrained, constrained, RBCD)
* DCSync rights enumeration
* Privileged & Kerberos security events, directory object changes
* WMI permanent event subscriptions
* Known AD attack tooling process cross-check (configurable via `config.json`)
* Domain password policy, FSMO role owners, LDAP/SMB signing configuration

SYSVOL file hashing and copying are capped per file by `ad.sysvol_hash_max_file_mb` (10 MB default) and `ad.sysvol_collect_max_file_mb` (25 MB default), with a 500 MB total-copy cap (`ad.sysvol_collect_max_total_mb`). These caps do not limit metadata inventory or the small XML `cpassword` check. ACL results are triage candidates, not automatic vulnerability verdicts. Event 4662 and AD CS audit evidence require the corresponding Windows auditing to have been enabled; absent events do not establish that the activity did not occur. Most checks run only on detected DCs; AD CS configuration is queried forest-wide, but local CA event records are only read on the machine hosting that CA. Adding `Directory Service`, `DFS Replication`, and `DNS Server` to `logChannels.channels` also enables their EVTX/XML collection under `-EVTX`.

The expanded SYSVOL collection can contain sensitive Group Policy scripts and configuration; protect the output as evidence. Inventory CSVs, replication output, trust/DNS data, ACL reviews, AD CS metadata, and full 4662 XML are written under `investigation\ad`.

### 🗄️ Microsoft SQL Server (MSSQL, if installed)

Automatically detected and enabled only when a SQL Server instance is present:

* Service inventory & service account exposure
* Dangerous configuration options — `xp_cmdshell`, OLE Automation Procedures, CLR integration
* `sysadmin` role membership & `sa` account status
* Linked servers & `TRUSTWORTHY` database enumeration
* SQL Server Agent jobs with CmdExec/ActiveScripting/PowerShell steps (suspicious keyword matching, configurable via `config.json`)
* Recently created/modified SQL logins
* SQL Server login failure events (Event ID 18456)

### 📘 Microsoft SharePoint Server (if installed)

Automatically detected and enabled only when SharePoint Server is present:

* Farm overview (build version, farm services running)
* Service & IIS application pool account exposure
* Suspicious IIS worker process (`w3wp.exe`) child processes — webshell/RCE execution signature
* Webshell / dropped-file scan across LAYOUTS and web application content (suspicious keyword matching, configurable via `config.json`)
* `web.config` ViewState/`machineKey` misconfiguration review
* IIS log scan for known SharePoint exploit URI patterns (configurable via `config.json`)

### 🔎 Additional Checks

* USB devices
* PowerShell history
* Recently created files
* Suspicious executables (AppData, Temp, Downloads)
* BitLocker key extraction

### 🗃️ Windows Artifact Analysis (opt-in, `-WINARTIFACTS`)

Raw artifact files for upload to Forensicator Core's Host Artifacts feature (*Upload → Collector folder*) — this collects the files themselves, not a summary:

* Registry hives — `SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `DEFAULT`, `Amcache.hve`, and every user profile's `NTUSER.DAT`/`UsrClass.dat` (Shimcache, Amcache, UserAssist, BAM/DAM, Autoruns, Shellbags)
* Registry transaction logs — each hive's own `.LOG1`/`.LOG2` files ("dirty page" transactions not yet flushed into the hive itself), collected alongside it; Forensicator Core replays them for a more complete/accurate hive before parsing
* Prefetch — every `.pf` file in `C:\Windows\Prefetch`
* LNK files — every `.lnk` found under `C:\Users`
* Jump Lists — every `.automaticDestinations-ms`/`.customDestinations-ms` per profile
* `$MFT` — the volume's Master File Table, read off the volume by following its own data runs, so a fragmented `$MFT` is collected whole
* `$UsnJrnl:$J` — the USN change journal's data stream, plus its raw `fsutil usn queryjournal` metadata (journal ID, USN range, max size, etc.), saved alongside it unparsed
* `SRUDB.dat` — the SRUM (System Resource Usage Monitor) ESE database, plus the `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Extensions` registry data needed to map its GUID-named tables to the actual SRUM provider each one is
* Windows Defender quarantine — `Quarantine\Entries` and `Quarantine\ResourceData` (both RC4-encrypted by Defender itself before collection, so this isn't live malware bytes)
* Windows Error Reporting — reports/crash metadata under `WER\ReportArchive`/`ReportQueue` (system + per-profile) and per-profile `CrashDumps\*.dmp`, size-capped via `config.json`'s `werCrashDumps.max_dump_size_mb` (default 500 MB) — anything larger is skipped and logged, not collected
* Windows Search databases — `Windows.edb` or `Windows.db`, plus `Windows-gather.db` and its SQLite `-wal`/`-shm` sidecar files when present
* Recycle Bin metadata — `$I*` files by default. Optional `$R*` payload collection is controlled by `winArtifacts.collect_recycle_payloads` and capped per file by `recycle_payload_max_size_mb` (default off; 100 MB).
* NTFS `$LogFile` and Windows Defender DetectionHistory/Support files (best-effort).
* SAM and DEFAULT registry hives and transaction logs, in addition to SYSTEM/SOFTWARE/SECURITY.
* Historical SYSTEM/SOFTWARE/SAM/SECURITY/DEFAULT hives from `Windows.old`, `RegBack`, and accessible existing shadow-copy restore points, stored under `Registry\Historical` or `Registry\RestorePoints` to retain provenance.
* WMI permanent event subscription instances (filters, consumers, and bindings) in `WMI\PermanentSubscriptions.json` on all hosts. Optional WBEM repository file capture is controlled by `winArtifacts.collect_wbem_repository` (default off).
* Optional `$MFT` and `$UsnJrnl:$J` collection from other local NTFS drive-letter volumes with `winArtifacts.collect_additional_ntfs_volumes` (default off; creates a VSS snapshot per volume when possible).
* Optional `pagefile.sys`, `hiberfil.sys`, and `swapfile.sys` collection via `winArtifacts.collect_memory_files` (default off; per-file cap `memory_file_max_size_mb`, default 1024 MB). These are attempted from the live volume; Windows may deny access or the size cap may skip them, and either outcome is logged.
* Notification platform database — `wpndatabase.db` (or the older `appdb.dat`) per profile
* BITS job database — `qmgr0.dat`/`qmgr1.dat`, or `qmgr.db` on builds that use the newer ESE-based store
* Windows Timeline database — `ActivitiesCache.db` per user profile, under a randomly-named `ConnectedDevicesPlatform\<UUID>\` subfolder this collector globs for

`SYSTEM`/`SOFTWARE`/`SAM`/`SECURITY`/`DEFAULT`/`Amcache.hve` (and their `.LOG1`/`.LOG2` transaction logs), NTUSER.DAT/UsrClass.dat (and their own `.LOG1`/`.LOG2`)/`wpndatabase.db`/`ActivitiesCache.db`, `$MFT`, `$UsnJrnl:$J`, `SRUDB.dat`, `$LogFile`, and Windows Search databases are read through a Volume Shadow Copy when available. If VSS isn't available, loaded registry hives fall back to `reg.exe save`; other locked files are attempted as plain copies where possible, with failures logged. Memory files are a separate opt-in live-volume copy and may be inaccessible while Windows is running. Additional-volume NTFS collection is also opt-in and limited to local drive-letter volumes.

Registry transaction sidecars are enumerated from each source directory before collection. A sidecar that is absent is recorded as `Skipped` in the manifest at INFO level, since `.LOG1`/`.LOG2` files are optional and may not exist for every hive. VSS file copies use .NET file I/O and source probes so failures include the snapshot ID, parent-directory status, source-file status, and underlying exception. If a user profile resides on a different drive volume, the collector attempts a separate VSS snapshot for that volume; when it cannot create one, the profile hives are explicitly recorded as skipped with the volume identified.

### Application-specific artifacts and collection manifest

The `-WINARTIFACTS` collection now includes application artifacts in addition to the Windows artifacts listed above:

* Cloud client metadata and logs for OneDrive, Dropbox, and Google Drive. The defaults collect client state and logs, not synced cloud documents. For OneDrive this includes each log folder's `general.keystore`, the key Forensicator Core uses to de-obfuscate the paths, URLs and account names in the `.odl` logs — protect it like the logs themselves.
* Logs from selected third-party endpoint security products (including CrowdStrike, SentinelOne, Sophos, ESET, Malwarebytes, Bitdefender, McAfee, and Trend Micro) and remote-access tools (including AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, and LogMeIn).
* Windows Notepad recovery/session state and Notepad++ unsaved backups and session metadata.
* Custom application log/data directories and file patterns, configurable under `applicationArtifacts.custom_targets` in `config.json`.

These collectors run with `-WINARTIFACTS` and are enabled by default in `applicationArtifacts`. Set `applicationArtifacts.enabled` to `false` to disable them all, or set one of `collect_cloud_storage_metadata`, `collect_security_product_logs`, `collect_remote_access_logs`, or `collect_notepad_sessions` to `false` to disable an individual group. The default per-file cap is 64 MB and the combined cap for these application artifacts is 512 MB. Over-cap files are skipped and recorded.

Custom targets are recursively searched directories. `%USERPROFILE%`, `%APPDATA%`, and `%LOCALAPPDATA%` expand for each discovered profile; `%PROGRAMDATA%`, `%PROGRAMFILES%`, and `%PROGRAMFILES(X86)%` expand from the collector environment. Example:

```json
"applicationArtifacts": {
  "custom_targets": [
    {
      "name": "Example VPN logs",
      "paths": ["%PROGRAMDATA%\\ExampleVPN\\Logs"],
      "file_patterns": ["*.log", "*.txt", "*.json"],
      "max_file_size_mb": 32
    }
  ]
}
```

Collected files are stored under `artifacts\\WindowsArtifacts\\ApplicationArtifacts\\<target>\\<profile>`. Protect these files as sensitive evidence: recovery state and application logs can contain user content, account identifiers, or operational details.

The collector writes `artifact-collection-manifest.csv`, `artifact-collection-manifest.json`, and `artifact-collection-summary.json` under `artifacts\\WindowsArtifacts\\CollectionManifest\\`. The manifests include source and destination paths, file sizes, SHA-256 hashes, source/output timestamps and attributes, status, and duplicate references. Standard file copies are hashed before and after copying; a mismatch is reported as `IntegrityMismatch`. Raw-read outputs are hashed after acquisition. Identical content is retained once, with later source paths reported as `Deduplicated`. Missing files and files skipped by configured caps are reported as `Skipped`; copy and hashing errors are also recorded. Per-artifact collection messages are also written to the terminal transcript; the complete collection manifest and structured logs remain available for review.

### 🚀 Extended Features

* RAM acquisition
* Network tracing → PCAPNG
* Web server logs (IIS, Tomcat)
* Browser history (all users)
* Ransomware pattern detection
* EVTX export — System/Security/Application as raw `.evtx` (archival), plus a configurable richer channel list exported both as raw `.evtx` and Core-ready single-line Event XML (`config.json`: `logChannels.channels`). XML remains time/event-count bounded; native EVTX is a full channel export.
* Detection Insight into each collected data with Mitre Mapping.
* Structured per-check JSON output under `investigation/`, for Forensicator Core upload
* Investigation archive — a hashed, zipped copy of the investigation folder with a Readme pointing to Forensicator Core for automated analysis
* Forensicator AI — optional, per-finding AI verdicts (local Ollama or a commercial LLM), off by default (see [🤖 Forensicator AI](#-forensicator-ai))

The `-RANSOMWARE` scan downloads its filename-pattern feed from `ransomware_extension_source` in `config.json` (the Danny Roemhild ransomware-fileext-list raw text feed) only when `Forensicator-Share\ransomware_extensions.txt` does not already exist. Operators may place or update that text file themselves to avoid the download. Upstream entries are wildcard filename patterns, not all simple extensions; they are matched case-insensitively against file names. Treat matches as triage indicators, not proof of encryption.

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

## 🤝 Contributing

Contributions are welcome.

* Open an issue to discuss major changes
* Submit pull requests with clear descriptions
* Focus on accuracy, clarity, and usability

---

## 📄 License

Live-Forensicator is open-source software licensed under the **Apache License 2.0**.

Copyright © 2026 Raptormatics.

You are free to use, reproduce, modify, and distribute Live-Forensicator in accordance with the terms of the Apache License 2.0.

See the [`LICENSE`](LICENSE) file for the full license text.

### Third-Party Components

Live-Forensicator may include or interact with third-party tools, libraries, scripts, or components that are distributed under their own licenses. Those licenses remain applicable to their respective components.

Users are responsible for complying with the applicable licenses and terms of any third-party components they use with Live-Forensicator.


---

## ☕ Documentation

<a href="https://docs.forensicator.io"> Docs</a>

