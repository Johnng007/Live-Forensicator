
# Live Forensicator Powershell Script

[cmdletbinding()]
param( 
    
    
  # Removed in v4.4.0; accepted and ignored so older command lines still run (see below).
  [String]$LOG4J,
  [String]$RAM,
  [String]$EVTX,
  [String]$OPERATOR,
  [String]$CASE,
  [String]$TITLE,
  [String]$LOCATION,
  [String]$DEVICE,
  [String]$RANSOMWARE,
  [String]$WEBLOGS,
  [String]$PCAP,
  [String]$WINARTIFACTS,
  [String]$HASHCHECK,
  [String]$ENCRYPTED,
  [String]$UPLOAD,
  [String]$UPLOADFOLDER,
  [String]$UPLOADONLY,
  [switch]$UPDATE,
  [switch]$VERSION,
  [switch]$DECRYPT,
  [switch]$USAGE
)

$ErrorActionPreference = 'silentlycontinue'

##################################################
#region        Versioning & Update               #
##################################################
#$version_file = $PSScriptRoot + "\" + "Updated" + "\" + "version.txt"
#$current_version = $PSScriptRoot + "\" + "version.txt"

$MyVersion = Get-Content -Path .\version.txt

if ($VERSION.IsPresent) {
  Write-Host -Fore Cyan "[!] You are currently running $MyVersion" 
  Write-Host -Fore Cyan ''
  exit 0
}


##################################################
#region        Auto Check Update                 #
##################################################

# Local version
$localVersion = (Get-Content "$PSScriptRoot\version.txt" -ErrorAction Stop | Select-Object -First 1).Trim()

# GitHub repository
$repoOwner   = "johnng007"
$repoName    = "Live-Forensicator"
$branch      = "main"
$versionFile = "version.txt"

$rawUrl = "https://raw.githubusercontent.com/$repoOwner/$repoName/$branch/Windows/$versionFile"

# Cache file
$lastCheckFile = Join-Path $PSScriptRoot "LastUpdateCheck.txt"

function Check-ForUpdates {

    # Only check once every 24 hours
    if (Test-Path $lastCheckFile) {
        try {
            $lastCheck = [datetime](Get-Content $lastCheckFile -ErrorAction Stop)

            if (((Get-Date) - $lastCheck).TotalDays -lt 7) {
				return
			}
        }
        catch {
            # Ignore corrupt cache file
        }
    }

    # PowerShell 5 requires TLS 1.2 for GitHub
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        }
        catch {}
    }

    try {

        $remoteVersion = (
            Invoke-RestMethod `
                -Uri $rawUrl `
                -TimeoutSec 5 `
                -ErrorAction Stop
        ).Trim()

        if ([version]$remoteVersion -gt [version]$localVersion) {

            Write-Host ""
            Write-Host -ForegroundColor Cyan "====================================================="
            Write-Host -ForegroundColor Yellow "[!] A new version of Forensicator is available!"
            Write-Host -ForegroundColor Yellow "    Current : $localVersion"
            Write-Host -ForegroundColor Green  "    Latest  : $remoteVersion"
            Write-Host -ForegroundColor Cyan   "    https://github.com/$repoOwner/$repoName/releases"
            Write-Host -ForegroundColor Cyan "====================================================="
            Write-Host ""
        }

        # Update cache only after a successful request
        Get-Date -Format o | Set-Content $lastCheckFile

    }
    catch {
        # Silently ignore failures.
        # Never interrupt forensic collection because of an update check.
    }
}

Check-ForUpdates

#endregion 


$t = @"

___________                                .__               __                
\_   _____/__________   ____   ____   _____|__| ____ _____ _/  |_  ___________ 
 |    __)/  _ \_  __ \_/ __ \ /    \ /  ___/  |/ ___\\__  \\   __\/  _ \_  __ \
 |     \(  <_> )  | \/\  ___/|   |  \\___ \|  \  \___ / __ \|  | (  <_> )  | \/
 \___  / \____/|__|    \___  >___|  /____  >__|\___  >____  /__|  \____/|__|   
     \/                    \/     \/     \/        \/     \/                    

█▀█ ▀█▀▄ ▄█▄   ▀  █▀ ▀▀█ █▀ ▄█▄       █▀▀ █▀█ █  █  █▀█ █▀ ▄█▄  █▀█ ▀█▀▄
█▀█  █    █ ▄  █ ▀█▀ █▀█ █   █ ▄      █   █ █ █  █  █▀▀ █   █ ▄ █ █  █  
▀ ▀  ▀     ▀   ▀  ▀  ▀▀▀ ▀▀   ▀       ▀▀▀ ▀▀▀ ▀▀ ▀▀ ▀▀▀ ▀▀   ▀  ▀▀▀  ▀  

"@

# Brand colours
$LogoColor    = "Cyan"
$InfoColor    = "DarkCyan"
$SuccessColor = "Green"

# Print banner
$t.Split("`n") | ForEach-Object {
    Write-Host $_ -ForegroundColor $LogoColor
}


Write-Host ""
Write-Host "──────────────────────────────────────────────────────────────────────────────" -ForegroundColor DarkGray
Write-Host ""

Write-Host "[✓] Collector  : Live Forensicator"                         -ForegroundColor $SuccessColor
Write-Host "[✓] Version    : $MyVersion"                               -ForegroundColor $SuccessColor
Write-Host "[✓] Host       : $env:COMPUTERNAME"                        -ForegroundColor White
Write-Host "[✓] User       : $env:USERNAME"                            -ForegroundColor White
Write-Host "[✓] PowerShell : $($PSVersionTable.PSVersion)"             -ForegroundColor White
Write-Host ""

Write-Host "[•] Website    : https://forensicator.io"                  -ForegroundColor $InfoColor
Write-Host ""

Write-Host "[*] Initializing evidence collection..." -ForegroundColor Yellow
[System.Threading.Thread]::Sleep(300)

Write-Host "[✓] Loading modules..." -ForegroundColor Green
[System.Threading.Thread]::Sleep(150)

Write-Host "[✓] Enumerating operating system..." -ForegroundColor Green
[System.Threading.Thread]::Sleep(150)

# ── Forensicator AI status check ─────────────────────────────────────────────
# Runs before the transcript starts (so it's visible either way) and before
# any evidence collection — a real reachability probe, not just "enabled in
# config.json", so the operator knows up front whether findings will get an
# AI verdict this run. Never blocks or fails the acquisition: any outcome
# here is purely informational, and never throws past this block.
try {
    # Write-ForensicLog isn't defined until the LOGGING INITIALISATION region
    # further down — ForensicatorAiClient.ps1's functions log warnings via
    # it on failure, so stub it for now; the real one (defined later)
    # naturally replaces this for the rest of the run.
    if (-not (Get-Command Write-ForensicLog -ErrorAction SilentlyContinue)) {
        function Write-ForensicLog {
            param([string]$Message, [string]$Level = "INFO", [string]$Section = "", [string]$Detail = "")
        }
    }

    . "$PSScriptRoot\Forensicator-Share\ForensicatorAiClient.ps1"

    $earlyConfigPath = "$PSScriptRoot\config.json"
    if (Test-Path $earlyConfigPath) {
        Initialize-ForensicatorAiConfig -ConfigData (Get-Content $earlyConfigPath -Raw | ConvertFrom-Json)
    }

    if (-not $Script:ForensicatorAiConfig -or -not $Script:ForensicatorAiConfig.enabled) {
        Write-Host "[•] Forensicator AI : Disabled — set ai.enabled=true in config.json for AI verdicts on findings" -ForegroundColor DarkGray
    } else {
        $providerLabel = "$($Script:ForensicatorAiConfig.provider) / $($Script:ForensicatorAiConfig.model)"
        Write-Host "[*] Forensicator AI : Testing $providerLabel..." -ForegroundColor Yellow

        # Shortened timeout for this startup probe only — the operator is
        # waiting on this before acquisition even begins — but NOT so short
        # it misreports a healthy endpoint as unreachable. Ollama unloads an
        # idle model after a few minutes (default keep_alive), so the first
        # call of almost every run is a genuine cold load: measured directly
        # against a real remote Ollama host serving mistral:7b-instruct
        # (the documented production default), a cold load+response took
        # ~8.75s, vs. ~0.2s once warm. 30s keeps real headroom above that
        # while still being quick relative to a full acquisition. Restored
        # right after the probe; the full config.json timeout_seconds still
        # applies later, during actual finding analysis, once
        # Initialize-ForensicatorAiConfig re-runs in its normal place
        # further down the script anyway.
        $realTimeoutSeconds = $Script:ForensicatorAiConfig.timeout_seconds
        $Script:ForensicatorAiConfig.timeout_seconds = [Math]::Max($realTimeoutSeconds, 30)

        $probeStart = Get-Date
        $probeResult = Invoke-ForensicatorAiCompletion -Prompt "Reply with exactly the single word: OK"
        $probeMs = [Math]::Round(((Get-Date) - $probeStart).TotalMilliseconds)

        $Script:ForensicatorAiConfig.timeout_seconds = $realTimeoutSeconds

        if ($probeResult -and $probeResult.Trim()) {
            Write-Host "[✓] Forensicator AI : Online — $providerLabel responded in ${probeMs}ms. Findings will include AI verdicts this run." -ForegroundColor Green
        } else {
            Write-Host "[!] Forensicator AI : Enabled but unreachable — $providerLabel did not respond (base_url: $($Script:ForensicatorAiConfig.base_url))." -ForegroundColor Red
            Write-Host "[!] Forensicator AI : Findings will NOT include AI verdicts this run. If the endpoint is reachable, this can also mean the model was still loading into memory (first request after idle) — try again or check $($Script:ForensicatorAiConfig.provider) logs on the host." -ForegroundColor Red
        }
    }
}
catch {
    Write-Host "[!] Forensicator AI : Status check failed ($($_.Exception.Message)) — continuing without it." -ForegroundColor DarkGray
}

Write-Host ""
Write-Host ""



if ($PSVersionTable.PSVersion.Major -lt 6) {
    Write-Host -ForegroundColor Yellow "Hold on one sec.."
    Write-Host ""
    Write-Host -ForegroundColor Yellow "====================================================="
    Write-Host -ForegroundColor Yellow "[!] Running on Windows PowerShell $($PSVersionTable.PSVersion) (PS5)"
    Write-Host -ForegroundColor Yellow "[!] Forensicator is developed and tested primarily on PowerShell 7."
    Write-Host -ForegroundColor Yellow "[!] The generated HTML report may show some instability on PS5"
    Write-Host -ForegroundColor Yellow "[!] (missing sections, formatting issues, or partial rendering)."
    Write-Host -ForegroundColor Yellow "[!] The underlying JSON findings under investigation\ are collected"
    Write-Host -ForegroundColor Yellow "[!] the same way on both versions and remain fully reliable"
    Write-Host -ForegroundColor Yellow "[!] regardless of how the HTML report renders."
    Write-Host -ForegroundColor Yellow "[!] For the most reliable report output, consider running this"
    Write-Host -ForegroundColor Yellow "[!] script with PowerShell 7 if available."
    Write-Host -ForegroundColor Yellow "====================================================="
    Write-Host ''
}


#################################################
##region Functions for Version Check and Update##
#################################################
##################################################
#region            Self Update                   #
##################################################

if ($UPDATE) {

    Write-Host -ForegroundColor DarkCyan "[*] Checking for updates..."

    if ($PSVersionTable.PSVersion.Major -lt 6) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        } catch {}
    }

    $updatedFolder = Join-Path $PSScriptRoot "Updated"

    if (-not (Test-Path $updatedFolder)) {
        New-Item -ItemType Directory -Path $updatedFolder | Out-Null
    }

    try {

        $remoteVersion = (
            Invoke-RestMethod `
                -Uri $rawUrl `
                -TimeoutSec 5 `
                -ErrorAction Stop
        ).Trim()

    }
    catch {
        Write-Host -ForegroundColor Red "[!] Unable to contact GitHub."
        Write-Host -ForegroundColor Red "    $($_.Exception.Message)"
        return
    }

    if ([version]$remoteVersion -le [version]$localVersion) {

        Write-Host -ForegroundColor Green "[*] You already have the latest version ($localVersion)."

        Remove-Item $updatedFolder -Recurse -Force -ErrorAction SilentlyContinue

        return
    }

    Write-Host ""
    Write-Host -ForegroundColor Yellow "[!] New version detected!"
    Write-Host -ForegroundColor Yellow "    Current : $localVersion"
    Write-Host -ForegroundColor Green  "    Latest  : $remoteVersion"
    Write-Host ""

    $zipUrl  = "https://github.com/Johnng007/Live-Forensicator/archive/refs/heads/main.zip"
    $zipFile = Join-Path $updatedFolder "Live-Forensicator-main.zip"

    try {

        Write-Host -ForegroundColor DarkCyan "[*] Downloading update..."

        Invoke-WebRequest `
            -Uri $zipUrl `
            -OutFile $zipFile `
            -TimeoutSec 30 `
            -ErrorAction Stop

        Write-Host -ForegroundColor DarkCyan "[*] Extracting..."

        Expand-Archive `
            -Path $zipFile `
            -DestinationPath $updatedFolder `
            -Force

        Remove-Item $zipFile -Force

        Write-Host ""
        Write-Host -ForegroundColor Green "[✓] Update downloaded successfully."
        Write-Host -ForegroundColor Cyan  "    Location: $updatedFolder"
        Write-Host ""

    }
    catch {

        Write-Host -ForegroundColor Red "[!] Failed to download the update."
        Write-Host -ForegroundColor Red "    $($_.Exception.Message)"
    }

    return
}
#endregion

##################################################
#region    ARTIFACT DECRYPTION SWITCH            #
##################################################

function Unprotect-FileNative {
    param(
        [string]$FilePath,
        [string]$KeyB64,
        [string]$Suffix = ".forensicator"
    )

    if(-not $FilePath.EndsWith($Suffix)){
        Write-ForensicLog -Fore Yellow "[!] $FilePath does not have expected suffix $Suffix" -Level WARN -Section "CRYPT"
        return
    }

    $outPath  = $FilePath -replace [regex]::Escape($Suffix),''
    $password = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($KeyB64))

    try{
        $inStream = [System.IO.File]::OpenRead($FilePath)

        # Read the 16-byte salt written during encryption
        $salt = [byte[]]::new(16)
        [void]$inStream.Read($salt, 0, 16)

        $pbkdf2   = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
                        $password, $salt, 100000,
                        [System.Security.Cryptography.HashAlgorithmName]::SHA256
                    )
        $keyBytes = $pbkdf2.GetBytes(32)
        $ivBytes  = $pbkdf2.GetBytes(16)
        $pbkdf2.Dispose()

        $aes         = [System.Security.Cryptography.AesManaged]::new()
        $aes.Key     = $keyBytes
        $aes.IV      = $ivBytes
        $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7

        $decryptor    = $aes.CreateDecryptor()
        $outStream    = [System.IO.File]::Create($outPath)
        $cryptoStream = [System.Security.Cryptography.CryptoStream]::new(
                            $inStream,
                            $decryptor,
                            [System.Security.Cryptography.CryptoStreamMode]::Read
                        )
        $cryptoStream.CopyTo($outStream)
    }
    catch{
        # Clean up incomplete output file if decryption failed
        # Most likely cause is a wrong key
        if($outStream){ $outStream.Dispose() }
        if(Test-Path $outPath){ Remove-Item $outPath -Force }
        throw
    }
    finally{
        if($cryptoStream){ $cryptoStream.Dispose() }
        if($outStream)   { $outStream.Dispose()    }
        if($inStream)    { $inStream.Dispose()     }
        if($decryptor)   { $decryptor.Dispose()    }
        if($aes)         { $aes.Dispose()          }
    }

    if(Test-Path $outPath){
        Remove-Item $FilePath -Force
    }
}




#endregion 


##################################################
#region             USAGE                        #
##################################################

if ($USAGE) {
	
  Write-Host ''
  Write-Host -ForegroundColor Cyan 'SAMPLE FORESNSICATOR USAGE'
  Write-Host ''
  Write-Host -ForegroundColor DarkCyan 'Note: This may not be up to date please check github'
  Write-Host ''
  Write-Host -ForegroundColor DarkCyan '[*] .\Forensicator.ps1   This runs the Basic checks on a system.'
  Write-Host ''
  Write-Host -ForegroundColor Cyan 'FLAGS'
  Write-Host -ForegroundColor Cyan 'The below sample flags can be added to the Basic Usage'
  Write-Host ''
  Write-Host -ForegroundColor DarkCyan '[*] -EVTX EVTX               Export every event log channel as raw .evtx (plus archived logs), and the logChannels.channels list as Core-ready Event XML'
  Write-Host -ForegroundColor Cyan "[!] richer channel list is analyst-configurable via config.json: logChannels.channels"
  Write-Host -ForegroundColor DarkCyan '[*] -WEBLOGS WEBLOGS         Also grab Web Logs.'
  Write-Host -ForegroundColor DarkCyan '[*] -PCAP PCAP               Run network tracing and capture PCAP for 120seconds'
  Write-Host -ForegroundColor Cyan "[!] requires the etl2pcapng file in share folder"
  Write-Host -ForegroundColor DarkCyan '[*] -RAM RAM                 Extract RAM Dump'
  Write-Host -ForegroundColor Cyan "[!] requires the winpmem file in share folder"
  Write-Host -ForegroundColor DarkCyan '[*] -WINARTIFACTS WINARTIFACTS   Collect Windows and application artifacts, including scheduled task XML, PCA, SetupAPI, User Access Logging, browser databases and WebCache, RDP bitmap cache, PowerShell transcripts, OpenSSH, hosts/firewall logs, WLAN profiles, SCCM logs, WSL, cloud metadata, AV/remote-access logs, Notepad recovery state, and a SHA-256 collection manifest'
  Write-Host -ForegroundColor Cyan "[!] uses a Volume Shadow Copy snapshot to read locked registry hives, Windows.edb, and wpndatabase.db"
  Write-Host -ForegroundColor DarkCyan '[*] -ENCRYPTED ENCRYPTED     Encrypts Artifacts after collecting them'
  Write-Host -ForegroundColor DarkCyan '[*] -UPLOAD AWS              Uploads the collection when the run ends: AWS, CLOUDFLARE or CORE (several: CLOUDFLARE,CORE)'
  Write-Host -ForegroundColor Cyan "[!] uploads take short-lived credentials only: for AWS/CLOUDFLARE make them with New-ForensicatorUploadCredential.ps1 on your own machine; for CORE make an upload token on the case page"
  Write-Host -ForegroundColor Cyan "[!] destinations are set in config.json (upload.destinations), credentials never are; upload.enabled=true uploads without the flag"
  Write-Host -ForegroundColor Cyan "[!] with -ENCRYPTED, the decryption key is uploaded too, as <HOSTNAME>_decryption-key.txt (or to upload.key_destination)"
  Write-Host -ForegroundColor DarkCyan '[*] -UPLOADFOLDER "D:\Images,E:\Logs"   Also uploads these folders or files (disk images, application logs...) with the collection'
  Write-Host -ForegroundColor Cyan "[!] needs -UPLOAD or upload.enabled; also settable as upload.additional_folders in config.json; uploaded as they are (not encrypted)"
  Write-Host -ForegroundColor DarkCyan '[*] .\Forensicator.ps1 -UPLOADONLY UPLOADONLY -UPLOAD AWS   Finishes an interrupted upload of the last run (no collection); files already there are skipped'
  Write-Host -ForegroundColor Cyan "[!] -UPLOADONLY <output folder> for another folder, e.g. one copied from another host"
  Write-Host -ForegroundColor DarkCyan '[*] -HASHCHECK HASHCHECK     Check executable hashes for latest malware'
  Write-Host -ForegroundColor DarkCyan ''
  Write-Host -ForegroundColor DarkCyan 'SWITCHES' 
  Write-Host -ForegroundColor DarkCyan ''
  Write-Host -ForegroundColor DarkCyan '[*] .\Forensicator.ps1 -VERSION           This checks the version of Foresicator you have'
  Write-Host -ForegroundColor DarkCyan '[*] .\Forensicator.ps1 -UPDATE            This checks for and updates your copy of Forensicator'
  Write-Host -ForegroundColor DarkCyan '[*] .\Forensicator.ps1 -DECRYPT DECRYPT   This decrypts a Foresicator encrypted Artifact'
  Write-Host -ForegroundColor DarkCyan '[*] .\Forensicator.ps1 -USAGE             Prints this help file'
  Write-Host -ForegroundColor Cyan '[!] Stay up to date with usage options by visiting https://forensicator.io'

  exit 0
}
else {
	
}

#endregion 

Write-Host "[✓] Initializing logging..." -ForegroundColor Green
[System.Threading.Thread]::Sleep(150)

#############################################################################################################
#region   LOGGING INITIALISATION
#############################################################################################################

$LogFolder    = "$PSScriptRoot\LOGS"
$LogTimestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$LogFile      = "$LogFolder\$env:COMPUTERNAME`_$LogTimestamp.log"

New-Item $LogFolder -ItemType Directory -ErrorAction SilentlyContinue | Out-Null

$script:LogEntries = [System.Collections.Generic.List[PSCustomObject]]::new()
$script:ErrorCount = 0

# ---------------------------------------------------------
# DEFINE ALL FUNCTIONS FIRST before any execution code
# ---------------------------------------------------------
function Write-ForensicLog {
    param(
        [string]$Message,
        [ValidateSet("INFO","WARN","ERROR","CRITICAL","SUCCESS","FINDING")]
        [string]$Level   = "INFO",
        [string]$Section = "",
        [string]$Detail  = ""
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $script:LogEntries.Add([PSCustomObject]@{
        Timestamp = $timestamp
        Level     = $Level
        Section   = $Section
        Message   = $Message
        Detail    = $Detail
        Host      = $env:COMPUTERNAME
        User      = $env:USERNAME
    })

    $color = switch($Level){
        "INFO"     { "DarkCyan" }
        "WARN"     { "Yellow"   }
        "ERROR"    { "Red"      }
        "CRITICAL" { "Magenta"  }
        "SUCCESS"  { "Green"    }
        "FINDING"  { "Cyan"     }
        default    { "White"    }
    }

    Write-Host -ForegroundColor $color "[$timestamp][$Level]$(if($Section){" [$Section]"}) $Message$(if($Detail){" | $Detail"})"
    #Write-Host -ForegroundColor $color "$(if($Section){" [$Section]"}) $Message$(if($Detail){" | $Detail"})"
}

function Save-ForensicLogs {
    if($script:LogEntries.Count -eq 0){ return }

    try{
        $script:LogEntries | ConvertTo-Json -Depth 3 |
            Out-File "$LogFolder\$env:COMPUTERNAME`_$LogTimestamp`_structured.json" -Encoding UTF8

        $script:LogEntries | Export-Csv `
            "$LogFolder\$env:COMPUTERNAME`_$LogTimestamp`_structured.csv" `
            -NoTypeInformation -Encoding UTF8

        $findings = $script:LogEntries |
                    Where-Object { $_.Level -in @("FINDING","CRITICAL","ERROR") }

        $scripterror = $script:LogEntries |
                    Where-Object { $_.Level -in @("CRITICAL","ERROR") }

        if($findings.Count -gt 0){
            $findings | Export-Csv `
                "$LogFolder\$env:COMPUTERNAME`_$LogTimestamp`_findings_only.csv" `
                -NoTypeInformation -Encoding UTF8
        }

        Write-Host "[!] Logs saved to $LogFolder" -ForegroundColor Cyan
        Write-Host "[!] Total entries  : $($script:LogEntries.Count)" -ForegroundColor Cyan
        Write-Host "[!] Findings: $($findings.Count)" -ForegroundColor Cyan
        Write-Host "[!] Errors: $($scripterror.Count)" -ForegroundColor Cyan
        Write-Host "[!] System errors  : $($script:ErrorCount)" -ForegroundColor Cyan
    }
    catch{
        Write-Warning "[!] Could not save structured logs: $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------
# NOW START TRANSCRIPT — functions are defined so catch
# block can safely call Write-ForensicLog
# ---------------------------------------------------------
Write-Host ""
try{
    Start-Transcript -Path $LogFile -Append -ErrorAction Stop
    #Write-ForensicLog "Transcript logging started: $LogFile" -Level INFO
}
catch{
    # Write-ForensicLog is now defined so this call is safe
    Write-ForensicLog "Could not start transcript: $($_.Exception.Message)" -Level WARN
}

# ---------------------------------------------------------
# GLOBAL ERROR HANDLER — Save-ForensicLogs now defined
# ---------------------------------------------------------
trap{
    $script:ErrorCount++
    Write-ForensicLog "UNHANDLED ERROR at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" -Level ERROR
    Write-ForensicLog $_.ScriptStackTrace -Level ERROR
    continue
}

Write-Host ""

# ---------------------------------------------------------
# EXIT HANDLER — Save-ForensicLogs now defined
# ---------------------------------------------------------
Register-EngineEvent -SourceIdentifier PowerShell.Exiting -Action {
    Save-ForensicLogs
} | Out-Null

Write-ForensicLog "Forensicator Initialised on $env:COMPUTERNAME as $env:USERNAME" -Level INFO -Section "INFO"

#endregion



Write-Host ""

#################################################
#region      Defining Constants                 #
#################################################

# configuration file path
$configFile = "$PSScriptRoot\config.json"

# Read and parse the configuration file. -Raw is required: Get-Content
# without it returns an array of per-line strings, and piping that into
# ConvertFrom-Json on PowerShell 7 can silently split one JSON object into
# a System.Object[] of 2+ *partial* objects (each holding a subset of the
# real top-level keys) instead of erroring — confirmed by direct testing
# against this exact config.json. Most consumers below (`$configData.sigma`,
# `$configData.ad`, etc.) still "work" by accident, because PowerShell's
# member-enumeration-over-arrays feature transparently reaches into
# whichever split element actually has that property. Initialize-
# ForensicatorAiConfig doesn't get that accidental pass: it explicitly
# checks `$ConfigData.PSObject.Properties.Name -contains 'ai'` before
# touching it (a real existence check, not a direct property read), and an
# array's own PSObject.Properties never includes 'ai' — so it always fell
# through to "disabled", regardless of the real ai.enabled value.
$configData = Get-Content $configFile -Raw | ConvertFrom-Json

# Enriched finding construction (New-ForensicatorFinding, risk scoring,
# artifact knowledge base). Dot-sourced here — after Write-ForensicLog and
# $localVersion exist, before any $Cmd_*/finding-generation region runs.
. "$PSScriptRoot\Forensicator-Share\ForensicatorFindingBuilder.ps1"

# Load config.json's optional "ai" block (off by default). Must run before
# the first New-ForensicatorFinding call so every finding this run gets a
# verdict when enabled, not just ones collected after some later point.
Initialize-ForensicatorAiConfig -ConfigData $configData

# ── Upload destinations (-UPLOAD <NAME> or upload.enabled in config.json) ──
# Checked now, not when the run ends: a destination that is missing from config.json or
# lacks credentials stops the run before collection instead of after it. Missing secrets
# are asked for here (hidden input) and kept only in memory.
$script:UploadDestinations   = @()
$script:CoreDestinations     = @()
$script:UploadKeyDestination = $null
$script:UploadExtraPaths     = @()
if ($UPLOADFOLDER -and -not ($UPLOAD -or ($configData.upload -and $configData.upload.enabled -eq $true))) {
    Write-ForensicLog "[!] -UPLOADFOLDER needs a destination: add -UPLOAD AWS (or CLOUDFLARE, CORE), or set upload.enabled in config.json. Nothing was collected." -Level ERROR -Section "UPLOAD"
    try { Stop-Transcript } catch { }
    exit 1
}
if ($UPLOAD -or ($configData.upload -and $configData.upload.enabled -eq $true)) {
    try {
        . "$PSScriptRoot\Forensicator-Share\ForensicatorUpload.ps1"
        foreach ($uploadName in (Get-ForensicatorUploadTargets -ConfigData $configData -Requested $UPLOAD)) {
            $uploadDest = Resolve-ForensicatorUploadDestination -ConfigData $configData -Name $uploadName
            # Forensicator Core gets the data through its API, not as files (see ForensicatorUpload.ps1).
            if ($uploadDest.type -eq 'core') { $script:CoreDestinations += $uploadDest } else { $script:UploadDestinations += $uploadDest }
        }
        foreach ($coreDest in $script:CoreDestinations) {
            Test-ForensicatorCore $coreDest
            Write-ForensicLog "[*] Forensicator Core at $($coreDest.url) accepted the upload token" -Level SUCCESS -Section "UPLOAD"
        }
        if (($ENCRYPTED -or $UPLOADONLY) -and $configData.upload.key_destination) {
            $script:UploadKeyDestination = Resolve-ForensicatorUploadDestination -ConfigData $configData -Name $configData.upload.key_destination
        }
        # A resumed upload sends what its manifest lists, nothing else.
        if (-not $UPLOADONLY) { $script:UploadExtraPaths = @(Get-ForensicatorUploadExtraPaths -ConfigData $configData -Requested $UPLOADFOLDER) }
        if ($script:UploadExtraPaths.Count -gt 0 -and $script:UploadDestinations.Count -eq 0) {
            throw 'additional folders (-UPLOADFOLDER, upload.additional_folders) go to storage destinations only; Forensicator Core does not take them. Add one, e.g. -UPLOAD CORE,CLOUDFLARE.'
        }
        if ($script:UploadExtraPaths.Count -gt 0) {
            Write-ForensicLog "[*] Additional folders to upload with it: $($script:UploadExtraPaths -join ', ')" -Level INFO -Section "UPLOAD" -Detail "uploaded as they are, not encrypted"
        }
        if ($script:UploadDestinations.Count -gt 0 -and -not $UPLOADONLY) {
            Write-ForensicLog "[*] The collection will be uploaded to $(($script:UploadDestinations | ForEach-Object { $_.name.ToUpper() }) -join ', ') when the run ends" -Level INFO -Section "UPLOAD"
        }
        if ($script:CoreDestinations.Count -gt 0 -and -not $UPLOADONLY) {
            Write-ForensicLog "[*] The findings and raw artifacts will be sent to Forensicator Core when the run ends$(if ($ENCRYPTED) { ', before the collection is encrypted' })" -Level INFO -Section "UPLOAD"
        }
    }
    catch {
        Write-ForensicLog "[!] Upload is not set up: $($_.Exception.Message)" -Level ERROR -Section "UPLOAD"
        Write-ForensicLog "[!] Fix the upload setup (config.json, and the credentials set in this window), or run without -UPLOAD. Nothing was collected." -Level ERROR -Section "UPLOAD"
        try { Stop-Transcript } catch { }
        exit 1
    }
}

# ── -UPLOADONLY: finish an interrupted upload, without collecting anything ──
# Uses the manifest the earlier run left in its output folder, so the files, their hashes, the
# remote folder and the receipt are the same; files already on a destination are skipped.
if ($UPLOADONLY) {
    $resumeOk = $false
    $coreOk = $true
    try {
        if ($script:UploadDestinations.Count -eq 0 -and $script:CoreDestinations.Count -eq 0) { throw "-UPLOADONLY needs a destination: add -UPLOAD AWS (or CLOUDFLARE, CORE), or set upload.enabled in config.json." }
        if ($UPLOADFOLDER) { Write-ForensicLog "[!] -UPLOADFOLDER is ignored with -UPLOADONLY: the manifest decides what is uploaded" -Level WARN -Section "UPLOAD" }
        $resumeDir = if ($UPLOADONLY -match '^(?i)(uploadonly|true|last)$') { "$PSScriptRoot\$env:COMPUTERNAME" } else { $UPLOADONLY }

        # Forensicator Core: what it does not have yet, from the collection itself.
        if ($script:CoreDestinations.Count -gt 0) {
            if (-not (Test-Path -LiteralPath (Join-Path $resumeDir 'investigation')) -and (Get-ChildItem -LiteralPath $resumeDir -Filter '*.forensicator' -File -ErrorAction SilentlyContinue)) {
                Write-ForensicLog "[!] Not sent to Forensicator Core: the collection in $resumeDir is encrypted. Decrypt it and upload investigation.zip and the WindowsArtifacts folder in Core's web interface." -Level ERROR -Section "UPLOAD"
                $coreOk = $false
            } else {
                $im = $null
                try { $im = Get-Content -LiteralPath (Join-Path $resumeDir 'investigation\metadata.json') -Raw | ConvertFrom-Json } catch { }
                $coreHost = if ($im -and $im.hostname) { $im.hostname } else { Split-Path $resumeDir -Leaf }
                $coreCase = @{ reference = $(if ($im) { $im.investigation_id }); title = $(if ($im) { $im.title }); hostname = $coreHost; operator = $(if ($im) { $im.operator }) }
                $coreMeta = [ordered]@{
                    case = $coreCase.reference; title = $coreCase.title; operator = $coreCase.operator; hostname = $coreHost
                    collector = 'Live Forensicator (Windows)'; collector_version = $(if ($im) { $im.collector_version })
                    collection_start_time = $(if ($im) { $im.collection_start_time }); collection_end_time = $(if ($im) { $im.collection_end_time })
                    resumed_by = "$env:USERDOMAIN\$env:USERNAME"
                }
                foreach ($coreDest in $script:CoreDestinations) {
                    if (-not (Invoke-ForensicatorCoreUpload -Dest $coreDest -HostFolder $resumeDir -Case $coreCase -Metadata $coreMeta)) { $coreOk = $false }
                }
            }
            $resumeOk = $coreOk
        }

        if ($script:UploadDestinations.Count -gt 0) {
            $resumeManifest = Join-Path $resumeDir 'upload-manifest.json'
            if (-not (Test-Path -LiteralPath $resumeManifest)) {
                throw "No upload-manifest.json in $resumeDir. -UPLOADONLY finishes an upload that a run with -UPLOAD prepared."
            }
            $m = Read-ForensicatorUploadManifest $resumeManifest
            Write-ForensicLog "[*] Resuming the upload of $($m.hostname), case $($m.case), prepared $($m.manifest_created)" -Level INFO -Section "UPLOAD"
            # The same check as before a collection, on the folder the manifest names.
            $resumeDests = @($script:UploadDestinations) + @($script:UploadKeyDestination | Where-Object { $_ })
            foreach ($resumeDest in ($resumeDests | Group-Object name | ForEach-Object { $_.Group[0] })) {
                Test-ForensicatorUploadDestination -Dest $resumeDest -Prefix $m.remote_path
            }
            $resumeKey = $null
            if ($m.encrypted -and $m.decryption_key_sha256 -and $configData.upload.upload_decryption_key -ne $false) {
                $keyTxt = Get-Content -LiteralPath "$PSScriptRoot\key.txt" -Raw -ErrorAction SilentlyContinue
                if ($keyTxt -match 'KEY IS:\s*(\S+)' -and (Get-ForensicatorKeyFingerprint $Matches[1]) -eq $m.decryption_key_sha256) {
                    $resumeKey = New-ForensicatorKeyFile -KeyB64 $Matches[1] -Manifest $m
                } else {
                    Write-ForensicLog "[!] The decryption key is not uploaded: $PSScriptRoot\key.txt does not hold this archive's key" -Level WARN -Section "UPLOAD"
                }
            }
            try {
                $resumeOk = (Invoke-ForensicatorUploadSet -Destinations $script:UploadDestinations -KeyDestination $script:UploadKeyDestination -ManifestPath $resumeManifest -KeyEntry $resumeKey) -and $coreOk
            } finally {
                if ($resumeKey) { Remove-Item -LiteralPath $resumeKey.Path -Force -ErrorAction SilentlyContinue }
            }
        }
    }
    catch {
        Write-ForensicLog "[!] Upload not resumed: $($_.Exception.Message)" -Level ERROR -Section "UPLOAD"
    }
    try { Stop-Transcript } catch { }
    if ($resumeOk) { exit 0 } else { exit 1 }
}

$Hostname = $env:computername

# ── Safe defaults for JS data globals — overwritten later after data collection ──
# Using $script: scope so they are visible inside the HTMLFiles function's here-string.
$script:sigmaJsonSafe      = '[]'
$script:hashJsonSafe       = '[]'
$script:iocJsonSafe        = '[]'
$script:evtlogCountsJson   = '{}'
$script:topEventIdsJson    = '{}'

#$userUID = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

#endregion



##################################################
#region             CHECK ADMIN RIGHTS           #
##################################################

Write-ForensicLog "[*] Checking for administrative rights" -Level INFO -Section "CORE"

# Function to check if running as administrator
function Test-IsAdministrator {
  $currentUser = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  $isAdmin = $currentUser.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  $isDomainAdmin = $currentUser.IsInRole("Domain Admins")
  return $isAdmin -or $isDomainAdmin
}

# Check if running as administrator
if (-not (Test-IsAdministrator)) {
  Write-ForensicLog "[!] Forensicator is not running with admin rights" -Level WARN -Section "CORE"
  Write-ForensicLog "[!] To get the best of results, please run as an admin!" -Level WARN -Section "CORE"

}
else {
  Write-ForensicLog "[!] Forensicator is running with admin rights" -Level SUCCESS -Section "CORE"
}

#endregion

Write-ForensicLog ""

##################################################
#region      Check if the share folder exists    #
##################################################

Write-ForensicLog "[*] Checking for Forensicator-Share folder" -Level INFO -Section "CORE"

$Folder = 'Forensicator-Share'

if (Test-Path -Path $Folder) {

  Write-ForensicLog "[!] Great, You have the Forensicator-Share folder" -Level SUCCESS -Section "CORE"
}
else {
  Write-ForensicLog "[!] Forensicator-Share folder not found, some flags and functions will not work! use the -UPDATE flag to import the complete Arsenal.." -Level WARN -Section "CORE"
  Write-ForensicLog "[!] Moving on...." -Level INFO -Section "CORE"
}

#endregion
Write-Host ""
Write-Host "[✓] Starting forensic acquisition..." -ForegroundColor Green
Write-Host ""

Write-Host ""

#######################################################################
#region PARAMETER SETTINGS  ###########################################
#######################################################################

#FOR OPERATOR

if ($OPERATOR) {
   
  $Handler = $OPERATOR
   
} 
else {
	
  $Handler = Read-Host -Prompt 'Enter Investigator Name'	

}

#FOR CASE REFERENCE
if ($CASE) {
   
  $CASENO = $CASE
   
} 
else {
	
  $CASENO = Read-Host -Prompt 'Enter Case Reference'

}

#EXHIBIT REFERENCE
if ($TITLE) {
   
  $CaseTitle = $TITLE
   
} 
else {
	
  $CaseTitle = Read-Host -Prompt 'Enter Investigation Title'

}

#LOCATION
if ($LOCATION) {
   
  $Loc = $LOCATION
   
} 
else {
	
  $Loc = Read-Host -Prompt 'Enter examination location'

}

#DESCRIPTION
if ($DEVICE) {
   
  $Device = $DEVICE
   
} 
else {
	
  $Device = Read-Host -Prompt 'Enter description of device e.g. "Asus Laptop"'

}


#endregion

Write-Host ""



if($DECRYPT){

    $DefaultPath = "$PSScriptRoot\$env:COMPUTERNAME\"

    # Determine target path — check default location first
    if(Test-Path $DefaultPath){
        $forensicatorFiles = Get-ChildItem $DefaultPath -Filter "*.forensicator" -ErrorAction SilentlyContinue
    }

    if(-not $forensicatorFiles){
        Write-ForensicLog "[!] Cannot find encrypted file in default location." -Level WARN -Section "CRYPT"
        $TargetPath = Read-Host -Prompt "Enter full path to folder containing the encrypted file"

        # Validate the provided path exists and contains .forensicator files
        if(-not (Test-Path $TargetPath)){
            Write-ForensicLog "[!] Path does not exist: $TargetPath" -Level ERROR -Section "CRYPT"
            exit 1
        }

        $forensicatorFiles = Get-ChildItem "$TargetPath\*" -Filter "*.forensicator" -Recurse -Force |
                             Where-Object { -not $_.PSIsContainer }

        if(-not $forensicatorFiles){
            Write-ForensicLog "[!] No .forensicator files found in: $TargetPath" -Level ERROR -Section "CRYPT"
            exit 1
        }
    }
    else{
        $TargetPath = $DefaultPath
    }

    # Prompt for key
    $KeyInput = Read-Host -Prompt "Enter Decryption Key"

    if([string]::IsNullOrWhiteSpace($KeyInput)){
        Write-ForensicLog "[!] No key provided — aborting" -Level ERROR -Section "CRYPT"
        exit 1
    }

    # Validate key is valid Base64 before attempting decryption
    try{
        [void][Convert]::FromBase64String($KeyInput)
    }
    catch{
        Write-ForensicLog "[!] Key does not appear to be valid Base64 — check your key.txt" -Level ERROR -Section "CRYPT"
        exit 1
    }

    # Gather all .forensicator files under the target path
    $FilesToDecrypt = Get-ChildItem -Path "$TargetPath\*" `
                                    -Filter "*.forensicator" `
                                    -Recurse -Force |
                      Where-Object { -not $_.PSIsContainer }

    $total    = $FilesToDecrypt.Count
    $success  = 0
    $failed   = 0

    Write-ForensicLog "[*] Found $total file(s) to decrypt"

    foreach($file in $FilesToDecrypt){
        Write-ForensicLog "Decrypting $($file.Name)..."
        try{
            Unprotect-FileNative -FilePath $file.FullName -KeyB64 $KeyInput
            $success++
        }
        catch{
            Write-ForensicLog "[!] Failed to decrypt $($file.Name) — wrong key or corrupted file" -Level ERROR -Section "CRYPT"
            Write-ForensicLog "    $($_.Exception.Message)" -Level ERROR -Section "CRYPT"
            $failed++
        }
    }

    Write-ForensicLog "[!] Decryption complete — $success succeeded, $failed failed" -Level INFO -Section "CRYPT"

    exit 0
}
else{

}





#Write-ForensicLog "[*] Starting Forensicator on $env:COMPUTERNAME with parameters: Handler=$Handler, Case=$CASENO, Title=$Ref, Location=$Loc, Description=$Des" -Level INFO -Section "CORE"

# ── Upload: check the S3/R2 destinations, still before anything is collected ──
# Here and not with the rest of the upload setup, because the collection's folder is built from
# the case reference, known only now. Each bucket must answer and accept a test upload to this
# collection's own folder (see Test-ForensicatorUploadDestination), so a missing bucket, a wrong
# region, or credentials expired or made for another case or host stop the run now, not at the end.
if ($script:UploadDestinations.Count -gt 0) {
    try {
        $preflightPrefix = Get-ForensicatorUploadPrefix -ConfigData $configData -Values @{
            case = $CASENO; hostname = $env:COMPUTERNAME; operator = $Handler
            timestamp = $LogTimestamp; date = (Get-Date -Format 'yyyy-MM-dd')
        }
        $preflightDests = @($script:UploadDestinations) + @($script:UploadKeyDestination | Where-Object { $_ })
        foreach ($preflightDest in ($preflightDests | Group-Object name | ForEach-Object { $_.Group[0] })) {
            Test-ForensicatorUploadDestination -Dest $preflightDest -Prefix $preflightPrefix
        }
    }
    catch {
        Write-ForensicLog "[!] Upload destination check failed: $($_.Exception.Message)" -Level ERROR -Section "UPLOAD"
        Write-ForensicLog "[!] Fix it, or run without -UPLOAD. Nothing was collected." -Level ERROR -Section "UPLOAD"
        try { Stop-Transcript } catch { }
        exit 1
    }
}


$ForensicatorDateFormat = "yyyy'-'MM'-'dd HH':'mm':'ss"

$ForensicatorStartTime = Get-Date -Format $ForensicatorDateFormat

# creating a directory to store all data for this host
mkdir "$PSScriptRoot\$env:COMPUTERNAME" -Force | Out-Null

#creating report folder
mkdir "$PSScriptRoot\$env:COMPUTERNAME\reports" -Force | Out-Null

# creating a directory to store the JSON files of this host
mkdir "$PSScriptRoot\$env:COMPUTERNAME\investigation" -Force | Out-Null

# creating a directory to store the artifacts files of this host
mkdir "$PSScriptRoot\$env:COMPUTERNAME\artifacts" -Force | Out-Null

# Moving to the new folder
#Set-Location $env:computername


# Setting index output file
$HTMLFiles = "$PSScriptRoot\$env:COMPUTERNAME\reports\index.html"


##################################################
#region Network Information and Settings         #
##################################################

Write-ForensicLog "[*] Gathering Network & Network Settings" -Level INFO -Section "NETWORK"

# creating a directory to store the Network Information JSON files of this host
mkdir "$PSScriptRoot\$env:COMPUTERNAME\investigation\network" -Force | Out-Null

# ============================================
# Forensicator - DNS Cache Finding Collector
# ============================================

#Gets DNS cache. Replaces ipconfig /displaydns
$Cmd_DnsCache = @{
    Display = 'Get-DnsClientCache | Select-Object Entry, Name, Status, TimeToLive, Data'
    Action  = {
        Get-DnsClientCache | Select-Object `
            Entry,
            Name,
            Status,
            TimeToLive,
            Data
    }
}

$DNSCache = & $Cmd_DnsCache.Action

# ---------------------------------------------------
# 2. CREATE STRUCTURED FINDING OBJECT
# ---------------------------------------------------

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $DNSCache) {
    $Evidence.Add(@{
        entry  = $Entry.Entry
        name   = $Entry.Name
        status = $Entry.Status
        ttl    = $Entry.TimeToLive
        data   = $Entry.Data
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "dns-cache" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\dns-cache-finding.json"

$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

#Write-ForensicLog "[!] DNS Cache JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.entry)</td>")
    [void]$sb.Append("<td>$($Item.name)</td>")
    [void]$sb.Append("<td>$($Item.status)</td>")
    [void]$sb.Append("<td>$($Item.ttl)</td>")
    [void]$sb.Append("<td>$($Item.data)</td>")
    [void]$sb.Append("</tr>")
}
$DNSCacheFragment = $sb.ToString()

# ============================================
# Forensicator - Network Adapter Finding Collector
# ============================================

# Replaces ipconfig /all and network adapter details
$Cmd_NetworkAdapter = @{
    Display = 'Get-CimInstance -Class Win32_NetworkAdapter | Select-Object AdapterType, ProductName, Description, MACAddress, Availability, NetConnectionStatus, NetEnabled, PhysicalAdapter'
    Action  = { Get-CimInstance -Class Win32_NetworkAdapter | Select-Object -Property AdapterType, ProductName, Description, MACAddress, Availability, NetconnectionStatus, NetEnabled, PhysicalAdapter }
}

$NetworkAdapter = & $Cmd_NetworkAdapter.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $NetworkAdapter) {
    $Evidence.Add(@{
        adapter_type          = $Entry.AdapterType
        product_name          = $Entry.ProductName
        description           = $Entry.Description
        mac_address           = $Entry.MACAddress
        availability          = $Entry.Availability
        net_connection_status = $Entry.NetconnectionStatus
        net_enabled           = $Entry.NetEnabled
        physical_adapter      = $Entry.PhysicalAdapter
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "net-adapter" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\net-adapter-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Network Adapter JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.adapter_type)</td>")
    [void]$sb.Append("<td>$($Item.product_name)</td>")
    [void]$sb.Append("<td>$($Item.description)</td>")
    [void]$sb.Append("<td>$($Item.mac_address)</td>")
    [void]$sb.Append("<td>$($Item.availability)</td>")
    [void]$sb.Append("<td>$($Item.net_connection_status)</td>")
    [void]$sb.Append("<td>$($Item.net_enabled)</td>")
    [void]$sb.Append("<td>$($Item.physical_adapter)</td>")
    [void]$sb.Append("</tr>")
}
$NetworkAdapterFragment = $sb.ToString()

# ============================================
# Forensicator - IP Configuration Finding Collector
# ============================================

#Replaces ipconfig:
$Cmd_IPConfiguration = @{
    Display = "Get-CimInstance Win32_NetworkAdapterConfiguration | Select-Object Description, @{Name='IpAddress';Expression={`$_.IpAddress -join '; '}}, @{Name='IpSubnet';Expression={`$_.IpSubnet -join '; '}}, MACAddress, @{Name='DefaultIPGateway';Expression={`$_.DefaultIPGateway -join '; '}}, DNSDomain, DNSHostName, DHCPEnabled, ServiceName"
    Action  = { Get-CimInstance Win32_NetworkAdapterConfiguration | Select-Object Description, @{Name='IpAddress';Expression={$_.IpAddress -join '; '}}, @{Name='IpSubnet';Expression={$_.IpSubnet -join '; '}}, MACAddress, @{Name='DefaultIPGateway';Expression={$_.DefaultIPGateway -join '; '}}, DNSDomain, DNSHostName, DHCPEnabled, ServiceName }
}

$IPConfiguration = & $Cmd_IPConfiguration.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $IPConfiguration) {
    $Evidence.Add(@{
        description  = $Entry.Description
        mac_address  = $Entry.MACAddress
        dns_domain   = $Entry.DNSDomain
        dns_hostname = $Entry.DNSHostName
        dhcp_enabled = $Entry.DHCPEnabled
        service_name = $Entry.ServiceName
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "ip-config" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\ip-config-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] IP Configuration JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.description)</td>")
    [void]$sb.Append("<td>$($Item.mac_address)</td>")
    [void]$sb.Append("<td>$($Item.dns_domain)</td>")
    [void]$sb.Append("<td>$($Item.dns_hostname)</td>")
    [void]$sb.Append("<td>$($Item.dhcp_enabled)</td>")
    [void]$sb.Append("<td>$($Item.service_name)</td>")
    [void]$sb.Append("</tr>")
}
$IPConfigurationFragment = $sb.ToString()

# ============================================
# Forensicator - Net IP Address Finding Collector
# ============================================

# Gets IP Address details. Replaces ipconfig and Get-NetIPAddress
$Cmd_NetIPAddress = @{
    Display = 'Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch "^(127\.|169\.254)" } | Select-Object InterfaceAlias, IPAddress, @{Name="Status";Expression={(Get-NetAdapter -InterfaceIndex $_.InterfaceIndex).Status}}, @{Name="LinkSpeed";Expression={(Get-NetAdapter -InterfaceIndex $_.InterfaceIndex).LinkSpeed}}'
}

$NetIPAddress = foreach ($ip in Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.IPAddress -notmatch "^(127\.|169\.254)"
}) {

    $adapter = Get-NetAdapter -InterfaceIndex $ip.InterfaceIndex -ErrorAction SilentlyContinue

    [PSCustomObject]@{
        InterfaceAlias   = $ip.InterfaceAlias
        IPAddress        = $ip.IPAddress
        Status     = $adapter.Status
        LinkSpeed  = $adapter.LinkSpeed
    }
}

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $NetIPAddress) {
    $Evidence.Add(@{
        interface_alias = $Entry.InterfaceAlias
        ip_address      = $Entry.IPAddress
        status          = $Entry.Status
        link_speed      = $Entry.LinkSpeed
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "net-ip-address" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\net-ip-address-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Net IP Address JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.interface_alias)</td>")
    [void]$sb.Append("<td>$($Item.ip_address)</td>")
    [void]$sb.Append("<td>$($Item.status)</td>")
    [void]$sb.Append("<td>$($Item.link_speed)</td>")
    [void]$sb.Append("</tr>")
}
$NetIPAddressFragment = $sb.ToString()

# ============================================
# Forensicator - Network Connection Profiles Finding Collector
# ============================================

# Gets network profiles and network category.
$Cmd_NetConnectProfile = @{
    Display = 'Get-NetConnectionProfile | Select-Object Name, InterfaceAlias, NetworkCategory, IPV4Connectivity, IPv6Connectivity'
    Action  = { Get-NetConnectionProfile | Select-Object Name, InterfaceAlias, NetworkCategory, IPV4Connectivity, IPv6Connectivity }
}

$NetConnectProfile = & $Cmd_NetConnectProfile.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $NetConnectProfile) {
    $Evidence.Add(@{
        name              = $Entry.Name
        interface_alias   = $Entry.InterfaceAlias
        network_category  = $Entry.NetworkCategory
        ipv4_connectivity = $Entry.IPV4Connectivity
        ipv6_connectivity = $Entry.IPv6Connectivity
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "net-connect-profile" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\net-connect-profile-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Network Connection Profiles JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.name)</td>")
    [void]$sb.Append("<td>$($Item.interface_alias)</td>")
    [void]$sb.Append("<td>$($Item.network_category)</td>")
    [void]$sb.Append("<td>$($Item.ipv4_connectivity)</td>")
    [void]$sb.Append("<td>$($Item.ipv6_connectivity)</td>")
    [void]$sb.Append("</tr>")
}
$NetConnectProfileFragment = $sb.ToString()

# ============================================
# Forensicator - Network Interfaces Finding Collector
# ============================================

# Gets network adapter details.
$Cmd_NetAdapter = @{
    Display = 'Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress, LinkSpeed'
    Action  = { Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress, LinkSpeed }
}

$NetAdapter = & $Cmd_NetAdapter.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $NetAdapter) {
    $Evidence.Add(@{
        name                  = $Entry.Name
        interface_description = $Entry.InterfaceDescription
        status                = $Entry.Status
        mac_address           = $Entry.MacAddress
        link_speed            = $Entry.LinkSpeed
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "net-interface" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\net-interface-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Network Interfaces JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.name)</td>")
    [void]$sb.Append("<td>$($Item.interface_description)</td>")
    [void]$sb.Append("<td>$($Item.status)</td>")
    [void]$sb.Append("<td>$($Item.mac_address)</td>")
    [void]$sb.Append("<td>$($Item.link_speed)</td>")
    [void]$sb.Append("</tr>")
}
$NetAdapterFragment = $sb.ToString()

# ============================================
# Forensicator - ARP Cache (Net Neighbour) Finding Collector
# ============================================

#Replaces arp -a:
$Cmd_NetNeighbor = @{
    Display = 'Get-NetNeighbor | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress'
    Action  = { Get-NetNeighbor | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress }
}

$NetNeighbor = & $Cmd_NetNeighbor.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $NetNeighbor) {
    $Evidence.Add(@{
        interface_alias    = $Entry.InterfaceAlias
        ip_address         = $Entry.IPAddress
        link_layer_address = $Entry.LinkLayerAddress
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "net-neighbor" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\net-neighbor-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] ARP Cache JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.interface_alias)</td>")
    [void]$sb.Append("<td>$($Item.ip_address)</td>")
    [void]$sb.Append("<td>$($Item.link_layer_address)</td>")
    [void]$sb.Append("</tr>")
}
$NetNeighborFragment = $sb.ToString()

# ============================================
# Forensicator - TCP Connections Finding Collector
# ============================================

#Replaces netstat commands
$Cmd_NetTCPConnect = @{
    Display = "Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, @{Name='Process';Expression={(Get-Process -Id `$_.OwningProcess).ProcessName}}"
}

$tcpProcIndex = Get-Process | Group-Object Id -AsHashTable -AsString

$NetTCPConnect = foreach ($conn in Get-NetTCPConnection) {
    $gp = $tcpProcIndex["$($conn.OwningProcess)"]; if ($gp -is [Array]) { $gp = $gp[0] }
    [PSCustomObject]@{
        LocalAddress   = $conn.LocalAddress
        LocalPort      = $conn.LocalPort
        RemoteAddress  = $conn.RemoteAddress
        RemotePort     = $conn.RemotePort
        State          = $conn.State
        OwningProcess  = $conn.OwningProcess
        Process        = $gp.ProcessName
    }
}

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $NetTCPConnect) {
    $Evidence.Add(@{
        local_address  = $Entry.LocalAddress
        local_port     = $Entry.LocalPort
        remote_address = $Entry.RemoteAddress
        remote_port    = $Entry.RemotePort
        state          = $Entry.State
        owning_process = $Entry.OwningProcess
        process        = $Entry.Process
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "tcp-connections" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\tcp-connections-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] TCP Connections JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.local_address)</td>")
    [void]$sb.Append("<td>$($Item.local_port)</td>")
    [void]$sb.Append("<td>$($Item.remote_address)</td>")
    [void]$sb.Append("<td>$($Item.remote_port)</td>")
    [void]$sb.Append("<td>$($Item.state)</td>")
    [void]$sb.Append("<td>$($Item.owning_process)</td>")
    [void]$sb.Append("<td>$($Item.process)</td>")
    [void]$sb.Append("</tr>")
}
$NetTCPConnectFragment = $sb.ToString()

# ============================================
# Forensicator - Listening Ports Finding Collector
# ============================================

# Replaces netstat -an | find "LISTEN"
$Cmd_ListeningPorts = @{
    Display = "Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, State, OwningProcess, @{Name='Process';Expression={(Get-Process -Id `$_.OwningProcess).ProcessName}}"
    #Action  = { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, State, OwningProcess, @{Name='Process';Expression={(Get-Process -Id $_.OwningProcess).ProcessName}} }
}

$procIndex = Get-Process | Group-Object Id -AsHashTable -AsString

$ListeningPortsData = [System.Collections.Generic.List[object]]::new()

# TCP LISTENING
foreach ($c in Get-NetTCPConnection -State Listen) {
    $gp = $procIndex["$($c.OwningProcess)"]; if ($gp -is [Array]) { $gp = $gp[0] }
    $ListeningPortsData.Add([PSCustomObject]@{
        local_port      = $c.LocalPort
        protocol        = 'TCP'
        owning_process  = $c.OwningProcess
        process_name    = $gp.ProcessName
    })
}

# UDP (no state, but effectively listening)
foreach ($c in Get-NetUDPEndpoint) {
    $gp = $procIndex["$($c.OwningProcess)"]; if ($gp -is [Array]) { $gp = $gp[0] }
    $ListeningPortsData.Add([PSCustomObject]@{
        local_port      = $c.LocalPort
        protocol        = 'UDP'
        owning_process  = $c.OwningProcess
        process_name    = $gp.ProcessName
    })
}

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $ListeningPortsData) {
    $Evidence.Add(@{
        local_port     = $Entry.local_port
        protocol       = $Entry.protocol
        owning_process = $Entry.owning_process
        process_name   = $Entry.process_name
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "listening-ports" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\listening-ports-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Listening Ports JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr><td>$($Item.local_port)</td><td>$($Item.protocol)</td><td>$($Item.owning_process)</td><td>$($Item.process_name)</td></tr>")
}
$NetListenFragment = $sb.ToString()

# ============================================
# Forensicator - Wi-Fi Saved Passwords Finding Collector
# ============================================

#Get Wi-fi Names and Passwords
$Cmd_WlanPasswords = @{
    Display = 'netsh.exe wlan show profiles | Select-String "\:(.+)$" | ForEach-Object { $wlanname = $_.Matches.Groups[1].Value.Trim(); netsh wlan show profile name="$wlanname" key=clear } | Select-String "Key Content\W+\:(.+)$" | ForEach-Object { $wlanpass = $_.Matches.Groups[1].Value.Trim(); [PSCustomObject]@{ PROFILE_NAME = $wlanname; PASSWORD = $wlanpass } }'
    Action  = { netsh.exe wlan show profiles | Select-String "\:(.+)$" | ForEach-Object { $wlanname = $_.Matches.Groups[1].Value.Trim(); $_ } | ForEach-Object { (netsh wlan show profile name="$wlanname" key=clear) }  | Select-String 'Key Content\W+\:(.+)$' | ForEach-Object { $wlanpass = $_.Matches.Groups[1].Value.Trim(); [PSCustomObject]@{ PROFILE_NAME = $wlanname; PASSWORD = $wlanpass } } }
}

$WlanPasswords = & $Cmd_WlanPasswords.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $WlanPasswords) {
    $Evidence.Add(@{
        profile_name = $Entry.PROFILE_NAME
        password     = $Entry.PASSWORD
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "wifi-passwords" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\wifi-passwords-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Wi-Fi Passwords JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.profile_name)</td>")
    [void]$sb.Append("<td>$($Item.password)</td>")
    [void]$sb.Append("</tr>")
}
$WlanPasswordsFragment = $sb.ToString()


# ============================================
# Forensicator - Firewall Rules Finding Collector
# ============================================

#Get Firewall Information. Replaces netsh firewall show config
$Cmd_FirewallRule = @{
    Display = 'Get-NetFirewallRule | Select-Object Name, DisplayName, Description, Direction, Action, EdgeTraversalPolicy, Owner, EnforcementStatus'
    Action  = { Get-NetFirewallRule | Select-Object Name, DisplayName, Description, Direction, Action, EdgeTraversalPolicy, Owner, EnforcementStatus }
}

$FirewallRule = & $Cmd_FirewallRule.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $FirewallRule) {
    $Evidence.Add(@{
        name                  = $Entry.Name
        display_name          = $Entry.DisplayName
        description           = $Entry.Description
        direction             = $Entry.Direction
        action                = $Entry.Action
        edge_traversal_policy = $Entry.EdgeTraversalPolicy
        owner                 = $Entry.Owner
        enforcement_status    = $Entry.EnforcementStatus
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "firewall-rules" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\firewall-rules-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Firewall Rules JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.name)</td>")
    [void]$sb.Append("<td>$($Item.display_name)</td>")
    [void]$sb.Append("<td>$($Item.description)</td>")
    [void]$sb.Append("<td>$($Item.direction)</td>")
    [void]$sb.Append("<td>$($Item.action)</td>")
    [void]$sb.Append("<td>$($Item.edge_traversal_policy)</td>")
    [void]$sb.Append("<td>$($Item.owner)</td>")
    [void]$sb.Append("<td>$($Item.enforcement_status)</td>")
    [void]$sb.Append("</tr>")
}
$FirewallRuleFragment = $sb.ToString()

# ============================================
# Forensicator - Outbound SMB Sessions Finding Collector
# ============================================

#Outgoing SMB Session
$Cmd_OutboundSmbSessions = @{
    Display = 'Get-NetTCPConnection | Where-Object { $_.LocalPort -eq 445 -and $_.State -eq "Established" }'
    Action  = { Get-NetTCPConnection | Where-Object { $_.LocalPort -eq 445 -and $_.State -eq "Established" } }
}

$outboundSmbSessions = & $Cmd_OutboundSmbSessions.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $outboundSmbSessions) {
    $Evidence.Add(@{
        local_address   = $Entry.LocalAddress
        local_port      = $Entry.LocalPort
        remote_address  = $Entry.RemoteAddress
        remote_port     = $Entry.RemotePort
        state           = $Entry.State
        applied_setting = $Entry.AppliedSetting
        owning_process  = $Entry.OwningProcess
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "outbound-smb" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\outbound-smb-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Outbound SMB Sessions JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.local_address)</td>")
    [void]$sb.Append("<td>$($Item.local_port)</td>")
    [void]$sb.Append("<td>$($Item.remote_address)</td>")
    [void]$sb.Append("<td>$($Item.remote_port)</td>")
    [void]$sb.Append("<td>$($Item.state)</td>")
    [void]$sb.Append("<td>$($Item.applied_setting)</td>")
    [void]$sb.Append("<td>$($Item.owning_process)</td>")
    [void]$sb.Append("</tr>")
}
$outboundSmbSessionsFragment = $sb.ToString()

# ============================================
# Forensicator - Active SMB Sessions Finding Collector
# ============================================

#Display active samba sessions
$Cmd_SMBSessions = @{
    Display = 'Get-SmbSession -ErrorAction SilentlyContinue'
    Action  = { Get-SmbSession -ErrorAction SilentlyContinue }
}

$SMBSessions = & $Cmd_SMBSessions.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $SMBSessions) {
    $Evidence.Add(@{
        session_id           = $Entry.SessionId
        client_computer_name = $Entry.ClientComputerName
        client_user_name     = $Entry.ClientUserName
        num_opens            = $Entry.NumOpens
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "smb-sessions" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\smb-sessions-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Active SMB Sessions JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.session_id)</td>")
    [void]$sb.Append("<td>$($Item.client_computer_name)</td>")
    [void]$sb.Append("<td>$($Item.client_user_name)</td>")
    [void]$sb.Append("<td>$($Item.num_opens)</td>")
    [void]$sb.Append("</tr>")
}
$SMBSessionsFragment = $sb.ToString()

# ============================================
# Forensicator - SMB Network Shares Finding Collector
# ============================================

#Display active samba shares
$Cmd_SMBShares = @{
    Display = 'Get-SmbShare | Select-Object Description, Path, Volume'
    Action  = { Get-SmbShare | Select-Object Description, Path, Volume }
}

$SMBShares = & $Cmd_SMBShares.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $SMBShares) {
    $Evidence.Add(@{
        description = $Entry.description
        path        = $Entry.path
        volume      = $Entry.volume
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "smb-shares" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\smb-shares-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] SMB Shares JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.description)</td>")
    [void]$sb.Append("<td>$($Item.path)</td>")
    [void]$sb.Append("<td>$($Item.volume)</td>")
    [void]$sb.Append("</tr>")
}
$SMBSharesFragment = $sb.ToString()

# ============================================
# Forensicator - Network Hops Finding Collector
# ============================================

#Get IP routes to non-local destinations
$Cmd_NetHops = @{
    Display = 'Get-NetRoute | Where-Object { $_.NextHop -ne "::" } | Where-Object { $_.NextHop -ne "0.0.0.0" } | Where-Object { $_.NextHop.Substring(0,6) -ne "fe80::" }'
    Action  = { Get-NetRoute | Where-Object { $_.NextHop -ne '::' } | Where-Object { $_.NextHop -ne '0.0.0.0' } | Where-Object { $_.NextHop.SubString(0,6) -ne 'fe80::' } }
}

$NetHops = & $Cmd_NetHops.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $NetHops) {
    $Evidence.Add(@{
        if_index           = $Entry.ifIndex
        destination_prefix = $Entry.DestinationPrefix
        next_hop           = $Entry.NextHop
        route_metric       = $Entry.RouteMetric
        interface_metric   = $Entry.InterfaceMetric
        interface_alias    = $Entry.InterfaceAlias
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "net-hops" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\net-hops-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Network Hops JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.if_index)</td>")
    [void]$sb.Append("<td>$($Item.destination_prefix)</td>")
    [void]$sb.Append("<td>$($Item.next_hop)</td>")
    [void]$sb.Append("<td>$($Item.route_metric)</td>")
    [void]$sb.Append("<td>$($Item.interface_metric)</td>")
    [void]$sb.Append("<td>$($Item.interface_alias)</td>")
    [void]$sb.Append("</tr>")
}
$NetHopsFragment = $sb.ToString()

# ============================================
# Forensicator - Adapter Hops Finding Collector
# ============================================

#Get network adapters that have IP routes to non-local destinations
$Cmd_AdaptHops = @{
    Display = 'Get-NetRoute | Where-Object { $_.NextHop -ne "::" } | Where-Object { $_.NextHop -ne "0.0.0.0" } | Where-Object { $_.NextHop.Substring(0,6) -ne "fe80::" } | Get-NetAdapter'
    Action  = { Get-NetRoute | Where-Object { $_.NextHop -ne '::' } | Where-Object { $_.NextHop -ne '0.0.0.0' } | Where-Object { $_.NextHop.SubString(0,6) -ne 'fe80::' } | Get-NetAdapter }
}

$AdaptHops = & $Cmd_AdaptHops.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $AdaptHops) {
    $Evidence.Add(@{
        name                  = $Entry.Name
        interface_description = $Entry.InterfaceDescription
        if_index              = $Entry.ifIndex
        status                = $Entry.Status
        mac_address           = $Entry.MacAddress
        link_speed            = $Entry.LinkSpeed
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "adapter-hops" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\adapter-hops-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Adapter Hops JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.name)</td>")
    [void]$sb.Append("<td>$($Item.interface_description)</td>")
    [void]$sb.Append("<td>$($Item.if_index)</td>")
    [void]$sb.Append("<td>$($Item.status)</td>")
    [void]$sb.Append("<td>$($Item.mac_address)</td>")
    [void]$sb.Append("<td>$($Item.link_speed)</td>")
    [void]$sb.Append("</tr>")
}
$AdaptHopsFragment = $sb.ToString()

# ============================================
# Forensicator - IP Hops (Persistent Routes) Finding Collector
# ============================================

#Get IP routes that have an infINFOe valid lifetime
$Cmd_IpHops = @{
    Display = 'Get-NetRoute | Where-Object { $_.ValidLifetime -eq ([TimeSpan]::MaxValue) }'
    Action  = { Get-NetRoute | Where-Object { $_.ValidLifetime -eq ([TimeSpan]::MaxValue) } }
}

$IpHops = & $Cmd_IpHops.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $IpHops) {
    $Evidence.Add(@{
        if_index           = $Entry.ifIndex
        destination_prefix = $Entry.DestinationPrefix
        next_hop           = $Entry.NextHop
        route_metric       = $Entry.RouteMetric
        interface_metric   = $Entry.InterfaceMetric
        interface_alias    = $Entry.InterfaceAlias
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "ip-hops" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\network\ip-hops-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Persistent Routes JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "NETWORK"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.if_index)</td>")
    [void]$sb.Append("<td>$($Item.destination_prefix)</td>")
    [void]$sb.Append("<td>$($Item.next_hop)</td>")
    [void]$sb.Append("<td>$($Item.route_metric)</td>")
    [void]$sb.Append("<td>$($Item.interface_metric)</td>")
    [void]$sb.Append("<td>$($Item.interface_alias)</td>")
    [void]$sb.Append("</tr>")
}
$IpHopsFragment = $sb.ToString()

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "NETWORK"

#endregion

Write-ForensicLog ""

##################################################
#region User & Account Information               #
##################################################

Write-ForensicLog "[*] Gathering User Account Details" -Level INFO -Section "USER"

# ============================================
# Forensicator - Local User Accounts Finding Collector
# ============================================

# Gets local user accounts and details. Replaces net user and wmic useraccount list full
$Cmd_LocalUserAccounts = @{
    Display = 'Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordExpires, Description, PasswordChangeableDate, UserMayChangePassword'
    Action  = { Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordExpires, Description, PasswordChangeableDate, UserMayChangePassword }
}

$LocalUserAccounts = & $Cmd_LocalUserAccounts.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $LocalUserAccounts) {
    $Evidence.Add(@{
        name                     = $Entry.Name
        enabled                  = $Entry.Enabled
        last_logon               = $Entry.LastLogon
        password_last_set        = $Entry.PasswordLastSet
        password_expires         = $Entry.PasswordExpires
        description              = $Entry.Description
        password_changeable_date = $Entry.PasswordChangeableDate
        user_may_change_password = $Entry.UserMayChangePassword
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "local-users" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\users\local-users-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\users" | Out-Null
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Local User Accounts JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "USER"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.name)</td>")
    [void]$sb.Append("<td>$($Item.enabled)</td>")
    [void]$sb.Append("<td>$($Item.last_logon)</td>")
    [void]$sb.Append("<td>$($Item.password_last_set)</td>")
    [void]$sb.Append("<td>$($Item.password_expires)</td>")
    [void]$sb.Append("<td>$($Item.description)</td>")
    [void]$sb.Append("<td>$($Item.password_changeable_date)</td>")
    [void]$sb.Append("<td>$($Item.user_may_change_password)</td>")
    [void]$sb.Append("</tr>")
}
$LocalUserAccountsFragment = $sb.ToString()

# ============================================
# Forensicator - Local Administrators Group Finding Collector
# ============================================

# Gets local administrators group members. Replaces net localgroup administrators
$Cmd_Administrators = @{
    Display = 'Get-LocalGroupMember -Group "Administrators"'
    Action  = { Get-LocalGroupMember -Group 'Administrators' }
}

$administrators = & $Cmd_Administrators.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $administrators) {
    $Evidence.Add(@{
        name             = $Entry.Name
        object_class     = $Entry.ObjectClass
        principal_source = $Entry.PrincipalSource
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "admin-group" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\users\admin-group-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Local Administrators JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "USER"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.name)</td>")
    [void]$sb.Append("<td>$($Item.object_class)</td>")
    [void]$sb.Append("<td>$($Item.principal_source)</td>")
    [void]$sb.Append("</tr>")
}
$adminFragment = $sb.ToString()

# ============================================
# Forensicator - Active Logon Sessions Finding Collector
# ============================================

# Gets active logon sessions.
$Cmd_logonsession = @{
    Display = 'quser 2>$null | Select-Object -Skip 1 | ForEach-Object { ($_ -replace "^\s*>?", "") -replace "\s{2,}", "," } | ConvertFrom-Csv -Header Username,SessionName,ID,State,IdleTime,LogonTime | Select-Object @{N="Username";E={$_.Username}}, @{N="Domain";E={$env:COMPUTERNAME}}, @{N="LogonType";E={"Interactive"}}, @{N="LogonTime";E={$_.LogonTime}}, @{N="IDLETIME";E={$_.IdleTime}}'
    Action  = { quser 2>$null | Select-Object -Skip 1 | ForEach-Object { ($_ -replace '^\s*>?', '') -replace '\s{2,}', ',' } | ConvertFrom-Csv -Header Username,SessionName,ID,State,IdleTime,LogonTime | Select-Object @{N='Username';E={$_.Username}}, @{N='Domain';E={$env:COMPUTERNAME}}, @{N='LogonType';E={'Interactive'}}, @{N='LogonTime';E={$_.LogonTime}}, @{N='IDLETIME';E={$_.IdleTime}} }
}

$logonsession = & $Cmd_logonsession.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $logonsession) {
    $Evidence.Add(@{
        username   = $Entry.Username
        domain     = $Entry.Domain
        logon_type = $Entry.LogonType
        logon_time = $Entry.LogonTime
        idle_time  = $Entry.IdleTime
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "active-logon" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\users\active-logon-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Active Logon Sessions JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "USER"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.username)</td>")
    [void]$sb.Append("<td>$($Item.domain)</td>")
    [void]$sb.Append("<td>$($Item.logon_type)</td>")
    [void]$sb.Append("<td>$($Item.logon_time)</td>")
    [void]$sb.Append("<td>$($Item.idle_time)</td>")
    [void]$sb.Append("</tr>")
}
$logonsessionFragment = $sb.ToString()

# ============================================
# Forensicator - User Profiles Finding Collector
# ============================================

# Gets user profiles and last use time. Replaces wmic userprofile list full
$Cmd_UserProfiles = @{
    Display = 'Get-CimInstance Win32_UserProfile | Where-Object {$_.LocalPath -like "C:\Users\*"} | Select-Object @{N="Username";E={Split-Path $_.LocalPath -Leaf}}, SID, @{N="LastUseTime";E={[datetime]$_.LastUseTime}}'
    Action  = { Get-CimInstance Win32_UserProfile | Where-Object {$_.LocalPath -like 'C:\Users\*'} | Select-Object @{N='Username';E={Split-Path $_.LocalPath -Leaf}}, SID, @{N='LastUseTime';E={[datetime]$_.LastUseTime}} }
}

$userprofiles = & $Cmd_UserProfiles.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $userprofiles) {
    $Evidence.Add(@{
        username      = $Entry.Username
        sid           = $Entry.SID
        last_use_time = $Entry.LastUseTime
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "user-profiles" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\users\user-profiles-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] User Profiles JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "USER"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.username)</td>")
    [void]$sb.Append("<td>$($Item.sid)</td>")
    [void]$sb.Append("<td>$($Item.last_use_time)</td>")
    [void]$sb.Append("</tr>")
}
$profileFragment = $sb.ToString()

# Gets members of local groups. Replaces net localgroup and net localgroup "Remote Desktop Users"
# ============================================
# Forensicator - Important Local Groups Finding Collector
# ============================================

# Gets members of local groups. Replaces net localgroup and net localgroup "Remote Desktop Users"
$Cmd_LocalGroup = @{
    Display = "'Administrators','Remote Desktop Users','Backup Operators','Power Users' | ForEach-Object { Get-LocalGroupMember -Group $_ -ErrorAction SilentlyContinue } | Select-Object @{N='Group';E={$_.'Group'}}, @{N='Username';E={($_.Name -split '\\')[-1]}}, @{N='Domain';E={($_.Name -split '\\')[0]}}, @{N='Type';E={$_.ObjectClass}}"
    Action  = { 'Administrators','Remote Desktop Users','Backup Operators','Power Users' | ForEach-Object { Get-LocalGroupMember -Group $_ -ErrorAction SilentlyContinue } | Select-Object @{N='Group';E={$_.'Group'}}, @{N='Username';E={($_.Name -split '\\')[-1]}}, @{N='Domain';E={($_.Name -split '\\')[0]}}, @{N='Type';E={$_.ObjectClass}} }
}

$LocalGroup = & $Cmd_LocalGroup.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $LocalGroup) {
    $Evidence.Add(@{
        group    = $Entry.Group
        username = $Entry.Username
        domain   = $Entry.Domain
        type     = $Entry.Type
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "local-groups" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\users\local-groups-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Local Groups JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "USER"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.group)</td>")
    [void]$sb.Append("<td>$($Item.username)</td>")
    [void]$sb.Append("<td>$($Item.domain)</td>")
    [void]$sb.Append("<td>$($Item.type)</td>")
    [void]$sb.Append("</tr>")
}
$localFragment = $sb.ToString()

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "USER"

#endregion

Write-ForensicLog ""



##################################################
#region System Info                              #
##################################################

Write-ForensicLog "[*] Gathering System Information" -Level INFO -Section "SYSTEM_INFO"

# ============================================
# Forensicator - OS Information Finding Collector
# ============================================

# Gets operating system information. Replaces systeminfo and wmic os get /format:list
$Cmd_OSinfo = @{
    Display = 'Get-CimInstance -Class Win32_OperatingSystem | Select-Object -Property Name, Description, Version, BuildNumber, InstallDate, SystemDrive, SystemDevice, WindowsDirectory, LastBootupTime, Locale, LocalDateTime, NumberofUsers, RegisteredUser, Organization, OSProductSuite'
    Action  = { Get-CimInstance -Class Win32_OperatingSystem | Select-Object -Property Name, Description, Version, BuildNumber, InstallDate, SystemDrive, SystemDevice, WindowsDirectory, LastBootupTime, Locale, LocalDateTime, NumberofUsers, RegisteredUser, Organization, OSProductSuite }
}

$OSinfo = & $Cmd_OSinfo.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $OSinfo) {
    $Evidence.Add(@{
        name             = $Entry.Name
        version          = $Entry.Version
        build_number     = $Entry.BuildNumber
        install_date     = $Entry.InstallDate
        system_drive     = $Entry.SystemDrive
        windows_dir      = $Entry.WindowsDirectory
        last_bootup_time = $Entry.LastBootupTime
        number_of_users  = $Entry.NumberofUsers
        registered_user  = $Entry.RegisteredUser
        organization     = $Entry.Organization
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "os-info" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\system\os-info-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\system" | Out-Null
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] OS Information JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "SYSTEM_INFO"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Name</div><div class='kv-list-v'>$($Item.name)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Version</div><div class='kv-list-v'>$($Item.version)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Build Number</div><div class='kv-list-v'>$($Item.build_number)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Install Date</div><div class='kv-list-v'>$($Item.install_date)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>System Drive</div><div class='kv-list-v'>$($Item.system_drive)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Windows Directory</div><div class='kv-list-v'>$($Item.windows_dir)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Last Bootup Time</div><div class='kv-list-v'>$($Item.last_bootup_time)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Number of Users</div><div class='kv-list-v'>$($Item.number_of_users)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Registered User</div><div class='kv-list-v'>$($Item.registered_user)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Organization</div><div class='kv-list-v'>$($Item.organization)</div></div>")
}
$OSinfoFragment = $sb.ToString()

# ============================================
# Forensicator - Installed Applications Finding Collector
# ============================================

# Gets installed applications. Replaces wmic product get /format:list and Get-Package
$Cmd_InstalledApps = @{
    Display = 'Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" | Where-Object {$_.DisplayName} | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation, UninstallString'
    #Action  = { Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" | Where-Object {$_.DisplayName} | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation, UninstallString }
}

$paths = @(
  "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
  "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
)

$InstalledApps = Get-ItemProperty $paths | Where-Object {$_.DisplayName} | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation, UninstallString

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $InstalledApps) {
    $Evidence.Add(@{
        display_name     = $Entry.DisplayName
        display_version  = $Entry.DisplayVersion
        publisher        = $Entry.Publisher
        install_date     = $Entry.InstallDate
        install_location = $Entry.InstallLocation
        uninstall_string = $Entry.UninstallString
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "installed-apps" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\system\installed-apps-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Installed Applications JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "SYSTEM_INFO"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.display_name)</td>")
    [void]$sb.Append("<td>$($Item.display_version)</td>")
    [void]$sb.Append("<td>$($Item.publisher)</td>")
    [void]$sb.Append("<td>$($Item.install_date)</td>")
    [void]$sb.Append("<td>$($Item.install_location)</td>")
    [void]$sb.Append("<td>$($Item.uninstall_string)</td>")
    [void]$sb.Append("</tr>")
}
$InstalledAppsFragment = $sb.ToString()

# ============================================
# Forensicator - Logical Drives Finding Collector
# ============================================

# Gets logical drive information. Replaces wmic logicaldisk get /format:list and fsutil fsinfo drives
$Cmd_LogicalDrives = @{
    Display = 'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID, VolumeName, @{N="Size (GB)";E={[math]::Round($_.Size/1GB,2)}}, @{N="Free (GB)";E={[math]::Round($_.FreeSpace/1GB,2)}}, @{N="%Free";E={ if ($_.Size -gt 0) {[math]::Round(($_.FreeSpace/$_.Size)*100,2)} else {0} }}'
    Action  = { Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object @{N='Drive';E={$_.DeviceID}}, @{N='Label';E={$_.VolumeName}}, @{N='Size (GB)';E={[math]::Round($_.Size/1GB,2)}}, @{N='Free (GB)';E={[math]::Round($_.FreeSpace/1GB,2)}}, @{N='%Free';E={ if ($_.Size -gt 0) {[math]::Round(($_.FreeSpace/$_.Size)*100,2)} else {0} }} }
}

$LogicalDrives = & $Cmd_LogicalDrives.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $LogicalDrives) {
    $Evidence.Add(@{
        drive    = $Entry.Drive
        label    = $Entry.Label
        size_gb  = $Entry.'Size (GB)'
        free_gb  = $Entry.'Free (GB)'
        pct_free = $Entry.'%Free'
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "logical-drives" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\system\logical-drives-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Logical Drives JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "SYSTEM_INFO"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.drive)</td>")
    [void]$sb.Append("<td>$($Item.label)</td>")
    [void]$sb.Append("<td>$($Item.size_gb)</td>")
    [void]$sb.Append("<td>$($Item.free_gb)</td>")
    [void]$sb.Append("<td>$($Item.pct_free)</td>")
    [void]$sb.Append("</tr>")
}
$LogicalDrivesFragment = $sb.ToString()

# ============================================
# Forensicator - Environment Variables Finding Collector
# ============================================

# Gets environment variables. Replaces set and wmic environment list full
$Cmd_interestingenv = @{
    Display = "'PATH','TEMP','TMP','USERNAME','USERDOMAIN','COMPUTERNAME','APPDATA','LOCALAPPDATA','PROCESSOR_ARCHITECTURE','ProgramFiles','ProgramFiles(x86)' | ForEach-Object { Get-ChildItem Env:\$_ } | Select-Object Name, Value"
    #Action  = { 'PATH','TEMP','TMP','USERNAME','USERDOMAIN','COMPUTERNAME','APPDATA','LOCALAPPDATA','PROCESSOR_ARCHITECTURE','ProgramFiles','ProgramFiles(x86)' | ForEach-Object { Get-ChildItem Env:\$_ } | Select-Object Name, Value }
}

$interestingenv = 'PATH','TEMP','TMP','USERNAME','USERDOMAIN','COMPUTERNAME','APPDATA','LOCALAPPDATA','PROCESSOR_ARCHITECTURE','ProgramFiles','ProgramFiles(x86)'

$envData = Get-ChildItem Env: | Where-Object { $interestingenv -contains $_.Name } | Select-Object Name, Value

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $envData) {
    $Evidence.Add(@{
        name  = $Entry.Name
        value = $Entry.Value
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "env-vars" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\system\env-vars-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Environment Variables JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "SYSTEM_INFO"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.name)</td>")
    [void]$sb.Append("<td>$($Item.value)</td>")
    [void]$sb.Append("</tr>")
}
$envFragment = $sb.ToString()

# ============================================
# Forensicator - Installed Hotfixes Finding Collector
# ============================================

# Gets installed hotfixes. Replaces wmic qfe list full and systeminfo
$Cmd_Hotfixes = @{
    Display = 'Get-HotFix | Select-Object -Property CSName, Caption, Description, HotFixID, InstalledBy, InstalledOn'
    Action  = { Get-Hotfix | Select-Object -Property CSName, Caption, Description, HotfixID, InstalledBy, InstalledOn }
}

$Hotfixes = & $Cmd_Hotfixes.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $Hotfixes) {
    $Evidence.Add(@{
        cs_name      = $Entry.CSName
        caption      = $Entry.Caption
        description  = $Entry.Description
        hotfix_id    = $Entry.HotfixID
        installed_by = $Entry.InstalledBy
        installed_on = $Entry.InstalledOn
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "hotfixes" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\system\hotfixes-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Hotfixes JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "SYSTEM_INFO"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.cs_name)</td>")
    [void]$sb.Append("<td>$($Item.caption)</td>")
    [void]$sb.Append("<td>$($Item.description)</td>")
    [void]$sb.Append("<td>$($Item.hotfix_id)</td>")
    [void]$sb.Append("<td>$($Item.installed_by)</td>")
    [void]$sb.Append("<td>$($Item.installed_on)</td>")
    [void]$sb.Append("</tr>")
}
$HotfixesFragment = $sb.ToString()

# ============================================
# Forensicator - Windows Defender Status Finding Collector
# ============================================

# Gets Windows Defender status and configuration. IsTamperProtected is
# included here specifically as tamper-protection-disablement evidence —
# it's Microsoft's own live indicator of whether Tamper Protection is
# currently on, the same signal Defender's own UI/Get-MpComputerStatus
# exposes for this.
$Cmd_WinDefender = @{
    Display = 'Get-MpComputerStatus | Select-Object -Property AMProductVersion, AMRunningMode, AMServiceEnabled, AntispywareEnabled, AntispywareSignatureLastUpdated, AntivirusEnabled, AntivirusSignatureLastUpdated, BehaviorMonitorEnabled, DefenderSignaturesOutOfDate, DeviceControlPoliciesLastUpdated, DeviceControlState, IsTamperProtected, NISSignatureLastUpdated, QuickScanEndTime, RealTimeProtectionEnabled'
    Action  = { Get-MpComputerStatus | Select-Object -Property AMProductVersion, AMRunningMode, AMServiceEnabled, AntispywareEnabled, AntispywareSignatureLastUpdated, AntivirusEnabled, AntivirusSignatureLastUpdated, BehaviorMonitorEnabled, DefenderSignaturesOutOfDate, DeviceControlPoliciesLastUpdated, DeviceControlState, IsTamperProtected, NISSignatureLastUpdated, QuickScanEndTime, RealTimeProtectionEnabled }
}

$WinDefender = & $Cmd_WinDefender.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $WinDefender) {
    $Evidence.Add(@{
        am_product_version                   = $Entry.AMProductVersion
        am_running_mode                      = $Entry.AMRunningMode
        am_service_enabled                   = $Entry.AMServiceEnabled
        antispyware_enabled                  = $Entry.AntispywareEnabled
        antispyware_signature_last_updated   = $Entry.AntispywareSignatureLastUpdated
        antivirus_enabled                    = $Entry.AntivirusEnabled
        antivirus_signature_last_updated     = $Entry.AntivirusSignatureLastUpdated
        behavior_monitor_enabled             = $Entry.BehaviorMonitorEnabled
        defender_signatures_out_of_date      = $Entry.DefenderSignaturesOutOfDate
        device_control_policies_last_updated = $Entry.DeviceControlPoliciesLastUpdated
        device_control_state                 = $Entry.DeviceControlState
        is_tamper_protected                  = $Entry.IsTamperProtected
        nis_signature_last_updated           = $Entry.NISSignatureLastUpdated
        quick_scan_end_time                  = $Entry.QuickScanEndTime
        real_time_protection_enabled         = $Entry.RealTimeProtectionEnabled
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "win-defender" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\system\win-defender-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Windows Defender JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "SYSTEM_INFO"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$($Item.am_product_version)</td>")
    [void]$sb.Append("<td>$($Item.am_running_mode)</td>")
    [void]$sb.Append("<td>$($Item.am_service_enabled)</td>")
    [void]$sb.Append("<td>$($Item.antispyware_enabled)</td>")
    [void]$sb.Append("<td>$($Item.antispyware_signature_last_updated)</td>")
    [void]$sb.Append("<td>$($Item.antivirus_enabled)</td>")
    [void]$sb.Append("<td>$($Item.antivirus_signature_last_updated)</td>")
    [void]$sb.Append("<td>$($Item.behavior_monitor_enabled)</td>")
    [void]$sb.Append("<td>$($Item.defender_signatures_out_of_date)</td>")
    [void]$sb.Append("<td>$($Item.device_control_policies_last_updated)</td>")
    [void]$sb.Append("<td>$($Item.device_control_state)</td>")
    [void]$sb.Append("<td>$($Item.is_tamper_protected)</td>")
    [void]$sb.Append("<td>$($Item.nis_signature_last_updated)</td>")
    [void]$sb.Append("<td>$($Item.quick_scan_end_time)</td>")
    [void]$sb.Append("<td>$($Item.real_time_protection_enabled)</td>")
    [void]$sb.Append("</tr>")
}
$WinDefenderFragment = $sb.ToString()

# Current exclusion configuration — "exclusion... evidence" per the
# config-change events Defender's own Operational event log records;
# this captures the exclusion list's CURRENT state as a standalone
# artifact (not just the live HTML report), same JSON-finding pattern as
# win-defender above. Get-MpPreference failing (e.g. Defender not
# present) is handled the same non-fatal way as everything else here.
try {
    $MpPreference = Get-MpPreference -ErrorAction Stop
    $ExclusionEvidence = [System.Collections.Generic.List[object]]::new()
    $ExclusionEvidence.Add(@{
        exclusion_path      = @($MpPreference.ExclusionPath)
        exclusion_extension = @($MpPreference.ExclusionExtension)
        exclusion_process   = @($MpPreference.ExclusionProcess)
        exclusion_ip_address = @($MpPreference.ExclusionIpAddress)
        disable_realtime_monitoring = $MpPreference.DisableRealtimeMonitoring
        disable_behavior_monitoring = $MpPreference.DisableBehaviorMonitoring
        disable_ioav_protection      = $MpPreference.DisableIOAVProtection
    })
    $ExclusionFinding = New-ForensicatorFinding -ArtifactKey "win-defender-exclusions" -Evidence $ExclusionEvidence
    $ExclusionFinding | ConvertTo-Json -Depth 10 | Out-File "$PSScriptRoot\$env:COMPUTERNAME\investigation\system\win-defender-exclusions-finding.json" -Encoding utf8
}
catch {
    Write-ForensicLog "[!] Could not collect Windows Defender exclusions (Get-MpPreference)" -Level WARN -Section "SYSTEM_INFO" -Detail $_.Exception.Message
}

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "SYSTEM_INFO"

Write-ForensicLog ""

#endregion



##################################################
#region Live Running Processes & Startup programs #
##################################################

Write-ForensicLog "[*] Gathering Processes" -Level INFO -Section "PROCESSES"

# Gets running processes and details. Replaces tasklist /v and wmic process list full
$Cmd_Processes = @{
    Display = 'Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object Name, ProcessId, ParentProcessId, ExecutablePath, CommandLine, CreationDate'
}

$processByPid = Get-Process -IncludeUserName -ErrorAction SilentlyContinue |
    Group-Object -Property Id -AsHashTable -AsString

$sigCache = @{}

$ProcessFragment = foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {

    $gp = $processByPid["$($p.ProcessId)"]
    if ($gp -is [Array]) { $gp = $gp[0] }

    $sigStatus = ''
    if ($p.ExecutablePath) {
        if (-not $sigCache.ContainsKey($p.ExecutablePath)) {
            $sigCache[$p.ExecutablePath] = (Get-AuthenticodeSignature -LiteralPath $p.ExecutablePath -ErrorAction SilentlyContinue).Status
        }
        $sigStatus = $sigCache[$p.ExecutablePath]
    }

    [PSCustomObject]@{
        Name             = $p.Name
        PID              = $p.ProcessId
        PPID             = $p.ParentProcessId
        UserName         = $gp.UserName
        ExecutablePath   = $p.ExecutablePath
        CommandLine      = $p.CommandLine
        CPU              = $gp.CPU
        MemoryMB         = [math]::Round($p.WorkingSetSize / 1MB, 2)
        CreationDate     = $p.CreationDate
        SignatureStatus  = $sigStatus
    }
}

function Encode-Cell {
    param($Value)
    if ($null -eq $Value) { return "" }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

# ============================================
# Forensicator - Running Processes Finding Collector
# ============================================

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $ProcessFragment) {
    $Evidence.Add(@{
        name             = $Entry.Name
        pid              = $Entry.PID
        ppid             = $Entry.PPID
        username         = $Entry.UserName
        executable_path  = $Entry.ExecutablePath
        command_line     = $Entry.CommandLine
        cpu              = $Entry.CPU
        memory_mb        = $Entry.MemoryMB
        creation_date    = if ($Entry.CreationDate) { $Entry.CreationDate.ToString("o") } else { $null }
        signature_status = "$($Entry.SignatureStatus)"
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "processes" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\processes\processes-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\processes" | Out-Null
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Running Processes JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "PROCESSES"

$ProcessFragmentrows = foreach ($Item in $Finding.evidence) {
    "<tr><td>$(Encode-Cell $Item.name)</td><td>$(Encode-Cell $Item.pid)</td><td>$(Encode-Cell $Item.ppid)</td><td>$(Encode-Cell $Item.username)</td><td class='path-cell'>$(Encode-Cell $Item.executable_path)</td><td class='cmd-cell'>$(Encode-Cell $Item.command_line)</td><td>$(Encode-Cell $Item.cpu)</td><td>$(Encode-Cell $Item.memory_mb)</td><td>$(Encode-Cell $Item.creation_date)</td><td>$(Encode-Cell $Item.signature_status)</td></tr>"
}

# ============================================
# Forensicator - Startup Programs Finding Collector
# ============================================

# Gets startup programs. Replaces wmic startup get /format:list and autoruns
$Cmd_StartupProgs = @{
    Display = 'Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User'
    Action  = { Get-CimInstance Win32_StartupCommand | Select-Object Name, command, Location, User }
}

$StartupProgs = & $Cmd_StartupProgs.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $StartupProgs) {
    $Evidence.Add(@{
        name     = $Entry.Name
        command  = $Entry.command
        location = $Entry.Location
        user     = $Entry.User
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "startup-progs" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\processes\startup-progs-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\processes" | Out-Null
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Startup Programs JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "PROCESSES"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.command)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.location)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.user)</td>")
    [void]$sb.Append("</tr>")
}
$StartupProgsFragment = $sb.ToString()


Write-ForensicLog "[!] Done" -Level SUCCESS -Section "PROCESSES"

Write-ForensicLog ""

#endregion


################################################################################
#region Services                                                              ##
################################################################################

Write-ForensicLog "[*] Gathering Services" -Level INFO -Section "SERVICES"

# Gets services and details. Replaces wmic service list full and sc queryex type= service
# ============================================
# Forensicator - Windows Services Finding Collector
# ============================================

# Gets services and details. Replaces wmic service list full and sc queryex type= service
$Cmd_Services = @{
    Display = 'Get-CimInstance Win32_Service | Select-Object DisplayName, Name, State, StartMode, StartName, @{Name="Command";Expression={$_.PathName}}, @{Name="BinaryPath";Expression={ if ($_.PathName -match "^\"([^\"]+)\"") { $matches[1] } else { ($_.PathName -split "\s+")[0] } }}, Description'
}

$Services = Get-CimInstance Win32_Service | Select-Object `
    DisplayName,
    Name,
    State,
    StartMode,
    StartName,
    @{Name='Command';Expression={$_.PathName}},
    @{Name='BinaryPath';Expression={
        if ($_.PathName -match '^"([^"]+)"') {
            $matches[1]
        } else {
            ($_.PathName -split '\s+')[0]
        }
    }},
    Description

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $Services) {
    $Evidence.Add(@{
        name         = $Entry.Name
        display_name = $Entry.DisplayName
        state        = $Entry.State
        start_mode   = $Entry.StartMode
        start_name   = $Entry.StartName
        command      = $Entry.Command
        binary_path  = $Entry.BinaryPath
        description  = $Entry.Description
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "services" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\services\services-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\services" | Out-Null
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Windows Services JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "SERVICES"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $Finding.evidence) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.display_name)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.state)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.start_mode)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.start_name)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.command)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.binary_path)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.description)</td>")
    [void]$sb.Append("</tr>")
}
$ServicesFragment = $sb.ToString()

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "SERVICES"

Write-ForensicLog ""

#endregion


################################################################################
#region Scheduled Tasks                                                      ##
################################################################################

Write-ForensicLog "[*] Gathering Scheduled Tasks" -Level INFO -Section "SCHEDULED_TASKS"

# ============================================
# Forensicator - Scheduled Tasks Finding Collector
# ============================================

# Gets scheduled tasks and details. Replaces schtasks /query /v and wmic path Win32_ScheduledJob list full
$Cmd_ScheduledTasks = @{
    Display = 'Get-ScheduledTask | Get-ScheduledTaskInfo'
}

$ScheduledTasksData = foreach ($t in Get-ScheduledTask) {
    $info = $t | Get-ScheduledTaskInfo
    [PSCustomObject]@{
        task_name        = $t.TaskName
        task_path        = $t.TaskPath
        state            = $t.State
        user_id          = $t.Principal.UserId
        actions          = (($t.Actions | ForEach-Object { $_.Execute }) -join ', ')
        last_run_time    = $info.LastRunTime
        next_run_time    = $info.NextRunTime
        last_task_result = $info.LastTaskResult
    }
}

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $ScheduledTasksData) {
    $Evidence.Add(@{
        task_name        = $Entry.task_name
        task_path        = $Entry.task_path
        state            = $Entry.state
        user_id          = $Entry.user_id
        actions          = $Entry.actions
        last_run_time    = $Entry.last_run_time
        next_run_time    = $Entry.next_run_time
        last_task_result = $Entry.last_task_result
    })
}
$Finding = New-ForensicatorFinding -ArtifactKey "scheduled-tasks" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\tasks\scheduled-tasks-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\tasks" | Out-Null
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Scheduled Tasks JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "SCHEDULED_TASKS"

$ScheduledTasksFragment = foreach ($Item in $Finding.evidence) {
    "<tr><td>$(Encode-Cell $Item.task_name)</td><td>$(Encode-Cell $Item.task_path)</td><td>$(Encode-Cell $Item.state)</td><td>$(Encode-Cell $Item.user_id)</td><td>$(Encode-Cell $Item.actions)</td><td>$(Encode-Cell $Item.last_run_time)</td><td>$(Encode-Cell $Item.next_run_time)</td><td>$(Encode-Cell $Item.last_task_result)</td></tr>"
}

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "SCHEDULED_TASKS"

Write-ForensicLog ""

#endregion


<#

##################################################
#region Settings from the Registry			     #
##################################################

Write-ForensicLog "[*] Checking Registry for persistance" -Level INFO -Section "REGISTRY"

function Get-RegistryHtml {
    param($Path)

    try{
        $data = Get-ItemProperty -Path $Path -ErrorAction Stop

        if($data){
            return $data | ConvertTo-Html -As List -Fragment |
                   Select-Object -Skip 1 |
                   Select-Object -SkipLast 1
        }
        else{
            return "<tr><td colspan='9' style='text-align:center;color:#27ae60;'>No Entry Found</td></tr>"
        }
    }
    catch{
        return "<tr><td colspan='9' style='text-align:center;color:#e74c3c;'>Key not found or inaccessible</td></tr>"
    }
}

$RegRun = Get-RegistryHtml "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"

$RegRunOnce = Get-RegistryHtml "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"

$RegRunOnceEx = Get-RegistryHtml "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnceEx"

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "REGISTRY"

#endregion

Write-ForensicLog ""
#>


##################################################
#region Files & USB			                         #
##################################################

Write-ForensicLog "[*] Gathering Files & USB Information" -Level INFO -Section "FILES_USB"

#Gets list of USB devices
$Cmd_USBDevices = @{
    Display = 'Get-ItemProperty -Path HKLM:\System\CurrentControlSet\Enum\USB*\*\* | Select-Object FriendlyName, Driver, Mfg, DeviceDesc'
    Action  = { Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Enum\USB*\*\*' | Select-Object FriendlyName, Driver, mfg, DeviceDesc }
}
$USBDevices = & $Cmd_USBDevices.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($USBDevices) {
    foreach ($Entry in $USBDevices) {
        $Evidence.Add(@{
            friendly_name = $Entry.FriendlyName
            driver        = $Entry.Driver
            manufacturer  = $Entry.mfg
            device_desc   = $Entry.DeviceDesc
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "usb-devices" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\usb-devices-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\files" | Out-Null
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] USB Devices JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No USB devices found") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.friendly_name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.driver)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.manufacturer)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.device_desc)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$USBDevicesFragment = $sb.ToString()

# Gets list of imaging devices (cameras, webcams, etc)
$Cmd_Imagedevice = @{
    Display = 'Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object { $_.PNPClass -eq "Image" -or $_.Caption -match "camera|webcam" } | Select-Object Caption, Manufacturer, DeviceID, Status, Present'
    Action  = { Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object { $_.PNPClass -eq "Image" -or $_.Caption -match "camera|webcam" } | Select-Object Caption, Manufacturer, DeviceID, Status, Present }
}

$Imagedevice = & $Cmd_Imagedevice.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($Imagedevice) {
    foreach ($Entry in $Imagedevice) {
        $Evidence.Add(@{
            caption      = $Entry.Caption
            manufacturer = $Entry.Manufacturer
            status       = $Entry.Status
            present      = "$($Entry.Present)"
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "image-devices" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\image-devices-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Imaging Devices JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No imaging devices found") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.caption)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.manufacturer)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.status)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.present)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$ImagedeviceFragment = $sb.ToString()

# All currently connected PNP devices
$Cmd_UPNPDevices = @{
    Display = 'Get-PnpDevice -PresentOnly | Where-Object { $_.Class -in @("USB","DiskDrive","Mouse","Keyboard","Net","Image","Media","Monitor") } | Select-Object Status, Class, FriendlyName, InstanceId'
    Action  = { Get-PnpDevice -PresentOnly | Where-Object { $_.Class -in @('USB','DiskDrive','Mouse','Keyboard','Net','Image','Media','Monitor') } | Select-Object Status, Class, FriendlyName, InstanceId }
}

$UPNPDevices = & $Cmd_UPNPDevices.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($UPNPDevices) {
    foreach ($Entry in $UPNPDevices) {
        $Evidence.Add(@{
            status        = $Entry.Status
            class         = $Entry.Class
            friendly_name = $Entry.FriendlyName
            instance_id   = $Entry.InstanceId
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "upnp-devices" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\upnp-devices-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] PnP Devices JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No PnP devices found") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.status)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.class)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.friendly_name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.instance_id)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$UPNPDevicesFragment = $sb.ToString()

# All previously connected disk drives not currently accounted for. Useful if target computer has had drive replaced/hidden
$Cmd_UnknownDrives = @{
    Display = 'Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*\*" -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName } | Select-Object FriendlyName, Mfg, @{Name="Serial";Expression={$_.PSChildName}}, @{Name="LastWriteTime";Expression={ (Get-Item $_.PSPath).LastWriteTime }} | Sort-Object LastWriteTime -Descending'
    Action  = { Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*\*" -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName } | Select-Object FriendlyName, Mfg, @{Name="Serial";Expression={$_.PSChildName}}, @{Name="LastWriteTime";Expression={ (Get-Item $_.PSPath).LastWriteTime }} | Sort-Object LastWriteTime -Descending }
}

$UnknownDrives = & $Cmd_UnknownDrives.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($UnknownDrives) {
    foreach ($Entry in $UnknownDrives) {
        $Evidence.Add(@{
            friendly_name   = $Entry.FriendlyName
            manufacturer    = $Entry.Mfg
            serial          = $Entry.Serial
            last_write_time = if ($Entry.LastWriteTime) { $Entry.LastWriteTime.ToString("o") } else { $null }
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "unknown-drives" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\unknown-drives-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Historical USB Drives JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No historical USB storage devices found") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.friendly_name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.manufacturer)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.serial)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_write_time)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$UnknownDrivesFragment = $sb.ToString()

# Gets all link files created in last 180 days. Perhaps export this as a separate CSV and make it keyword searchable?
$Cmd_LinkFiles = @{
    Display = 'Get-ChildItem -Path "C:\Users" -Recurse -Filter *.lnk'
}

$lnkFiles = Get-ChildItem -Path "C:\Users" -Recurse -Filter *.lnk -ErrorAction SilentlyContinue

$WshShell = New-Object -ComObject WScript.Shell

$shortcuts = foreach ($file in $lnkFiles) {
    try {
        $shortcut = $WshShell.CreateShortcut($file.FullName)

        [PSCustomObject]@{
            Name         = $file.Name
            Path         = $file.FullName
            Target       = $shortcut.TargetPath
            Arguments    = $shortcut.Arguments
            LastAccess   = $file.LastAccessTime
            Created      = $file.CreationTime
        }
    }
    catch { }
}


if ($shortcuts) {
        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $shortcuts) {
        $Evidence.Add(@{
            name        = $s.Name
            path        = $s.Path
            target      = $s.Target
            arguments   = $s.Arguments
            last_access = if ($s.LastAccess) { $s.LastAccess.ToString("o") } else { $null }
            created     = if ($s.Created) { $s.Created.ToString("o") } else { $null }
        })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "link-files" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\link-files-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
    #Write-ForensicLog "[!] Link Files JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"
    $sb = New-Object System.Text.StringBuilder
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.target)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.arguments)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_access)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.created)</td>")
        [void]$sb.Append("</tr>")
    }
    $LinkFilesFragment = $sb.ToString()
}
else {
    $LinkFilesFragment = "<tr><td colspan='4'>No shortcuts found</td></tr>"
}

##################################################
# PowerShell History
##################################################

$Cmd_PSHistory = @{
    Display = "Get-History + PSReadLine ConsoleHost_history.txt"
}

# Collect session history

if ($PSVersionTable.PSVersion.Major -ge 7) {

    $sessionHistory = Get-History -ErrorAction SilentlyContinue |
        Select-Object Id, CommandLine, StartExecutionTime, EndExecutionTime

}
else {

    $sessionHistory = Get-History -ErrorAction SilentlyContinue |
        Select-Object Id, CommandLine

}

# Collect PSReadLine history
$fileHistory = New-Object System.Collections.Generic.List[object]

Get-ChildItem "C:\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {

    $historyFile = Join-Path $_.FullName "AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"

    if (Test-Path $historyFile) {

        try {

            foreach ($line in [System.IO.File]::ReadAllLines($historyFile)) {

                if (![string]::IsNullOrWhiteSpace($line)) {

                    $fileHistory.Add([PSCustomObject]@{
                        Source  = "File"
                        Command = $line
                    })

                }

            }

        }
        catch {}

    }

}

$PSHistory = @($sessionHistory) + $fileHistory

##################################################
# Finding
##################################################

##################################################
# Evidence (Fast List)
##################################################

$evidence = New-Object System.Collections.Generic.List[object]

foreach ($cmd in $PSHistory) {

    $evidence.Add(@{

        source = if ($cmd.PSObject.Properties["Source"]) {
            $cmd.Source
        }
        else {
            "Session"
        }

        command = if ($cmd.PSObject.Properties["Command"]) {
            $cmd.Command
        }
        else {
            $cmd.CommandLine
        }

    })

}

$Finding = New-ForensicatorFinding -ArtifactKey "ps-history" -Evidence $evidence

##################################################
# Export JSON
##################################################

$JsonOutputPath = Join-Path $PSScriptRoot "$env:COMPUTERNAME\investigation\files\ps-history-finding.json"

$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding UTF8

##################################################
# HTML Fragment
##################################################

$PSHistoryFragment = ""

if ($evidence.Count -eq 0) {

    $PSHistoryFragment = "<tr><td colspan='2'>No PowerShell history found</td></tr>"

}
else {

    $sb = New-Object System.Text.StringBuilder

    foreach ($item in $evidence) {

        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $item.source)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $item.command)</td>")
        [void]$sb.Append("</tr>")

    }

    $PSHistoryFragment = $sb.ToString()

}

##################################################
# This reader is also used by the -WINARTIFACTS collector on PowerShell 7,
# so initialize it outside the PS5-only optimized executable-scan branch.
if (-not ("Forensicator.UsnJournalReader" -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Forensicator
{
    public class UsnHit
    {
        public string FullPath;
        public bool Resolved;
    }

    public static class UsnJournalReader
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern SafeFileHandle CreateFile(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            SafeFileHandle hDevice, uint dwIoControlCode,
            byte[] lpInBuffer, uint nInBufferSize,
            byte[] lpOutBuffer, uint nOutBufferSize,
            out uint lpBytesReturned, IntPtr lpOverlapped);

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_ID_DESCRIPTOR
        {
            public int dwSize;
            public int Type;
            public long FileId;
            public long Padding; // pads the native union out to 16 bytes (GUID/FILE_ID_128 size)
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern SafeFileHandle OpenFileById(
            SafeFileHandle hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId,
            uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern uint GetFinalPathNameByHandle(
            SafeFileHandle hFile, System.Text.StringBuilder lpszFilePath,
            uint cchFilePath, uint dwFlags);

        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x1;
        private const uint FILE_SHARE_WRITE = 0x2;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FSCTL_QUERY_USN_JOURNAL = 0x000900f4;
        private const uint FSCTL_READ_USN_JOURNAL = 0x000900bb;
        private const uint USN_REASON_FILE_CREATE = 0x00000100;
        private const uint USN_REASON_RENAME_NEW_NAME = 0x00002000;
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;

        [StructLayout(LayoutKind.Sequential)]
        private struct USN_JOURNAL_DATA_V0
        {
            public long UsnJournalID;
            public long FirstUsn;
            public long NextUsn;
            public long LowestValidUsn;
            public long MaxUsn;
            public long MaximumSize;
            public long AllocationDelta;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct READ_USN_JOURNAL_DATA_V0
        {
            public long StartUsn;
            public uint ReasonMask;
            public uint ReturnOnlyOnClose;
            public ulong Timeout;
            public ulong BytesToWaitFor;
            public long UsnJournalID;
        }

        // Thrown when the journal cannot be proven to cover the requested cutoff
        // (its oldest available record is already newer than the cutoff) — the
        // caller should fall back to a full recursive scan in this case.
        public class InsufficientHistoryException : Exception { }

        public static List<UsnHit> ReadRecentCreates(string driveLetter, DateTime cutoffUtc, HashSet<string> allowedExtensions)
        {
            var results = new List<UsnHit>();
            string volumePath = @"\\.\" + driveLetter.TrimEnd(':', '\\') + ":";

            using (SafeFileHandle hVol = CreateFile(volumePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                          IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero))
            {
                if (hVol.IsInvalid)
                    throw new IOException("Cannot open volume " + volumePath + " (Win32 error " + Marshal.GetLastWin32Error() + ")");

                int journalSize = Marshal.SizeOf(typeof(USN_JOURNAL_DATA_V0));
                byte[] journalBuf = new byte[journalSize];
                uint bytesReturned;

                if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, null, 0, journalBuf, (uint)journalSize, out bytesReturned, IntPtr.Zero))
                    throw new IOException("FSCTL_QUERY_USN_JOURNAL failed (Win32 error " + Marshal.GetLastWin32Error() + ")");

                GCHandle gch = GCHandle.Alloc(journalBuf, GCHandleType.Pinned);
                USN_JOURNAL_DATA_V0 journalData;
                try
                {
                    journalData = (USN_JOURNAL_DATA_V0)Marshal.PtrToStructure(gch.AddrOfPinnedObject(), typeof(USN_JOURNAL_DATA_V0));
                }
                finally
                {
                    gch.Free();
                }

                var readData = new READ_USN_JOURNAL_DATA_V0
                {
                    StartUsn = journalData.FirstUsn,
                    ReasonMask = 0xFFFFFFFF,
                    ReturnOnlyOnClose = 0,
                    Timeout = 0,
                    BytesToWaitFor = 0,
                    UsnJournalID = journalData.UsnJournalID
                };

                int readDataSize = Marshal.SizeOf(typeof(READ_USN_JOURNAL_DATA_V0));
                byte[] outputBuffer = new byte[65536];
                bool firstRecordSeen = false;
                bool sawRecordAtOrBeforeCutoff = false;

                while (true)
                {
                    byte[] readBuf = StructToBytes(readData, readDataSize);

                    bool ok = DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, readBuf, (uint)readBuf.Length,
                                                outputBuffer, (uint)outputBuffer.Length, out bytesReturned, IntPtr.Zero);
                    if (!ok)
                        throw new IOException("FSCTL_READ_USN_JOURNAL failed (Win32 error " + Marshal.GetLastWin32Error() + ")");

                    if (bytesReturned <= 8) break;

                    long nextStartUsn = BitConverter.ToInt64(outputBuffer, 0);
                    int offset = 8;
                    bool anyRecords = false;

                    // USN_RECORD_V2 layout (stable/documented since Windows 2000):
                    // 0 RecordLength(u32) 4 MajorVersion(u16) 6 MinorVersion(u16)
                    // 8 FileReferenceNumber(u64) 16 ParentFileReferenceNumber(u64)
                    // 24 Usn(i64) 32 TimeStamp(i64) 40 Reason(u32) 44 SourceInfo(u32)
                    // 48 SecurityId(u32) 52 FileAttributes(u32)
                    // 56 FileNameLength(u16) 58 FileNameOffset(u16) 60.. FileName (UTF-16)
                    while (offset < bytesReturned)
                    {
                        int recordLength = BitConverter.ToInt32(outputBuffer, offset);
                        if (recordLength <= 0 || offset + recordLength > bytesReturned) break;
                        anyRecords = true;

                        long fileRef = BitConverter.ToInt64(outputBuffer, offset + 8);
                        long timestampRaw = BitConverter.ToInt64(outputBuffer, offset + 32);
                        uint reason = BitConverter.ToUInt32(outputBuffer, offset + 40);
                        uint fileAttrs = BitConverter.ToUInt32(outputBuffer, offset + 52);
                        ushort nameLen = BitConverter.ToUInt16(outputBuffer, offset + 56);
                        ushort nameOff = BitConverter.ToUInt16(outputBuffer, offset + 58);

                        DateTime tsUtc = DateTime.FromFileTimeUtc(timestampRaw);

                        if (!firstRecordSeen)
                        {
                            firstRecordSeen = true;
                            if (tsUtc > cutoffUtc)
                                throw new InsufficientHistoryException();
                        }

                        if (tsUtc <= cutoffUtc) sawRecordAtOrBeforeCutoff = true;

                        bool isDir = (fileAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                        bool isCreateLike = (reason & (USN_REASON_FILE_CREATE | USN_REASON_RENAME_NEW_NAME)) != 0;

                        if (isCreateLike && !isDir && tsUtc >= cutoffUtc && nameLen > 0)
                        {
                            // The journal is volume-wide — most create/rename churn on a busy
                            // machine (caches, logs, temp files, browser data) is nothing we
                            // care about. The filename (and its extension) is already sitting
                            // in this record, so filter on it BEFORE paying for OpenFileById +
                            // GetFinalPathNameByHandle, which are the genuinely expensive calls
                            // here and were previously being made for every single hit.
                            string fileName = System.Text.Encoding.Unicode.GetString(outputBuffer, offset + nameOff, nameLen);
                            string ext = System.IO.Path.GetExtension(fileName);

                            if (allowedExtensions.Contains(ext))
                            {
                                string fullPath = ResolvePathById(hVol, fileRef);
                                results.Add(new UsnHit { FullPath = fullPath, Resolved = fullPath != null });
                            }
                        }

                        offset += recordLength;
                    }

                    if (!anyRecords) break;
                    if (nextStartUsn <= readData.StartUsn) break; // no forward progress — stop
                    readData.StartUsn = nextStartUsn;
                    if (nextStartUsn >= journalData.NextUsn) break;
                }

                if (!sawRecordAtOrBeforeCutoff)
                    throw new InsufficientHistoryException();
            }

            return results;
        }

        // Reconstructs an equivalent $UsnJrnl:$J dump by walking the live
        // journal via FSCTL_READ_USN_JOURNAL instead of opening
        // "$Extend\$UsnJrnl:$J" by name — that named open fails with
        // ERROR_ACCESS_DENIED even with FILE_FLAG_BACKUP_SEMANTICS +
        // SeBackupPrivilege enabled, same Windows-side block as "$MFT"
        // (see RawFileReader.CopyRawMft's comment). The raw bytes
        // FSCTL_READ_USN_JOURNAL hands back for each record are the exact
        // same USN_RECORD_V2/V3 wire format as the real ADS stream (this
        // method's own ReadRecentCreates above decodes that same shape
        // from the same call) — written out sequentially with no gaps,
        // this is a strict subset of the real stream's content (every
        // record currently retained by the journal, just without the
        // sparse-file zero-padding between them) and Core's usnjrnl-parse.py
        // reads it correctly: it already advances purely by each record's
        // own self-reported RecordLength, never by absolute file offset.
        public static void DumpRawRecords(string volumePath, string destinationPath)
        {
            using (SafeFileHandle hVol = CreateFile(volumePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                          IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero))
            {
                if (hVol.IsInvalid)
                    throw new IOException("Cannot open volume " + volumePath + " (Win32 error " + Marshal.GetLastWin32Error() + ")");

                int journalSize = Marshal.SizeOf(typeof(USN_JOURNAL_DATA_V0));
                byte[] journalBuf = new byte[journalSize];
                uint bytesReturned;

                if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, null, 0, journalBuf, (uint)journalSize, out bytesReturned, IntPtr.Zero))
                    throw new IOException("FSCTL_QUERY_USN_JOURNAL failed (Win32 error " + Marshal.GetLastWin32Error() + ")");

                GCHandle gch = GCHandle.Alloc(journalBuf, GCHandleType.Pinned);
                USN_JOURNAL_DATA_V0 journalData;
                try { journalData = (USN_JOURNAL_DATA_V0)Marshal.PtrToStructure(gch.AddrOfPinnedObject(), typeof(USN_JOURNAL_DATA_V0)); }
                finally { gch.Free(); }

                var readData = new READ_USN_JOURNAL_DATA_V0
                {
                    StartUsn = journalData.FirstUsn,
                    ReasonMask = 0xFFFFFFFF,
                    ReturnOnlyOnClose = 0,
                    Timeout = 0,
                    BytesToWaitFor = 0,
                    UsnJournalID = journalData.UsnJournalID
                };

                int readDataSize = Marshal.SizeOf(typeof(READ_USN_JOURNAL_DATA_V0));
                byte[] outputBuffer = new byte[65536];

                using (var destStream = File.Create(destinationPath))
                {
                    while (true)
                    {
                        byte[] readBuf = StructToBytes(readData, readDataSize);

                        bool ok = DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, readBuf, (uint)readBuf.Length,
                                                    outputBuffer, (uint)outputBuffer.Length, out bytesReturned, IntPtr.Zero);
                        if (!ok)
                            throw new IOException("FSCTL_READ_USN_JOURNAL failed (Win32 error " + Marshal.GetLastWin32Error() + ")");

                        if (bytesReturned <= 8) break;

                        long nextStartUsn = BitConverter.ToInt64(outputBuffer, 0);
                        int offset = 8;
                        bool anyRecords = false;

                        while (offset < bytesReturned)
                        {
                            int recordLength = BitConverter.ToInt32(outputBuffer, offset);
                            if (recordLength <= 0 || offset + recordLength > bytesReturned) break;
                            anyRecords = true;

                            destStream.Write(outputBuffer, offset, recordLength);
                            offset += recordLength;
                        }

                        if (!anyRecords) break;
                        if (nextStartUsn <= readData.StartUsn) break; // no forward progress — stop
                        readData.StartUsn = nextStartUsn;
                        if (nextStartUsn >= journalData.NextUsn) break;
                    }
                }
            }
        }

        private static byte[] StructToBytes<T>(T str, int size) where T : struct
        {
            byte[] arr = new byte[size];
            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(str, ptr, false);
                Marshal.Copy(ptr, arr, 0, size);
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
            return arr;
        }

        private static string ResolvePathById(SafeFileHandle hVol, long fileRef)
        {
            var fid = new FILE_ID_DESCRIPTOR { dwSize = Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)), Type = 0, FileId = fileRef, Padding = 0 };
            SafeFileHandle h = null;
            try
            {
                h = OpenFileById(hVol, ref fid, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, FILE_FLAG_BACKUP_SEMANTICS);
                if (h == null || h.IsInvalid) return null;

                var sb = new System.Text.StringBuilder(4096);
                uint len = GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0);
                if (len == 0 || len >= sb.Capacity) return null;

                string path = sb.ToString();
                if (path.StartsWith(@"\\?\")) path = path.Substring(4);
                return path;
            }
            finally
            {
                if (h != null) h.Dispose();
            }
        }
    }
}
'@
}

# Recently Created Executables
##################################################

# PowerShell 7's native Get-ChildItem -Recurse is fast enough on its own that the
# USN Journal / directory-exclusion machinery below is unnecessary complexity for
# it - that machinery exists specifically to compensate for PS5.1 being slower at
# this. PS7 uses the plain, original implementation; PS5.1 keeps the optimized path.
if ($PSVersionTable.PSVersion.Major -ge 7) {

    $Cmd_NewFiles = @{
        Display = 'Get-ChildItem -Filter <extension> -Recurse'
    }

    $CutoffDate = (Get-Date).AddDays(-7)

    $Paths = @(
        "$env:USERPROFILE\AppData\Local\Temp",
        "$env:USERPROFILE\AppData\Roaming",
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop",
        "C:\Users\Public",
        "C:\ProgramData"
    )

    $Extensions = @(
        "*.exe",
        "*.dll",
        "*.ps1",
        "*.bat",
        "*.vbs",
        "*.js"
    )

    $Evidence = New-Object System.Collections.Generic.List[object]

    foreach ($Path in $Paths) {

        if (-not (Test-Path $Path)) {
            continue
        }

        foreach ($Filter in $Extensions) {

            Get-ChildItem `
                -Path $Path `
                -Filter $Filter `
                -File `
                -Recurse `
                -ErrorAction SilentlyContinue |

            Where-Object {
                $_.LastWriteTime -ge $CutoffDate
            } |

            ForEach-Object {

                $Evidence.Add(@{
                    name            = $_.Name
                    extension       = $_.Extension
                    full_path       = $_.FullName
                    last_write_time = $_.LastWriteTime.ToString("o")
                    size_kb         = "{0:N2} KB" -f ($_.Length / 1KB)
                })

            }

        }

    }

}
else {

# ── Lookback window (analyst-configurable via config.json: new_files.days_back) ──
$NewFilesDaysBack = 7
if($null -ne $configData -and $configData.PSObject.Properties["new_files"] -and $null -ne $configData.new_files.days_back){
    $parsedNewFilesDaysBack = 0
    if([int]::TryParse([string]$configData.new_files.days_back, [ref]$parsedNewFilesDaysBack) -and $parsedNewFilesDaysBack -gt 0){
        $NewFilesDaysBack = $parsedNewFilesDaysBack
    }
    else{
        Write-ForensicLog "Invalid new_files.days_back in config.json — using default" -Level WARN -Section "FILES_USB" -Detail "Configured value: $($configData.new_files.days_back) | Default: 7"
    }
}

# ── Excluded directory names (analyst-configurable via config.json: new_files.excluded_dir_names) ──
# Dev-tooling directories (node_modules, .git, build output, virtualenvs, ...) can
# dwarf every other target path combined in file count on developer machines where
# Desktop/Downloads double as a project workspace, without adding real forensic
# signal for a dropped-executable triage check. Skipped entirely during recursion,
# not just filtered from results, so the walk never pays the cost of descending
# into them.
$DefaultExcludedDirNames = @(
    "node_modules", ".git", ".hg", ".svn", "vendor",
    "dist", "build", "target", "__pycache__",
    "venv", ".venv", ".next", ".nuxt"
)
$ExcludedDirNames = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]$DefaultExcludedDirNames,
    [System.StringComparer]::OrdinalIgnoreCase
)
if($null -ne $configData -and $configData.PSObject.Properties["new_files"] -and $null -ne $configData.new_files.excluded_dir_names){
    $configuredExclusions = @($configData.new_files.excluded_dir_names | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if($configuredExclusions.Count -gt 0){
        $ExcludedDirNames = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]$configuredExclusions,
            [System.StringComparer]::OrdinalIgnoreCase
        )
    }
}

# Calling Get-ChildItem once per directory (even skipping excluded subtrees) is
# dramatically slower than one native -Recurse call, because each cmdlet invocation
# carries its own PowerShell pipeline/parameter-binding overhead — measured 4x
# SLOWER than the plain unfiltered recursive walk on a tree with tens of thousands
# of directories, despite visiting 74% fewer files. Using the raw .NET static
# enumerators directly (no cmdlet call per directory) instead measured 3x FASTER
# than the plain walk while correctly skipping excluded subtrees.
function Get-FilesExcludingDirs {
    param(
        [string]$Path,
        [System.Collections.Generic.HashSet[string]]$ExcludedDirNames
    )

    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Path)

    while ($stack.Count -gt 0) {
        $current = $stack.Pop()

        try {
            foreach ($dir in [System.IO.Directory]::EnumerateDirectories($current)) {
                $dirName = [System.IO.Path]::GetFileName($dir)
                if (-not $ExcludedDirNames.Contains($dirName)) {
                    $stack.Push($dir)
                }
            }
        } catch { }

        try {
            foreach ($file in [System.IO.Directory]::EnumerateFiles($current)) {
                $file
            }
        } catch { }
    }
}

$Cmd_NewFiles = @{
    Display = 'USN Journal fast path for the default <=7 day lookback, recursive Get-ChildItem fallback otherwise (both skip node_modules/.git/build-output style directories)'
}

$CutoffDate = (Get-Date).AddDays(-$NewFilesDaysBack)

# .js is scoped to Downloads only — email/browser-delivered .js droppers land there,
# whereas AppData\Roaming and C:\ProgramData are dominated by dev-tool/app-cache .js
# noise (npm, VS Code extensions, Electron apps) that would dwarf real findings.
$CoreExtensions = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@(".exe", ".dll", ".ps1", ".bat", ".vbs"),
    [System.StringComparer]::OrdinalIgnoreCase
)
$DownloadsExtensions = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@(".exe", ".dll", ".ps1", ".bat", ".vbs"),
    [System.StringComparer]::OrdinalIgnoreCase
)

$Paths = @(
    @{ Path = "$env:USERPROFILE\AppData\Local\Temp"; Extensions = $CoreExtensions }
    @{ Path = "$env:USERPROFILE\AppData\Roaming";     Extensions = $CoreExtensions }
    @{ Path = "$env:USERPROFILE\Downloads";           Extensions = $DownloadsExtensions }
    @{ Path = "$env:USERPROFILE\Desktop";             Extensions = $CoreExtensions }
    @{ Path = "C:\Users\Public";                      Extensions = $CoreExtensions }
    @{ Path = "C:\ProgramData";                       Extensions = $CoreExtensions }
)

$Evidence = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------------------
# USN Journal fast path
#
# The USN Journal ($UsnJrnl) is an NTFS change log: reading it is one linear
# scan of a small, bounded file instead of a recursive directory walk of
# every target path. It only applies to the default short lookback because
# the journal is a fixed-size ring buffer (commonly ~32MB) — on a busy
# volume it may only retain days of history, so it cannot be trusted to
# cover a longer analyst-configured window. Any failure (not elevated,
# non-NTFS volume, journal disabled, or insufficient retention) falls back
# to the recursive walk below.
#
# (MFTECmd — parsing the full $MFT — was tried instead and abandoned: it
# throws OutOfMemoryException inside its own BuildMaps() step on volumes
# with large/high-churn MFTs, e.g. ~1.3GB / ~1.3M records here. That's a
# limitation of the tool's memory handling, not something tunable via its
# CLI, so the $MFT-parsing approach isn't viable on exactly the busy
# developer machines most worth scanning.)
# ---------------------------------------------------------------------------


function Get-NewFilesViaUsnJournal {
    param($PathEntries, [datetime]$CutoffUtc, [System.Collections.Generic.HashSet[string]]$ExcludedDirNames)

    $matched = New-Object System.Collections.Generic.List[object]
    $seenPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    # Union of every path entry's extension set — used only as a coarse, cheap filter
    # inside the C# scan (on the volume-wide journal) before path resolution. The
    # precise per-directory extension enforcement still happens below via $OwningEntry.
    $AllowedExtensions = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($PathEntry in $PathEntries) {
        foreach ($Ext in $PathEntry.Extensions) {
            [void]$AllowedExtensions.Add($Ext)
        }
    }

    $byVolume = $PathEntries | Group-Object { [System.IO.Path]::GetPathRoot($_.Path).TrimEnd('\') }

    foreach ($VolumeGroup in $byVolume) {
        $Hits = [Forensicator.UsnJournalReader]::ReadRecentCreates($VolumeGroup.Name, $CutoffUtc, $AllowedExtensions)

        foreach ($Hit in $Hits) {
            if (-not $Hit.Resolved) { continue }

            $OwningEntry = $VolumeGroup.Group | Where-Object { $Hit.FullPath.StartsWith($_.Path, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
            if (-not $OwningEntry) { continue }

            $Ext = [System.IO.Path]::GetExtension($Hit.FullPath)
            if (-not $OwningEntry.Extensions.Contains($Ext)) { continue }

            # Match the recursive fallback's directory exclusions (node_modules, .git, ...)
            # so results are consistent regardless of which path (USN vs recursive) ran.
            $PathSegments = $Hit.FullPath.Split([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
            $isUnderExcludedDir = $false
            foreach ($Segment in $PathSegments) {
                if ($ExcludedDirNames.Contains($Segment)) { $isUnderExcludedDir = $true; break }
            }
            if ($isUnderExcludedDir) { continue }

            if (-not $seenPaths.Add($Hit.FullPath)) { continue }

            # Re-stat rather than trust the journal timestamp/size: the journal only proves
            # a create/rename event happened, not that the file still exists or is unchanged.
            $FileInfo = Get-Item -LiteralPath $Hit.FullPath -ErrorAction SilentlyContinue
            if (-not $FileInfo -or $FileInfo.PSIsContainer) { continue }
            if ($FileInfo.LastWriteTime -lt $CutoffUtc.ToLocalTime()) { continue }

            $matched.Add([PSCustomObject]@{
                Name          = $FileInfo.Name
                Extension     = $FileInfo.Extension
                FullName      = $FileInfo.FullName
                LastWriteTime = $FileInfo.LastWriteTime
                Length        = $FileInfo.Length
            })
        }
    }

    return $matched
}

$UsedUsnJournal = $false

if ($NewFilesDaysBack -le 7) {
    try {
        $UsnMatches = Get-NewFilesViaUsnJournal -PathEntries $Paths -CutoffUtc $CutoffDate.ToUniversalTime() -ExcludedDirNames $ExcludedDirNames

        foreach ($Item in $UsnMatches) {
            $Evidence.Add(@{
                name            = $Item.Name
                extension       = $Item.Extension
                full_path       = $Item.FullName
                last_write_time = $Item.LastWriteTime.ToString("o")
                size_kb         = "{0:N2} KB" -f ($Item.Length / 1KB)
            })
        }

        $UsedUsnJournal = $true
        Write-ForensicLog "[*] Recently Created Executables: USN Journal fast path used ($NewFilesDaysBack-day lookback)" -Level INFO -Section "FILES_USB"
    }
    catch {
        # PowerShell wraps the .NET exception thrown from a method call — the real
        # exception (and its type) is on InnerException.
        $InnerException = $_.Exception.InnerException
        if ($InnerException -and $InnerException.GetType().Name -eq "InsufficientHistoryException") {
            Write-ForensicLog "[*] Recently Created Executables: USN Journal doesn't retain $NewFilesDaysBack day(s) of history on this volume (common on high-churn/dev machines) — using recursive scan instead" -Level INFO -Section "FILES_USB"
        }
        else {
            Write-ForensicLog "[!] USN Journal fast path unavailable — falling back to recursive scan: $($_.Exception.Message)" -Level WARN -Section "FILES_USB"
        }
    }
}

if (-not $UsedUsnJournal) {

    foreach ($Entry in $Paths) {

        if (-not (Test-Path $Entry.Path)) {
            continue
        }

        # One recursive walk per path (not one per extension) — recursion has to open
        # every subdirectory regardless of which file extension we're after, so filtering
        # extensions in memory here avoids re-walking the same tree N times. Directories
        # matching $ExcludedDirNames are skipped entirely rather than walked and filtered
        # afterward — Get-ChildItem -Recurse -Exclude would still pay the cost of
        # descending into them. Get-FilesExcludingDirs yields raw path strings rather
        # than FileInfo objects, so the extension check below (string-only) happens
        # before paying for a stat() call via FileInfo construction.
        Get-FilesExcludingDirs -Path $Entry.Path -ExcludedDirNames $ExcludedDirNames |

        Where-Object {
            $Entry.Extensions.Contains([System.IO.Path]::GetExtension($_))
        } |

        ForEach-Object {

            $FileInfo = [System.IO.FileInfo]::new($_)
            if ($FileInfo.LastWriteTime -ge $CutoffDate) {
                $Evidence.Add(@{
                    name            = $FileInfo.Name
                    extension       = $FileInfo.Extension
                    full_path       = $FileInfo.FullName
                    last_write_time = $FileInfo.LastWriteTime.ToString("o")
                    size_kb         = "{0:N2} KB" -f ($FileInfo.Length / 1KB)
                })
            }

        }

    }

}

}

##################################################
# Finding
##################################################

$Finding = New-ForensicatorFinding -ArtifactKey "new-files" -Evidence $Evidence

##################################################
# Export JSON
##################################################

$JsonOutputPath = Join-Path $PSScriptRoot "$env:COMPUTERNAME\investigation\files\new-files-finding.json"

$Finding |
    ConvertTo-Json -Depth 10 |
    Out-File $JsonOutputPath -Encoding UTF8

##################################################
# HTML Fragment
##################################################

$sb = New-Object System.Text.StringBuilder

if ($Evidence.Count -eq 0) {

    [void]$sb.Append("<tr><td colspan='5'>No recently created executables found</td></tr>")

}
else {

    foreach ($Item in $Evidence) {

        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.extension)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.full_path)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_write_time)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.size_kb)</td>")
        [void]$sb.Append("</tr>")

    }

}

$NewFiles = $sb.ToString()


# Gets all executables in Downloads folder. This may cause an error if the script is run from an external USB or Network drive.
$Cmd_Downloads = @{
    Display = 'Get-ChildItem C:\Users\<user>\Downloads -Filter *.exe -Recurse'
    Action  = {
        Get-ChildItem C:\Users -Directory | ForEach-Object {
            Get-ChildItem (Join-Path $_.FullName 'Downloads') -Filter *.exe -Recurse -File
        } | Select-Object Name, FullName, Extension, CreationTimeUTC, LastAccessTimeUTC, LastWriteTimeUTC, Attributes
    }
}
$Downloads = & $Cmd_Downloads.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($Downloads) {
    foreach ($Entry in $Downloads) {
        $Evidence.Add(@{
            name              = $Entry.Name
            full_path         = $Entry.FullName
            creation_time_utc = if ($Entry.CreationTimeUTC) { $Entry.CreationTimeUTC.ToString("o") } else { $null }
            last_access_utc   = if ($Entry.LastAccessTimeUTC) { $Entry.LastAccessTimeUTC.ToString("o") } else { $null }
            last_write_utc    = if ($Entry.LastWriteTimeUTC) { $Entry.LastWriteTimeUTC.ToString("o") } else { $null }
            attributes        = "$($Entry.Attributes)"
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "downloads" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\downloads-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Downloads JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No executable downloads found") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.full_path)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.creation_time_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_access_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_write_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.attributes)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$DownloadsFragment = $sb.ToString()

# Executables Running From Obscure Places
$Cmd_HiddenExecs1 = @{
    Display = 'Get-ChildItem C:\Users\<user>\AppData\Local\Temp -Filter *.exe -Recurse'
    Action  = {
        Get-ChildItem C:\Users -Directory | ForEach-Object {
            Get-ChildItem (Join-Path $_.FullName 'AppData\Local\Temp') -Filter *.exe -Recurse -File
        } | Select-Object Name, FullName, Extension, CreationTimeUTC, LastAccessTimeUTC, LastWriteTimeUTC, Attributes
    }
}
$HiddenExecs1 = & $Cmd_HiddenExecs1.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($HiddenExecs1) {
    foreach ($Entry in $HiddenExecs1) {
        $Evidence.Add(@{
            name              = $Entry.Name
            full_path         = $Entry.FullName
            creation_time_utc = if ($Entry.CreationTimeUTC) { $Entry.CreationTimeUTC.ToString("o") } else { $null }
            last_access_utc   = if ($Entry.LastAccessTimeUTC) { $Entry.LastAccessTimeUTC.ToString("o") } else { $null }
            last_write_utc    = if ($Entry.LastWriteTimeUTC) { $Entry.LastWriteTimeUTC.ToString("o") } else { $null }
            attributes        = "$($Entry.Attributes)"
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "hidden-execs-temp" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\hidden-execs-temp-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Temp Executables JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No executables found in Temp") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.full_path)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.creation_time_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_access_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_write_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.attributes)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$HiddenExecs1Fragment = $sb.ToString()

# Executables Running From Obscure Places - Part 2. This is a common location for attackers to hide tools and scripts, especially if they have limited permissions on the system. It's also a common location for fileless malware to drop payloads that are then executed directly from memory.
$Cmd_HiddenExecs2 = @{
    Display = 'Get-ChildItem C:\Temp -Filter *.exe -Recurse'
    Action  = { Get-ChildItem C:\Temp -Filter *.exe -Recurse -File | Select-Object Name, FullName, Extension, CreationTimeUTC, LastAccessTimeUTC, LastWriteTimeUTC, Attributes }
}
$HiddenExecs2 = & $Cmd_HiddenExecs2.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($HiddenExecs2) {
    foreach ($Entry in $HiddenExecs2) {
        $Evidence.Add(@{
            name              = $Entry.Name
            full_path         = $Entry.FullName
            creation_time_utc = if ($Entry.CreationTimeUTC) { $Entry.CreationTimeUTC.ToString("o") } else { $null }
            last_access_utc   = if ($Entry.LastAccessTimeUTC) { $Entry.LastAccessTimeUTC.ToString("o") } else { $null }
            last_write_utc    = if ($Entry.LastWriteTimeUTC) { $Entry.LastWriteTimeUTC.ToString("o") } else { $null }
            attributes        = "$($Entry.Attributes)"
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "hidden-execs-ctemp" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\hidden-execs-ctemp-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] C:\\Temp Executables JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No executables found in C:\\Temp") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.full_path)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.creation_time_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_access_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_write_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.attributes)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$HiddenExecs2Fragment = $sb.ToString()

# Executables Running From Obscure Places - Part 3. This is another common location for attackers to hide tools and scripts, especially if they have limited permissions on the system. It's also a common location for fileless malware to drop payloads that are then executed directly from memory.
$Cmd_HiddenExecs3 = @{
    Display = 'Get-ChildItem C:\PerfLogs -Filter *.exe -Recurse'
    Action  = { Get-ChildItem C:\PerfLogs -Filter *.exe -Recurse -File | Select-Object Name, FullName, Extension, CreationTimeUTC, LastAccessTimeUTC, LastWriteTimeUTC, Attributes }
}
$HiddenExecs3 = & $Cmd_HiddenExecs3.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($HiddenExecs3) {
    foreach ($Entry in $HiddenExecs3) {
        $Evidence.Add(@{
            name              = $Entry.Name
            full_path         = $Entry.FullName
            creation_time_utc = if ($Entry.CreationTimeUTC) { $Entry.CreationTimeUTC.ToString("o") } else { $null }
            last_access_utc   = if ($Entry.LastAccessTimeUTC) { $Entry.LastAccessTimeUTC.ToString("o") } else { $null }
            last_write_utc    = if ($Entry.LastWriteTimeUTC) { $Entry.LastWriteTimeUTC.ToString("o") } else { $null }
            attributes        = "$($Entry.Attributes)"
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "hidden-execs-perflogs" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\hidden-execs-perflogs-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] C:\\PerfLogs Executables JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No executables found in C:\\PerfLogs") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.full_path)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.creation_time_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_access_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_write_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.attributes)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$HiddenExecs3Fragment = $sb.ToString()

# Executables Running From Obscure Places - Part 4. This is another common location for attackers to hide tools and scripts, especially if they have limited permissions on the system. It's also a common location for fileless malware to drop payloads that are then executed directly from memory.
$Cmd_HiddenExecs4 = @{
    Display = 'Get-ChildItem C:\Users\<user>\Documents -Filter *.exe -Recurse'
    Action  = {
        Get-ChildItem C:\Users -Directory | ForEach-Object {
            Get-ChildItem (Join-Path $_.FullName 'Documents') -Filter *.exe -Recurse -File
        } | Select-Object Name, FullName, Extension, CreationTimeUTC, LastAccessTimeUTC, LastWriteTimeUTC, Attributes
    }
}
$HiddenExecs4 = & $Cmd_HiddenExecs4.Action

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($HiddenExecs4) {
    foreach ($Entry in $HiddenExecs4) {
        $Evidence.Add(@{
            name              = $Entry.Name
            full_path         = $Entry.FullName
            creation_time_utc = if ($Entry.CreationTimeUTC) { $Entry.CreationTimeUTC.ToString("o") } else { $null }
            last_access_utc   = if ($Entry.LastAccessTimeUTC) { $Entry.LastAccessTimeUTC.ToString("o") } else { $null }
            last_write_utc    = if ($Entry.LastWriteTimeUTC) { $Entry.LastWriteTimeUTC.ToString("o") } else { $null }
            attributes        = "$($Entry.Attributes)"
        })
    }
}
$Finding = New-ForensicatorFinding -ArtifactKey "hidden-execs-docs" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\hidden-execs-docs-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Documents Executables JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "FILES_USB"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -gt 0 -and $Finding.evidence[0].note -ne "No executables found in Documents") {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.full_path)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.creation_time_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_access_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.last_write_utc)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.attributes)</td>")
        [void]$sb.Append("</tr>")
    }
} else {
    [void]$sb.Append("<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Nothing found</td></tr>")
}
$HiddenExecs4Fragment = $sb.ToString()

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "FILES_USB"

Write-ForensicLog ""

#endregion



###########################################################################################################
#region #######  VIEW USER GP RESULTS    ##################################################################
###########################################################################################################
# get GPO REsult if on domain

$Cmd_GPOResult = @{
    Display = 'GPRESULT /H "$PSScriptRoot\$env:COMPUTERNAME\artifacts\GroupPolicy\GPOReport.html" /F'
    Action  = { GPRESULT /H "$PSScriptRoot\$env:COMPUTERNAME\artifacts\GroupPolicy\GPOReport.html" /F }
}

$cs = Get-CimInstance Win32_ComputerSystem

if ($cs.PartOfDomain) {
    
  Write-ForensicLog "[*] Collecting GPO Results" -Level INFO -Section "GPORESULT"

  & $Cmd_GPOResult.Action

  Write-ForensicLog "[!] Done" -Level SUCCESS -Section "GPORESULT"
}
else {
  Write-ForensicLog "[!] Computer is not joined to a domain...moving on" -Level INFO -Section "GPORESULT"
}

Write-ForensicLog ""

#endregion


###########################################################################################################
#region  MEMORY (RAM) CAPTURE    ##########################################################################
###########################################################################################################



if($RAM){

  Write-ForensicLog ""

    mkdir "$PSScriptRoot\$env:COMPUTERNAME\artifacts\RAM" -ErrorAction SilentlyContinue | Out-Null

    # ---------------------------------------------------------
    # FULL PHYSICAL RAM — requires winpmem kernel driver
    # There is no native Windows equivalent for full acquisition
    # ---------------------------------------------------------
    $arch     = (Get-CimInstance Win32_OperatingSystem).OSArchitecture
    $winpmem  = if($arch -eq "64-bit"){
                    "$PSScriptRoot\Forensicator-Share\winpmem_mini_x64_rc2.exe"
                } else {
                    "$PSScriptRoot\Forensicator-Share\winpmem_mini_x86.exe"
                }

    $rawPath  = "$PSScriptRoot\$env:COMPUTERNAME\artifacts\RAM\$env:COMPUTERNAME.raw"

    if(Test-Path $winpmem){

        Write-ForensicLog "[*] Acquiring physical RAM via winpmem..." -Level INFO -Section "RAM_CAPTURE"

        $proc = Start-Process -FilePath $winpmem `
                              -ArgumentList $rawPath `
                              -Wait -PassThru -NoNewWindow

        if(Test-Path $rawPath){

    $file    = Get-Item $rawPath
    $sizeMB  = [Math]::Round($file.Length / 1MB, 2)

    # ---------------------------------------------------------
    # Get system RAM
    # ---------------------------------------------------------
    try{
        $expectedRAM = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
        $expectedMB  = [Math]::Round($expectedRAM / 1MB, 2)
    }
    catch{
        $expectedMB = 0
    }

    # ---------------------------------------------------------
    # Compare dump vs system RAM
    # ---------------------------------------------------------
    if($expectedMB -gt 0){
        $percent = [Math]::Round(($sizeMB / $expectedMB) * 100, 2)
    }
    else{
        $percent = 0
    }

    # ---------------------------------------------------------
    # Evaluation logic
    # ---------------------------------------------------------
    if($sizeMB -lt 100){
      Write-ForensicLog ("[!] RAM dump too small ({0} MB) - acquisition likely failed" -f $sizeMB) -Level ERROR -Section "RAM_CAPTURE" -Detail "Acquired RAM size is less than 100 MB. This may indicate acquisition failure, or antivirus blocking the tool from writing the dump."
    }
    else{
        if($proc.ExitCode -ne 0){
            Write-ForensicLog "[!] RAM acquired but tool returned exit code $($proc.ExitCode) — likely non-critical" -Level WARN -Section "RAM_CAPTURE" -Detail "winpmem returned a non-zero exit code ($($proc.ExitCode)). However, the RAM dump was created and is of a reasonable size. This may indicate a non-critical issue with the tool, or antivirus interference causing it to return an error code despite successful acquisition."
        }

        if($percent -ge 90){
          Write-ForensicLog ("[+] RAM acquired - {0} ({1} MB | ~{2}% of system RAM)" -f $rawPath, $sizeMB, $percent) -Level INFO -Section "RAM_CAPTURE" -Detail "Acquired RAM size is 90% or more of expected system RAM. This is a strong indicator of successful acquisition, though antivirus interference cannot be fully ruled out."
        }
        elseif($percent -ge 70){
          Write-ForensicLog ("[!] RAM partially acquired - {0} ({1} MB | ~{2}% of system RAM)" -f $rawPath, $sizeMB, $percent) -Level WARN -Section "RAM_CAPTURE" -Detail "Acquired RAM size is between 70% and 90% of expected system RAM. This may indicate partial acquisition or interference from antivirus software."
        }
        else{
          Write-ForensicLog ("[!] RAM acquisition incomplete - {0} ({1} MB | ~{2}% of system RAM)" -f $rawPath, $sizeMB, $percent) -Level ERROR -Section "RAM_CAPTURE" -Detail "Acquired RAM size is less than 70% of expected system RAM. This may indicate acquisition failure, or antivirus blocking the tool from writing the dump."
        }

        if($expectedMB -gt 0){
          Write-ForensicLog ("[i] Expected RAM: {0} MB" -f $expectedMB) -Level INFO -Section "RAM_CAPTURE" -Detail "System RAM as reported by WMI (Win32_ComputerSystem.TotalPhysicalMemory)"
        }
    }
}
else{
    Write-ForensicLog "[!] RAM acquisition failed — output file not found" -Level ERROR -Section "RAM_CAPTURE" -Detail "Expected RAM dump at $rawPath but file was not created. This may be due to acquisition failure, or antivirus blocking the tool from writing the dump."
}

    }
    else{

        Write-ForensicLog "[!] winpmem not found at $winpmem" -Level WARN -Section "RAM_CAPTURE" -Detail "Expected winpmem at $winpmem for physical RAM acquisition. This may be due to the tool not being present, or antivirus blocking it. Attempting fallback collection of volatile memory artefacts instead."
        Write-ForensicLog "[!] Falling back to volatile memory snapshot (no physical RAM dump)" -Level WARN -Section "RAM_CAPTURE"

        # ---------------------------------------------------------
        # FALLBACK — volatile memory artefacts collectable without
        # a kernel driver. Not a RAM image but captures the most
        # forensically relevant in-memory state.
        # ---------------------------------------------------------

        # 1. Full process list with commandlines, parent, and memory
        Write-ForensicLog "[*] Collecting process memory map..." -Level INFO -Section "RAM_CAPTURE"

        $processes = Get-CimInstance Win32_Process |
                     Select-Object ProcessId, ParentProcessId, Name,
                                   CommandLine, WorkingSetSize,
                                   VirtualSize, HandleCount,
                                   @{N="StartTime";E={$_.CreationDate}} |
                     Sort-Object WorkingSetSize -Descending







$ProcFragment = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Process Memory Map</title>

<style>

body{
    font-family: Segoe UI, Arial, sans-serif;
    background:#f4f6f8;
    margin:20px;
}

h2{
    color:#2c3e50;
}

.summary{
    background:white;
    padding:10px;
    margin-bottom:15px;
    border-left:5px solid #3498db;
    box-shadow:0 2px 4px rgba(0,0,0,0.1);
}

table{
    border-collapse: collapse;
    width:100%;
    background:white;
    box-shadow:0 2px 6px rgba(0,0,0,0.15);
}

th{
    background:#34495e;
    color:white;
    padding:10px;
    text-align:left;
    position:sticky;
    top:0;
}

td{
    padding:8px;
    border-bottom:1px solid #ddd;
    font-size:13px;
}

tr:nth-child(even){
    background:#f9fbfd;
}

tr:hover{
    background:#eef6ff;
}


.badge{
    background:#e74c3c;
    color:white;
    padding:3px 6px;
    border-radius:4px;
    font-size:12px;
}


</style>

</head>
<body>

<h2>Process Memory Map</h2>

<div class="summary">
Total URLs: $($Records.Count) |
Malicious URLs: $(( $Records | Where-Object {$_.IsMalicious}).Count)
</div>

<table>

<thead>
<tr>
<th>PID</th>
<th>PPID</th>
<th>Name</th>
<th>CommandLine</th>
<th>WorkingSet MB</th>
<th>Handles</th>
<th>StartTime</th>
</tr>
</thead>

<tbody>
"@



        foreach($p in $processes){
            $ProcFragment += "<tr>"
            $ProcFragment += "<td>$($p.ProcessId)</td>"
            $ProcFragment += "<td>$($p.ParentProcessId)</td>"
            $ProcFragment += "<td>$($p.Name)</td>"
            $ProcFragment += "<td>$([System.Web.HttpUtility]::HtmlEncode($p.CommandLine))</td>"
            $ProcFragment += "<td>$([Math]::Round($p.WorkingSetSize/1MB,1))</td>"
            $ProcFragment += "<td>$($p.HandleCount)</td>"
            $ProcFragment += "<td>$($p.StartTime)</td>"
            $ProcFragment += "</tr>"
        }



$ProcFragment += @"
</tbody>
</table>

</body>
</html>
"@


        $ProcFragment | Out-File "$PSScriptRoot\$env:COMPUTERNAME\artifacts\RAM\ProcessMemoryMap.html" -Encoding UTF8

        # 2. Loaded modules per process — surfaces injected DLLs
        Write-ForensicLog "[*] Collecting loaded modules..." -Level INFO -Section "RAM_CAPTURE"




$ModFragment = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Loaded modules per process</title>

<style>

body{
    font-family: Segoe UI, Arial, sans-serif;
    background:#f4f6f8;
    margin:20px;
}

h2{
    color:#2c3e50;
}

.summary{
    background:white;
    padding:10px;
    margin-bottom:15px;
    border-left:5px solid #3498db;
    box-shadow:0 2px 4px rgba(0,0,0,0.1);
}

table{
    border-collapse: collapse;
    width:100%;
    background:white;
    box-shadow:0 2px 6px rgba(0,0,0,0.15);
}

th{
    background:#34495e;
    color:white;
    padding:10px;
    text-align:left;
    position:sticky;
    top:0;
}

td{
    padding:8px;
    border-bottom:1px solid #ddd;
    font-size:13px;
}

tr:nth-child(even){
    background:#f9fbfd;
}

tr:hover{
    background:#eef6ff;
}


.badge{
    background:#e74c3c;
    color:white;
    padding:3px 6px;
    border-radius:4px;
    font-size:12px;
}


</style>

</head>
<body>

<h2>Loaded modules per process</h2>

<div class="summary">
Total URLs: $($Records.Count) |
Malicious URLs: $(( $Records | Where-Object {$_.IsMalicious}).Count)
</div>

<table>

<thead>
<tr>
<th>PID</th>
<th>Process</th>
<th>Module</th>
<th>Path</th>
<th>FileVersion</th>
</tr>
</thead>

<tbody>
"@



        Get-Process | ForEach-Object {
            $proc = $_
            try{
                $proc.Modules | ForEach-Object {
                    $ModFragment += "<tr>"
                    $ModFragment += "<td>$($proc.Id)</td>"
                    $ModFragment += "<td>$($proc.Name)</td>"
                    $ModFragment += "<td>$($_.ModuleName)</td>"
                    $ModFragment += "<td>$([System.Web.HttpUtility]::HtmlEncode($_.FileName))</td>"
                    $ModFragment += "<td>$($_.FileVersionInfo.FileVersion)</td>"
                    $ModFragment += "</tr>"
                }
            }
            catch{ } # Access denied on system processes is expected
        }



$ModFragment += @"
</tbody>
</table>

</body>
</html>
"@



        $ModFragment | Out-File "$PSScriptRoot\$env:COMPUTERNAME\artifacts\RAM\LoadedModules.html" -Encoding UTF8

        # 3. Network connections with owning PID
        Write-ForensicLog "[*] Collecting network connections..." -Level INFO -Section "RAM_CAPTURE"

        $connections = Get-NetTCPConnection |
                       Select-Object LocalAddress, LocalPort,
                                     RemoteAddress, RemotePort,
                                     State, OwningProcess,
                                     @{N="ProcessName";E={
                                         try{(Get-Process -Id $_.OwningProcess -EA Stop).Name}
                                         catch{"N/A"}
                                     }}

$NetFragment = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Network connections per process</title>

<style>

body{
    font-family: Segoe UI, Arial, sans-serif;
    background:#f4f6f8;
    margin:20px;
}

h2{
    color:#2c3e50;
}

.summary{
    background:white;
    padding:10px;
    margin-bottom:15px;
    border-left:5px solid #3498db;
    box-shadow:0 2px 4px rgba(0,0,0,0.1);
}

table{
    border-collapse: collapse;
    width:100%;
    background:white;
    box-shadow:0 2px 6px rgba(0,0,0,0.15);
}

th{
    background:#34495e;
    color:white;
    padding:10px;
    text-align:left;
    position:sticky;
    top:0;
}

td{
    padding:8px;
    border-bottom:1px solid #ddd;
    font-size:13px;
}

tr:nth-child(even){
    background:#f9fbfd;
}

tr:hover{
    background:#eef6ff;
}


.badge{
    background:#e74c3c;
    color:white;
    padding:3px 6px;
    border-radius:4px;
    font-size:12px;
}


</style>

</head>
<body>

<h2>Network connections per process</h2>

<table>

<thead>
<tr>
<th>Local Address</th>
<th>Local Port</th>
<th>Remote Address</th>
<th>Remote Port</th>
<th>State</th>
<th>PID</th>
<th>Process</th>
</tr>
</thead>

<tbody>
"@



        foreach($c in $connections){
            $NetFragment += "<tr>"
            $NetFragment += "<td>$($c.LocalAddress)</td>"
            $NetFragment += "<td>$($c.LocalPort)</td>"
            $NetFragment += "<td>$($c.RemoteAddress)</td>"
            $NetFragment += "<td>$($c.RemotePort)</td>"
            $NetFragment += "<td>$($c.State)</td>"
            $NetFragment += "<td>$($c.OwningProcess)</td>"
            $NetFragment += "<td>$($c.ProcessName)</td>"
            $NetFragment += "</tr>"
        }



$NetFragment += @"
</tbody>
</table>

</body>
</html>
"@




        $NetFragment | Out-File "$PSScriptRoot\$env:COMPUTERNAME\artifacts\RAM\NetworkConnections.html" -Encoding UTF8

        # 4. Handles — open named pipes and mutants surface C2 IOCs
        # Requires SysInternals handle.exe for full fidelity
        # Best native alternative is querying WMI for named pipes
        Write-ForensicLog "[*] Collecting named pipes..."

        $pipes = [System.IO.Directory]::GetFiles('\\.\pipe\') |
                 ForEach-Object { [PSCustomObject]@{ PipeName = $_ } }

        $PipeFragment  = "<table><thead><tr><th>Named Pipe</th></tr></thead><tbody>"
        foreach($pipe in $pipes){
            $PipeFragment += "<tr><td>$($pipe.PipeName)</td></tr>"
        }
        $PipeFragment += "</tbody></table>"
        $PipeFragment | Out-File "$PSScriptRoot\$env:COMPUTERNAME\artifacts\RAM\NamedPipes.html" -Encoding UTF8

        # 5. Clipboard contents — volatile, lost on reboot
        Write-ForensicLog "[*] Collecting clipboard..." -Level INFO -Section "RAM_CAPTURE"
        try{
            Add-Type -AssemblyName System.Windows.Forms
            $clipboard = [System.Windows.Forms.Clipboard]::GetText()
            if(-not [string]::IsNullOrWhiteSpace($clipboard)){
                $clipboard | Out-File "$PSScriptRoot\$env:COMPUTERNAME\artifacts\RAM\Clipboard.txt" -Encoding UTF8
            }
        }
        catch{
            Write-ForensicLog "[!] Could not retrieve clipboard contents" -Level ERROR -Section "RAM_CAPTURE" -Detail $_.Exception.Message
        }

        Write-ForensicLog "[!] Volatile snapshot complete — no physical RAM image" -Level WARN -Section "RAM_CAPTURE"
        Write-ForensicLog "[!] For full acquisition ensure winpmem is present and run the script with -RAM switch" -Level WARN -Section "RAM_CAPTURE"
    }

    Write-ForensicLog "[!] Done" -Level SUCCESS -Section "RAM_CAPTURE" -Detail "RAM acquisition complete (physical dump or volatile snapshot)"
}
else{
    Write-ForensicLog "[!] RAM capture not selected...moving on" -Level INFO -Section "RAM_CAPTURE"
}



Write-ForensicLog ""

#endregion




###########################################################################################################
#region  BROWSER HISTORY EXTRACTION              ##########################################################
###########################################################################################################

Write-ForensicLog "[*] Extracting Browser History" -Level INFO -Section "BROWSER_HISTORY"

#mkdir $PSScriptRoot\$env:COMPUTERNAME\artifacts\BROWSING_HISTORY -ErrorAction SilentlyContinue | Out-Null

$sqlitePath = "$PSScriptRoot\Forensicator-Share\sqlite3.exe"

if(-not (Test-Path $sqlitePath)){
    Write-ForensicLog "[!] sqlite3.exe not found at $sqlitePath — cannot extract SQLite-based history" -Level ERROR -Section "BROWSER_HISTORY" -Detail "SQLLite not found in $sqlitePath SQLite-based browsers (Chrome, Edge, Firefox) will be skipped"
   
}

# ---------------------------------------------------------
# USER ENUMERATION — done first, used throughout
# Pulls all real user profiles, skips system/default accounts
# ---------------------------------------------------------
$users = Get-CimInstance Win32_UserProfile |
         Where-Object {
             $_.Special     -eq $false -and
             $_.LocalPath   -notmatch '(Public|Default|NetworkService|LocalService|systemprofile)$' -and
             (Test-Path $_.LocalPath)
         } |
         ForEach-Object { $_.LocalPath }

if($users.Count -eq 0){
    # Fallback to filesystem enumeration if WMI returns nothing
    $users = Get-ChildItem "$env:SystemDrive\Users" -Directory |
             Where-Object { $_.Name -notmatch '^(Public|Default|default user|All Users)$' } |
             ForEach-Object { $_.FullName }
}

Write-ForensicLog "[*] Found $($users.Count) user profile(s) to process" -Level FINDING -Section "BROWSER_HISTORY" -Detail "Number of Users Found: $($users.Count)"

# Accumulators — populated by Save-HistoryOutput during collection,
# then injected directly into the main HTML report
$script:BrowserFragmentRows = New-Object System.Text.StringBuilder
$script:IocHits             = [System.Collections.Generic.List[PSCustomObject]]::new()
$script:AllBrowserRecords   = [System.Collections.Generic.List[PSCustomObject]]::new()

# Browser DOWNLOAD history — a separate table from Executables in Downloads
# (that one scans the Downloads folder on disk; this is the browser's own
# download-event records: source URL, initiating tab, and whether the file
# was actually opened). Malicious hits feed into the SAME $script:IocHits
# list as browsing history so they surface in the report's combined IOC
# Matches badge without any extra wiring.
$script:DownloadFragmentRows = New-Object System.Text.StringBuilder
$script:AllDownloadRecords   = [System.Collections.Generic.List[PSCustomObject]]::new()

# ---------------------------------------------------------
# THREAT-INTEL FEED FETCH — shared by the malicious-URL list (below) and
# the hash-match list (HASHLOOKUP section, further down).
# ---------------------------------------------------------
# abuse.ch feeds (MalwareBazaar, URLhaus) need a free Auth-Key since Oct
# 2026 (https://auth.abuse.ch/); the key sits in the export URL's path.
# Replaces {ABUSECH_AUTH_KEY} in a feed URL with $env:ABUSECH_AUTH_KEY,
# else config.json's abusech_auth_key. Returns the URL unchanged when it
# has no placeholder, and $null when it needs a key that isn't set (or
# isn't letters and digits only) — the caller skips that source.
function Resolve-AbuseChFeedUrl {
    param([string]$Url, [string]$Section)
    $placeholder = '{ABUSECH_AUTH_KEY}'
    if(-not $Url.Contains($placeholder)){ return $Url }
    $key = $env:ABUSECH_AUTH_KEY
    if([string]::IsNullOrWhiteSpace($key) -and $null -ne $configData -and $configData.PSObject.Properties["abusech_auth_key"]){
        $key = [string]$configData.abusech_auth_key
    }
    $key = if($key){ $key.Trim() } else { "" }
    if($key -eq ""){
        $null = Write-ForensicLog "[!] No abuse.ch Auth-Key set — skipping $Url. Get a free key at https://auth.abuse.ch/ and set ABUSECH_AUTH_KEY or config.json's abusech_auth_key" -Level WARN -Section $Section
        return $null
    }
    if($key -notmatch '^[A-Za-z0-9]+$'){
        $null = Write-ForensicLog "[!] abuse.ch Auth-Key is not letters and digits only — skipping $Url" -Level WARN -Section $Section
        return $null
    }
    return $Url.Replace($placeholder, $key)
}

function Save-MergedThreatIntelFeed {
    param(
        [array]$Sources,
        [string]$OutputPath,
        [string]$Section,
        [int]$TimeoutSec = 30
    )
    # config.json documents *_source (hash_source/url_source) as an
    # array — @() here normalizes a single string, a real array, or a
    # missing/null value into one, so callers never need to care which
    # shape they got. Downloads EVERY configured source and merges them
    # into ONE file at $OutputPath, rather than only ever fetching the
    # first entry. Each source's own host gets the pre-flight
    # reachability check — never a hardcoded one — so this can't
    # silently drift out of sync with config.json the way the old
    # single-host check did (it was checking bazaar.abuse.ch while
    # actually fetching from urlhaus.abuse.ch).
    $urls = @($Sources | Where-Object { $_ })
    if($urls.Count -eq 0){ return $false }

    $downloadedAny = $false
    $merged = New-Object System.Text.StringBuilder
    foreach($url in $urls){
        try{
            # $url stays the configured template — it's what gets logged and
            # written to the cache's "# --- Source:" line, so the key never
            # lands in a log or report. Only $fetchUrl carries it.
            $fetchUrl = Resolve-AbuseChFeedUrl -Url $url -Section $Section
            if($null -eq $fetchUrl){ continue }
            $uriHost = ([System.Uri]$fetchUrl).Host

            # Quick TCP reachability check without Test-NetConnection overhead
            $tcp = [System.Net.Sockets.TcpClient]::new()
            $connected = $tcp.ConnectAsync($uriHost, 443).Wait(3000)
            $tcp.Dispose()

            if(-not $connected){
                Write-ForensicLog "[!] $uriHost unreachable — skipping this feed" -Level WARN -Section $Section
                continue
            }

            Write-ForensicLog "[*] Downloading from $uriHost..." -Level INFO -Section $Section
            $resp = Invoke-WebRequest -Uri $fetchUrl -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop
            [void]$merged.AppendLine("# --- Source: $url ---")
            [void]$merged.AppendLine($resp.Content)
            $downloadedAny = $true
        }
        catch{
            Write-ForensicLog "[!] Download failed for $url — $($_.Exception.Message)" -Level ERROR -Section $Section
        }
    }

    if($downloadedAny){
        $merged.ToString() | Out-File $OutputPath -Encoding utf8
    }
    return $downloadedAny
}

# ---------------------------------------------------------
# MALICIOUS URL LIST — used for flagging bad URLs in history
# ---------------------------------------------------------
$maliciousUrlsFilePath = "$PSScriptRoot\Forensicator-Share\malicious_URLs.txt"


$configFile = "$PSScriptRoot\config.json"
  # -Raw required — see the detailed comment on the first $configData read
  # near the top of this file for why (Get-Content without it can corrupt
  # ConvertFrom-Json's result into a split array on PowerShell 7).
  $configData = Get-Content $configFile -Raw | ConvertFrom-Json



$urlSources = @()
if($null -ne $configData -and $null -ne $configData.url_source){
    $urlSources = @($configData.url_source)
} else {
    $urlSources = @("https://urlhaus-api.abuse.ch/v2/files/exports/{ABUSECH_AUTH_KEY}/urls_recent.txt")
}

# Download when missing, refresh when older than 7 days — same staleness
# policy as the hash feed (HASHLOOKUP). A failed refresh keeps the cached copy.
$urlNeedsDownload = -not (Test-Path $maliciousUrlsFilePath)
if($urlNeedsDownload){
    Write-ForensicLog "[*] malicious_URLs.txt not found — attempting download..." -Level INFO -Section "BROWSER_HISTORY"
} else {
    $urlAgeDays = (New-TimeSpan -Start (Get-Item $maliciousUrlsFilePath).LastWriteTime -End (Get-Date)).TotalDays
    if($urlAgeDays -gt 7){
        $urlNeedsDownload = $true
        Write-ForensicLog "[*] malicious_URLs.txt is $([Math]::Round($urlAgeDays,0)) days old — refreshing" -Level WARN -Section "BROWSER_HISTORY"
    }
}

if($urlNeedsDownload){
    # ~12 MB for the URLhaus recent export — well past the 30 s default on a slow link.
    if(-not (Save-MergedThreatIntelFeed -Sources $urlSources -OutputPath $maliciousUrlsFilePath -Section "BROWSER_HISTORY" -TimeoutSec 300)){
        $urlFailMsg = if(Test-Path $maliciousUrlsFilePath){ "using the cached copy (may be stale)" } else { "malicious URL checking disabled" }
        Write-ForensicLog "[!] All malicious-URL feed source(s) unreachable or failed — $urlFailMsg" -Level ERROR -Section "BROWSER_HISTORY"
    }
}

# Build HashSet for O(1) domain lookup — critical when checking
# thousands of URLs against a large IOC list
$maliciousDomainSet = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)

if(Test-Path $maliciousUrlsFilePath){
    Get-Content $maliciousUrlsFilePath |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and -not $_.StartsWith("#") } |
        ForEach-Object {
            # Store the full URL as-is — NO domain extraction.
            # The feed contains specific malicious paths on shared hosting domains
            # (e.g. raw.githubusercontent.com/user/repo/malware.exe).
            # Extracting the host would turn every GitHub visit into a false positive.
            # Only exact URL-level matching is appropriate for this feed.
            [void]$maliciousDomainSet.Add($_.Trim().ToLower())
        }

    Write-ForensicLog "[*] Loaded $($maliciousDomainSet.Count) malicious URL(s)" -Level INFO -Section "BROWSER_HISTORY" -Detail "Source: $($maliciousDomainSet.Count) entries from $($urlSources -join ', ')"
}

# ---------------------------------------------------------
# LOAD OPERATOR CUSTOM IOCs (never auto-overwritten)
# Append domains, IPs, or full URLs — one per line
# Lines starting with # are treated as comments
# Examples:
#   evil.example.com
#   192.168.99.50
#   http://malware-c2.net/stage2
# ---------------------------------------------------------
$customIocFilePath = "$PSScriptRoot\Forensicator-Share\custom_iocs.txt"
if(Test-Path $customIocFilePath){
    $beforeCustomIoc = $maliciousDomainSet.Count
    Get-Content $customIocFilePath |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and -not $_.StartsWith("#") } |
        ForEach-Object {
            $entry = $_.Trim().ToLower()
            [void]$maliciousDomainSet.Add($entry)
            # Also index the bare domain so sub-path URLs and sub-domains still match
            if($entry -match '^https?://'){
                try{ [void]$maliciousDomainSet.Add(([System.Uri]$entry).Host.ToLower()) } catch{}
            }
        }
    $customIocAdded = $maliciousDomainSet.Count - $beforeCustomIoc
    if($customIocAdded -gt 0){
        Write-ForensicLog "[*] Loaded $customIocAdded custom operator IOC(s) from custom_iocs.txt" -Level INFO -Section "BROWSER_HISTORY"
    }
}

# ---------------------------------------------------------
# HELPERS
# ---------------------------------------------------------
function Get-UrlDomain {
    param([string]$Url)
    try{
        return ([System.Uri]$Url).Host.ToLower()
    }
    catch{ return $Url.ToLower() }
}


function Test-MaliciousUrl {
    param([string]$Url)

    if($maliciousDomainSet.Count -eq 0){ return $false }

    $urlLower = $Url.ToLower()

    # --- Direct URL match ---
    if($maliciousDomainSet.Contains($urlLower)){
        return $true
    }

    # --- Domain extraction ---
    $domain = Get-UrlDomain $urlLower

    # Exact domain match
    if($maliciousDomainSet.Contains($domain)){
        return $true
    }

    # Parent domain match (sub.evil.com -> evil.com)
    $parts = $domain -split "\."

    for($i = 1; $i -lt $parts.Count - 1; $i++){
        $parent = ($parts[$i..($parts.Count-1)]) -join "."
        if($maliciousDomainSet.Contains($parent)){
            return $true
        }
    }

    return $false
}

function Convert-ChromeTime {
    param([long]$t)
    if($t -le 0){ return "N/A" }
    try{ return ([datetime]'1601-01-01').AddSeconds($t / 1000000).ToString("yyyy-MM-dd HH:mm:ss") }
    catch{ return "N/A" }
}

function Convert-FirefoxTime {
    param([long]$t)
    if($t -le 0){ return "N/A" }
    try{ return ([datetime]'1970-01-01').AddMilliseconds($t / 1000).ToString("yyyy-MM-dd HH:mm:ss") }
    catch{ return "N/A" }
}

function Escape-Html {
    param([string]$s)
    if([string]::IsNullOrEmpty($s)){ return "" }
    return $s.Replace("&","&amp;").Replace("<","&lt;").Replace(">","&gt;").Replace('"',"&quot;")
}

function Invoke-SQLiteQuery {
    param([string]$DbPath, [string]$Query)
    $tempDb = "$env:TEMP\frnsctr_$(New-Guid).db"
    try{
        Copy-Item $DbPath $tempDb -Force -ErrorAction Stop
        # Use a separator that cannot appear in URLs or timestamps
        # ASCII 0x1F = Unit Separator — safe for this purpose
        $sep     = [char]0x1F
        $results = & $sqlitePath $tempDb -separator $sep $Query 2>$null
        return [PSCustomObject]@{ Rows = $results; Separator = $sep }
    }
    catch{
        Write-ForensicLog "[!] SQLite query failed on $DbPath — $($_.Exception.Message)" -Level ERROR -Section "BROWSER_HISTORY" -Detail "Failed to query $DbPath with query: $Query"
        return [PSCustomObject]@{ Rows = @(); Separator = [char]0x1F }
    }
    finally{
        Remove-Item $tempDb -Force -ErrorAction SilentlyContinue
    }
}





function Save-HistoryOutput {
    param([array]$Records, [string]$Browser, [string]$UserName, [string]$ProfileSuffix="")

    if ($Records.Count -eq 0) { return }

    # Accumulate rows directly into the main report's browser-tbody
    foreach ($r in $Records) {
        $iocCell = if ($r.IsMalicious) {
            "<span style='color:#ef4444;font-weight:600;'>&#9888; IOC</span>"
        } else {
            "<td><span style='color:#7f8c8d;font-weight:600;'>Clean</span></td>"
        }
        $rowClass = if ($r.IsMalicious) { " class='ioc-row'" } else { "" }
        [void]$script:BrowserFragmentRows.Append("<tr$rowClass>")
        [void]$script:BrowserFragmentRows.Append("<td>$(Escape-Html $r.User)</td>")
        [void]$script:BrowserFragmentRows.Append("<td>$($r.Browser)</td>")
        [void]$script:BrowserFragmentRows.Append("<td>$(Escape-Html $r.Profile)</td>")
        [void]$script:BrowserFragmentRows.Append("<td class='url-cell'>$(Escape-Html $r.URL)</td>")
        [void]$script:BrowserFragmentRows.Append("<td>$($r.LastVisit)</td>")
        [void]$script:BrowserFragmentRows.Append("<td>$iocCell</td>")
        [void]$script:BrowserFragmentRows.Append("</tr>")
    }

    # Collect malicious hits for IOC_DATA JS variable
    $Records | Where-Object { $_.IsMalicious } | ForEach-Object {
        $script:IocHits.Add($_)
    }

    # Collect all records for structured JSON finding
    foreach ($r in $Records) {
        $script:AllBrowserRecords.Add([PSCustomObject]@{
            user        = $r.User
            browser     = $r.Browser
            profile     = $r.Profile
            url         = $r.URL
            last_visit  = $r.LastVisit
            is_malicious = $r.IsMalicious
        })
    }
<#
    # Also export per-browser CSV for external analysis
    $safeSuffix = $ProfileSuffix -replace '[^a-zA-Z0-9_-]', '_'
    $csvBase    = "$PSScriptRoot\$env:COMPUTERNAME\BROWSING_HISTORY\${Browser}_${UserName}$(if($safeSuffix){"_$safeSuffix"})"
    New-Item (Split-Path $csvBase) -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null
    $Records | Select-Object User, Browser, Profile, URL, LastVisit, IsMalicious |
        Export-Csv "$csvBase.csv" -NoTypeInformation -Encoding UTF8 -ErrorAction SilentlyContinue

    $malicious = $Records | Where-Object { $_.IsMalicious }
    if ($malicious.Count -gt 0) {
        Write-ForensicLog "[!] $($malicious.Count) malicious URL(s) in $Browser history — $UserName$(if($ProfileSuffix){" / $ProfileSuffix"})" -Level FINDING -Section "BROWSER_HISTORY" -Detail "$($malicious.Count) malicious URL(s) found in $Browser history for user $UserName$(if($ProfileSuffix){" / profile $ProfileSuffix"})"
    }
#>
}

# ---------------------------------------------------------
# CHROMIUM-BASED BROWSERS (Chrome, Edge, Brave, Opera)
# Dynamically discovers ALL profiles under User Data\
# not just Default — catches secondary signed-in profiles
# ---------------------------------------------------------
function Process-ChromiumBrowser {
    param(
        [string]$UserPath,
        [string]$BrowserName,
        [string]$UserDataRelPath
    )

    $userDataPath = "$UserPath\$UserDataRelPath"
    if(-not (Test-Path $userDataPath)){ return }

    $userName    = Split-Path $UserPath -Leaf
    $profileDirs = Get-ChildItem $userDataPath -Directory |
                   Where-Object { $_.Name -match '^(Default|Profile \d+)$' }

    foreach($profileDir in $profileDirs){
        $dbPath = "$($profileDir.FullName)\History"
        if(-not (Test-Path $dbPath)){ continue }

        $query  = "SELECT url, last_visit_time FROM urls ORDER BY last_visit_time DESC"
        $result = Invoke-SQLiteQuery $dbPath $query
        $sep    = $result.Separator

        $records = foreach($row in $result.Rows){
            if([string]::IsNullOrWhiteSpace($row)){ continue }

            # Split on separator — last token is always the timestamp
            # everything before it is the URL (handles pipes in URLs)
            $parts = $row -split [regex]::Escape($sep)
            if($parts.Count -lt 2){ continue }

            $url       = ($parts[0..($parts.Count-2)] -join $sep).Trim()
            $timeRaw   = $parts[-1].Trim()

            $visitTime = "N/A"
            [long]$ts  = 0
            if([long]::TryParse($timeRaw, [ref]$ts)){
                $visitTime = Convert-ChromeTime $ts
            }

            [PSCustomObject]@{
                User        = $userName
                Browser     = $BrowserName
                Profile     = $profileDir.Name
                URL         = $url
                LastVisit   = $visitTime
                IsMalicious = Test-MaliciousUrl $url
            }
        }

        $profileSuffix = if($profileDir.Name -ne "Default"){ $profileDir.Name } else { "" }
        Save-HistoryOutput $records $BrowserName $userName $profileSuffix
    }
}

# ---------------------------------------------------------
# CHROMIUM DOWNLOAD HISTORY
# The downloads/downloads_url_chains tables live in the SAME History
# SQLite file as urls/visits — a different table, not a different file
# or a different lock to fight for. downloads_url_chains records every
# redirect hop; the highest chain_index per download id is the URL the
# file was actually served from.
#
# Firefox downloads are handled separately by Process-FirefoxDownloads
# below (a materially different schema — JSON blobs in places.sqlite's
# moz_annos table rather than Chromium's normalized downloads table).
# ---------------------------------------------------------
function Get-ChromeDangerLabel {
    param([string]$DangerType)
    # Chrome's own Safe Browsing verdict at download time — a signal
    # independent of this collector's own IOC blocklist. Only the
    # long-stable low-numbered values are labeled with confidence;
    # everything else still means "Chrome itself flagged this,"
    # just without claiming to know exactly which newer category.
    switch ($DangerType) {
        "0" { return "Not flagged" }
        "1" { return "Dangerous file" }
        "2" { return "Dangerous URL" }
        "3" { return "Dangerous content" }
        "4" { return "Maybe dangerous (unscanned)" }
        "5" { return "Uncommon content" }
        "7" { return "Dangerous host" }
        "8" { return "Potentially unwanted" }
        ""  { return "Unknown" }
        default { return "Flagged by browser (type $DangerType)" }
    }
}

function Save-DownloadOutput {
    param([array]$Records, [string]$Browser, [string]$UserName, [string]$ProfileSuffix="")

    if ($Records.Count -eq 0) { return }

    foreach ($r in $Records) {
        $iocCell = if ($r.IsMalicious) {
            "<span style='color:#ef4444;font-weight:600;'>&#9888; IOC</span>"
        } else {
            "<span style='color:#7f8c8d;font-weight:600;'>Clean</span>"
        }
        $rowClass = if ($r.IsMalicious) { " class='ioc-row'" } else { "" }
        [void]$script:DownloadFragmentRows.Append("<tr$rowClass>")
        [void]$script:DownloadFragmentRows.Append("<td>$(Escape-Html $r.User)</td>")
        [void]$script:DownloadFragmentRows.Append("<td>$($r.Browser)</td>")
        [void]$script:DownloadFragmentRows.Append("<td class='url-cell'>$(Escape-Html $r.URL)</td>")
        [void]$script:DownloadFragmentRows.Append("<td class='url-cell'>$(Escape-Html $r.TargetPath)</td>")
        [void]$script:DownloadFragmentRows.Append("<td>$($r.StartTime)</td>")
        [void]$script:DownloadFragmentRows.Append("<td>$(if($r.Opened){'Yes'}else{'No'})</td>")
        [void]$script:DownloadFragmentRows.Append("<td>$(Escape-Html $r.DangerLabel)</td>")
        [void]$script:DownloadFragmentRows.Append("<td>$iocCell</td>")
        [void]$script:DownloadFragmentRows.Append("</tr>")
    }

    # Same $script:IocHits list browsing-history IOC hits feed into — the
    # existing IOC_DATA JS array (built later from this list) reads
    # .LastVisit/.URL/.User/.Browser/.Profile, all present here too, so a
    # malicious download surfaces in the report's combined IOC Matches
    # badge with zero changes to that existing code.
    $Records | Where-Object { $_.IsMalicious } | ForEach-Object {
        $script:IocHits.Add($_)
    }

    foreach ($r in $Records) {
        $script:AllDownloadRecords.Add([PSCustomObject]@{
            user           = $r.User
            browser        = $r.Browser
            profile        = $r.Profile
            url            = $r.URL
            tab_url        = $r.TabUrl
            target_path    = $r.TargetPath
            start_time     = $r.StartTime
            end_time       = $r.EndTime
            opened         = $r.Opened
            received_bytes = $r.ReceivedBytes
            total_bytes    = $r.TotalBytes
            mime_type      = $r.MimeType
            danger_type    = $r.DangerLabel
            is_malicious   = $r.IsMalicious
        })
    }
}

function Process-ChromiumDownloads {
    param(
        [string]$UserPath,
        [string]$BrowserName,
        [string]$UserDataRelPath
    )

    $userDataPath = "$UserPath\$UserDataRelPath"
    if(-not (Test-Path $userDataPath)){ return }

    $userName    = Split-Path $UserPath -Leaf
    $profileDirs = Get-ChildItem $userDataPath -Directory |
                   Where-Object { $_.Name -match '^(Default|Profile \d+)$' }

    foreach($profileDir in $profileDirs){
        $dbPath = "$($profileDir.FullName)\History"
        if(-not (Test-Path $dbPath)){ continue }

        $query = "SELECT d.target_path, d.tab_url, d.start_time, d.end_time, d.danger_type, d.opened, d.received_bytes, d.total_bytes, d.mime_type, c.url " +
                 "FROM downloads d LEFT JOIN downloads_url_chains c ON d.id = c.id " +
                 "WHERE c.chain_index = (SELECT MAX(chain_index) FROM downloads_url_chains WHERE id = d.id) " +
                 "ORDER BY d.start_time DESC"
        $result = Invoke-SQLiteQuery $dbPath $query
        $sep    = $result.Separator

        $records = foreach($row in $result.Rows){
            if([string]::IsNullOrWhiteSpace($row)){ continue }

            # Positional split — unlike the 2-column history query above,
            # this has too many columns for the "last token wins" hack to
            # work, but 0x1F never legitimately appears in a path/URL/
            # timestamp, so splitting straight on it is safe here.
            $parts = $row -split [regex]::Escape($sep)
            if($parts.Count -lt 10){ continue }

            $targetPath    = $parts[0].Trim()
            $tabUrl        = $parts[1].Trim()
            $startRaw      = $parts[2].Trim()
            $endRaw        = $parts[3].Trim()
            $dangerType    = $parts[4].Trim()
            $openedRaw     = $parts[5].Trim()
            $receivedBytes = $parts[6].Trim()
            $totalBytes    = $parts[7].Trim()
            $mimeType      = $parts[8].Trim()
            $url           = $parts[9].Trim()

            $startTime = "N/A"
            [long]$ts  = 0
            if([long]::TryParse($startRaw, [ref]$ts)){ $startTime = Convert-ChromeTime $ts }

            $endTime = "N/A"
            [long]$te  = 0
            if([long]::TryParse($endRaw, [ref]$te)){ $endTime = Convert-ChromeTime $te }

            # Chrome's own Safe Browsing verdict counts as a malicious hit
            # too, independent of this collector's own blocklist — 1/2/3
            # are the actively-dangerous verdicts, 7/8 are host/PUA flags.
            $chromeFlagged = $dangerType -in @("1","2","3","7","8")

            [PSCustomObject]@{
                User          = $userName
                Browser       = $BrowserName
                Profile       = $profileDir.Name
                URL           = $url
                TabUrl        = $tabUrl
                TargetPath    = $targetPath
                LastVisit     = $startTime
                StartTime     = $startTime
                EndTime       = $endTime
                Opened        = ($openedRaw -eq "1")
                ReceivedBytes = $receivedBytes
                TotalBytes    = $totalBytes
                MimeType      = $mimeType
                DangerType    = $dangerType
                DangerLabel   = Get-ChromeDangerLabel $dangerType
                IsMalicious   = $chromeFlagged -or (Test-MaliciousUrl $url) -or (Test-MaliciousUrl $tabUrl)
            }
        }

        $profileSuffix = if($profileDir.Name -ne "Default"){ $profileDir.Name } else { "" }
        Save-DownloadOutput $records $BrowserName $userName $profileSuffix
    }
}

# ---------------------------------------------------------
# FIREFOX
# Dynamically discovers all release/default profiles
# ---------------------------------------------------------
function Process-FirefoxHistory {
    param([string]$UserPath)

    $profilesPath = "$UserPath\AppData\Roaming\Mozilla\Firefox\Profiles"
    if(-not (Test-Path $profilesPath)){ return }

    $userName = Split-Path $UserPath -Leaf

    foreach($profile in Get-ChildItem $profilesPath -Directory){
        $dbPath = "$($profile.FullName)\places.sqlite"
        if(-not (Test-Path $dbPath)){ continue }

        $query  = "SELECT url, last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC"
        $result = Invoke-SQLiteQuery $dbPath $query
        $sep    = $result.Separator

        $records = foreach($row in $result.Rows){
            if([string]::IsNullOrWhiteSpace($row)){ continue }

            $parts   = $row -split [regex]::Escape($sep)
            if($parts.Count -lt 2){ continue }

            $url      = ($parts[0..($parts.Count-2)] -join $sep).Trim()
            $timeRaw  = $parts[-1].Trim()

            $visitTime = "N/A"
            [long]$ts  = 0
            if([long]::TryParse($timeRaw, [ref]$ts)){
                $visitTime = Convert-FirefoxTime $ts
            }

            [PSCustomObject]@{
                User        = $userName
                Browser     = "Firefox"
                Profile     = $profile.Name
                URL         = $url
                LastVisit   = $visitTime
                IsMalicious = Test-MaliciousUrl $url
            }
        }

        Save-HistoryOutput $records "Firefox" $userName $profile.Name
    }
}

# ---------------------------------------------------------
# FIREFOX DOWNLOAD HISTORY
# Firefox keeps no separate downloads database — download metadata lives
# as annotations (moz_annos) on the same moz_places rows browsing history
# comes from, joined via moz_anno_attributes. Two annotations per
# download: one holding the destination file:// URI, one holding a JSON
# blob (state/endTime/fileSize/deleted). Sources disagree on the exact
# destination-annotation name ("downloads/destinationFileURI" vs.
# "downloads/destFileURI") — joining on LIKE 'downloads/dest%' matches
# either rather than gambling on one. Not tracked anywhere in this
# schema (unlike Chrome's explicit "opened" column): whether the user
# actually opened the file after downloading — left as N/A rather than
# guessed.
# ---------------------------------------------------------
function Convert-FirefoxMetaTime {
    # The endTime embedded INSIDE the metaData JSON blob is plain
    # milliseconds-since-1970 (written by Firefox's own JS via
    # Date.now()-style calls) — NOT PRTime microseconds like the
    # surrounding moz_annos.dateAdded/moz_places.last_visit_date columns
    # Convert-FirefoxTime handles. Different unit, easy to get wrong by
    # reusing that function here.
    param([long]$t)
    if($t -le 0){ return "N/A" }
    try{ return ([datetime]'1970-01-01').AddMilliseconds($t).ToString("yyyy-MM-dd HH:mm:ss") }
    catch{ return "N/A" }
}

function Get-FirefoxDownloadStateLabel {
    param([string]$State)
    # Only the long-stable, high-confidence values are labeled by name;
    # same hedged-confidence approach as Get-ChromeDangerLabel.
    switch ($State) {
        "1" { return "Finished" }
        "2" { return "Failed" }
        "3" { return "Canceled" }
        "4" { return "Paused" }
        ""  { return "Unknown" }
        default { return "State $State" }
    }
}

function Process-FirefoxDownloads {
    param([string]$UserPath)

    $profilesPath = "$UserPath\AppData\Roaming\Mozilla\Firefox\Profiles"
    if(-not (Test-Path $profilesPath)){ return }

    $userName = Split-Path $UserPath -Leaf

    foreach($profile in Get-ChildItem $profilesPath -Directory){
        $dbPath = "$($profile.FullName)\places.sqlite"
        if(-not (Test-Path $dbPath)){ continue }

        $query = "SELECT p.url, destAnno.content, destAnno.dateAdded, metaAnno.content " +
                 "FROM moz_places p " +
                 "JOIN moz_annos destAnno ON destAnno.place_id = p.id " +
                 "JOIN moz_anno_attributes destAttr ON destAttr.id = destAnno.anno_attribute_id AND destAttr.name LIKE 'downloads/dest%' " +
                 "JOIN moz_annos metaAnno ON metaAnno.place_id = p.id " +
                 "JOIN moz_anno_attributes metaAttr ON metaAttr.id = metaAnno.anno_attribute_id AND metaAttr.name = 'downloads/metaData' " +
                 "ORDER BY destAnno.dateAdded DESC"
        $result = Invoke-SQLiteQuery $dbPath $query
        $sep    = $result.Separator

        $records = foreach($row in $result.Rows){
            if([string]::IsNullOrWhiteSpace($row)){ continue }

            $parts = $row -split [regex]::Escape($sep)
            if($parts.Count -lt 4){ continue }

            $url         = $parts[0].Trim()
            $destUriRaw  = $parts[1].Trim()
            $addedRaw    = $parts[2].Trim()
            $metaRaw     = $parts[3].Trim()

            # file:// URI -> local filesystem path
            $targetPath = $destUriRaw
            try{
                $uri = [System.Uri]$destUriRaw
                if($uri.IsFile){ $targetPath = [System.Uri]::UnescapeDataString($uri.LocalPath) }
            } catch {}

            $startTime = "N/A"
            [long]$ts  = 0
            if([long]::TryParse($addedRaw, [ref]$ts)){ $startTime = Convert-FirefoxTime $ts }

            $state = ""; $endTime = "N/A"; $totalBytes = ""
            try{
                $meta = $metaRaw | ConvertFrom-Json -ErrorAction Stop
                if($null -ne $meta.state){ $state = "$($meta.state)" }
                if($meta.endTime){ $endTime = Convert-FirefoxMetaTime ([long]$meta.endTime) }
                if($meta.fileSize){ $totalBytes = "$($meta.fileSize)" }
            } catch {}

            [PSCustomObject]@{
                User          = $userName
                Browser       = "Firefox"
                Profile       = $profile.Name
                URL           = $url
                TabUrl        = ""
                TargetPath    = $targetPath
                LastVisit     = $startTime
                StartTime     = $startTime
                EndTime       = $endTime
                Opened        = $false   # not tracked anywhere in this schema — see region comment
                ReceivedBytes = $totalBytes
                TotalBytes    = $totalBytes
                MimeType      = ""
                DangerType    = $state
                DangerLabel   = Get-FirefoxDownloadStateLabel $state
                IsMalicious   = Test-MaliciousUrl $url
            }
        }

        Save-DownloadOutput $records "Firefox" $userName $profile.Name
    }
}

# ---------------------------------------------------------
# INTERNET EXPLORER — TypedURLs (registry, no SQLite needed)
# Limitation noted: clicked links require WebCacheV01.dat
# (ESE database, needs esentutl — outside scope here)
# ---------------------------------------------------------
function Process-IEHistory {
    param([string]$UserPath)

    $userName = Split-Path $UserPath -Leaf

    if(-not (Test-Path "HKU:\")){ 
        New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS -ErrorAction SilentlyContinue | Out-Null
    }

    try{
        $sid = (New-Object System.Security.Principal.NTAccount($userName)).Translate(
                   [System.Security.Principal.SecurityIdentifier]).Value
    }
    catch{ return }

    $regPath = "HKU:\$sid\Software\Microsoft\Internet Explorer\TypedURLs"
    if(-not (Test-Path $regPath)){ return }

    $key     = Get-Item $regPath -ErrorAction SilentlyContinue
    $records = foreach($valueName in $key.GetValueNames()){
        $url = $key.GetValue($valueName)
        [PSCustomObject]@{
            User        = $userName
            Browser     = "Internet Explorer"
            Profile     = "Default"
            URL         = $url
            LastVisit   = "N/A (TypedURLs only)"
            IsMalicious = Test-MaliciousUrl $url
        }
    }

    Save-HistoryOutput $records "IE" $userName
}

# ---------------------------------------------------------
# PROCESS ALL USERS
# Chromium browser paths are declared inline so adding a new
# browser only requires one new entry in the $chromiumBrowsers table
# ---------------------------------------------------------
$chromiumBrowsers = @(
    @{ Name="Chrome"; RelPath="AppData\Local\Google\Chrome\User Data"           },
    @{ Name="Edge";   RelPath="AppData\Local\Microsoft\Edge\User Data"           },
    @{ Name="Brave";  RelPath="AppData\Local\BraveSoftware\Brave-Browser\User Data" },
    @{ Name="Opera";  RelPath="AppData\Roaming\Opera Software\Opera Stable"      }
)

foreach($user in $users){
    $userName = Split-Path $user -Leaf
    Write-ForensicLog "[*] Processing $userName" -Level INFO -Section "BROWSER_HISTORY" -Detail "Processing user profile at $user"

    foreach($browser in $chromiumBrowsers){
        Process-ChromiumBrowser -UserPath $user `
                                -BrowserName $browser.Name `
                                -UserDataRelPath $browser.RelPath
        Process-ChromiumDownloads -UserPath $user `
                                  -BrowserName $browser.Name `
                                  -UserDataRelPath $browser.RelPath
    }

    Process-FirefoxHistory   $user
    Process-FirefoxDownloads $user
    Process-IEHistory        $user
}

Write-ForensicLog "[!] Browser history extraction complete" -Level SUCCESS -Section "BROWSER_HISTORY"
Write-ForensicLog "[!] Browser download history extraction complete — $($script:AllDownloadRecords.Count) download(s) found across Chromium browsers and Firefox" -Level SUCCESS -Section "BROWSER_HISTORY"

# Export browser history JSON finding
$BrowserFinding = New-ForensicatorFinding -ArtifactKey "browser-history" -Evidence $script:AllBrowserRecords.ToArray()
$BrowserFinding.summary.malicious_hits = $script:IocHits.Count

$BrowserJsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\browser\browser-history-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\browser" | Out-Null
$BrowserFinding | ConvertTo-Json -Depth 10 | Out-File $BrowserJsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Browser History JSON finding exported to: $BrowserJsonOutputPath" -Level SUCCESS -Section "BROWSER_HISTORY"

# Export browser download history JSON finding
$DownloadFinding = New-ForensicatorFinding -ArtifactKey "browser-downloads" -Evidence $script:AllDownloadRecords.ToArray()
$DownloadFinding.summary.malicious_hits = @($script:AllDownloadRecords | Where-Object { $_.is_malicious }).Count

$DownloadJsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\browser\browser-downloads-finding.json"
$DownloadFinding | ConvertTo-Json -Depth 10 | Out-File $DownloadJsonOutputPath -Encoding utf8


#endregion




###########################################################################################################
#region  WINDOWS ARTIFACTS (WinArtifacts) — Shimcache/Amcache, Prefetch, UserAssist/BAM, Autoruns, LNK/Jump Lists/Shellbags, $MFT/$UsnJrnl, SRUM, Defender quarantine, WER, Search, RecycleBin, Notifications, BITS, Timeline, registry transaction logs
###########################################################################################################
# Collects the RAW files Forensicator-Core's "Host Artifacts" feature parses server-side
# (regipy for registry hives, pyscca for Prefetch, LnkParse3 for LNK/Jump Lists) for later upload via
# /host-artifacts/upload — this section does not parse or interpret any of it itself. Opt-in via
# -WINARTIFACTS, same reasoning as -RAM/-PCAP being opt-in (VSS overhead, potentially large files).
#
# Also collects a few NTFS/SRUM-level artifacts Core's upload page has no dedicated parser for yet
# ($MFT, $UsnJrnl:$J + its queryjournal metadata, SRUDB.dat + the registry data needed to interpret
# it) — same raw-files-only posture as everything else here, for offline analysis with standalone
# tools (MFTECmd, SrumECmd, etc.) until/unless Core adds native parsing for them.
#
# Also collects a further batch of raw artifacts with no Core parser yet: Windows Defender quarantine
# (Entries/ResourceData, both RC4-encrypted by Defender itself, so this isn't live malware bytes), WER
# reports/crash dumps (size-capped via config.json: werCrashDumps.max_dump_size_mb), the Windows Search
# databases (Windows.edb / Windows.db and Windows-gather.db), Recycle Bin $I metadata, the Notification platform database (wpndatabase.db),
# and the BITS job database (qmgr*.dat). Tamper-protection state and current exclusion configuration are
# collected separately, unconditionally, as part of the existing Defender status check earlier in this
# script (win-defender-finding.json / win-defender-exclusions-finding.json) — not gated behind
# -WINARTIFACTS, since they're cheap read-only status queries, not file collection.
#
# Also collects each registry hive's transaction logs (<HIVE>.LOG1/.LOG2 — "dirty page" transactions
# not yet flushed into the hive itself) alongside the hive, and the Windows Timeline database
# (ActivitiesCache.db, per user profile, under a randomly-named ConnectedDevicesPlatform\<UUID>\
# subfolder this section globs for) — both raw, for Core to interpret.
#
# SYSTEM/SOFTWARE/SECURITY/Amcache.hve, every profile's NTUSER.DAT/UsrClass.dat/wpndatabase.db/
# ActivitiesCache.db, and the Windows Search database (Windows.edb) are held open by the OS while
# Windows runs, so a plain
# Copy-Item on them fails with a sharing violation. This uses a
# Volume Shadow Copy (VSS) snapshot — the standard DFIR technique for this (KAPE, Velociraptor, etc.
# all use it) — rather than `reg.exe save`, because `reg.exe save` only reaches hives already loaded
# into the live registry tree (HKLM\SYSTEM/SOFTWARE/SECURITY, and a *logged-on* user's NTUSER.DAT
# under HKEY_USERS\<SID>) and can't reach Amcache.hve at all (it's never loaded as a registry root —
# just a file the OS holds open) or an *offline* profile's hive files. VSS reaches all of it uniformly
# with one mechanism. If VSS creation fails (service disabled, non-NTFS, restricted environment), this
# falls back to `reg.exe save` for whatever IS loaded and logs exactly what got skipped — it never
# throws or aborts the rest of the run, matching this script's error-tolerance everywhere else.
#
# $MFT, the $UsnJrnl:$J alternate data stream, and SRUDB.dat are exclusively-locked NTFS/SRUM metadata
# files for the same underlying reason as the registry hives above, so they're collected through the
# exact same VSS snapshot rather than a second mechanism. `reg.exe save` has no equivalent for any of
# these three (it's registry-specific) — without VSS they're attempted as a plain, almost-certainly-
# failing Copy-Item anyway ("where accessible"), logged and skipped on failure like everything else
# here, never aborting the rest of the run.
#
# Uses Get-CimInstance/Invoke-CimMethod (not the legacy Get-WmiObject, which was removed in
# PowerShell 7/Core) so this works on both Windows PowerShell 5.1 and PowerShell 7+.
#
# Note for the operator: creating a VSS snapshot is a legitimate, auditable action — it also happens
# to be a technique attackers/ransomware abuse, so some SOCs' detection rules alert on it. Expected and
# fine for authorized IR collection; this section logs it plainly rather than trying to hide it.

# Win32_ShadowCopy.Create's documented ReturnValue codes (the WMI
# method's own return code, not a VSS COM HRESULT) — see
# https://learn.microsoft.com/previous-versions/windows/desktop/vsswmi/create-method-in-class-win32-shadowcopy
$script:VssReturnCodeMeanings = @{
    1  = "Access denied — this script must run elevated as Administrator."
    2  = "Unsupported shadow copy context."
    3  = "Volume not found."
    4  = "Volume not supported (e.g. not NTFS, or a network/removable volume)."
    6  = "Insufficient storage for the shadow copy — free up disk space."
    7  = "Volume is in use (another process has it locked in a way VSS can't snapshot around)."
    8  = "Maximum number of shadow copies already reached for this volume — run 'vssadmin delete shadows' to clear old ones."
    9  = "Another shadow copy creation/deletion is already in progress on this system."
    10 = "The shadow copy provider vetoed the operation — commonly another VSS requester (backup software, AV, System Restore) is mid-operation; often transient."
    11 = "Transportable shadow copies are not supported."
    12 = "The volume is not a read-write volume."
    13 = "Unexpected provider error."
}

function New-ForensicVssSnapshot {
    param([string]$Volume = "$env:SystemDrive\")

    # Codes 9 ("another operation in progress") and 10 ("provider
    # vetoed") are the two VSS saw in practice that are genuinely
    # transient — a concurrent requester (backup software, AV, System
    # Restore) is very often done within a few seconds, so a handful of
    # short-backoff retries meaningfully beats giving up on the first
    # veto and silently losing $MFT/$UsnJrnl/Amcache.hve/offline-profile
    # hives/SRUDB.dat/the BITS job database for the rest of this run.
    $transientCodes = @(9, 10)
    $maxAttempts = 4
    $delaysSeconds = @(5, 10, 20)

    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        try {
            $result = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $Volume; Context = "ClientAccessible" } -ErrorAction Stop
            if ($result.ReturnValue -ne 0) {
                $meaning = $script:VssReturnCodeMeanings[[int]$result.ReturnValue]
                $meaningSuffix = if ($meaning) { " — $meaning" } else { "" }

                if ($transientCodes -contains $result.ReturnValue -and $attempt -lt $maxAttempts) {
                    $delay = $delaysSeconds[$attempt - 1]
                    Write-ForensicLog "[!] VSS snapshot creation returned code $($result.ReturnValue)$meaningSuffix — retrying in ${delay}s (attempt $attempt of $maxAttempts)" -Level WARN -Section "WINARTIFACTS"
                    Start-Sleep -Seconds $delay
                    continue
                }

                Write-ForensicLog "[!] VSS snapshot creation returned code $($result.ReturnValue)$meaningSuffix" -Level WARN -Section "WINARTIFACTS"
                return $null
            }

            $shadow = Get-CimInstance Win32_ShadowCopy -Filter "ID='$($result.ShadowID)'" -ErrorAction Stop
            if (-not $shadow -or -not $shadow.DeviceObject) {
                Write-ForensicLog "[!] VSS snapshot created but its device object could not be resolved" -Level WARN -Section "WINARTIFACTS"
                return $null
            }

            Write-ForensicLog "[*] Created VSS snapshot at $($shadow.DeviceObject) — standard, auditable IR collection activity; expect it in EDR/SIEM telemetry" -Level INFO -Section "WINARTIFACTS"
            return $shadow
        }
        catch {
            Write-ForensicLog "[!] VSS snapshot creation failed — falling back to reg.exe save for loaded hives only" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
            return $null
        }
    }
}

function Remove-ForensicVssSnapshot {
    param($Shadow)
    if (-not $Shadow) { return }
    try {
        Remove-CimInstance -InputObject $Shadow -ErrorAction Stop
        Write-ForensicLog "[*] Removed VSS snapshot" -Level INFO -Section "WINARTIFACTS"
    }
    catch {
        Write-ForensicLog "[!] Failed to remove VSS snapshot — it may need manual cleanup (vssadmin delete shadows)" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }
}

# $MFT is a protected NTFS metadata file — Windows denies CreateFile on
# "$MFT" by name with ERROR_ACCESS_DENIED unconditionally (confirmed:
# even as Administrator, even through a VSS shadow device path, even
# with FILE_FLAG_BACKUP_SEMANTICS + SeBackupPrivilege enabled — an
# earlier version of this script tried exactly that and still got denied
# every time). The only way around it is to never open "$MFT" by name at
# all: read it directly off the volume's raw clusters instead, located
# via FSCTL_GET_NTFS_VOLUME_DATA — the same fallback RawCopy/FTK Imager
# use for this exact reason. That's a volume-level open (CreateFile on
# "\\.\C:"-style/VSS-device paths, not a specific file), which needs no
# special privilege beyond already running elevated as Administrator —
# this script's own UsnJournalReader.ReadRecentCreates below already
# proves that with its own, separate, long-working volume handle.
if (-not ("Forensicator.RawFileReader" -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Forensicator
{
    public static class RawFileReader
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern SafeFileHandle CreateFile(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            SafeFileHandle hDevice, uint dwIoControlCode,
            byte[] lpInBuffer, uint nInBufferSize,
            byte[] lpOutBuffer, uint nOutBufferSize,
            out uint lpBytesReturned, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFilePointerEx(
            SafeFileHandle hFile, long liDistanceToMove, out long lpNewFilePointer, uint dwMoveMethod);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(
            SafeFileHandle hFile, byte[] lpBuffer, uint nNumberOfBytesToRead,
            out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

        // Documented layout (winioctl.h) — 5 LARGE_INTEGERs, 4 DWORDs, then
        // 5 more LARGE_INTEGERs, in exactly this order. MftStartLcn is the
        // cluster where the $MFT's first data run (and so record 0) begins;
        // MftValidDataLength is the $MFT's used length. Reading the $MFT off
        // the volume directly gets its content without ever opening "$MFT"
        // by name — sidestepping the access-denied Windows enforces on that
        // name regardless of privilege (confirmed: CreateFile on "$MFT"
        // still fails with ERROR_ACCESS_DENIED even with
        // FILE_FLAG_BACKUP_SEMANTICS + SeBackupPrivilege enabled — the
        // same technique RawCopy/FTK Imager fall back to for this reason).
        // CopyRawMft follows the $MFT's own run list (record 0's unnamed
        // $DATA mapping pairs, plus any extension records named in its
        // $ATTRIBUTE_LIST) rather than assuming one contiguous run: a real
        // Windows 11 workstation's $MFT was in 7 fragments, and reading
        // MftValidDataLength bytes from MftStartLcn captured only the first
        // ~205k of 1.42M records followed by unrelated disk clusters.
        [StructLayout(LayoutKind.Sequential)]
        private struct NTFS_VOLUME_DATA_BUFFER
        {
            public long VolumeSerialNumber;
            public long NumberSectors;
            public long TotalClusters;
            public long FreeClusters;
            public long TotalReserved;
            public uint BytesPerSector;
            public uint BytesPerCluster;
            public uint BytesPerFileRecordSegment;
            public uint ClustersPerFileRecordSegment;
            public long MftValidDataLength;
            public long MftStartLcn;
            public long Mft2StartLcn;
            public long MftZoneStart;
            public long MftZoneEnd;
        }

        // CTL_CODE(FILE_DEVICE_FILE_SYSTEM=0x9, 25, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
        private const uint FSCTL_GET_NTFS_VOLUME_DATA = 0x00090064;
        private const uint FILE_BEGIN = 0;

        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x1;
        private const uint FILE_SHARE_WRITE = 0x2;
        private const uint FILE_SHARE_DELETE = 0x4;
        private const uint OPEN_EXISTING = 3;

        // volumePath: "\\.\C:" for the live volume, or a VSS shadow copy's
        // own device path with no trailing filename (e.g.
        // "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12") to read a
        // point-in-time-consistent $MFT instead of the live one — a
        // shadow copy device is itself openable and FSCTL-queryable the
        // same way a live volume is, no trailing "$MFT" name involved.
        public static int CopyRawMft(string volumePath, string destinationPath)
        {
            using (SafeFileHandle hVol = CreateFile(
                volumePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero))
            {
                if (hVol.IsInvalid)
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new IOException("CreateFile failed for volume " + volumePath + " (Win32 error " + err + ")");
                }

                int bufSize = Marshal.SizeOf(typeof(NTFS_VOLUME_DATA_BUFFER));
                byte[] outBuf = new byte[bufSize];
                uint bytesReturned;
                if (!DeviceIoControl(hVol, FSCTL_GET_NTFS_VOLUME_DATA, null, 0, outBuf, (uint)bufSize, out bytesReturned, IntPtr.Zero))
                    throw new IOException("FSCTL_GET_NTFS_VOLUME_DATA failed for " + volumePath + " (Win32 error " + Marshal.GetLastWin32Error() + ")");

                NTFS_VOLUME_DATA_BUFFER volData;
                GCHandle gch = GCHandle.Alloc(outBuf, GCHandleType.Pinned);
                try { volData = (NTFS_VOLUME_DATA_BUFFER)Marshal.PtrToStructure(gch.AddrOfPinnedObject(), typeof(NTFS_VOLUME_DATA_BUFFER)); }
                finally { gch.Free(); }

                long cluster = volData.BytesPerCluster;
                int recordSize = (int)volData.BytesPerFileRecordSegment;
                long mftLength = volData.MftValidDataLength;
                if (mftLength <= 0 || cluster <= 0 || recordSize <= 0)
                    throw new IOException("FSCTL_GET_NTFS_VOLUME_DATA returned invalid geometry for " + volumePath);

                // 1. Record 0 is the $MFT's own FILE record; its unnamed $DATA
                //    attribute's run list says where every fragment of the
                //    $MFT lives on the volume.
                List<long[]> runs = ReadMftRuns(hVol, volData.MftStartLcn * cluster, recordSize, cluster, volumePath);

                // 2. Copy the fragments in VCN order up to MftValidDataLength.
                using (var destStream = File.Create(destinationPath))
                {
                    byte[] buffer = new byte[4 * 1024 * 1024];
                    long remaining = mftLength;
                    foreach (long[] run in runs)
                    {
                        if (remaining <= 0) break;
                        long runBytes = Math.Min(run[1] * cluster, remaining);
                        if (run[0] < 0)
                        {
                            // Sparse run: no clusters on disk, reads as zeros.
                            Array.Clear(buffer, 0, buffer.Length);
                            for (long left = runBytes; left > 0; left -= Math.Min(left, buffer.Length))
                                destStream.Write(buffer, 0, (int)Math.Min(left, buffer.Length));
                        }
                        else
                        {
                            long offset = run[0] * cluster;
                            long done = 0;
                            while (done < runBytes)
                            {
                                // Volume reads must be sector-aligned: read whole
                                // clusters, write only what's needed.
                                long want = Math.Min(buffer.Length, runBytes - done);
                                int toRead = (int)(((want + cluster - 1) / cluster) * cluster);
                                int read = ReadAt(hVol, offset + done, buffer, toRead, volumePath);
                                if (read <= 0)
                                    throw new IOException("ReadFile returned no data reading $MFT run at LCN " + run[0] + " on " + volumePath);
                                int keep = (int)Math.Min(read, want);
                                destStream.Write(buffer, 0, keep);
                                done += keep;
                            }
                        }
                        remaining -= runBytes;
                    }
                    if (remaining > 0)
                        throw new IOException("$MFT run list covers " + (mftLength - remaining) + " of " + mftLength + " bytes on " + volumePath);
                }
                return runs.Count;
            }
        }

        private static int ReadAt(SafeFileHandle hVol, long offset, byte[] buffer, int count, string volumePath)
        {
            long newPos;
            if (!SetFilePointerEx(hVol, offset, out newPos, FILE_BEGIN))
                throw new IOException("SetFilePointerEx failed for volume " + volumePath + " (Win32 error " + Marshal.GetLastWin32Error() + ")");
            uint read;
            if (!ReadFile(hVol, buffer, (uint)count, out read, IntPtr.Zero))
                throw new IOException("ReadFile failed for volume " + volumePath + " (Win32 error " + Marshal.GetLastWin32Error() + ")");
            return (int)read;
        }

        // Reads one FILE record at a byte offset and applies its update-
        // sequence fixups (the last two bytes of every 512-byte stride hold
        // the sequence number; the real bytes are in the update-sequence array).
        private static byte[] ReadFileRecord(SafeFileHandle hVol, long offset, int recordSize, long cluster, string volumePath)
        {
            int toRead = (int)(((recordSize + cluster - 1) / cluster) * cluster);
            byte[] buf = new byte[toRead];
            if (ReadAt(hVol, offset, buf, toRead, volumePath) < recordSize)
                throw new IOException("Short read of an $MFT FILE record on " + volumePath);
            byte[] rec = new byte[recordSize];
            Array.Copy(buf, rec, recordSize);
            if (rec[0] != (byte)'F' || rec[1] != (byte)'I' || rec[2] != (byte)'L' || rec[3] != (byte)'E')
                throw new IOException("No FILE signature at $MFT record offset " + offset + " on " + volumePath);
            int usaOff = BitConverter.ToUInt16(rec, 4);
            int usaCount = BitConverter.ToUInt16(rec, 6);
            for (int i = 1; i < usaCount; i++)
            {
                int pos = i * 512 - 2;
                if (pos + 2 > recordSize) break;
                if (rec[pos] != rec[usaOff] || rec[pos + 1] != rec[usaOff + 1])
                    throw new IOException("Update-sequence mismatch in $MFT record at offset " + offset + " on " + volumePath);
                rec[pos] = rec[usaOff + 2 * i];
                rec[pos + 1] = rec[usaOff + 2 * i + 1];
            }
            return rec;
        }

        // Decodes a non-resident attribute's mapping pairs into {lcn, clusters}
        // (lcn -1 = sparse). Run offsets are signed deltas from the previous LCN.
        private static List<long[]> DecodeRuns(byte[] rec, int attrOff, int attrLen)
        {
            var runs = new List<long[]>();
            int pos = attrOff + BitConverter.ToUInt16(rec, attrOff + 0x20);
            long lcn = 0;
            while (pos < attrOff + attrLen && rec[pos] != 0)
            {
                int lenSize = rec[pos] & 0x0F, offSize = rec[pos] >> 4;
                long length = 0;
                for (int i = 0; i < lenSize; i++) length |= (long)rec[pos + 1 + i] << (8 * i);
                if (offSize == 0)
                {
                    runs.Add(new long[] { -1, length });
                }
                else
                {
                    long delta = 0;
                    for (int i = 0; i < offSize; i++) delta |= (long)rec[pos + 1 + lenSize + i] << (8 * i);
                    if ((rec[pos + lenSize + offSize] & 0x80) != 0) delta -= 1L << (8 * offSize);
                    lcn += delta;
                    runs.Add(new long[] { lcn, length });
                }
                pos += 1 + lenSize + offSize;
            }
            return runs;
        }

        private static List<long[]> ReadMftRuns(SafeFileHandle hVol, long record0Offset, int recordSize, long cluster, string volumePath)
        {
            // Segments of the unnamed $DATA attribute keyed by starting VCN —
            // normally just one, in record 0. A very fragmented $MFT spills its
            // run list into extension records listed in record 0's
            // $ATTRIBUTE_LIST; those records sit inside the $MFT itself, so
            // they're located through the runs already known.
            var segments = new SortedDictionary<long, List<long[]>>();
            var extensionRecords = new List<long>();
            byte[] rec0 = ReadFileRecord(hVol, record0Offset, recordSize, cluster, volumePath);
            CollectDataRuns(rec0, segments, extensionRecords);

            foreach (long recNo in extensionRecords)
            {
                long vcnByte = recNo * recordSize;
                long lcnByte = -1, vcnStart = 0;
                foreach (var seg in segments.Values)
                    foreach (long[] run in seg)
                    {
                        long runBytes = run[1] * cluster;
                        if (lcnByte < 0 && run[0] >= 0 && vcnByte >= vcnStart && vcnByte < vcnStart + runBytes)
                            lcnByte = run[0] * cluster + (vcnByte - vcnStart);
                        vcnStart += runBytes;
                    }
                if (lcnByte < 0)
                    throw new IOException("$MFT extension record " + recNo + " lies outside the known runs on " + volumePath);
                // Record offsets inside a cluster are record-aligned; read the
                // containing cluster and slice the record out of it.
                long clusterStart = (lcnByte / cluster) * cluster;
                byte[] clusterBuf = ReadFileRecordRaw(hVol, clusterStart, (int)Math.Max(cluster, recordSize), volumePath);
                byte[] ext = new byte[recordSize];
                Array.Copy(clusterBuf, (int)(lcnByte - clusterStart), ext, 0, recordSize);
                CollectDataRuns(ApplyFixups(ext, volumePath), segments, null);
            }

            var all = new List<long[]>();
            foreach (var seg in segments.Values) all.AddRange(seg);
            if (all.Count == 0)
                throw new IOException("No $DATA run list found in $MFT record 0 on " + volumePath);
            return all;
        }

        private static byte[] ReadFileRecordRaw(SafeFileHandle hVol, long offset, int count, string volumePath)
        {
            byte[] buf = new byte[count];
            if (ReadAt(hVol, offset, buf, count, volumePath) < count)
                throw new IOException("Short read at volume offset " + offset + " on " + volumePath);
            return buf;
        }

        private static byte[] ApplyFixups(byte[] rec, string volumePath)
        {
            if (rec[0] != (byte)'F' || rec[1] != (byte)'I' || rec[2] != (byte)'L' || rec[3] != (byte)'E')
                throw new IOException("No FILE signature in an $MFT extension record on " + volumePath);
            int usaOff = BitConverter.ToUInt16(rec, 4);
            int usaCount = BitConverter.ToUInt16(rec, 6);
            for (int i = 1; i < usaCount; i++)
            {
                int pos = i * 512 - 2;
                if (pos + 2 > rec.Length) break;
                rec[pos] = rec[usaOff + 2 * i];
                rec[pos + 1] = rec[usaOff + 2 * i + 1];
            }
            return rec;
        }

        private static void CollectDataRuns(byte[] rec, SortedDictionary<long, List<long[]>> segments, List<long> extensionRecords)
        {
            int off = BitConverter.ToUInt16(rec, 0x14);
            while (off + 16 <= rec.Length)
            {
                uint type = BitConverter.ToUInt32(rec, off);
                int len = (int)BitConverter.ToUInt32(rec, off + 4);
                if (type == 0xFFFFFFFF || len < 16 || off + len > rec.Length) break;
                bool nonResident = rec[off + 8] != 0;
                int nameLen = rec[off + 9];
                if (type == 0x80 && nameLen == 0 && nonResident)
                {
                    long lowVcn = BitConverter.ToInt64(rec, off + 0x10);
                    if (!segments.ContainsKey(lowVcn)) segments[lowVcn] = DecodeRuns(rec, off, len);
                }
                else if (type == 0x20 && !nonResident && extensionRecords != null)
                {
                    // Resident $ATTRIBUTE_LIST: entries of {type, length, nameLen,
                    // nameOff, startVcn, baseRef, id}; collect the records holding
                    // later $DATA segments (startVcn > 0).
                    int content = off + BitConverter.ToUInt16(rec, off + 0x14);
                    int contentLen = (int)BitConverter.ToUInt32(rec, off + 0x10);
                    int p = content;
                    while (p + 26 <= content + contentLen)
                    {
                        uint eType = BitConverter.ToUInt32(rec, p);
                        int eLen = BitConverter.ToUInt16(rec, p + 4);
                        if (eLen == 0) break;
                        int eNameLen = rec[p + 6];
                        long startVcn = BitConverter.ToInt64(rec, p + 8);
                        long recNo = BitConverter.ToInt64(rec, p + 16) & 0xFFFFFFFFFFFFL;
                        if (eType == 0x80 && eNameLen == 0 && startVcn > 0 && recNo != 0 && !extensionRecords.Contains(recNo))
                            extensionRecords.Add(recNo);
                        p += eLen;
                    }
                }
                off += len;
            }
        }
    }
}
'@
}

function Copy-RawMft {
    # $MFT's named-open is blocked outright by Windows regardless of
    # privilege (see Forensicator.RawFileReader.CopyRawMft's comment) — this
    # reads it off the volume directly instead of through Copy-Item/a named
    # CreateFile. VolumePath: a VSS shadow's own device path (no trailing
    # filename) for a consistent snapshot, or the live volume
    # ("\\.\C:"-style) as a no-VSS fallback.
    param(
        [string]$VolumePath,
        [string]$DestinationPath,
        [string]$Label
    )
    try {
        $destDir = Split-Path -Parent $DestinationPath
        if ($destDir -and -not (Test-Path -LiteralPath $destDir)) {
            New-Item -ItemType Directory -Force -Path $destDir -ErrorAction SilentlyContinue | Out-Null
        }

        # Returns the number of data runs copied — the $MFT is followed run by
        # run, so a fragmented $MFT is still collected whole.
        $mftRuns = [Forensicator.RawFileReader]::CopyRawMft($VolumePath, $DestinationPath)

        if(-not (Register-ArtifactOutput -Label $Label -SourcePath $VolumePath -DestinationPath $DestinationPath)){
            return $false
        }

        Write-ForensicLog "[+] Collected $Label ($mftRuns data run(s))" -Level SUCCESS -Section "WINARTIFACTS" -Detail $DestinationPath
        return $true
    }
    catch {
        Add-ArtifactManifestRecord -Label $Label -SourcePath $VolumePath -DestinationPath $DestinationPath -Status 'Failed' -Note $_.Exception.Message
        Write-ForensicLog "[!] Failed to collect $Label from volume $VolumePath" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
        return $false
    }
}

function Copy-RawUsnJrnl {
    # Same blocked-named-open problem as $MFT, for "$Extend\$UsnJrnl:$J" —
    # reconstructed instead via FSCTL_READ_USN_JOURNAL (see
    # Forensicator.UsnJournalReader.DumpRawRecords's comment for why this
    # produces output Core's usnjrnl-parse.py reads correctly). No backup
    # privilege needed here — DeviceIoControl against the volume isn't
    # a protected-file open the way CopyRawMft's cluster read is.
    param(
        [string]$VolumePath,
        [string]$DestinationPath,
        [string]$Label
    )
    try {
        $destDir = Split-Path -Parent $DestinationPath
        if ($destDir -and -not (Test-Path -LiteralPath $destDir)) {
            New-Item -ItemType Directory -Force -Path $destDir -ErrorAction SilentlyContinue | Out-Null
        }

        [Forensicator.UsnJournalReader]::DumpRawRecords($VolumePath, $DestinationPath)

        if(-not (Register-ArtifactOutput -Label $Label -SourcePath $VolumePath -DestinationPath $DestinationPath)){
            return $false
        }

        Write-ForensicLog "[+] Collected $Label" -Level SUCCESS -Section "WINARTIFACTS" -Detail $DestinationPath
        return $true
    }
    catch {
        Add-ArtifactManifestRecord -Label $Label -SourcePath $VolumePath -DestinationPath $DestinationPath -Status 'Failed' -Note $_.Exception.Message
        Write-ForensicLog "[!] Failed to collect $Label from volume $VolumePath" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
        return $false
    }
}

function Copy-ForensicFile {
    # Every raw-file copy in this section goes through here so one
    # missing/locked/permission-denied file just logs a WARN and the
    # rest of the section keeps going, instead of aborting — matches
    # this script's existing per-item error tolerance (e.g. the RAM
    # and Browser History regions above).
    param(
        [string]$SourcePath,
        [string]$DestinationPath,
        [string]$Label,
        [switch]$Optional
    )
    try {
        # Use .NET file APIs for VSS device paths. The PowerShell provider can
        # report inconsistent results for \?\GLOBALROOT device paths even when
        # the snapshot is valid. GetAttributes also preserves the actual error,
        # which Test-Path hides by returning $false for both missing and denied.
        try {
            $sourceAttributes = [System.IO.File]::GetAttributes($SourcePath)
            if (($sourceAttributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                throw [System.IO.IOException]::new('Source path resolves to a directory, not a file')
            }
        }
        catch [System.IO.FileNotFoundException] {
            Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Skipped' -Note $(if ($Optional) { 'Optional source file is not present in this snapshot' } else { 'Source file not found in snapshot' })
            if ($Optional) {
                Write-ForensicLog "[*] Optional artifact not present: $Label" -Level INFO -Section "WINARTIFACTS" -Detail $SourcePath
            } else {
                Write-ForensicLog "[!] $Label not found at $SourcePath — skipping" -Level WARN -Section "WINARTIFACTS"
            }
            return $false
        }
        catch [System.IO.DirectoryNotFoundException] {
            Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Skipped' -Note $(if ($Optional) { 'Optional source directory/file is not present in this snapshot' } else { 'Source directory/file not found in snapshot' })
            if ($Optional) {
                Write-ForensicLog "[*] Optional artifact path not present: $Label" -Level INFO -Section "WINARTIFACTS" -Detail $SourcePath
            } else {
                Write-ForensicLog "[!] $Label not found at $SourcePath — skipping" -Level WARN -Section "WINARTIFACTS"
            }
            return $false
        }
        $sourceItem = [System.IO.FileInfo]::new($SourcePath)
        $sourceItem.Refresh()
        if(-not $sourceItem.Exists){ throw [System.IO.FileNotFoundException]::new('Source disappeared or became unavailable after the initial probe', $SourcePath) }
        $sourceHash = $null
        try {
            $sourceStream = [System.IO.File]::OpenRead($SourcePath)
            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            try { $sourceHash = ([System.BitConverter]::ToString($sha256.ComputeHash($sourceStream))).Replace('-', '') }
            finally { $sourceStream.Dispose(); $sha256.Dispose() }
        }
        catch { Write-ForensicLog "[!] Could not hash source for $Label before copy; destination will still be hashed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message }
        if($sourceHash -and $script:ArtifactHashIndex.ContainsKey($sourceHash)){
            $duplicate = $script:ArtifactHashIndex[$sourceHash]
            Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Deduplicated' -Sha256 $sourceHash -SizeBytes $sourceItem.Length -DuplicateOf $duplicate -SourceCreatedUtc $sourceItem.CreationTimeUtc.ToString('o') -SourceLastWriteUtc $sourceItem.LastWriteTimeUtc.ToString('o') -SourceLastAccessUtc $sourceItem.LastAccessTimeUtc.ToString('o') -SourceAttributes ([string]$sourceItem.Attributes)
            Write-ForensicLog "[*] Deduplicated $Label" -Level INFO -Section "WINARTIFACTS" -Detail "Identical content already collected at $duplicate"
            return $false
        }
        $destDir = Split-Path -Parent $DestinationPath
        if ($destDir -and -not (Test-Path -LiteralPath $destDir)) {
            New-Item -ItemType Directory -Force -Path $destDir -ErrorAction SilentlyContinue | Out-Null
        }
        if ($SourcePath.StartsWith('\\?\GLOBALROOT\', [System.StringComparison]::OrdinalIgnoreCase)) {
            [System.IO.File]::Copy($SourcePath, $DestinationPath, $true)
        } else {
            Copy-Item -LiteralPath $SourcePath -Destination $DestinationPath -Force -ErrorAction Stop
        }

        # Preserve source timestamps on the output while documenting the
        # original metadata separately in the collection manifest.
        [System.IO.File]::SetCreationTimeUtc($DestinationPath, $sourceItem.CreationTimeUtc)
        [System.IO.File]::SetLastWriteTimeUtc($DestinationPath, $sourceItem.LastWriteTimeUtc)
        [System.IO.File]::SetLastAccessTimeUtc($DestinationPath, $sourceItem.LastAccessTimeUtc)
        try { [System.IO.File]::SetAttributes($DestinationPath, [System.IO.FileAttributes]::Normal) }
        catch { Write-ForensicLog "[!] Collected $Label but could not normalize output attributes" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message }

        $destItem = Get-Item -LiteralPath $DestinationPath -ErrorAction Stop
        $destHash = (Get-FileHash -LiteralPath $DestinationPath -Algorithm SHA256 -ErrorAction Stop).Hash
        if($sourceHash -and $sourceHash -ne $destHash){
            Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'IntegrityMismatch' -Sha256 $destHash -SizeBytes $destItem.Length -SourceCreatedUtc $sourceItem.CreationTimeUtc.ToString('o') -SourceLastWriteUtc $sourceItem.LastWriteTimeUtc.ToString('o') -SourceLastAccessUtc $sourceItem.LastAccessTimeUtc.ToString('o') -SourceAttributes ([string]$sourceItem.Attributes) -OutputCreatedUtc $destItem.CreationTimeUtc.ToString('o') -OutputLastWriteUtc $destItem.LastWriteTimeUtc.ToString('o') -OutputAttributes ([string]$destItem.Attributes) -Note "Source SHA-256: $sourceHash"
            Write-ForensicLog "[!] SHA-256 mismatch after copying $Label" -Level ERROR -Section "WINARTIFACTS" -Detail $DestinationPath
            return $false
        }
        $script:ArtifactHashIndex[$destHash] = $DestinationPath
        Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Collected' -Sha256 $destHash -SizeBytes $destItem.Length -SourceCreatedUtc $sourceItem.CreationTimeUtc.ToString('o') -SourceLastWriteUtc $sourceItem.LastWriteTimeUtc.ToString('o') -SourceLastAccessUtc $sourceItem.LastAccessTimeUtc.ToString('o') -SourceAttributes ([string]$sourceItem.Attributes) -OutputCreatedUtc $destItem.CreationTimeUtc.ToString('o') -OutputLastWriteUtc $destItem.LastWriteTimeUtc.ToString('o') -OutputAttributes ([string]$destItem.Attributes) -Note $(if($sourceHash){'Source and output SHA-256 verified'}else{'Output SHA-256 recorded; source hash unavailable'})

        Write-ForensicLog "[+] Collected $Label" -Level SUCCESS -Section "WINARTIFACTS" -Detail $DestinationPath
        return $true
    }
    catch {
        Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Failed' -Note $_.Exception.Message
        $sourceParent = Split-Path -Parent $SourcePath
        $parentExists = [System.IO.Directory]::Exists($sourceParent)
        $fileExists = [System.IO.File]::Exists($SourcePath)
        $snapshotContext = if ($script:CurrentForensicVssSnapshotId) { "SnapshotId=$script:CurrentForensicVssSnapshotId; " } else { '' }
        Write-ForensicLog "[!] Failed to collect $Label from $SourcePath" -Level WARN -Section "WINARTIFACTS" -Detail "${snapshotContext}ParentDirectoryExists=$parentExists; SourceFileExists=$fileExists; $($_.Exception.Message)"
        return $false
    }
}

function Copy-ForensicOptionalSidecars {
    param(
        [string]$SourceDirectory,
        [string[]]$Names,
        [string]$DestinationDirectory,
        [string]$LabelSuffix = ''
    )
    $presentNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    try {
        foreach($path in [System.IO.Directory]::GetFiles($SourceDirectory)){
            [void]$presentNames.Add([System.IO.Path]::GetFileName($path))
        }
    }
    catch {
        Write-ForensicLog "[!] Could not enumerate optional sidecar directory $SourceDirectory" -Level WARN -Section 'WINARTIFACTS' -Detail $_.Exception.Message
    }

    foreach($name in $Names){
        $source = Join-Path $SourceDirectory $name
        $label = if($LabelSuffix){ "$name ($LabelSuffix)" } else { $name }
        if($presentNames.Contains($name)){
            Copy-ForensicFile -SourcePath $source -DestinationPath (Join-Path $DestinationDirectory $name) -Label $label | Out-Null
        } else {
            Add-ArtifactManifestRecord -Label $label -SourcePath $source -DestinationPath (Join-Path $DestinationDirectory $name) -Status 'Skipped' -Note 'Optional sidecar was not present in the enumerated source directory'
            Write-ForensicLog "[*] Optional sidecar not present: $label" -Level INFO -Section 'WINARTIFACTS' -Detail $source
        }
    }
}

function Copy-ForensicDirectory {
    # Copies every file under SourceDirectory matching Filter into
    # DestinationDirectory, keeping each file's path relative to the source,
    # through Copy-ForensicFile (so each one is hashed and recorded in the
    # collection manifest). Enumerates with .NET, one directory at a time,
    # so it works on VSS \\?\GLOBALROOT paths and a subfolder that denies
    # access is recorded and skipped instead of ending the whole copy.
    # A missing source directory is recorded as Skipped; with -Optional
    # that is logged at INFO (the artifact simply doesn't exist on this
    # build or role, e.g. User Access Logging on a workstation).
    param(
        [string]$SourceDirectory,
        [string]$DestinationDirectory,
        [string]$Label,
        [string]$Filter = '*',
        [switch]$NoRecurse,
        [switch]$Optional
    )
    $root = $SourceDirectory.TrimEnd('\')
    if(-not [System.IO.Directory]::Exists($root)){
        Add-ArtifactManifestRecord -Label $Label -SourcePath $root -DestinationPath $DestinationDirectory -Status 'Skipped' -Note 'Source directory not present'
        if($Optional){
            Write-ForensicLog "[*] $Label not present on this host" -Level INFO -Section 'WINARTIFACTS' -Detail $root
        } else {
            Write-ForensicLog "[!] $Label not found at $root — skipping" -Level WARN -Section 'WINARTIFACTS'
        }
        return 0
    }

    $files = [System.Collections.Generic.List[string]]::new()
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($root)
    while($pending.Count -gt 0){
        $dir = $pending.Pop()
        try {
            foreach($f in [System.IO.Directory]::GetFiles($dir, $Filter)){ $files.Add($f) }
            if(-not $NoRecurse){
                foreach($d in [System.IO.Directory]::GetDirectories($dir)){ $pending.Push($d) }
            }
        }
        catch {
            Add-ArtifactManifestRecord -Label "$Label (folder)" -SourcePath $dir -DestinationPath $DestinationDirectory -Status 'Failed' -Note $_.Exception.Message
            Write-ForensicLog "[!] Could not list $dir for $Label" -Level WARN -Section 'WINARTIFACTS' -Detail $_.Exception.Message
        }
    }

    $collected = 0
    foreach($f in $files){
        $rel = $f.Substring($root.Length).TrimStart('\')
        if(Copy-ForensicFile -SourcePath $f -DestinationPath (Join-Path $DestinationDirectory $rel) -Label "$Label ($rel)"){
            $collected++
        }
    }
    Write-ForensicLog "[+] $Label`: collected $collected of $($files.Count) file(s)" -Level SUCCESS -Section 'WINARTIFACTS'
    return $collected
}

function Copy-ForensicBrowserDatabases {
    # The raw browser databases of one user profile, for Forensicator Core:
    # history, downloads, search terms, shortcuts, top sites and bookmarks
    # from the Chromium-based browsers and Firefox, and the WebCache ESE
    # database (WebCacheV01.dat with its .jfm, checkpoint and transaction
    # logs) that holds IE/legacy-Edge history and the File Explorer/
    # file:// access entries it shares with them. UserRoot is the profile
    # folder, inside a VSS snapshot where one exists: browsers hold these
    # databases open (and WebCacheV01.dat is held open by the user's own
    # logon session), so a live copy usually fails.
    #
    # IncludeSensitive adds cookies, autofill (Chromium "Web Data"),
    # Firefox form history and session store: off by default
    # (winArtifacts.collect_browser_sensitive_data), since they hold
    # session tokens and personal data. Saved passwords (Login Data,
    # logins.json, key4.db) are never collected.
    param(
        [string]$UserRoot,
        [string]$Username,
        [string]$OutRoot,
        [bool]$IncludeSensitive = $false
    )
    $chromiumRoots = [ordered]@{
        'Chrome'   = 'AppData\Local\Google\Chrome\User Data'
        'Edge'     = 'AppData\Local\Microsoft\Edge\User Data'
        'Brave'    = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'
        'Vivaldi'  = 'AppData\Local\Vivaldi\User Data'
        'Chromium' = 'AppData\Local\Chromium\User Data'
        'Opera'    = 'AppData\Roaming\Opera Software\Opera Stable'
        'OperaGX'  = 'AppData\Roaming\Opera Software\Opera GX Stable'
    }
    $chromiumFiles = @('History', 'Shortcuts', 'Top Sites', 'Bookmarks')
    if($IncludeSensitive){ $chromiumFiles += @('Web Data', 'Network\Cookies', 'Cookies') }

    # Copies a SQLite database and whichever of its -journal/-wal/-shm
    # files exist (they hold changes not yet written into the database).
    $copyDb = {
        param([string]$Source, [string]$Destination, [string]$Label)
        if(-not [System.IO.File]::Exists($Source)){ return }
        Copy-ForensicFile -SourcePath $Source -DestinationPath $Destination -Label $Label | Out-Null
        foreach($suffix in @('-journal', '-wal', '-shm')){
            if([System.IO.File]::Exists("$Source$suffix")){
                Copy-ForensicFile -SourcePath "$Source$suffix" -DestinationPath "$Destination$suffix" -Label "$Label$suffix" | Out-Null
            }
        }
    }

    foreach($browser in $chromiumRoots.Keys){
        $base = Join-Path $UserRoot $chromiumRoots[$browser]
        if(-not [System.IO.Directory]::Exists($base)){ continue }
        # A profile is a folder holding History, Bookmarks or Preferences:
        # "Default", "Profile N", "Guest Profile"... Opera keeps its one
        # profile in the base folder itself.
        $profileDirs = @($base) + @(try { [System.IO.Directory]::GetDirectories($base) } catch { @() })
        foreach($profileDir in $profileDirs){
            if(-not ([System.IO.File]::Exists("$profileDir\History") -or [System.IO.File]::Exists("$profileDir\Bookmarks") -or [System.IO.File]::Exists("$profileDir\Preferences"))){ continue }
            $profileName = Split-Path $profileDir -Leaf
            foreach($file in $chromiumFiles){
                & $copyDb "$profileDir\$file" (Join-Path $OutRoot "$Username\$browser\$profileName\$file") "$browser $file ($Username/$profileName)"
            }
        }
    }

    $firefoxBase = Join-Path $UserRoot 'AppData\Roaming\Mozilla\Firefox\Profiles'
    if([System.IO.Directory]::Exists($firefoxBase)){
        $firefoxFiles = @('places.sqlite')
        if($IncludeSensitive){ $firefoxFiles += @('cookies.sqlite', 'formhistory.sqlite') }
        foreach($profileDir in @(try { [System.IO.Directory]::GetDirectories($firefoxBase) } catch { @() })){
            $profileName = Split-Path $profileDir -Leaf
            foreach($file in $firefoxFiles){
                & $copyDb "$profileDir\$file" (Join-Path $OutRoot "$Username\Firefox\$profileName\$file") "Firefox $file ($Username/$profileName)"
            }
            if($IncludeSensitive){
                & $copyDb "$profileDir\sessionstore.jsonlz4" (Join-Path $OutRoot "$Username\Firefox\$profileName\sessionstore.jsonlz4") "Firefox sessionstore.jsonlz4 ($Username/$profileName)"
                $backups = "$profileDir\sessionstore-backups"
                if([System.IO.Directory]::Exists($backups)){
                    Copy-ForensicDirectory -SourceDirectory $backups -DestinationDirectory (Join-Path $OutRoot "$Username\Firefox\$profileName\sessionstore-backups") -Label "Firefox session backups ($Username/$profileName)" -Filter '*.jsonlz4' -NoRecurse -Optional | Out-Null
                }
            }
        }
    }

    # WebCache: the whole folder, so the database can be recovered to a
    # consistent state from its transaction logs (V01*.log) and checkpoint.
    $webCache = Join-Path $UserRoot 'AppData\Local\Microsoft\Windows\WebCache'
    if([System.IO.Directory]::Exists($webCache)){
        Copy-ForensicDirectory -SourceDirectory $webCache -DestinationDirectory (Join-Path $OutRoot "$Username\WebCache") -Label "WebCache database ($Username)" -NoRecurse -Optional | Out-Null
    }
}

function Copy-ForensicWslDistribution {
    # One WSL distribution. WSL1 keeps its Linux file system as plain files
    # under BasePath\rootfs, so the shell histories, account lists and SSH
    # trust files are copied from there. WSL2 keeps it inside ext4.vhdx,
    # usually several GB: recorded in the manifest (path, size, times) but
    # not copied; image it separately when the case needs it. /etc/shadow
    # and SSH private keys are never collected.
    param(
        [string]$BasePath,
        [string]$DestinationDirectory,
        [string]$Label
    )
    $rootfs = Join-Path $BasePath 'rootfs'
    if([System.IO.Directory]::Exists($rootfs)){
        $wanted = [System.Collections.Generic.List[string]]::new()
        foreach($rel in @('etc\passwd', 'etc\group', 'etc\hostname', 'etc\hosts', 'etc\wsl.conf', 'etc\crontab', 'etc\resolv.conf')){ $wanted.Add($rel) }
        $userFiles = @('.bash_history', '.zsh_history', '.python_history', '.mysql_history', '.lesshst', '.viminfo', '.ssh\authorized_keys', '.ssh\known_hosts', '.ssh\config')
        foreach($f in $userFiles){ $wanted.Add("root\$f") }
        foreach($h in @(try { [System.IO.Directory]::GetDirectories((Join-Path $rootfs 'home')) } catch { @() })){
            $hn = Split-Path $h -Leaf
            foreach($f in $userFiles){ $wanted.Add("home\$hn\$f") }
        }
        foreach($cronDir in @('var\spool\cron\crontabs', 'etc\cron.d')){
            foreach($c in @(try { [System.IO.Directory]::GetFiles((Join-Path $rootfs $cronDir)) } catch { @() })){
                $wanted.Add($c.Substring($rootfs.Length).TrimStart('\'))
            }
        }
        $collected = 0
        foreach($rel in $wanted){
            $src = Join-Path $rootfs $rel
            if(-not [System.IO.File]::Exists($src)){ continue }
            if(Copy-ForensicFile -SourcePath $src -DestinationPath (Join-Path $DestinationDirectory "rootfs\$rel") -Label "$Label /$($rel -replace '\\','/')"){ $collected++ }
        }
        Write-ForensicLog "[+] $Label (WSL1): collected $collected file(s) from rootfs" -Level SUCCESS -Section 'WINARTIFACTS'
    }
    $vhdx = Join-Path $BasePath 'ext4.vhdx'
    if([System.IO.File]::Exists($vhdx)){
        try {
            $fi = [System.IO.FileInfo]::new($vhdx)
            Add-ArtifactManifestRecord -Label "$Label ext4.vhdx" -SourcePath $vhdx -DestinationPath '' -Status 'Skipped' -SizeBytes $fi.Length -SourceCreatedUtc $fi.CreationTimeUtc.ToString('o') -SourceLastWriteUtc $fi.LastWriteTimeUtc.ToString('o') -SourceLastAccessUtc $fi.LastAccessTimeUtc.ToString('o') -Note 'WSL2 virtual disk recorded, not copied: image it separately if the case needs the Linux file system'
            Write-ForensicLog "[*] $Label is WSL2: ext4.vhdx ($([math]::Round($fi.Length / 1GB, 2)) GB) recorded in the manifest, not copied" -Level INFO -Section 'WINARTIFACTS' -Detail $vhdx
        }
        catch {
            Write-ForensicLog "[!] Could not read $Label ext4.vhdx details" -Level WARN -Section 'WINARTIFACTS' -Detail $_.Exception.Message
        }
    }
}

function Copy-ForensicUserProfileArtifacts {
    # Per-profile artifacts added in v4.5.0. UserRoot is the profile folder,
    # inside a VSS snapshot where one exists (mstsc and Explorer hold their
    # caches open while they run):
    #  - RDP bitmap cache: tiles of what this user's outbound RDP sessions
    #    displayed (bcache*.bmc, cache????.bin)
    #  - PowerShell transcripts in their default places: Documents itself
    #    (Start-Transcript with no path) and Documents\yyyyMMdd (the
    #    Transcription policy with no OutputDirectory), OneDrive included
    #  - OpenSSH: .ssh authorized_keys, known_hosts, config and public keys.
    #    Private keys are never collected.
    #  - WSL distributions (see Copy-ForensicWslDistribution) and .wslconfig
    #  - Thumbcache and IconCache, only with IncludeThumbcache
    #    (winArtifacts.collect_thumbcache): thumbnails of images and
    #    documents the user browsed, which can be sensitive.
    param(
        [string]$UserRoot,
        [string]$Username,
        [string]$OutRoot,
        [bool]$IncludeThumbcache = $false
    )

    $rdpCache = Join-Path $UserRoot 'AppData\Local\Microsoft\Terminal Server Client\Cache'
    if([System.IO.Directory]::Exists($rdpCache)){
        Copy-ForensicDirectory -SourceDirectory $rdpCache -DestinationDirectory "$OutRoot\RDPCache\$Username" -Label "RDP bitmap cache ($Username)" -NoRecurse | Out-Null
    }

    foreach($docs in @('Documents', 'OneDrive\Documents')){
        $docRoot = Join-Path $UserRoot $docs
        if(-not [System.IO.Directory]::Exists($docRoot)){ continue }
        $dest = "$OutRoot\PowerShellTranscripts\$Username\$($docs -replace '\\', '_')"
        $dirs = @($docRoot) + @(try { [System.IO.Directory]::GetDirectories($docRoot) | Where-Object { (Split-Path $_ -Leaf) -match '^\d{8}$' } } catch { @() })
        foreach($d in $dirs){
            if(@(try { [System.IO.Directory]::GetFiles($d, 'PowerShell_transcript*.txt') } catch { @() }).Count -eq 0){ continue }
            $sub = if($d -eq $docRoot){ $dest } else { Join-Path $dest (Split-Path $d -Leaf) }
            Copy-ForensicDirectory -SourceDirectory $d -DestinationDirectory $sub -Label "PowerShell transcripts ($Username)" -Filter 'PowerShell_transcript*.txt' -NoRecurse | Out-Null
        }
    }

    $sshDir = Join-Path $UserRoot '.ssh'
    if([System.IO.Directory]::Exists($sshDir)){
        $sshFiles = @('authorized_keys', 'authorized_keys2', 'known_hosts', 'known_hosts.old', 'config') + @(try { [System.IO.Directory]::GetFiles($sshDir, '*.pub') | ForEach-Object { Split-Path $_ -Leaf } } catch { @() })
        foreach($name in $sshFiles){
            $src = Join-Path $sshDir $name
            if([System.IO.File]::Exists($src)){
                Copy-ForensicFile -SourcePath $src -DestinationPath "$OutRoot\OpenSSH\Users\$Username\$name" -Label "OpenSSH $name ($Username)" | Out-Null
            }
        }
    }

    # WSL: Store-installed distributions keep their files in the package's
    # LocalState; distributions installed by "wsl --install" on current
    # builds keep theirs under AppData\Local\wsl\<GUID>.
    $distros = [System.Collections.Generic.List[object]]::new()
    $packages = Join-Path $UserRoot 'AppData\Local\Packages'
    foreach($pkg in @(try { [System.IO.Directory]::GetDirectories($packages) } catch { @() })){
        $ls = Join-Path $pkg 'LocalState'
        if([System.IO.Directory]::Exists("$ls\rootfs") -or [System.IO.File]::Exists("$ls\ext4.vhdx")){
            $distros.Add(@((Split-Path $pkg -Leaf), $ls))
        }
    }
    foreach($w in @(try { [System.IO.Directory]::GetDirectories((Join-Path $UserRoot 'AppData\Local\wsl')) } catch { @() })){
        if([System.IO.Directory]::Exists("$w\rootfs") -or [System.IO.File]::Exists("$w\ext4.vhdx")){
            $distros.Add(@((Split-Path $w -Leaf), $w))
        }
    }
    foreach($d in $distros){
        Copy-ForensicWslDistribution -BasePath $d[1] -DestinationDirectory "$OutRoot\WSL\$Username\$($d[0])" -Label "WSL $($d[0]) ($Username)"
    }
    $wslConfig = Join-Path $UserRoot '.wslconfig'
    if([System.IO.File]::Exists($wslConfig)){
        Copy-ForensicFile -SourcePath $wslConfig -DestinationPath "$OutRoot\WSL\$Username\.wslconfig" -Label "WSL .wslconfig ($Username)" | Out-Null
    }

    if($IncludeThumbcache){
        $explorer = Join-Path $UserRoot 'AppData\Local\Microsoft\Windows\Explorer'
        if([System.IO.Directory]::Exists($explorer)){
            Copy-ForensicDirectory -SourceDirectory $explorer -DestinationDirectory "$OutRoot\Thumbcache\$Username" -Label "Thumbcache and IconCache ($Username)" -Filter '*.db' -NoRecurse | Out-Null
        }
        $legacyIconCache = Join-Path $UserRoot 'AppData\Local\IconCache.db'
        if([System.IO.File]::Exists($legacyIconCache)){
            Copy-ForensicFile -SourcePath $legacyIconCache -DestinationPath "$OutRoot\Thumbcache\$Username\IconCache.db" -Label "IconCache.db ($Username)" | Out-Null
        }
    }
}

function Copy-ForensicSystemExtras {
    # System-wide artifacts added in v4.5.0. None of these files is held
    # locked, so they're read from the live file system.
    param([string]$OutRoot)

    # OpenSSH server: configuration, the keys trusted for administrator
    # logons, host public keys and the server's own logs. The host private
    # keys (ssh_host_*_key) are never collected.
    $sshRoot = "$env:ProgramData\ssh"
    if([System.IO.Directory]::Exists($sshRoot)){
        $names = @('sshd_config', 'administrators_authorized_keys', 'ssh_config', 'ssh_known_hosts') + @(try { [System.IO.Directory]::GetFiles($sshRoot, '*.pub') | ForEach-Object { Split-Path $_ -Leaf } } catch { @() })
        $sshFound = 0
        foreach($name in $names){
            $src = Join-Path $sshRoot $name
            if([System.IO.File]::Exists($src)){
                $sshFound++
                Copy-ForensicFile -SourcePath $src -DestinationPath "$OutRoot\OpenSSH\Server\$name" -Label "OpenSSH server $name" | Out-Null
            }
        }
        if([System.IO.Directory]::Exists("$sshRoot\logs")){
            $sshFound++
            Copy-ForensicDirectory -SourceDirectory "$sshRoot\logs" -DestinationDirectory "$OutRoot\OpenSSH\Server\logs" -Label 'OpenSSH server logs' | Out-Null
        }
        if($sshFound -eq 0){
            Write-ForensicLog "[*] $sshRoot exists but holds no OpenSSH server configuration (server never set up)" -Level INFO -Section 'WINARTIFACTS'
        }
    }
    else {
        Write-ForensicLog "[*] OpenSSH server not configured on this host" -Level INFO -Section 'WINARTIFACTS'
    }

    # Hosts file and its neighbours: name-resolution overrides.
    $etc = "$env:SystemRoot\System32\drivers\etc"
    foreach($name in @('hosts', 'hosts.ics', 'lmhosts', 'networks')){
        $src = Join-Path $etc $name
        if([System.IO.File]::Exists($src)){
            Copy-ForensicFile -SourcePath $src -DestinationPath "$OutRoot\Network\etc\$name" -Label "Name resolution file $name" | Out-Null
        }
    }

    # Windows Firewall logs: each profile's configured log file and its
    # .old rollover. Present only where firewall logging is turned on.
    $fwLogs = [System.Collections.Generic.List[string]]::new()
    try {
        foreach($p in @(Get-NetFirewallProfile -ErrorAction Stop)){
            if($p.LogFileName){ $fwLogs.Add([Environment]::ExpandEnvironmentVariables([string]$p.LogFileName)) }
        }
    } catch {}
    $fwLogs.Add("$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log")
    $fwFound = 0
    foreach($log in @($fwLogs | Sort-Object -Unique)){
        foreach($f in @($log, "$log.old")){
            if([System.IO.File]::Exists($f)){
                $fwFound++
                Copy-ForensicFile -SourcePath $f -DestinationPath "$OutRoot\Network\Firewall\$(Split-Path $f -Leaf)" -Label "Windows Firewall log $(Split-Path $f -Leaf)" | Out-Null
            }
        }
    }
    if($fwFound -eq 0){
        Write-ForensicLog "[*] No Windows Firewall log file found (firewall logging is off by default)" -Level INFO -Section 'WINARTIFACTS'
    }

    # WLAN profiles: the wireless networks this device has joined. The
    # stored key (<keyMaterial>) is redacted from each copy, so these
    # files are not byte-identical to the source: the source file's own
    # SHA-256 is kept in the manifest note.
    $wlanRoot = "$env:ProgramData\Microsoft\Wlansvc\Profiles\Interfaces"
    if([System.IO.Directory]::Exists($wlanRoot)){
        $wlanCount = 0
        foreach($f in @(try { [System.IO.Directory]::GetFiles($wlanRoot, '*.xml', [System.IO.SearchOption]::AllDirectories) } catch { @() })){
            $rel = $f.Substring($wlanRoot.Length).TrimStart('\')
            $dest = Join-Path "$OutRoot\WLAN" $rel
            $label = "WLAN profile $rel"
            try {
                $sourceHash = (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash
                $text = [System.IO.File]::ReadAllText($f)
                $redacted = [regex]::Replace($text, '(?s)(<keyMaterial>).*?(</keyMaterial>)', '${1}REDACTED${2}')
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) -ErrorAction Stop | Out-Null
                [System.IO.File]::WriteAllText($dest, $redacted, [System.Text.UTF8Encoding]::new($false))
                $note = if($redacted -ne $text){ "keyMaterial redacted; source SHA-256 $sourceHash" } else { "No keyMaterial present; source SHA-256 $sourceHash" }
                if(Register-ArtifactOutput -Label $label -SourcePath $f -DestinationPath $dest -Note $note){ $wlanCount++ }
            }
            catch {
                Add-ArtifactManifestRecord -Label $label -SourcePath $f -DestinationPath $dest -Status 'Failed' -Note $_.Exception.Message
                Write-ForensicLog "[!] Failed to collect $label" -Level WARN -Section 'WINARTIFACTS' -Detail $_.Exception.Message
            }
        }
        Write-ForensicLog "[+] Collected $wlanCount WLAN profile(s), stored keys redacted" -Level SUCCESS -Section 'WINARTIFACTS'
    }
    else {
        Write-ForensicLog "[*] No WLAN profiles on this host" -Level INFO -Section 'WINARTIFACTS'
    }

    # SCCM/MECM client logs: software deployment, script and application
    # execution history on managed estates, with their .lo_ rollovers.
    Copy-ForensicDirectory -SourceDirectory "$env:SystemRoot\CCM\Logs" -DestinationDirectory "$OutRoot\SCCM\Logs" -Label 'SCCM/MECM client logs' -Optional | Out-Null

    # PowerShell transcripts written to a folder set by the Transcription
    # policy (Windows PowerShell and PowerShell 7, machine and per-user
    # policy). A folder on a network share is recorded, not copied: it
    # holds every host's transcripts and is collected from the share.
    # Transcripts in the default per-user places are collected per profile.
    $policyDirs = [System.Collections.Generic.List[string]]::new()
    foreach($key in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription',
                      'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription',
                      'Registry::HKEY_USERS\*\Software\Policies\Microsoft\Windows\PowerShell\Transcription',
                      'Registry::HKEY_USERS\*\Software\Policies\Microsoft\PowerShellCore\Transcription')){
        foreach($p in @(Get-ItemProperty -Path $key -ErrorAction SilentlyContinue)){
            if($p.OutputDirectory){ $policyDirs.Add([Environment]::ExpandEnvironmentVariables([string]$p.OutputDirectory).TrimEnd('\')) }
        }
    }
    foreach($dir in @($policyDirs | Sort-Object -Unique)){
        if($dir -like '\\*'){
            Add-ArtifactManifestRecord -Label 'PowerShell transcripts (policy folder)' -SourcePath $dir -DestinationPath '' -Status 'Skipped' -Note 'Transcription policy folder is a network share: collect it from the share'
            Write-ForensicLog "[!] PowerShell transcripts go to a network share ($dir): not copied, collect them from the share" -Level WARN -Section 'WINARTIFACTS'
            continue
        }
        Copy-ForensicDirectory -SourceDirectory $dir -DestinationDirectory "$OutRoot\PowerShellTranscripts\Policy\$($dir -replace '[:\\]+', '_')" -Label "PowerShell transcripts (policy folder $dir)" -Filter 'PowerShell_transcript*.txt' | Out-Null
    }

    # WSL distribution registrations of every loaded user hive: name,
    # version and where the files live. Distributions outside the default
    # per-profile locations (wsl --import to a custom folder) are collected
    # from here; the default ones were collected per profile.
    $wslRows = [System.Collections.Generic.List[object]]::new()
    foreach($k in @(Get-ChildItem -Path 'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue)){
        $sid = ($k.Name -split '\\')[1]
        $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        if(-not $p -or -not $p.BasePath){ continue }
        $base = ([string]$p.BasePath) -replace '^\\\\\?\\', ''
        $wslRows.Add([PSCustomObject]@{ UserSid = $sid; DistributionName = $p.DistributionName; Version = $p.Version; BasePath = $base; DistributionId = $k.PSChildName })
        if($base -notmatch '\\AppData\\Local\\(Packages|wsl)\\'){
            $name = if($p.DistributionName){ $p.DistributionName } else { $k.PSChildName }
            Copy-ForensicWslDistribution -BasePath $base -DestinationDirectory "$OutRoot\WSL\Custom\$name" -Label "WSL $name (custom location)"
        }
    }
    if($wslRows.Count -gt 0){
        try {
            New-Item -ItemType Directory -Force -Path "$OutRoot\WSL" -ErrorAction Stop | Out-Null
            $wslRows | Export-Csv -LiteralPath "$OutRoot\WSL\wsl-distributions.csv" -NoTypeInformation -Encoding UTF8
            Register-ArtifactOutput -Label 'WSL distribution registrations' -SourcePath 'HKU\*\Software\Microsoft\Windows\CurrentVersion\Lxss' -DestinationPath "$OutRoot\WSL\wsl-distributions.csv" -Note 'Built from the Lxss keys of loaded user hives' | Out-Null
        }
        catch {
            Write-ForensicLog "[!] Could not write wsl-distributions.csv" -Level WARN -Section 'WINARTIFACTS' -Detail $_.Exception.Message
        }
    }
}

function Save-ForensicHive {
    # reg.exe save fallback for when VSS isn't available — only reaches
    # hives already loaded into the live registry tree.
    param([string]$KeyPath, [string]$DestinationPath, [string]$Label)
    try {
        $destDir = Split-Path -Parent $DestinationPath
        if ($destDir -and -not (Test-Path -LiteralPath $destDir)) {
            New-Item -ItemType Directory -Force -Path $destDir -ErrorAction SilentlyContinue | Out-Null
        }
        if (Test-Path -LiteralPath $DestinationPath) { Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue }

        $proc = Start-Process -FilePath "$env:SystemRoot\System32\reg.exe" -ArgumentList @('save', $KeyPath, $DestinationPath, '/y') -Wait -PassThru -NoNewWindow -ErrorAction Stop

        if ($proc.ExitCode -eq 0 -and (Test-Path -LiteralPath $DestinationPath)) {
            Register-ArtifactOutput -Label $Label -SourcePath $KeyPath -DestinationPath $DestinationPath | Out-Null
            Write-ForensicLog "[+] Collected $Label (reg save)" -Level SUCCESS -Section "WINARTIFACTS" -Detail $DestinationPath
        }
        else {
            Add-ArtifactManifestRecord -Label $Label -SourcePath $KeyPath -DestinationPath $DestinationPath -Status 'Failed' -Note "reg.exe save exit code $($proc.ExitCode)"
            Write-ForensicLog "[!] reg save returned exit code $($proc.ExitCode) for $Label" -Level WARN -Section "WINARTIFACTS"
        }
    }
    catch {
        Add-ArtifactManifestRecord -Label $Label -SourcePath $KeyPath -DestinationPath $DestinationPath -Status 'Failed' -Note $_.Exception.Message
        Write-ForensicLog "[!] Failed to save $Label via reg.exe" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }
}

if($WINARTIFACTS){

    Write-ForensicLog ""
    Write-ForensicLog "[*] Collecting Windows Artifact Analysis and application artifacts (execution, registry, NTFS, SRUM, cloud metadata, security/remote-access logs, Notepad recovery state, and application-specific targets)..." -Level INFO -Section "WINARTIFACTS"

    # A machine-readable record is maintained for every file collection
    # attempt. Content hashes support integrity checking and deduplication;
    # alternate source paths remain in the manifest even when identical bytes
    # have already been collected.
    $script:ArtifactManifest = [System.Collections.Generic.List[object]]::new()
    $script:ArtifactHashIndex = @{}
    $script:ArtifactManifestStart = Get-Date

    function Add-ArtifactManifestRecord {
        param(
            [string]$Label,
            [string]$SourcePath,
            [string]$DestinationPath,
            [string]$Status,
            [string]$Sha256 = "",
            [long]$SizeBytes = 0,
            [string]$DuplicateOf = "",
            [string]$SourceCreatedUtc = "",
            [string]$SourceLastWriteUtc = "",
            [string]$SourceLastAccessUtc = "",
            [string]$SourceAttributes = "",
            [string]$OutputCreatedUtc = "",
            [string]$OutputLastWriteUtc = "",
            [string]$OutputAttributes = "",
            [string]$Note = ""
        )
        $script:ArtifactManifest.Add([PSCustomObject]@{
            TimestampUtc = [DateTime]::UtcNow.ToString('o')
            Label = $Label
            SourcePath = $SourcePath
            DestinationPath = $DestinationPath
            Status = $Status
            SizeBytes = $SizeBytes
            SHA256 = $Sha256
            DuplicateOf = $DuplicateOf
            SourceCreatedUtc = $SourceCreatedUtc
            SourceLastWriteUtc = $SourceLastWriteUtc
            SourceLastAccessUtc = $SourceLastAccessUtc
            SourceAttributes = $SourceAttributes
            OutputCreatedUtc = $OutputCreatedUtc
            OutputLastWriteUtc = $OutputLastWriteUtc
            OutputAttributes = $OutputAttributes
            Note = $Note
        })
    }

    function Register-ArtifactOutput {
        param([string]$Label, [string]$SourcePath, [string]$DestinationPath, [string]$Note = 'SHA-256 calculated from collected output')
        try {
            if(-not (Test-Path -LiteralPath $DestinationPath -PathType Leaf)){
                Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Skipped' -Note 'Output file was not created'
                return $false
            }
            $item = Get-Item -LiteralPath $DestinationPath -ErrorAction Stop
            $hash = (Get-FileHash -LiteralPath $DestinationPath -Algorithm SHA256 -ErrorAction Stop).Hash
            if($script:ArtifactHashIndex.ContainsKey($hash)){
                $duplicate = $script:ArtifactHashIndex[$hash]
                Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
                Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Deduplicated' -Sha256 $hash -SizeBytes $item.Length -DuplicateOf $duplicate -OutputCreatedUtc $item.CreationTimeUtc.ToString('o') -OutputLastWriteUtc $item.LastWriteTimeUtc.ToString('o') -OutputAttributes ([string]$item.Attributes)
                Write-ForensicLog "[*] Deduplicated $Label" -Level INFO -Section 'WINARTIFACTS' -Detail "Identical content already collected at $duplicate"
                return $false
            }
            $script:ArtifactHashIndex[$hash] = $DestinationPath
            Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Collected' -Sha256 $hash -SizeBytes $item.Length -OutputCreatedUtc $item.CreationTimeUtc.ToString('o') -OutputLastWriteUtc $item.LastWriteTimeUtc.ToString('o') -OutputAttributes ([string]$item.Attributes) -Note $Note
            return $true
        }
        catch {
            Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'CollectedHashFailed' -Note $_.Exception.Message
            Write-ForensicLog "[!] Collected $Label but could not hash it" -Level WARN -Section 'WINARTIFACTS' -Detail $_.Exception.Message
            return $false
        }
    }

    $WinArtifactsRoot = "$PSScriptRoot\$env:COMPUTERNAME\artifacts\WindowsArtifacts"
    $RegistryOut     = "$WinArtifactsRoot\Registry"
    $PrefetchOut     = "$WinArtifactsRoot\Prefetch"
    $LnkOut          = "$WinArtifactsRoot\LNK"
    $JumpListAutoOut = "$WinArtifactsRoot\JumpLists\Automatic"
    $JumpListCustOut = "$WinArtifactsRoot\JumpLists\Custom"
    $NtfsOut         = "$WinArtifactsRoot\NTFS"
    $SrumOut         = "$WinArtifactsRoot\SRUM"
    $DefenderOut     = "$WinArtifactsRoot\Defender"
    $WerOut          = "$WinArtifactsRoot\WER"
    $SearchOut       = "$WinArtifactsRoot\Search"
    $RecycleBinOut   = "$WinArtifactsRoot\RecycleBin"
    $NotificationsOut = "$WinArtifactsRoot\Notifications"
    $BitsOut         = "$WinArtifactsRoot\BITS"
    $TimelineOut     = "$WinArtifactsRoot\Timeline"
    $BrowserOut      = "$WinArtifactsRoot\Browsers"
    $UalOut          = "$WinArtifactsRoot\UAL"
    $TasksOut        = "$WinArtifactsRoot\ScheduledTasks"
    $PcaOut          = "$WinArtifactsRoot\PCA"
    $SetupApiOut     = "$WinArtifactsRoot\SetupAPI"
    $optional = $configData.winArtifacts
    $includeBrowserSensitive = ($optional.collect_browser_sensitive_data -eq $true)
    $includeThumbcache = ($optional.collect_thumbcache -eq $true)

    foreach($dir in @($RegistryOut, $PrefetchOut, $LnkOut, $JumpListAutoOut, $JumpListCustOut, $NtfsOut, $SrumOut, $DefenderOut, $WerOut, $SearchOut, $RecycleBinOut, $NotificationsOut, $BitsOut, $TimelineOut)){
        New-Item -ItemType Directory -Force -Path $dir -ErrorAction SilentlyContinue | Out-Null
    }

    # ---------------------------------------------------------
    # LOCKED REGISTRY HIVES, $MFT, $UsnJrnl:$J, SRUDB.dat
    # ---------------------------------------------------------
    $vssShadow = New-ForensicVssSnapshot -Volume "$env:SystemDrive\"
    $profileVssShadows = @{}
    if($vssShadow){
        foreach($profileVolume in @($users | ForEach-Object { [System.IO.Path]::GetPathRoot($_).TrimEnd('\') } | Where-Object { $_ -and $_ -ine $env:SystemDrive } | Select-Object -Unique)){
            $profileShadow = New-ForensicVssSnapshot -Volume "$profileVolume\"
            if($profileShadow){ $profileVssShadows[$profileVolume] = $profileShadow }
        }
    }

    if($vssShadow){

        $shadowRoot = $vssShadow.DeviceObject.TrimEnd('\')
        $script:CurrentForensicVssSnapshotId = $vssShadow.ID

        Copy-ForensicFile -SourcePath "$shadowRoot\Windows\System32\config\SYSTEM"         -DestinationPath "$RegistryOut\SYSTEM"       -Label "SYSTEM hive"       | Out-Null
        Copy-ForensicFile -SourcePath "$shadowRoot\Windows\System32\config\SOFTWARE"       -DestinationPath "$RegistryOut\SOFTWARE"     -Label "SOFTWARE hive"     | Out-Null
        Copy-ForensicFile -SourcePath "$shadowRoot\Windows\System32\config\SECURITY"       -DestinationPath "$RegistryOut\SECURITY"     -Label "SECURITY hive"     | Out-Null
        Copy-ForensicFile -SourcePath "$shadowRoot\Windows\System32\config\SAM"           -DestinationPath "$RegistryOut\SAM"         -Label "SAM hive"           | Out-Null
        Copy-ForensicFile -SourcePath "$shadowRoot\Windows\System32\config\DEFAULT"       -DestinationPath "$RegistryOut\DEFAULT"     -Label "DEFAULT hive"       | Out-Null
        Copy-ForensicFile -SourcePath "$shadowRoot\Windows\appcompat\Programs\Amcache.hve" -DestinationPath "$RegistryOut\Amcache.hve"  -Label "Amcache.hve"       | Out-Null

        # Registry transaction logs — hold "dirty page" transactions not
        # yet flushed into the hive itself; Forensicator Core can replay
        # them (regipy's apply_transaction_logs) for a more complete/
        # accurate hive before parsing. Best-effort — a hive with no
        # pending transactions simply has no active .LOG1/.LOG2.
        Copy-ForensicOptionalSidecars -SourceDirectory "$shadowRoot\Windows\System32\config" -Names @('SYSTEM.LOG1','SYSTEM.LOG2','SOFTWARE.LOG1','SOFTWARE.LOG2','SECURITY.LOG1','SECURITY.LOG2','SAM.LOG1','SAM.LOG2','DEFAULT.LOG1','DEFAULT.LOG2') -DestinationDirectory $RegistryOut
        Copy-ForensicOptionalSidecars -SourceDirectory "$shadowRoot\Windows\appcompat\Programs" -Names @('Amcache.hve.LOG1','Amcache.hve.LOG2') -DestinationDirectory $RegistryOut
        Copy-ForensicFile -SourcePath "$shadowRoot\`$LogFile" -DestinationPath "$NtfsOut\`$LogFile" -Label 'NTFS $LogFile' | Out-Null

        foreach($userPath in $users){
            $username       = Split-Path $userPath -Leaf
            $profileVolume = [System.IO.Path]::GetPathRoot($userPath).TrimEnd('\')
            $profileShadow = if($profileVolume -ieq $env:SystemDrive){ $vssShadow } else { $profileVssShadows[$profileVolume] }
            if(-not $profileShadow){
                Add-ArtifactManifestRecord -Label "Profile hives ($username)" -SourcePath $userPath -DestinationPath "$RegistryOut\$username" -Status 'Skipped' -Note "No VSS snapshot available for profile volume $profileVolume"
                Write-ForensicLog "[!] Profile $username skipped: no VSS snapshot for volume $profileVolume" -Level WARN -Section 'WINARTIFACTS'
                continue
            }
            $profileShadowRoot = $profileShadow.DeviceObject.TrimEnd('\')
            $shadowUserPath = $userPath.Substring($profileVolume.Length).TrimStart('\')
            $shadowUserPath = if($shadowUserPath){ "$profileShadowRoot\$shadowUserPath" } else { $profileShadowRoot }
            $script:CurrentForensicVssSnapshotId = $profileShadow.ID

            Copy-ForensicFile -SourcePath "$shadowUserPath\NTUSER.DAT" `
                               -DestinationPath "$RegistryOut\$username\NTUSER.DAT" `
                               -Label "NTUSER.DAT ($username)" | Out-Null

            Copy-ForensicFile -SourcePath "$shadowUserPath\AppData\Local\Microsoft\Windows\UsrClass.dat" `
                               -DestinationPath "$RegistryOut\$username\UsrClass.dat" `
                               -Label "UsrClass.dat ($username)" | Out-Null

            # Registry transaction logs for the per-profile hives — same
            # rationale as SYSTEM/SOFTWARE/SECURITY/Amcache.hve above.
            Copy-ForensicOptionalSidecars -SourceDirectory $shadowUserPath -Names @('NTUSER.DAT.LOG1','NTUSER.DAT.LOG2') -DestinationDirectory "$RegistryOut\$username" -LabelSuffix $username
            Copy-ForensicOptionalSidecars -SourceDirectory "$shadowUserPath\AppData\Local\Microsoft\Windows" -Names @('UsrClass.dat.LOG1','UsrClass.dat.LOG2') -DestinationDirectory "$RegistryOut\$username" -LabelSuffix $username

            # Notification database — held open by the Notification
            # platform while Windows runs, same reason as UsrClass.dat
            # above. wpndatabase.db post-dates the Windows 10 Anniversary
            # Update; appdb.dat is the older name — try both, best-effort.
            Copy-ForensicFile -SourcePath "$shadowUserPath\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db" `
                               -DestinationPath "$NotificationsOut\$username\wpndatabase.db" `
                               -Label "Notification database ($username)" | Out-Null

            Copy-ForensicFile -SourcePath "$shadowUserPath\AppData\Local\Microsoft\Windows\Notifications\appdb.dat" `
                               -DestinationPath "$NotificationsOut\$username\appdb.dat" `
                               -Label "Notification database, legacy name ($username)" | Out-Null

            # Windows Timeline (ActivitiesCache.db) — held open by the
            # Connected Devices Platform service while Windows runs, same
            # reason as the other per-profile databases above. Lives
            # under a per-install, randomly-named subfolder
            # (ConnectedDevicesPlatform\<UUID>\), so this globs for it
            # rather than assuming a fixed name.
            $shadowCdpRoot = "$shadowUserPath\AppData\Local\ConnectedDevicesPlatform"
            if(Test-Path -LiteralPath $shadowCdpRoot){
                foreach($cdpDir in @(Get-ChildItem -LiteralPath $shadowCdpRoot -Directory -ErrorAction SilentlyContinue)){
                    Copy-ForensicFile -SourcePath "$($cdpDir.FullName)\ActivitiesCache.db" `
                                       -DestinationPath "$TimelineOut\$username\$($cdpDir.Name)\ActivitiesCache.db" `
                                       -Label "ActivitiesCache.db ($username/$($cdpDir.Name))" | Out-Null
                }
            }

            # Raw browser databases and WebCache — held open by the browser
            # (and WebCacheV01.dat by the logon session), so read here,
            # through the profile volume's snapshot.
            Copy-ForensicBrowserDatabases -UserRoot $shadowUserPath -Username $username -OutRoot $BrowserOut -IncludeSensitive $includeBrowserSensitive

            # RDP bitmap cache, PowerShell transcripts, .ssh, WSL and (opt-in)
            # thumbcache: mstsc and Explorer hold their caches open.
            Copy-ForensicUserProfileArtifacts -UserRoot $shadowUserPath -Username $username -OutRoot $WinArtifactsRoot -IncludeThumbcache $includeThumbcache
        }

        # Windows Search databases — held open by SearchIndexer.exe while
        # Windows runs, same reason as the registry hives above. Windows
        # versions/builds may use different database layouts, so try the
        # EDB and DB files, including the gather database, best-effort.
        Copy-ForensicFile -SourcePath "$shadowRoot\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb" `
                           -DestinationPath "$SearchOut\Windows.edb" `
                           -Label 'Windows Search database (Windows.edb)' | Out-Null

        Copy-ForensicFile -SourcePath "$shadowRoot\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db" `
                           -DestinationPath "$SearchOut\Windows.db" `
                           -Label 'Windows Search database (Windows.db)' | Out-Null

        Copy-ForensicFile -SourcePath "$shadowRoot\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows-gather.db" `
                           -DestinationPath "$SearchOut\Windows-gather.db" `
                           -Label 'Windows Search gather database (Windows-gather.db)' | Out-Null

        $gatherWalPath = "$shadowRoot\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows-gather.db-wal"
        if(Test-Path -LiteralPath $gatherWalPath){
            Copy-ForensicFile -SourcePath $gatherWalPath `
                               -DestinationPath "$SearchOut\Windows-gather.db-wal" `
                               -Label 'Windows Search gather database WAL (Windows-gather.db-wal)' | Out-Null
        }
        $gatherShmPath = "$shadowRoot\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows-gather.db-shm"
        if(Test-Path -LiteralPath $gatherShmPath){
            Copy-ForensicFile -SourcePath $gatherShmPath `
                               -DestinationPath "$SearchOut\Windows-gather.db-shm" `
                               -Label 'Windows Search gather database shared memory (Windows-gather.db-shm)' | Out-Null
        }

        # $MFT — resident NTFS metadata file at the volume root. Its named
        # open is blocked outright (see Copy-RawMft) — read via the
        # shadow's own volume device path instead, for a consistent,
        # point-in-time snapshot.
        Copy-RawMft -VolumePath $shadowRoot `
                     -DestinationPath "$NtfsOut\`$MFT" `
                     -Label '$MFT' | Out-Null

        # $UsnJrnl:$J — same blocked-named-open problem as $MFT; see
        # Copy-RawUsnJrnl. Read via the shadow's volume device path too,
        # for consistency with the rest of this collection even though
        # the journal itself is a live, continuously-growing structure.
        Copy-RawUsnJrnl -VolumePath $shadowRoot `
                         -DestinationPath "$NtfsOut\`$J" `
                         -Label '$UsnJrnl:$J' | Out-Null

        # SRUDB.dat — the SRUM (System Resource Usage Monitor) ESE database;
        # held open by the SRU service while Windows runs, same reason as
        # the registry hives above.
        Copy-ForensicFile -SourcePath "$shadowRoot\Windows\System32\sru\SRUDB.dat" `
                           -DestinationPath "$SrumOut\SRUDB.dat" `
                           -Label 'SRUDB.dat' | Out-Null

        # BITS job database — qmgr.db (or the legacy qmgr0.dat/qmgr1.dat
        # pair) is held open by the BITS service while Windows runs, same
        # reason as SRUDB.dat above. Collected here, through the shadow,
        # rather than later via a live path — a live-path copy of qmgr.db
        # reliably fails with a sharing violation since the BITS service
        # has it open for as long as Windows is running.
        $bitsDownloaderDir = "$shadowRoot\ProgramData\Microsoft\Network\Downloader"
        foreach($bitsFile in @('qmgr0.dat', 'qmgr1.dat', 'qmgr.db')){
            Copy-ForensicFile -SourcePath (Join-Path $bitsDownloaderDir $bitsFile) -DestinationPath (Join-Path $BitsOut $bitsFile) -Label "BITS job database ($bitsFile)" | Out-Null
        }

        # User Access Logging (Windows Server): ESE databases (Current.mdb,
        # SystemIdentity.mdb, one <GUID>.mdb per year) with their logs,
        # held open by the UAL service. Up to ~2 years of which account
        # reached this server from which address, per role (SMB, RDP, ...).
        # Not present on workstations.
        Copy-ForensicDirectory -SourceDirectory "$shadowRoot\Windows\System32\LogFiles\Sum" -DestinationDirectory $UalOut -Label 'User Access Logging' -NoRecurse -Optional | Out-Null

        Remove-ForensicVssSnapshot -Shadow $vssShadow
        foreach($profileShadow in $profileVssShadows.Values){ Remove-ForensicVssSnapshot -Shadow $profileShadow }
        $script:CurrentForensicVssSnapshotId = $null
    }
    else{
        Write-ForensicLog "[!] No VSS snapshot available — Amcache.hve, any offline user profile's hives, `$MFT, `$UsnJrnl:`$J, SRUDB.dat, the BITS job database, User Access Logging, WebCacheV01.dat, the databases of running browsers and the caches of a running RDP client or Explorer will likely NOT be collected" -Level WARN -Section "WINARTIFACTS"

        Save-ForensicHive -KeyPath 'HKLM\SYSTEM'   -DestinationPath "$RegistryOut\SYSTEM"   -Label "SYSTEM hive"
        Save-ForensicHive -KeyPath 'HKLM\SOFTWARE' -DestinationPath "$RegistryOut\SOFTWARE" -Label "SOFTWARE hive"
        Save-ForensicHive -KeyPath 'HKLM\SECURITY' -DestinationPath "$RegistryOut\SECURITY" -Label "SECURITY hive"
        Save-ForensicHive -KeyPath 'HKLM\SAM' -DestinationPath "$RegistryOut\SAM" -Label "SAM hive"
        Save-ForensicHive -KeyPath 'HKU\.DEFAULT' -DestinationPath "$RegistryOut\DEFAULT" -Label "DEFAULT hive"

        # reg.exe save has no transaction-log concept of its own (it
        # exports an already-consistent snapshot) — the raw .LOG1/.LOG2
        # files on disk have no fallback trick either, attempted as a
        # plain copy anyway per "collect where accessible", same posture
        # as $MFT/$UsnJrnl below.
        Copy-ForensicOptionalSidecars -SourceDirectory "$env:SystemRoot\System32\config" -Names @('SYSTEM.LOG1','SYSTEM.LOG2','SOFTWARE.LOG1','SOFTWARE.LOG2','SECURITY.LOG1','SECURITY.LOG2','SAM.LOG1','SAM.LOG2','DEFAULT.LOG1','DEFAULT.LOG2') -DestinationDirectory $RegistryOut
        Copy-ForensicOptionalSidecars -SourceDirectory "$env:SystemRoot\appcompat\Programs" -Names @('Amcache.hve.LOG1','Amcache.hve.LOG2') -DestinationDirectory $RegistryOut

        $loadedSids = @()
        try {
            $loadedSids = @(Get-ChildItem Registry::HKEY_USERS -ErrorAction Stop | ForEach-Object { $_.PSChildName })
        }
        catch {
            Write-ForensicLog "[!] Could not enumerate HKEY_USERS — no logged-on profile hives will be collected via reg.exe save" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
        }

        # Named $userProfile, not $profile — $profile is a PowerShell
        # automatic variable (the current session's profile script path);
        # shadowing it here would be confusing even though scoped to this loop.
        foreach($userProfile in $userprofiles){
            if($loadedSids -contains $userProfile.SID){
                Save-ForensicHive -KeyPath "HKU\$($userProfile.SID)" -DestinationPath "$RegistryOut\$($userProfile.Username)\NTUSER.DAT" -Label "NTUSER.DAT ($($userProfile.Username))"
            }
            else{
                Write-ForensicLog "[!] Profile $($userProfile.Username) is not currently loaded — NTUSER.DAT/UsrClass.dat skipped (requires VSS)" -Level WARN -Section "WINARTIFACTS"
            }
        }

        Write-ForensicLog "[!] Amcache.hve skipped — not reachable via reg.exe save without VSS" -Level WARN -Section "WINARTIFACTS"

        # $MFT and $UsnJrnl:$J have no reg.exe-save-style fallback (that
        # trick only applies to registry hives) — read straight off the
        # live volume via the same raw-cluster/FSCTL techniques used
        # above, which need no VSS snapshot to begin with.
        $liveVolumePath = "\\.\$env:SystemDrive"

        Copy-RawMft -VolumePath $liveVolumePath `
                     -DestinationPath "$NtfsOut\`$MFT" `
                     -Label '$MFT' | Out-Null

        Copy-RawUsnJrnl -VolumePath $liveVolumePath `
                         -DestinationPath "$NtfsOut\`$J" `
                         -Label '$UsnJrnl:$J' | Out-Null

        Copy-ForensicFile -SourcePath "$env:SystemRoot\System32\sru\SRUDB.dat" `
                           -DestinationPath "$SrumOut\SRUDB.dat" `
                           -Label 'SRUDB.dat' | Out-Null

        # BITS job database — same "no fallback trick, attempted as a
        # plain copy anyway" posture as $MFT/$UsnJrnl/SRUDB.dat above.
        $bitsDownloaderDir = "$env:ProgramData\Microsoft\Network\Downloader"
        foreach($bitsFile in @('qmgr0.dat', 'qmgr1.dat', 'qmgr.db')){
            Copy-ForensicFile -SourcePath (Join-Path $bitsDownloaderDir $bitsFile) -DestinationPath (Join-Path $BitsOut $bitsFile) -Label "BITS job database ($bitsFile)" | Out-Null
        }

        Copy-ForensicFile -SourcePath "$env:ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb" `
                           -DestinationPath "$SearchOut\Windows.edb" `
                           -Label 'Windows Search database (Windows.edb)' | Out-Null

        Copy-ForensicFile -SourcePath "$env:ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db" `
                           -DestinationPath "$SearchOut\Windows.db" `
                           -Label 'Windows Search database (Windows.db)' | Out-Null

        Copy-ForensicFile -SourcePath "$env:ProgramData\Microsoft\Search\Data\Applications\Windows\Windows-gather.db" `
                           -DestinationPath "$SearchOut\Windows-gather.db" `
                           -Label 'Windows Search gather database (Windows-gather.db)' | Out-Null

        $gatherWalPath = "$env:ProgramData\Microsoft\Search\Data\Applications\Windows\Windows-gather.db-wal"
        if(Test-Path -LiteralPath $gatherWalPath){
            Copy-ForensicFile -SourcePath $gatherWalPath `
                               -DestinationPath "$SearchOut\Windows-gather.db-wal" `
                               -Label 'Windows Search gather database WAL (Windows-gather.db-wal)' | Out-Null
        }
        $gatherShmPath = "$env:ProgramData\Microsoft\Search\Data\Applications\Windows\Windows-gather.db-shm"
        if(Test-Path -LiteralPath $gatherShmPath){
            Copy-ForensicFile -SourcePath $gatherShmPath `
                               -DestinationPath "$SearchOut\Windows-gather.db-shm" `
                               -Label 'Windows Search gather database shared memory (Windows-gather.db-shm)' | Out-Null
        }

        foreach($userPath in $users){
            $username = Split-Path $userPath -Leaf

            foreach($profileLogName in @('NTUSER.DAT.LOG1','NTUSER.DAT.LOG2')){
                Copy-ForensicFile -SourcePath "$userPath\$profileLogName" `
                                   -DestinationPath "$RegistryOut\$username\$profileLogName" `
                                   -Label "$profileLogName ($username)" | Out-Null
            }
            foreach($usrclassLogName in @('UsrClass.dat.LOG1','UsrClass.dat.LOG2')){
                Copy-ForensicFile -SourcePath "$userPath\AppData\Local\Microsoft\Windows\$usrclassLogName" `
                                   -DestinationPath "$RegistryOut\$username\$usrclassLogName" `
                                   -Label "$usrclassLogName ($username)" | Out-Null
            }

            Copy-ForensicFile -SourcePath "$userPath\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db" `
                               -DestinationPath "$NotificationsOut\$username\wpndatabase.db" `
                               -Label "Notification database ($username)" | Out-Null

            Copy-ForensicFile -SourcePath "$userPath\AppData\Local\Microsoft\Windows\Notifications\appdb.dat" `
                               -DestinationPath "$NotificationsOut\$username\appdb.dat" `
                               -Label "Notification database, legacy name ($username)" | Out-Null

            $cdpRoot = "$userPath\AppData\Local\ConnectedDevicesPlatform"
            if(Test-Path -LiteralPath $cdpRoot){
                foreach($cdpDir in @(Get-ChildItem -LiteralPath $cdpRoot -Directory -ErrorAction SilentlyContinue)){
                    Copy-ForensicFile -SourcePath "$($cdpDir.FullName)\ActivitiesCache.db" `
                                       -DestinationPath "$TimelineOut\$username\$($cdpDir.Name)\ActivitiesCache.db" `
                                       -Label "ActivitiesCache.db ($username/$($cdpDir.Name))" | Out-Null
                }
            }

            # Without VSS, a browser that is running (or the user's logon
            # session, for WebCacheV01.dat) keeps these locked: attempted
            # as plain copies, failures recorded.
            Copy-ForensicBrowserDatabases -UserRoot $userPath -Username $username -OutRoot $BrowserOut -IncludeSensitive $includeBrowserSensitive
            Copy-ForensicUserProfileArtifacts -UserRoot $userPath -Username $username -OutRoot $WinArtifactsRoot -IncludeThumbcache $includeThumbcache
        }

        # User Access Logging — locked by its service; attempted as a plain copy.
        Copy-ForensicDirectory -SourceDirectory "$env:SystemRoot\System32\LogFiles\Sum" -DestinationDirectory $UalOut -Label 'User Access Logging' -NoRecurse -Optional | Out-Null
    }

    # ---------------------------------------------------------
    # USN JOURNAL METADATA — fsutil's own raw query output, saved
    # verbatim (not parsed) alongside the raw $J stream. Independent of
    # VSS: this reads the live journal's current state via an IOCTL, not
    # the locked $Extend\$UsnJrnl file itself, so it's attempted
    # unconditionally regardless of whether the copy above succeeded.
    # ---------------------------------------------------------
    try {
        $usnMetaRaw = & fsutil usn queryjournal "$env:SystemDrive\" 2>&1
        if($LASTEXITCODE -eq 0){
            $usnMetaRaw | Out-File -LiteralPath (Join-Path $NtfsOut 'UsnJournal_Metadata.txt') -Encoding utf8
            Write-ForensicLog "[+] Collected USN journal metadata (fsutil usn queryjournal)" -Level SUCCESS -Section "WINARTIFACTS"
        }
        else {
            Write-ForensicLog "[!] fsutil usn queryjournal returned exit code $LASTEXITCODE — journal may not exist on this volume" -Level WARN -Section "WINARTIFACTS" -Detail ($usnMetaRaw -join ' ')
        }
    }
    catch {
        Write-ForensicLog "[!] USN journal metadata collection failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    # ---------------------------------------------------------
    # SRUM EXTENSIONS REGISTRY DATA — maps the GUID-named tables inside
    # SRUDB.dat to the actual SRUM provider each one is (network usage,
    # application resource usage, energy estimation, etc.) — needed to
    # interpret the database, not optional context. A live registry key
    # (not a locked file), so this uses the same reg.exe-save path the
    # no-VSS hive fallback above already does, unconditionally — no VSS
    # dependency either way.
    # ---------------------------------------------------------
    Save-ForensicHive -KeyPath 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Extensions' `
                       -DestinationPath (Join-Path $SrumOut 'SRUM_Extensions.hive') `
                       -Label 'SRUM Extensions registry data'

    # ---------------------------------------------------------
    # PREFETCH — not locked, plain copy
    # ---------------------------------------------------------
    try {
        $pfFiles = @(Get-ChildItem -Path "$env:SystemRoot\Prefetch" -Filter *.pf -ErrorAction SilentlyContinue)
        $pfCollected = 0
        foreach($pf in $pfFiles){
            if(Copy-ForensicFile -SourcePath $pf.FullName -DestinationPath "$PrefetchOut\$($pf.Name)" -Label "Prefetch file $($pf.Name)"){
                $pfCollected++
            }
        }
        Write-ForensicLog "[+] Collected $pfCollected of $($pfFiles.Count) Prefetch file(s)" -Level SUCCESS -Section "WINARTIFACTS"
    }
    catch {
        Write-ForensicLog "[!] Prefetch collection failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    # ---------------------------------------------------------
    # SCHEDULED TASKS — the raw task XML files, not locked. Keeps the
    # author, registration date, full actions and triggers, and tasks
    # whose registry entry was tampered with to hide them from listings.
    # Also the legacy .job files (Windows\Tasks).
    # ---------------------------------------------------------
    Copy-ForensicDirectory -SourceDirectory "$env:SystemRoot\System32\Tasks" -DestinationDirectory "$TasksOut\Tasks" -Label 'Scheduled task XML' | Out-Null
    Copy-ForensicDirectory -SourceDirectory "$env:SystemRoot\Tasks" -DestinationDirectory "$TasksOut\Legacy" -Label 'Scheduled task .job files' -Filter '*.job' -NoRecurse -Optional | Out-Null

    # ---------------------------------------------------------
    # PROGRAM COMPATIBILITY ASSISTANT (Windows 11 22H2+) — plain-text
    # execution records with timestamps (PcaAppLaunchDic.txt,
    # PcaGeneralDb0/1.txt). Not present on older builds.
    # ---------------------------------------------------------
    Copy-ForensicDirectory -SourceDirectory "$env:SystemRoot\appcompat\pca" -DestinationDirectory $PcaOut -Label 'Program Compatibility Assistant logs' -NoRecurse -Optional | Out-Null

    # ---------------------------------------------------------
    # SETUPAPI LOGS — device installation history: the first time each
    # USB/storage device was connected. setupapi.dev.log plus its
    # rotated copies and the other setupapi.*.log files.
    # ---------------------------------------------------------
    Copy-ForensicDirectory -SourceDirectory "$env:SystemRoot\INF" -DestinationDirectory $SetupApiOut -Label 'SetupAPI logs' -Filter 'setupapi*.log' -NoRecurse | Out-Null

    # ---------------------------------------------------------
    # OPENSSH SERVER, HOSTS FILE, FIREWALL LOGS, WLAN PROFILES (keys
    # redacted), SCCM/MECM CLIENT LOGS, POLICY-FOLDER POWERSHELL
    # TRANSCRIPTS AND WSL REGISTRATIONS — see Copy-ForensicSystemExtras.
    # ---------------------------------------------------------
    Copy-ForensicSystemExtras -OutRoot $WinArtifactsRoot

    # ---------------------------------------------------------
    # LNK FILES — reuses the file list already enumerated above for
    # the existing "link files" report finding ($lnkFiles), rather
    # than scanning C:\Users a second time. Preserves a per-user
    # subfolder + relative path so files sharing a name across
    # different users/profiles don't collide.
    # ---------------------------------------------------------
    try {
        $lnkCount = 0
        foreach($file in $lnkFiles){
            if($file.FullName -match '^[A-Za-z]:\\Users\\([^\\]+)\\(.+)$'){
                $username    = $Matches[1]
                $relPath     = $Matches[2]
                $destination = "$LnkOut\$username\$relPath"
                if(Copy-ForensicFile -SourcePath $file.FullName -DestinationPath $destination -Label "LNK file $($file.Name)"){
                    $lnkCount++
                }
            }
        }
        Write-ForensicLog "[+] Collected $lnkCount LNK file(s)" -Level SUCCESS -Section "WINARTIFACTS"
    }
    catch {
        Write-ForensicLog "[!] LNK collection failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    # ---------------------------------------------------------
    # JUMP LISTS — automaticDestinations-ms / customDestinations-ms
    # ---------------------------------------------------------
    try {
        $jumpListCount = 0
        foreach($userPath in $users){
            $username = Split-Path $userPath -Leaf

            $autoDir = Join-Path $userPath 'AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations'
            if(Test-Path -LiteralPath $autoDir){
                foreach($jl in @(Get-ChildItem -Path $autoDir -Filter '*.automaticDestinations-ms' -ErrorAction SilentlyContinue)){
                    if(Copy-ForensicFile -SourcePath $jl.FullName -DestinationPath "$JumpListAutoOut\$username\$($jl.Name)" -Label "Jump List (automatic) $($jl.Name)"){
                        $jumpListCount++
                    }
                }
            }

            $customDir = Join-Path $userPath 'AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations'
            if(Test-Path -LiteralPath $customDir){
                foreach($jl in @(Get-ChildItem -Path $customDir -Filter '*.customDestinations-ms' -ErrorAction SilentlyContinue)){
                    if(Copy-ForensicFile -SourcePath $jl.FullName -DestinationPath "$JumpListCustOut\$username\$($jl.Name)" -Label "Jump List (custom) $($jl.Name)"){
                        $jumpListCount++
                    }
                }
            }
        }
        Write-ForensicLog "[+] Collected $jumpListCount Jump List file(s)" -Level SUCCESS -Section "WINARTIFACTS"
    }
    catch {
        Write-ForensicLog "[!] Jump List collection failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    # ---------------------------------------------------------
    # WINDOWS DEFENDER QUARANTINE — Entries (detection metadata) and
    # ResourceData (the detected file's content) are both RC4-encrypted
    # by Defender itself before being written here, so this is not
    # handling live malware bytes — same "collect raw, interpret later"
    # posture as everything else in this region. Not locked by a single
    # exclusive handle the way a hive is, so plain best-effort copy.
    # ---------------------------------------------------------
    try {
        $quarantineRoot = "$env:ProgramData\Microsoft\Windows Defender\Quarantine"
        $quarantineCount = 0
        foreach($sub in @('Entries', 'ResourceData')){
            $srcDir = Join-Path $quarantineRoot $sub
            if(Test-Path -LiteralPath $srcDir){
                foreach($qf in @(Get-ChildItem -LiteralPath $srcDir -Recurse -File -ErrorAction SilentlyContinue)){
                    $relPath = $qf.FullName.Substring($quarantineRoot.Length).TrimStart('\')
                    if(Copy-ForensicFile -SourcePath $qf.FullName -DestinationPath "$DefenderOut\Quarantine\$relPath" -Label "Defender quarantine file $relPath"){
                        $quarantineCount++
                    }
                }
            }
        }
        Write-ForensicLog "[+] Collected $quarantineCount Defender quarantine file(s)" -Level SUCCESS -Section "WINARTIFACTS"
    }
    catch {
        Write-ForensicLog "[!] Defender quarantine collection failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    # Historical registry copies: Windows.old and RegBack are fixed,
    # predictable locations. Preserve provenance in directory names.
    $historicalRoots = @(
        @{ Path = "$env:SystemDrive\Windows.old\Windows\System32\config"; Label = 'Windows.old' },
        @{ Path = "$env:SystemRoot\System32\config\RegBack"; Label = 'RegBack' }
    )
    foreach($root in $historicalRoots){
        if(Test-Path -LiteralPath $root.Path){
            foreach($hive in @('SYSTEM','SOFTWARE','SAM','SECURITY','DEFAULT')){
                foreach($suffix in @('', '.LOG1', '.LOG2')){
                    $src = Join-Path $root.Path "$hive$suffix"
                    if(Test-Path -LiteralPath $src){
                        Copy-ForensicFile -SourcePath $src -DestinationPath "$RegistryOut\Historical\$($root.Label)\$hive$suffix" -Label "historical $($root.Label) hive $hive$suffix" | Out-Null
                    }
                }
            }
        }
    }
    try {
        foreach($restoreShadow in @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop | Where-Object { $_.DeviceObject -like "$env:SystemDrive*" })){
            $restoreRoot = "$($restoreShadow.DeviceObject.TrimEnd('\'))\System Volume Information"
            foreach($hiveFile in @(Get-ChildItem -LiteralPath $restoreRoot -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^_REGISTRY_(MACHINE|USER)_' })){
                $relative = $hiveFile.FullName.Substring($restoreRoot.Length).TrimStart('\')
                $shadowId = ([string]$restoreShadow.ID) -replace '[{}]',''
                Copy-ForensicFile -SourcePath $hiveFile.FullName -DestinationPath "$RegistryOut\RestorePoints\$shadowId\$relative" -Label "restore-point registry hive $relative" | Out-Null
            }
        }
    } catch {
        Write-ForensicLog "[!] Restore-point registry hive enumeration failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    # WMI permanent subscriptions are a host persistence mechanism, not
    # DC-specific. Keep a standalone artifact export for ordinary endpoints.
    try {
        New-Item -ItemType Directory -Force -Path "$WinArtifactsRoot\WMI" -ErrorAction Stop | Out-Null
        $subscriptionData = [ordered]@{}
        foreach($class in @('__EventFilter','__EventConsumer','__FilterToConsumerBinding')){
            $subscriptionData[$class] = @(Get-CimInstance -Namespace root\subscription -ClassName $class -ErrorAction Stop |
                Select-Object * -ExcludeProperty CimClass,CimInstanceProperties,CimSystemProperties)
        }
        $subscriptionData | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath "$WinArtifactsRoot\WMI\PermanentSubscriptions.json" -Encoding UTF8
        Register-ArtifactOutput -Label 'WMI permanent event subscriptions' -SourcePath 'root\subscription (__EventFilter, __EventConsumer, __FilterToConsumerBinding)' -DestinationPath "$WinArtifactsRoot\WMI\PermanentSubscriptions.json" | Out-Null
        Write-ForensicLog "[+] Exported WMI permanent event subscriptions" -Level SUCCESS -Section "WINARTIFACTS"
    } catch {
        Write-ForensicLog "[!] WMI permanent subscription export failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    if($optional.collect_wbem_repository -eq $true){
        $wbemRoot = "$env:SystemRoot\System32\wbem\Repository"
        if(Test-Path -LiteralPath $wbemRoot){
            foreach($file in @(Get-ChildItem -LiteralPath $wbemRoot -Recurse -File -Force -ErrorAction SilentlyContinue)){
                $rel = $file.FullName.Substring($wbemRoot.Length).TrimStart('\')
                Copy-ForensicFile -SourcePath $file.FullName -DestinationPath "$WinArtifactsRoot\WMI\Repository\$rel" -Label "WBEM repository file $rel" | Out-Null
            }
        }
    }

    # Non-system local NTFS volumes are opt-in: acquiring a VSS snapshot
    # per volume has operational and storage impact. Preserve volume label
    # and drive letter in the output hierarchy.
    if($optional.collect_additional_ntfs_volumes -eq $true){
        foreach($volume in @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | Where-Object { $_.DeviceID -ne $env:SystemDrive })){
            $fs = Get-CimInstance Win32_Volume -Filter "DriveLetter='$($volume.DeviceID)'" -ErrorAction SilentlyContinue
            if($fs -and $fs.FileSystem -eq 'NTFS'){
                $volumeTag = "$($volume.DeviceID.TrimEnd(':'))_$($volume.VolumeName -replace '[^\w.-]','_')"
                $shadow = New-ForensicVssSnapshot -Volume "$($volume.DeviceID)\"
                if($shadow){
                    $device = $shadow.DeviceObject.TrimEnd('\')
                    Copy-RawMft -VolumePath $device -DestinationPath "$NtfsOut\Volumes\$volumeTag\`$MFT" -Label "$($volume.DeviceID) `$MFT" | Out-Null
                    Copy-RawUsnJrnl -VolumePath $device -DestinationPath "$NtfsOut\Volumes\$volumeTag\`$J" -Label "$($volume.DeviceID) `$UsnJrnl:`$J" | Out-Null
                    Remove-ForensicVssSnapshot -Shadow $shadow
                } else {
                    Copy-RawMft -VolumePath "\\.\$($volume.DeviceID)" -DestinationPath "$NtfsOut\Volumes\$volumeTag\`$MFT" -Label "$($volume.DeviceID) `$MFT" | Out-Null
                    Copy-RawUsnJrnl -VolumePath "\\.\$($volume.DeviceID)" -DestinationPath "$NtfsOut\Volumes\$volumeTag\`$J" -Label "$($volume.DeviceID) `$UsnJrnl:`$J" | Out-Null
                }
            }
        }
    }


    # ---------------------------------------------------------
    # WINDOWS ERROR REPORTING — reports/crash metadata + dumps, size-
    # capped (crash dumps can run into the GBs, unlike every other file
    # this region collects). Cap is analyst-configurable via config.json:
    # werCrashDumps.max_dump_size_mb (default 500). Not locked, plain
    # best-effort copy.
    # ---------------------------------------------------------
    $WerMaxDumpSizeMb = 500
    if($null -ne $configData -and $configData.PSObject.Properties["werCrashDumps"] -and $null -ne $configData.werCrashDumps.max_dump_size_mb){
        $parsedWerMaxMb = 0
        if([int]::TryParse([string]$configData.werCrashDumps.max_dump_size_mb, [ref]$parsedWerMaxMb) -and $parsedWerMaxMb -gt 0){
            $WerMaxDumpSizeMb = $parsedWerMaxMb
        }
        else{
            Write-ForensicLog "Invalid werCrashDumps.max_dump_size_mb in config.json — using default" -Level WARN -Section "WINARTIFACTS" -Detail "Configured value: $($configData.werCrashDumps.max_dump_size_mb) | Default: 500"
        }
    }

    function Copy-ForensicFileSizeChecked {
        # Same as Copy-ForensicFile but skips (WARN, non-fatal) anything
        # over the configured size cap instead of copying it.
        param([string]$SourcePath, [string]$DestinationPath, [string]$Label, [int]$MaxSizeMb)
        try {
            if (-not (Test-Path -LiteralPath $SourcePath)) {
                Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Skipped' -Note 'Source path not found or inaccessible'
                return $false
            }
            $sizeItem = Get-Item -LiteralPath $SourcePath -ErrorAction Stop
            $sizeMb = $sizeItem.Length / 1MB
            if ($sizeMb -gt $MaxSizeMb) {
                Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Skipped' -SizeBytes $sizeItem.Length -SourceCreatedUtc $sizeItem.CreationTimeUtc.ToString('o') -SourceLastWriteUtc $sizeItem.LastWriteTimeUtc.ToString('o') -SourceLastAccessUtc $sizeItem.LastAccessTimeUtc.ToString('o') -SourceAttributes ([string]$sizeItem.Attributes) -Note "File size exceeds configured cap of $MaxSizeMb MB"
                Write-ForensicLog "[!] $Label is $([math]::Round($sizeMb,1)) MB, exceeds werCrashDumps.max_dump_size_mb ($MaxSizeMb) — skipping" -Level WARN -Section "WINARTIFACTS"
                return $false
            }
        }
        catch {
            Add-ArtifactManifestRecord -Label $Label -SourcePath $SourcePath -DestinationPath $DestinationPath -Status 'Failed' -Note $_.Exception.Message
            Write-ForensicLog "[!] Could not check size of $Label — skipping" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
            return $false
        }
        return Copy-ForensicFile -SourcePath $SourcePath -DestinationPath $DestinationPath -Label $Label
    }

    # Optional, bounded/high-volume artifacts. Disabled by default to keep
    # routine triage predictable; caps are per-file, not total-case limits.
    if($optional.collect_memory_files -eq $true){
        $cap = 1024
        if($optional.memory_file_max_size_mb -match '^\d+$' -and [int]$optional.memory_file_max_size_mb -gt 0){ $cap = [int]$optional.memory_file_max_size_mb }
        foreach($name in @('pagefile.sys','hiberfil.sys','swapfile.sys')){
            $src = Join-Path $env:SystemDrive $name
            Copy-ForensicFileSizeChecked -SourcePath $src -DestinationPath (Join-Path "$NtfsOut\Memory" $name) -Label "memory-backed system file $name" -MaxSizeMb $cap | Out-Null
        }
    }

    if($optional.collect_recycle_payloads -eq $true){
        $cap = 100
        if($optional.recycle_payload_max_size_mb -match '^\d+$' -and [int]$optional.recycle_payload_max_size_mb -gt 0){ $cap = [int]$optional.recycle_payload_max_size_mb }
        $root = "$env:SystemDrive\`$Recycle.Bin"
        foreach($sid in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)){
            foreach($rf in @(Get-ChildItem -LiteralPath $sid.FullName -Filter '$R*' -File -Force -ErrorAction SilentlyContinue)){
                Copy-ForensicFileSizeChecked -SourcePath $rf.FullName -DestinationPath "$RecycleBinOut\$($sid.Name)\$($rf.Name)" -Label "Recycle Bin payload $($rf.Name)" -MaxSizeMb $cap | Out-Null
            }
        }
    }

    # Defender's operational history is distinct from quarantine: it records
    # detections/remediation metadata and can be useful even when quarantine is empty.
    foreach($defenderDir in @("$env:ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory",
                               "$env:ProgramData\Microsoft\Windows Defender\Support")){
        if(Test-Path -LiteralPath $defenderDir){
            $leaf = Split-Path -Leaf $defenderDir
            foreach($f in @(Get-ChildItem -LiteralPath $defenderDir -Recurse -File -Force -ErrorAction SilentlyContinue)){
                $rel = $f.FullName.Substring($defenderDir.Length).TrimStart('\')
                Copy-ForensicFile -SourcePath $f.FullName -DestinationPath "$DefenderOut\$leaf\$rel" -Label "Defender $leaf artifact $rel" | Out-Null
            }
        }
    }

    try {
        $werCount = 0
        foreach($werDir in @("$env:ProgramData\Microsoft\Windows\WER\ReportArchive", "$env:ProgramData\Microsoft\Windows\WER\ReportQueue")){
            if(Test-Path -LiteralPath $werDir){
                $werDirLeaf = Split-Path -Leaf $werDir
                foreach($werFile in @(Get-ChildItem -LiteralPath $werDir -Recurse -File -ErrorAction SilentlyContinue)){
                    $relPath = $werFile.FullName.Substring($werDir.Length).TrimStart('\')
                    if(Copy-ForensicFileSizeChecked -SourcePath $werFile.FullName -DestinationPath "$WerOut\System\$werDirLeaf\$relPath" -Label "WER report $relPath" -MaxSizeMb $WerMaxDumpSizeMb){
                        $werCount++
                    }
                }
            }
        }

        foreach($userPath in $users){
            $username = Split-Path $userPath -Leaf

            foreach($werSub in @('ReportArchive', 'ReportQueue')){
                $werUserDir = Join-Path $userPath "AppData\Local\Microsoft\Windows\WER\$werSub"
                if(Test-Path -LiteralPath $werUserDir){
                    foreach($werFile in @(Get-ChildItem -LiteralPath $werUserDir -Recurse -File -ErrorAction SilentlyContinue)){
                        $relPath = $werFile.FullName.Substring($werUserDir.Length).TrimStart('\')
                        if(Copy-ForensicFileSizeChecked -SourcePath $werFile.FullName -DestinationPath "$WerOut\$username\$werSub\$relPath" -Label "WER report $relPath ($username)" -MaxSizeMb $WerMaxDumpSizeMb){
                            $werCount++
                        }
                    }
                }
            }

            $crashDumpDir = Join-Path $userPath 'AppData\Local\CrashDumps'
            if(Test-Path -LiteralPath $crashDumpDir){
                foreach($dmp in @(Get-ChildItem -LiteralPath $crashDumpDir -Filter '*.dmp' -ErrorAction SilentlyContinue)){
                    if(Copy-ForensicFileSizeChecked -SourcePath $dmp.FullName -DestinationPath "$WerOut\$username\CrashDumps\$($dmp.Name)" -Label "Crash dump $($dmp.Name) ($username)" -MaxSizeMb $WerMaxDumpSizeMb){
                        $werCount++
                    }
                }
            }
        }

        Write-ForensicLog "[+] Collected $werCount WER report/crash dump file(s) (size cap: $WerMaxDumpSizeMb MB)" -Level SUCCESS -Section "WINARTIFACTS"
    }
    catch {
        Write-ForensicLog "[!] WER collection failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    # ---------------------------------------------------------
    # RECYCLE BIN METADATA — $I* files only (original path, deleted
    # time, size); the $R* payload files themselves are out of scope,
    # matching "metadata" collection only. Scoped to the system drive,
    # same limitation $MFT/$UsnJrnl already have.
    # ---------------------------------------------------------
    try {
        $recycleBinRoot = "$env:SystemDrive\`$Recycle.Bin"
        $recycleBinCount = 0
        if(Test-Path -LiteralPath $recycleBinRoot){
            foreach($sidDir in @(Get-ChildItem -LiteralPath $recycleBinRoot -Directory -Force -ErrorAction SilentlyContinue)){
                foreach($iFile in @(Get-ChildItem -LiteralPath $sidDir.FullName -Filter '$I*' -Force -File -ErrorAction SilentlyContinue)){
                    if(Copy-ForensicFile -SourcePath $iFile.FullName -DestinationPath "$RecycleBinOut\$($sidDir.Name)\$($iFile.Name)" -Label "Recycle Bin metadata $($iFile.Name) ($($sidDir.Name))"){
                        $recycleBinCount++
                    }
                }
            }
        }
        Write-ForensicLog "[+] Collected $recycleBinCount Recycle Bin metadata file(s)" -Level SUCCESS -Section "WINARTIFACTS"
    }
    catch {
        Write-ForensicLog "[!] Recycle Bin metadata collection failed" -Level WARN -Section "WINARTIFACTS" -Detail $_.Exception.Message
    }

    # ---------------------------------------------------------
    # APPLICATION ARTIFACTS — cloud sync metadata, third-party
    # security/remote-access logs, and recoverable text-editor state.
    # Cloud targets deliberately collect client metadata/logs, not synced
    # user documents or Files-On-Demand content.
    # ---------------------------------------------------------
    $appArtifactConfig = $configData.applicationArtifacts
    if($null -eq $appArtifactConfig -or $appArtifactConfig.enabled -ne $false){
        $appMaxFileMb = 64
        $appMaxTotalMb = 512
        if($appArtifactConfig.max_file_size_mb -match '^\d+$' -and [int]$appArtifactConfig.max_file_size_mb -gt 0){ $appMaxFileMb = [int]$appArtifactConfig.max_file_size_mb }
        if($appArtifactConfig.max_total_size_mb -match '^\d+$' -and [int]$appArtifactConfig.max_total_size_mb -gt 0){ $appMaxTotalMb = [int]$appArtifactConfig.max_total_size_mb }
        $appBytesCollected = [long]0
        $appTargets = [System.Collections.Generic.List[object]]::new()

        if($null -eq $appArtifactConfig -or $appArtifactConfig.collect_cloud_storage_metadata -ne $false){
            foreach($target in @(
                # general.keystore (one per logs\<folder>) holds the AES key
                # OneDrive uses to obfuscate paths/URLs/accounts in the .odl
                # logs beside it — Core uses it to de-obfuscate them.
                @{ Name='OneDrive metadata'; Paths=@('%LOCALAPPDATA%\Microsoft\OneDrive\settings','%LOCALAPPDATA%\Microsoft\OneDrive\logs'); Patterns=@('*.ini','*.dat','*.odl','*.log','*.json','general.keystore') },
                @{ Name='Dropbox metadata and logs'; Paths=@('%LOCALAPPDATA%\Dropbox\logs','%APPDATA%\Dropbox\logs'); Patterns=@('*.log','*.txt','*.json','*.db') },
                @{ Name='Google Drive metadata and logs'; Paths=@('%LOCALAPPDATA%\Google\DriveFS\Logs','%LOCALAPPDATA%\Google\DriveFS'); Patterns=@('*.log','*.json','*.db') }
            )){ $appTargets.Add($target) }
        }

        if($null -eq $appArtifactConfig -or $appArtifactConfig.collect_security_product_logs -ne $false){
            foreach($target in @(
                @{ Name='CrowdStrike logs'; Paths=@('%PROGRAMDATA%\CrowdStrike\Logs'); Patterns=@('*.log','*.txt','*.json','*.xml') },
                @{ Name='SentinelOne logs'; Paths=@('%PROGRAMDATA%\Sentinel\Logs','%PROGRAMDATA%\SentinelOne\Logs'); Patterns=@('*.log','*.txt','*.json','*.xml') },
                @{ Name='Sophos logs'; Paths=@('%PROGRAMDATA%\Sophos\AutoUpdate\Logs','%PROGRAMDATA%\Sophos\Endpoint Defense\Logs','%PROGRAMDATA%\Sophos\Health\Logs'); Patterns=@('*.log','*.txt','*.json','*.xml') },
                @{ Name='ESET logs'; Paths=@('%PROGRAMDATA%\ESET\ESET Security\Logs'); Patterns=@('*.dat','*.log','*.txt','*.xml') },
                @{ Name='Malwarebytes logs'; Paths=@('%PROGRAMDATA%\Malwarebytes\MBAMService\Logs'); Patterns=@('*.log','*.txt','*.xml') },
                @{ Name='Bitdefender logs'; Paths=@('%PROGRAMDATA%\Bitdefender\Desktop\Engines\Logs'); Patterns=@('*.log','*.txt','*.xml') },
                @{ Name='McAfee Endpoint Security logs'; Paths=@('%PROGRAMDATA%\McAfee\Endpoint Security\Logs'); Patterns=@('*.log','*.txt','*.xml') },
                @{ Name='Trend Micro logs'; Paths=@('%PROGRAMDATA%\Trend Micro\AMSP\Debug'); Patterns=@('*.log','*.txt','*.xml') }
            )){ $appTargets.Add($target) }
        }

        if($null -eq $appArtifactConfig -or $appArtifactConfig.collect_remote_access_logs -ne $false){
            foreach($target in @(
                @{ Name='AnyDesk logs and connection traces'; Paths=@('%APPDATA%\AnyDesk','%PROGRAMDATA%\AnyDesk'); Patterns=@('*.trace','*.log','*.txt','*.conf') },
                @{ Name='TeamViewer logs'; Paths=@('%APPDATA%\TeamViewer','%PROGRAMDATA%\TeamViewer\Logs','%PROGRAMFILES%\TeamViewer\Logs','%PROGRAMFILES(X86)%\TeamViewer\Logs'); Patterns=@('*.log','*.txt','Connections*.txt') },
                @{ Name='ScreenConnect logs'; Paths=@('%PROGRAMDATA%\ScreenConnect\App_Data\Logs','%PROGRAMFILES(X86)%\ScreenConnect Client\App_Data\Logs'); Patterns=@('*.log','*.txt','*.json') },
                @{ Name='RustDesk logs'; Paths=@('%APPDATA%\RustDesk\log','%PROGRAMDATA%\RustDesk\log'); Patterns=@('*.log','*.txt') },
                @{ Name='Splashtop logs'; Paths=@('%PROGRAMDATA%\Splashtop\Logs'); Patterns=@('*.log','*.txt','*.json') },
                @{ Name='LogMeIn logs'; Paths=@('%PROGRAMDATA%\LogMeIn\Logs'); Patterns=@('*.log','*.txt') }
            )){ $appTargets.Add($target) }
        }

        if($null -eq $appArtifactConfig -or $appArtifactConfig.collect_notepad_sessions -ne $false){
            foreach($target in @(
                @{ Name='Windows Notepad unsaved sessions'; Paths=@('%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\TabState','%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\UnsavedFiles'); Patterns=@('*') },
                @{ Name='Notepad++ unsaved backups'; Paths=@('%APPDATA%\Notepad++\backup'); Patterns=@('*') },
                @{ Name='Notepad++ session metadata'; Paths=@('%APPDATA%\Notepad++'); Patterns=@('session.xml','config.xml') }
            )){ $appTargets.Add($target) }
        }

        # Local application targets are configurable so site-specific EDR,
        # VPN, backup, collaboration, and line-of-business applications can
        # be added without editing the collector. Each item has name, paths,
        # optional file_patterns, and optional max_file_size_mb properties.
        foreach($customTarget in @($appArtifactConfig.custom_targets)){
            if($customTarget -and $customTarget.name -and $customTarget.paths){
                $patterns = @('*')
                if($customTarget.file_patterns){ $patterns = @($customTarget.file_patterns) }
                $appTargets.Add(@{ Name=[string]$customTarget.name; Paths=@($customTarget.paths); Patterns=$patterns; MaxFileMb=$customTarget.max_file_size_mb })
            }
        }

        foreach($target in $appTargets){
            $safeTargetName = ($target.Name -replace '[^A-Za-z0-9._-]','_')
            foreach($pathTemplate in $target.Paths){
                $isUserPath = ([string]$pathTemplate -match '%USERPROFILE%|%APPDATA%|%LOCALAPPDATA%')
                $profilePaths = if($isUserPath){ @($users) } else { @('') }
                foreach($userPath in $profilePaths){
                    $resolvedPath = [string]$pathTemplate
                    if($userPath){
                        $resolvedPath = $resolvedPath.Replace('%USERPROFILE%', [string]$userPath)
                        $resolvedPath = $resolvedPath.Replace('%APPDATA%', (Join-Path $userPath 'AppData\Roaming'))
                        $resolvedPath = $resolvedPath.Replace('%LOCALAPPDATA%', (Join-Path $userPath 'AppData\Local'))
                    }
                    $resolvedPath = [Environment]::ExpandEnvironmentVariables($resolvedPath)
                    $userLabel = if($userPath){ Split-Path $userPath -Leaf } else { 'System' }
                    $targetOut = Join-Path (Join-Path "$WinArtifactsRoot\ApplicationArtifacts" $safeTargetName) $userLabel
                    if(-not (Test-Path -LiteralPath $resolvedPath)){
                        Add-ArtifactManifestRecord -Label $target.Name -SourcePath $resolvedPath -DestinationPath $targetOut -Status 'Skipped' -Note 'Configured application artifact path not present'
                        continue
                    }
                    $files = @(Get-ChildItem -Path $resolvedPath -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
                        $candidate = $_
                        @($target.Patterns | Where-Object { $candidate.Name -like $_ }).Count -gt 0
                    })
                    if($files.Count -eq 0){
                        Add-ArtifactManifestRecord -Label $target.Name -SourcePath $resolvedPath -DestinationPath $targetOut -Status 'Skipped' -Note 'No files matched configured patterns'
                        continue
                    }
                    foreach($file in $files){
                        $fileCapMb = $appMaxFileMb
                        if($target.MaxFileMb -match '^\d+$' -and [int]$target.MaxFileMb -gt 0){ $fileCapMb = [int]$target.MaxFileMb }
                        $relative = $file.FullName.Substring($resolvedPath.TrimEnd('\').Length).TrimStart('\')
                        $destination = Join-Path $targetOut $relative
                        if($file.Length -gt ($fileCapMb * 1MB)){
                            Add-ArtifactManifestRecord -Label $target.Name -SourcePath $file.FullName -DestinationPath $destination -Status 'Skipped' -SizeBytes $file.Length -SourceCreatedUtc $file.CreationTimeUtc.ToString('o') -SourceLastWriteUtc $file.LastWriteTimeUtc.ToString('o') -SourceLastAccessUtc $file.LastAccessTimeUtc.ToString('o') -SourceAttributes ([string]$file.Attributes) -Note "File exceeds per-file cap of $fileCapMb MB"
                            continue
                        }
                        if($appBytesCollected + $file.Length -gt ($appMaxTotalMb * 1MB)){
                            Add-ArtifactManifestRecord -Label $target.Name -SourcePath $file.FullName -DestinationPath $destination -Status 'Skipped' -SizeBytes $file.Length -SourceCreatedUtc $file.CreationTimeUtc.ToString('o') -SourceLastWriteUtc $file.LastWriteTimeUtc.ToString('o') -SourceLastAccessUtc $file.LastAccessTimeUtc.ToString('o') -SourceAttributes ([string]$file.Attributes) -Note "Application artifact collection reached total cap of $appMaxTotalMb MB"
                            continue
                        }
                        if(Copy-ForensicFile -SourcePath $file.FullName -DestinationPath $destination -Label $target.Name){
                            $appBytesCollected += $file.Length
                        }
                    }
                }
            }
        }
        Write-ForensicLog "[*] Application artifact collection finished" -Level INFO -Section 'WINARTIFACTS' -Detail "Copied $([math]::Round($appBytesCollected/1MB,1)) MB; per-file cap $appMaxFileMb MB; total cap $appMaxTotalMb MB"
    }

    # BITS job database (qmgr0.dat/qmgr1.dat/qmgr.db — whichever exist)
    # was already collected above, through the VSS shadow when one was
    # available, alongside SRUDB.dat — see that section instead of here;
    # a live-path copy at this point would reliably fail with a sharing
    # violation since the BITS service holds qmgr.db open for as long as
    # Windows is running. Pair with the Microsoft-Windows-Bits-Client/
    # Operational event channel (collected under -EVTX) for job-level
    # context.

    # Export both machine-readable formats. The manifest records attempted
    # paths as well as successful copies, skips, failures, integrity mismatches,
    # and content duplicates; summary counts make incomplete collection visible.
    try {
        $manifestRoot = Join-Path $WinArtifactsRoot 'CollectionManifest'
        New-Item -ItemType Directory -Force -Path $manifestRoot -ErrorAction Stop | Out-Null
        $manifestCsv = Join-Path $manifestRoot 'artifact-collection-manifest.csv'
        $manifestJson = Join-Path $manifestRoot 'artifact-collection-manifest.json'
        $manifestSummaryPath = Join-Path $manifestRoot 'artifact-collection-summary.json'
        @($script:ArtifactManifest) | Export-Csv -LiteralPath $manifestCsv -NoTypeInformation -Encoding UTF8
        @($script:ArtifactManifest) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestJson -Encoding UTF8
        $statusCounts = @{}
        foreach($entry in $script:ArtifactManifest){
            if(-not $statusCounts.ContainsKey($entry.Status)){ $statusCounts[$entry.Status] = 0 }
            $statusCounts[$entry.Status]++
        }
        [PSCustomObject]@{
            CollectionStartUtc = $script:ArtifactManifestStart.ToUniversalTime().ToString('o')
            CollectionEndUtc = [DateTime]::UtcNow.ToString('o')
            HashAlgorithm = 'SHA256'
            TotalRecords = $script:ArtifactManifest.Count
            StatusCounts = $statusCounts
            ManifestCsv = $manifestCsv
            ManifestJson = $manifestJson
        } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestSummaryPath -Encoding UTF8
        Write-ForensicLog "[+] Artifact manifest exported" -Level SUCCESS -Section 'WINARTIFACTS' -Detail "Collected: $($statusCounts['Collected']); skipped: $($statusCounts['Skipped']); deduplicated: $($statusCounts['Deduplicated']); failed: $($statusCounts['Failed']); integrity mismatches: $($statusCounts['IntegrityMismatch'])"
    }
    catch {
        Write-ForensicLog "[!] Artifact manifest export failed" -Level ERROR -Section 'WINARTIFACTS' -Detail $_.Exception.Message
    }

    Write-ForensicLog "[!] Done" -Level SUCCESS -Section "WINARTIFACTS" -Detail "Windows Artifact Analysis collection complete"
}
else{
    Write-ForensicLog "[!] Windows Artifact Analysis collection not selected...moving on" -Level INFO -Section "WINARTIFACTS"
}

Write-ForensicLog ""

#endregion




###########################################################################################################
#region  CHECKING FOR RANSOMWARE ENCRYPTED FILES    #######################################################
###########################################################################################################

if($RANSOMWARE){

  Write-ForensicLog ""
    Write-ForensicLog "[*] Checking For Ransomware Indicators" -Level INFO -Section "RANSOMWARE_SCAN"
    Write-ForensicLog "[!] NOTE: This may take a while depending on disk size" -Level WARN -Section "RANSOMWARE_SCAN"

    # ---------------------------------------------------------
    # KNOWN PLAINTEXT-HEADER EXTENSIONS
    # These are naturally high entropy — excluded from entropy
    # scan to eliminate the biggest source of false positives
    # ---------------------------------------------------------
    $excludedEntropyExtensions = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    @(
        '.jpg','.jpeg','.png','.gif','.bmp','.tif','.tiff','.webp','.ico',
        '.mp3','.mp4','.m4a','.m4v','.aac','.ogg','.flac','.wav','.wma',
        '.avi','.mkv','.mov','.wmv','.flv','.mpeg','.mpg',
        '.zip','.gz','.7z','.rar','.bz2','.xz','.cab','.iso',
        '.pdf','.docx','.xlsx','.pptx','.odt','.ods',
        '.exe','.dll','.sys'   # PE files have naturally high entropy sections
    ) | ForEach-Object { [void]$excludedEntropyExtensions.Add($_) }

    # ---------------------------------------------------------
    # RANSOMWARE FILENAME PATTERNS — fetch only when no local list exists,
    # so operators can supply/update the text file themselves.
    # The upstream file uses wildcard filename patterns (usually *.ext),
    # not a plain extension-per-line format.
    # ---------------------------------------------------------
    $ransomExtensionFile = "$PSScriptRoot\Forensicator-Share\ransomware_extensions.txt"
    $ransomExtensionSources = @()
    if($null -ne $configData -and $configData.PSObject.Properties["ransomware_extension_source"]){
        $ransomExtensionSources = @($configData.ransomware_extension_source | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    }
    $feedTemp = "$env:TEMP\ransomware_extensions_$(New-Guid).txt"
    $feedFetched = $false
    if(-not (Test-Path -LiteralPath $ransomExtensionFile)){
        try {
            $shareDir = Split-Path -Parent $ransomExtensionFile
            New-Item -ItemType Directory -Force -Path $shareDir -ErrorAction Stop | Out-Null
            if($ransomExtensionSources.Count -gt 0 -and
               (Save-MergedThreatIntelFeed -Sources $ransomExtensionSources -OutputPath $feedTemp -Section "RANSOMWARE_SCAN" -TimeoutSec 60)){
                $candidatePatterns = @(Get-Content -LiteralPath $feedTemp -ErrorAction Stop |
                    ForEach-Object { $_.Trim() } |
                    Where-Object { $_ -and -not $_.StartsWith('#') -and $_ -match '^[A-Za-z0-9*?.!@_+\-\[\]{}$]+$' } |
                    Select-Object -Unique)
                if($candidatePatterns.Count -ge 50){
                    Move-Item -LiteralPath $feedTemp -Destination $ransomExtensionFile -Force
                    $feedFetched = $true
                } else {
                    Write-ForensicLog "[!] Ransomware extension feed returned too few valid patterns; no list will be used" -Level WARN -Section "RANSOMWARE_SCAN" -Detail "Validated patterns: $($candidatePatterns.Count)"
                }
            }
        } catch {
            Write-ForensicLog "[!] Could not download ransomware extension feed" -Level WARN -Section "RANSOMWARE_SCAN" -Detail $_.Exception.Message
        } finally {
            Remove-Item -LiteralPath $feedTemp -Force -ErrorAction SilentlyContinue
        }
    }

    $ransomExtensionSuffixes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $ransomExtensionCompoundSuffixes = [System.Collections.Generic.List[string]]::new()
    $ransomExtensionWildcardSuffixes = [System.Collections.Generic.List[string]]::new()
    $ransomFilenameWildcardRegexes = [System.Collections.Generic.List[regex]]::new()
    if(Test-Path -LiteralPath $ransomExtensionFile){
        foreach($patternLine in @(Get-Content -LiteralPath $ransomExtensionFile -ErrorAction SilentlyContinue)){
            $patternLine = $patternLine.Trim()
            if(-not $patternLine -or $patternLine.StartsWith('#')){ continue }
            if($patternLine.StartsWith('*.') -and $patternLine.Length -gt 2){
                $suffixPattern = $patternLine.Substring(1)
                if($suffixPattern.IndexOfAny([char[]]'*?') -lt 0){
                    if($suffixPattern.Substring(1).Contains('.')){
                        $ransomExtensionCompoundSuffixes.Add($suffixPattern)
                    } else {
                        [void]$ransomExtensionSuffixes.Add($suffixPattern)
                    }
                } else {
                    $ransomExtensionWildcardSuffixes.Add('(?i)' + [regex]::Escape($suffixPattern).Replace('\*','.*').Replace('\?','.'))
                }
            } else {
                $ransomFilenameWildcardRegexes.Add([regex]::new('(?i)^' + [regex]::Escape($patternLine).Replace('\*','.*').Replace('\?','.') + '$', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, [timespan]::FromMilliseconds(25)))
            }
        }
    }
    Write-ForensicLog "[*] Loaded $($ransomExtensionSuffixes.Count + $ransomExtensionCompoundSuffixes.Count + $ransomExtensionWildcardSuffixes.Count + $ransomFilenameWildcardRegexes.Count) ransomware filename pattern(s)" -Level INFO -Section "RANSOMWARE_SCAN" -Detail "List: $ransomExtensionFile | Downloaded this run: $feedFetched"

    # ---------------------------------------------------------
    # RANSOM NOTE NAMES
    # ---------------------------------------------------------
    $ransomNotesFile = "$PSScriptRoot\Forensicator-Share\ransom_notes.txt"
    $repoUrl         = "https://github.com/ThreatLabz/ransomware_notes/archive/refs/heads/main.zip"
    $tempZip         = "$env:TEMP\ransomnotes_$(New-Guid).zip"
    $tempExtract     = "$env:TEMP\ransomnotes_$(New-Guid)"

    if(-not (Test-Path $ransomNotesFile)){
        Write-ForensicLog "[*] Downloading ransomware note dataset..." -Level INFO -Section "RANSOMWARE_SCAN" -Detail "Attempting to download ransomware note dataset from $repoUrl"
        try{
            $tcp       = [System.Net.Sockets.TcpClient]::new()
            $reachable = $tcp.ConnectAsync("github.com", 443).Wait(3000)
            $tcp.Dispose()

            if($reachable){
                Invoke-WebRequest $repoUrl -OutFile $tempZip -UseBasicParsing -TimeoutSec 60
                Expand-Archive $tempZip -DestinationPath $tempExtract -Force

                Get-ChildItem $tempExtract -Recurse -File |
                    Select-Object -ExpandProperty Name |
                    Sort-Object -Unique |
                    Out-File $ransomNotesFile -Encoding UTF8

                Write-ForensicLog "[+] Ransom note list saved ($ransomNotesFile)" -Level INFO -Section "RANSOMWARE_SCAN" -Detail "Ransom note list saved to $ransomNotesFile"
            }
            else{
                Write-ForensicLog "[!] github.com unreachable — skipping note dataset download" -Level WARN -Section "RANSOMWARE_SCAN" -Detail "Could not reach github.com to download ransomware note dataset"
            }
        }
        catch{
            Write-ForensicLog "[!] Failed to download ransomware notes: $($_.Exception.Message)" -Level ERROR -Section "RANSOMWARE_SCAN" -Detail "Attempted Download from URL: $repoUrl Failed"
        }
        finally{
            Remove-Item $tempZip      -Force -ErrorAction SilentlyContinue
            Remove-Item $tempExtract  -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Build HashSet for O(1) case-insensitive note name lookup
    $ransomNoteSet = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    if(Test-Path $ransomNotesFile){
        Get-Content $ransomNotesFile |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { [void]$ransomNoteSet.Add($_.Trim()) }
    }
    Write-ForensicLog "[*] Loaded $($ransomNoteSet.Count) ransom note indicator(s)" -Level INFO -Section "RANSOMWARE_SCAN" -Detail "Source: $($ransomNoteSet.Count) note names from $repoUrl"

    # ---------------------------------------------------------
    # ENTROPY — samples beginning, middle, and end of file
    # Catches partially encrypted files that a head-only read misses
    # ---------------------------------------------------------
    function Get-FileEntropy {
        param([string]$Path, [long]$FileSize)

        try{
            $stream    = [System.IO.File]::OpenRead($Path)
            $chunkSize = 65536  # 64KB per sample
            $buffer    = [byte[]]::new($chunkSize * 3)
            $totalRead = 0

            # Sample start
            $read       = $stream.Read($buffer, 0, $chunkSize)
            $totalRead += $read

            # Sample middle
            if($FileSize -gt $chunkSize * 2){
                $stream.Seek([long]($FileSize / 2), [System.IO.SeekOrigin]::Begin) | Out-Null
                $read       = $stream.Read($buffer, $chunkSize, $chunkSize)
                $totalRead += $read
            }

            # Sample end
            if($FileSize -gt $chunkSize){
                $stream.Seek([Math]::Max(0, $FileSize - $chunkSize), [System.IO.SeekOrigin]::Begin) | Out-Null
                $read       = $stream.Read($buffer, $chunkSize * 2, $chunkSize)
                $totalRead += $read
            }

            $stream.Close()
            if($totalRead -le 0){ return 0 }

            $counts = [int[]]::new(256)
            for($i = 0; $i -lt $totalRead; $i++){ $counts[$buffer[$i]]++ }

            $entropy = 0.0
            foreach($count in $counts){
                if($count -le 0){ continue }
                $p        = $count / $totalRead
                $entropy -= $p * [Math]::Log($p, 2)
            }
            return $entropy
        }
        catch{ return 0 }
    }

    # ---------------------------------------------------------
    # SHADOW COPY DELETION CHECK
    # These are the canonical methods ransomware uses to prevent
    # recovery — presence of any of these in recent event logs
    # or running processes is a strong indicator
    # ---------------------------------------------------------
    function Get-ShadowCopyDeletionIndicators {

        $indicators = @()

        # Method 1 — check if VSS snapshots still exist
        # If a machine that had snapshots now has none, deletion may have occurred
        $vssSnapshots = Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue
        if($null -eq $vssSnapshots -or $vssSnapshots.Count -eq 0){
            $indicators += [PSCustomObject]@{
                Method   = "No VSS snapshots present"
                Detail   = "No shadow copies found — may have been deleted or never created"
                Severity = "Medium"
            }
        }
        else{
            Write-ForensicLog "[+] $($vssSnapshots.Count) VSS snapshot(s) still present" -Level INFO -Section "RANSOMWARE_SCAN" -Detail "Snapshot count: $($vssSnapshots.Count) — presence of snapshots does not rule out ransomware but is a positive sign"
        }

        # Method 2 — Security event log: Process creation events (4688)
        # Looks for vssadmin, wmic, wbadmin, bcdedit with deletion args
        $deletionPatterns = @(
            'vssadmin.*delete.*shadows',
            'wmic.*shadowcopy.*delete',
            'wbadmin.*delete.*catalog',
            'bcdedit.*/set.*recoveryenabled.*no',
            'bcdedit.*/set.*bootstatuspolicy',
            'diskshadow.*delete'
        )

        try{
            $events = Get-ForensicWinEvent -LogName 'Security' -Id 4688 -ProviderName 'Microsoft-Windows-Security-Auditing' |
            Where-Object {
                $msg = $_.Message
                $deletionPatterns | Where-Object { $msg -match $_ }
            }

            foreach($e in $events){
                $indicators += [PSCustomObject]@{
                    Method   = "Process creation (Event 4688)"
                    Detail   = ($e.Message -replace '\s+',' ').Substring(0,[Math]::Min(300,$e.Message.Length))
                    Severity = "High"
                }
            }
        }
        catch{
            Write-ForensicLog "[!] Could not query Security event log — may need elevated privileges" -Level ERROR -Section "RANSOMWARE_SCAN"
        }

        # Method 3 — PowerShell/System event logs for wbadmin/vssadmin
        try{
            $psEvents = Get-ForensicWinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -Id 4104 |
            Where-Object {
                $msg = $_.Message
                $deletionPatterns | Where-Object { $msg -match $_ }
            }

            foreach($e in $psEvents){
                $indicators += [PSCustomObject]@{
                    Method   = "PowerShell ScriptBlock (Event 4104)"
                    Detail   = ($e.Message -replace '\s+',' ').Substring(0,[Math]::Min(300,$e.Message.Length))
                    Severity = "High"
                }
            }
        }
        catch{ }

        # Method 4 — Check if bcdedit has recovery disabled RIGHT NOW
        try{
            $bcdedit = & bcdedit /enum {current} 2>$null
            if($bcdedit -match 'recoveryenabled\s+No'){
                $indicators += [PSCustomObject]@{
                    Method   = "Boot recovery disabled (bcdedit)"
                    Detail   = "bcdedit shows recoveryenabled=No on current boot entry"
                    Severity = "High"
                }
            }
            if($bcdedit -match 'bootstatuspolicy\s+IgnoreAllFailures'){
                $indicators += [PSCustomObject]@{
                    Method   = "Boot status policy tampered (bcdedit)"
                    Detail   = "bootstatuspolicy=IgnoreAllFailures — suppresses recovery boot menu"
                    Severity = "High"
                }
            }
        }
        catch{ }

        # Method 5 — Check currently running processes for deletion tools
        $suspiciousProcs = Get-CimInstance Win32_Process |
            Where-Object {
                $_.CommandLine -match 'vssadmin.*delete|wmic.*shadowcopy.*delete|wbadmin.*delete|diskshadow'
            }

        foreach($proc in $suspiciousProcs){
            $indicators += [PSCustomObject]@{
                Method   = "Live process — shadow deletion in progress"
                Detail   = "PID $($proc.ProcessId): $($proc.CommandLine)"
                Severity = "Critical"
            }
        }

        return $indicators
    }

    # ---------------------------------------------------------
    # SCAN PATHS
    # ---------------------------------------------------------
    $ScanPaths = @(
        "$env:SystemDrive\Users",
        "$env:SystemDrive\ProgramData",
        "$env:SystemRoot\Temp"
    )

    $RansomNotesFound  = @()
    $HighEntropyFiles  = @()
    $RansomExtFiles    = @()
    $RecentFiles       = @()
    $cutoffTime        = (Get-Date).AddHours(-1)

    foreach($scanPath in $ScanPaths){
        if(-not (Test-Path $scanPath)){ continue }

        Write-ForensicLog "[*] Scanning $scanPath ..." -Level INFO -Section "RANSOMWARE_SCAN" -Detail "Scanning $scanPath for ransom notes, suspicious extensions, high entropy, and recent modifications"

        Get-ChildItem $scanPath -Recurse -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object {
            $file = $_
            $ext  = $file.Extension.ToLower()

            # Ransom note check — case insensitive via HashSet
            if($ransomNoteSet.Contains($file.Name)){
                $RansomNotesFound += $file
            }

            # Ransomware extension check
            $ransomPatternMatched = $false
            $ransomPatternMatched = $ransomExtensionSuffixes.Contains($ext)
            if(-not $ransomPatternMatched){
                foreach($suffix in $ransomExtensionCompoundSuffixes){
                    if($file.Name.EndsWith($suffix, [System.StringComparison]::OrdinalIgnoreCase)){ $ransomPatternMatched = $true; break }
                }
            }
            if(-not $ransomPatternMatched){
                foreach($patternRegex in $ransomExtensionWildcardSuffixes){
                    if($file.Name -match $patternRegex){ $ransomPatternMatched = $true; break }
                }
            }
            if(-not $ransomPatternMatched){
                foreach($patternRegex in $ransomFilenameWildcardRegexes){
                    if($patternRegex.IsMatch($file.Name)){ $ransomPatternMatched = $true; break }
                }
            }
            if($ransomPatternMatched){
                $RansomExtFiles += [PSCustomObject]@{
                    File      = $file.FullName
                    Extension = $ext
                    Size      = $file.Length
                    LastWrite = $file.LastWriteTimeUTC
                }
            }

            # Entropy check — skip naturally high-entropy formats
            # Only check files >10KB to avoid noise from tiny files
            if($file.Length -gt 10240 -and -not $excludedEntropyExtensions.Contains($ext)){
                $entropy = Get-FileEntropy $file.FullName $file.Length
                if($entropy -gt 7.8){
                    $HighEntropyFiles += [PSCustomObject]@{
                        File      = $file.FullName
                        Extension = $ext
                        Entropy   = [Math]::Round($entropy, 3)
                        Size      = $file.Length
                        LastWrite = $file.LastWriteTimeUTC
                    }
                }
            }

            # Mass modification detection
            if($file.LastWriteTime -gt $cutoffTime){
                $RecentFiles += $file
            }
        }
    }

    # ---------------------------------------------------------
    # SHADOW COPY DELETION
    # ---------------------------------------------------------
    Write-ForensicLog "[*] Checking shadow copy deletion indicators..." -Level INFO -Section "RANSOMWARE_SCAN"
    $ShadowIndicators = Get-ShadowCopyDeletionIndicators

    # ---------------------------------------------------------
    # HTML OUTPUT
    # ---------------------------------------------------------


    foreach($note in $RansomNotesFound){
        $RansomNoteFragment += "<tr style='background-color:#ffcccc;'>"
        $RansomNoteFragment += "<td>Ransom Note</td>"
        $RansomNoteFragment += "<td>$($note.FullName)</td>"
        $RansomNoteFragment += "<td>Filename matches known ransom note: $($note.Name)</td>"
        $RansomNoteFragment += "<td>$($note.LastWriteTimeUTC)</td>"
        $RansomNoteFragment += "</tr>"
    }

    foreach($f in $RansomExtFiles){
        $RansomExtFragment += "<tr style='background-color:#ffddcc;'>"
        $RansomExtFragment += "<td>Ransomware Extension</td>"
        $RansomExtFragment += "<td>$($f.File)</td>"
        $RansomExtFragment += "<td>Extension: $($f.Extension)</td>"
        $RansomExtFragment += "<td>$($f.LastWrite)</td>"
        $RansomExtFragment += "</tr>"
    }

    foreach($f in $HighEntropyFiles){
        $HighEntropyFragment += "<tr style='background-color:#fff3cc;'>"
        $HighEntropyFragment += "<td>High Entropy File</td>"
        $HighEntropyFragment += "<td>$($f.File)</td>"
        $HighEntropyFragment += "<td>Entropy: $($f.Entropy) / 8.0 (ext: $($f.Extension))</td>"
        $HighEntropyFragment += "<td>$($f.LastWrite)</td>"
        $HighEntropyFragment += "</tr>"
    }

    

    # Shadow copy deletion table — separate fragment


    foreach($s in $ShadowIndicators){
        $color = switch($s.Severity){
            "Critical" { "#ffcccc" }
            "High"     { "#a85125" }
            "Medium"   { "#fff3cc" }
            default    { "#ffffff" }
        }
        $ShadowFragment += "<tr style='background-color:$color;'>"
        $ShadowFragment += "<td>$($s.Severity)</td>"
        $ShadowFragment += "<td>$($s.Method)</td>"
        $ShadowFragment += "<td>$($s.Detail)</td>"
        $ShadowFragment += "</tr>"
    }


    # ---------------------------------------------------------
    # SUMMARY
    # ---------------------------------------------------------
    Write-Host ""
    Write-ForensicLog "[!] Ransomware Scan Summary" -Level INFO -Section "RANSOMWARE_SCAN"
    Write-ForensicLog "    Ransom notes detected       : $($RansomNotesFound.Count)" -Level FINDING -Section "RANSOMWARE_SCAN" -Detail "$($RansomNotesFound.Count) Files matching known ransom note names"
    Write-ForensicLog "    Ransomware extensions found : $($RansomExtFiles.Count)" -Level FINDING -Section "RANSOMWARE_SCAN" -Detail "$($RansomExtFiles.Count) Files with known ransomware extensions"
    Write-ForensicLog "    High entropy files          : $($HighEntropyFiles.Count)" -Level FINDING -Section "RANSOMWARE_SCAN" -Detail "$($HighEntropyFiles.Count) Files with high entropy indicating possible encryption"
    Write-ForensicLog "    Files modified in last hour : $($RecentFiles.Count)" -Level FINDING -Section "RANSOMWARE_SCAN" -Detail "$($RecentFiles.Count) Files modified within the last hour"
    Write-ForensicLog "    Shadow deletion indicators  : $($ShadowIndicators.Count)" -Level FINDING -Section "RANSOMWARE_SCAN" -Detail "$($ShadowIndicators.Count) Indicators of shadow copy deletion"

    if($RansomNotesFound.Count -gt 0 -or $RansomExtFiles.Count -gt 0){
        Write-ForensicLog "[!] RANSOMWARE INDICATORS FOUND — escalate immediately" -Level FINDING -Section "RANSOMWARE_SCAN"
    }
    elseif($HighEntropyFiles.Count -gt 50 -and $RecentFiles.Count -gt 200){
        Write-ForensicLog "[!] High entropy + mass modification — possible active encryption" -Level FINDING -Section "RANSOMWARE_SCAN"
    }
    elseif($ShadowIndicators | Where-Object { $_.Severity -in @("High","Critical") }){
        Write-ForensicLog "[!] Shadow copy deletion detected — possible ransomware preparation" -Level FINDING -Section "RANSOMWARE_SCAN"
    }

    Write-ForensicLog "[!] Done"

    
} else {
    $ShadowFragment += "<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Ransomware scan skipped or nothing found</td></tr>"
    $HighEntropyFragment += "<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Ransomware scan skipped or nothing found</td></tr>"
    $RansomExtFragment += "<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Ransomware scan skipped or nothing found</td></tr>"
    $RansomNoteFragment += "<tr><td colspan='9' style='text-align:center;color:#27ae60;'>Ransomware scan skipped or nothing found</td></tr>"
}

#endregion

Write-ForensicLog ""

###########################################################################################################
#region NETWORK TRACE
###########################################################################################################

# configuration file path
#$configFile = "$PSScriptRoot\config.json"

# Read and parse the configuration file
#$configData = Get-Content $configFile | ConvertFrom-Json

<#


mkdir $PSScriptRoot\$env:COMPUTERNAME\PCAP -ErrorAction SilentlyContinue | Out-Null

$session = "ForensicatorCapture"
$etlPath = "$PSScriptRoot\$env:COMPUTERNAME\PCAP\$env:COMPUTERNAME.etl"
$netshduration = $configData.net_capture_duration

Write-ForensicLog "[*] Starting Network Trace" -Level INFO -Section "NETWORKTRACE"

# create session
New-NetEventSession -Name $session -LocalFilePath $etlPath | Out-Null

# add packet capture provider
Add-NetEventPacketCaptureProvider -SessionName $session `
                                  -Level 4 `
                                  -CaptureType BothPhysicalAndSwitch | Out-Null


# start capture
Start-NetEventSession -Name $session | Out-Null



Write-ForensicLog "[*] Capturing for $netshduration seconds..." -Level INFO -Section "NETWORKTRACE"
[System.Threading.Thread]::Sleep([int]($netshduration * 1000))


Stop-NetEventSession -Name $session
Remove-NetEventSession -Name $session

Write-ForensicLog "[!] Trace Completed — ETL saved to $etlPath" -Level SUCCESS -Section "NETWORKTRACE" -Detail "Captured $netshduration seconds of network traffic to $etlPath"

#endregion

#>

if($PCAP){

  Write-ForensicLog ""

    $pcapPath = "$PSScriptRoot\$env:COMPUTERNAME\artifacts\PCAP\$env:COMPUTERNAME.pcapng"
    $etlPath  = "$PSScriptRoot\$env:COMPUTERNAME\artifacts\PCAP\$env:COMPUTERNAME.etl"
    # The old mkdir here was commented out AND pointed at the wrong path
    # (...\PCAP instead of ...\artifacts\PCAP, which $pcapPath actually
    # uses) — so this directory was never created, pktmon start silently
    # failed trying to write into it, and the code below logged SUCCESS
    # anyway without checking. New-Item covers both the pktmon and
    # netsh-fallback branches below, which share this same directory.
    New-Item -ItemType Directory -Force -Path (Split-Path $pcapPath) | Out-Null
    # Select-Object -First 1 guards against net_capture_duration being
    # written as a one-element array in config.json (an easy copy-paste
    # mistake from hash_source/url_source right above it, which ARE
    # meant to be arrays) — without it, PowerShell's array-repetition
    # semantics turn "$netshduration * 1000" into a huge array instead
    # of arithmetic, and [int](...) on that throws an opaque
    # "Cannot convert System.Object[] to System.Int32" with no hint
    # this was a config typo.
    $netshduration = $configData.net_capture_duration | Select-Object -First 1
    if(-not $netshduration){ $netshduration = 120 }
    $netshduration = [int]$netshduration
    # 19041 (2004) is when pktmon.exe itself gained the etl2pcap
    # subcommand this branch relies on — below that, fall back to
    # netsh trace + an external converter binary instead.
    $build = [System.Environment]::OSVersion.Version.Build
    

    if($build -ge 19041){
        Write-ForensicLog "[*] Starting Network Trace via pktmon" -Level INFO -Section "NETWORKTRACE"
        # pktmon always captures in ETL format regardless of the
        # --file-name extension given — there is no "direct pcapng
        # output" mode (confirmed against Microsoft's own pktmon docs).
        # The previous code asked pktmon to write straight to a .pcapng
        # file-name, which it rejected with ERROR_BAD_PATHNAME (exit
        # 161). Capture to .etl, then convert with pktmon's own built-in
        # etl2pcap subcommand — added in the same 2004/19041 update that
        # gates this branch, so it's guaranteed present here; no
        # external converter binary needed for this path at all (the
        # netsh-fallback branch below still needs one, for builds where
        # pktmon itself may not exist).
        $startOutput = pktmon start --capture --pkt-size 0 --log-mode circular --file-name $etlPath 2>&1 | Out-String
        $startExitCode = $LASTEXITCODE

        if($startExitCode -ne 0){
            Write-ForensicLog "[!] pktmon start failed (exit $startExitCode) — capture not performed" -Level ERROR -Section "NETWORKTRACE" -Detail $startOutput.Trim()
        }
        else{
            Write-ForensicLog "[*] Capturing for $netshduration seconds..." -Level INFO -Section "NETWORKTRACE"
            [System.Threading.Thread]::Sleep([int]($netshduration * 1000))

            $stopOutput = pktmon stop 2>&1 | Out-String

            $capturedEtl = Get-Item $etlPath -ErrorAction SilentlyContinue
            if(-not $capturedEtl -or $capturedEtl.Length -eq 0){
                Write-ForensicLog "[!] pktmon reported no error, but no ETL file was produced at $etlPath" -Level ERROR -Section "NETWORKTRACE" -Detail "pktmon stop output: $($stopOutput.Trim())"
            }
            else{
                Write-ForensicLog "[*] Converting ETL to PCAP via pktmon etl2pcap..." -Level INFO -Section "NETWORKTRACE"
                $convertOutput = pktmon etl2pcap $etlPath --out $pcapPath 2>&1 | Out-String
                $convertExitCode = $LASTEXITCODE

                # As before: verify the actual output file rather than
                # trusting a clean exit code alone.
                $capturedPcap = Get-Item $pcapPath -ErrorAction SilentlyContinue
                if($convertExitCode -eq 0 -and $capturedPcap -and $capturedPcap.Length -gt 0){
                    Write-ForensicLog "[!] Capture complete — PCAP saved to $pcapPath" -Level SUCCESS -Section "NETWORKTRACE" -Detail "Captured $netshduration seconds of network traffic to $pcapPath ($($capturedPcap.Length) bytes). Raw ETL retained at $etlPath — etl2pcap drops packet-drop-reason and component-ID detail that only the ETL preserves."
                }
                else{
                    Write-ForensicLog "[!] pktmon etl2pcap conversion failed (exit $convertExitCode) — raw ETL retained at $etlPath for manual conversion" -Level ERROR -Section "NETWORKTRACE" -Detail $convertOutput.Trim()
                }
            }
        }
    }
    else{

        Write-ForensicLog "[*] Starting Network Trace" -Level INFO -Section "NETWORKTRACE"
  Write-ForensicLog "[*] Running....." -Level INFO -Section "NETWORKTRACE"
  netsh trace start capture=yes Ethernet.Type=IPv4 tracefile=$PSScriptRoot\$env:COMPUTERNAME\artifacts\PCAP\$env:computername.et1 | Out-Null
  [System.Threading.Thread]::Sleep([int]($netshduration * 1000))
  $job = Start-Job { netsh trace stop } | Out-Null
  Wait-Job $job
  Receive-Job $job

  Write-ForensicLog "[!] Trace Completed" -Level SUCCESS -Section "NETWORKTRACE"

  Write-ForensicLog "[*] Converting to PCAP" -Level INFO -Section "NETWORKTRACE"


  if ((gwmi win32_operatingsystem | Select-Object osarchitecture).osarchitecture -eq "64-bit") {
    

    & $PSScriptRoot\Forensicator-Share\etl2pcapng64.exe $PSScriptRoot\$env:COMPUTERNAME\artifacts\PCAP\$env:computername.et1 $PSScriptRoot\$env:COMPUTERNAME\artifacts\PCAP\$env:computername.pcap
	
  }
  else {
    
    & $PSScriptRoot\Forensicator-Share\etl2pcapng86.exe $PSScriptRoot\$env:COMPUTERNAME\artifacts\PCAP\$env:computername.et1 $PSScriptRoot\$env:COMPUTERNAME\artifacts\PCAP\$env:computername.pcap

  }


    }

    Write-ForensicLog "[!] Done" -Level SUCCESS -Section "NETWORKTRACE"
}
 



#endregion




###########################################################################################################
#region  Export Event Logs       ##########################################################################
###########################################################################################################



if ($EVTX) {

  Write-ForensicLog ""
	
  Write-ForensicLog "[*] Exporting the event logs" -Level INFO -Section "EVENTLOGS"

  # Provide the path with ending "\" to store the log file extraction.
  $destinationpath = "$PSScriptRoot\$env:COMPUTERNAME\artifacts\EVTX\"

  # If the destination path does not exist it will create it
  if (!(Test-Path -Path $destinationpath)) {
	
    New-Item -ItemType directory -Path $destinationpath | Out-Null
  }

  # Start Process Timer
  $StopWatch = [system.diagnostics.stopwatch]::startNew()

  # ---------------------------------------------------------------------
  # RICHER EVENT CHANNELS — exported as single-line Event XML per line
  # (Forensicator-Core's Log Analysis decoders — windows-event/windows-
  # sysmon/windows-security/windows-powershell — already expect exactly
  # this shape: each line a complete <Event xmlns=...>...</Event> blob,
  # which is what Get-WinEvent's own .ToXml() produces per event). The
  # raw .evtx export of every channel (below) is the complete record;
  # this is a separate, bounded export specifically so these channels
  # are immediately usable in Core's Log Analysis feature.
  #
  # Channel list is analyst-configurable via config.json: logChannels.
  # channels (defaults below if unset/empty). Bounded by the existing
  # eventlog.days_back and the new eventlog.max_events_per_channel caps.
  # Each channel is existence-checked first (Get-WinEvent -ListLog) so a
  # channel that isn't installed (e.g. no Sysmon) logs a clear WARN and
  # is skipped, rather than silently exporting nothing the way a raw
  # wevtutil/Get-WinEvent call on a missing channel would.
  #
  # .NET's ToXml() emits double-quoted attributes (SystemTime="..."),
  # but Core's decoders are inconsistent about which quote style their
  # own event.start regex expects: windows-event/windows-sysmon/windows-
  # security want single-quoted (SystemTime='...'), while windows-
  # powershell specifically wants double-quoted. Normalizing to single
  # quotes here is the better trade-off since it's what the majority of
  # this channel list's traffic (System/Security/Sysmon, and anything
  # else falling to the generic windows-event decoder) needs — the cost
  # is that PowerShell-channel events lose their own event.start field
  # specifically (every other field — EventID/Computer/ProcessID/
  # CommandLine/ScriptBlockText — still extracts fine, and the real
  # timestamp is still present verbatim in the raw XML either way, just
  # not picked out into that one structured field by Core's decoder).
  # ---------------------------------------------------------------------
  $DefaultLogChannels = @(
    "System", "Security", "Application",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Directory Service",
    "DFS Replication",
    "DNS Server"
  )
  $LogChannels = $DefaultLogChannels
  if($null -ne $configData -and $configData.PSObject.Properties["logChannels"] -and $null -ne $configData.logChannels.channels){
    $configuredChannels = @($configData.logChannels.channels | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if($configuredChannels.Count -gt 0){
      $LogChannels = $configuredChannels
    }
  }

  $EvtxChannelDaysBack = 30
  if($null -ne $configData -and $configData.PSObject.Properties["eventlog"] -and $null -ne $configData.eventlog.days_back){
    $parsedDaysBack = 0
    if([int]::TryParse([string]$configData.eventlog.days_back, [ref]$parsedDaysBack) -and $parsedDaysBack -gt 0){
      $EvtxChannelDaysBack = $parsedDaysBack
    }
  }

  $MaxEventsPerChannel = 50000
  if($null -ne $configData -and $configData.PSObject.Properties["eventlog"] -and $null -ne $configData.eventlog.max_events_per_channel){
    $parsedMaxEvents = 0
    if([int]::TryParse([string]$configData.eventlog.max_events_per_channel, [ref]$parsedMaxEvents) -and $parsedMaxEvents -gt 0){
      $MaxEventsPerChannel = $parsedMaxEvents
    }
    else{
      Write-ForensicLog "Invalid eventlog.max_events_per_channel in config.json — using default" -Level WARN -Section "EVENTLOGS" -Detail "Configured value: $($configData.eventlog.max_events_per_channel) | Default: 50000"
    }
  }

  $LogChannelsOut = Join-Path $destinationpath "LogChannels"
  if(!(Test-Path -Path $LogChannelsOut)){
    New-Item -ItemType Directory -Path $LogChannelsOut -Force | Out-Null
  }

  $logChannelStartTime = (Get-Date).AddDays(-$EvtxChannelDaysBack)

  foreach($channel in $LogChannels){
    if(-not (Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue)){
      Write-ForensicLog "[!] Event channel '$channel' not found/not installed — skipping" -Level WARN -Section "EVENTLOGS"
      continue
    }

    try {
      $channelEvents = @(Get-WinEvent -FilterHashtable @{ LogName = $channel; StartTime = $logChannelStartTime } -MaxEvents $MaxEventsPerChannel -ErrorAction Stop)
    }
    catch {
      # Get-WinEvent throws when a channel exists but has zero matching
      # events in the window — not a real failure, just nothing to export.
      if($_.Exception.Message -match 'No events were found'){
        Write-ForensicLog "[i] No events found for channel '$channel' in the last $EvtxChannelDaysBack day(s)" -Level INFO -Section "EVENTLOGS"
      }
      else{
        Write-ForensicLog "[!] Failed to query channel '$channel'" -Level WARN -Section "EVENTLOGS" -Detail $_.Exception.Message
      }
      continue
    }

    $safeChannelName = ($channel -replace '[\\/:*?"<>|]', '_')
    $channelOutFile  = Join-Path $LogChannelsOut "$safeChannelName.log"

    try {
      $channelEvents |
        ForEach-Object { ($_.ToXml() -replace 'SystemTime="([^"]+)"', "SystemTime='`$1'") } |
        Set-Content -LiteralPath $channelOutFile -Encoding utf8
      Write-ForensicLog "[+] Exported $($channelEvents.Count) event(s) from '$channel'" -Level SUCCESS -Section "EVENTLOGS" -Detail $channelOutFile
    }
    catch {
      Write-ForensicLog "[!] Failed to export channel '$channel'" -Level WARN -Section "EVENTLOGS" -Detail $_.Exception.Message
    }
  }

  # ---------------------------------------------------------------------
  # RAW EVENT LOGS — every channel that holds events, as native .evtx, in
  # artifacts\EVTX\, under the file name Windows itself uses in
  # winevt\Logs (a "/" in a channel name is "%4" there:
  # Microsoft-Windows-Sysmon%4Operational.evtx). Exported with wevtutil
  # epl rather than copied: the Event Log service holds live .evtx files
  # open, and epl reads them whole with no VSS snapshot. Analytic and
  # debug channels are left out (they can't be exported while enabled and
  # are almost always off).
  #
  # Archived logs — Archive-<channel>-<time>.evtx, written when a channel
  # is set to archive instead of overwrite — belong to no channel any
  # more, so epl can't reach them; they're copied as plain files into
  # Archived\, along with any other .evtx in winevt\Logs no channel uses.
  #
  # logChannels.export_all_channels = false limits the raw export to the
  # logChannels.channels list. Every file is hashed into
  # evtx-export-manifest.csv.
  # ---------------------------------------------------------------------
  $exportAllChannels = -not ($null -ne $configData -and $configData.PSObject.Properties["logChannels"] -and $configData.logChannels.export_all_channels -eq $false)
  $evtxManifest = [System.Collections.Generic.List[object]]::new()
  $addEvtxRecord = {
    param([string]$Channel, [string]$File, $Records, [string]$Status, [string]$Note = '')
    $sha = ''; $size = 0
    if($File -and $Status -in @('Exported', 'Copied')){
      try {
        $sha = (Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash
        $size = (Get-Item -LiteralPath $File -ErrorAction Stop).Length
      } catch { $Note = "Could not hash: $($_.Exception.Message)" }
    }
    $rel = if($File){ $File.Substring($destinationpath.Length) } else { '' }
    $evtxManifest.Add([pscustomobject]@{ Channel = $Channel; File = $rel; RecordCount = $Records; SizeBytes = $size; SHA256 = $sha; Status = $Status; Note = $Note })
  }

  $allLogs = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue)
  $rawLogs = @($allLogs | Where-Object { $_.RecordCount -gt 0 -and "$($_.LogType)" -notin @('Analytical', 'Debug') })
  if(-not $exportAllChannels){ $rawLogs = @($rawLogs | Where-Object { $LogChannels -contains $_.LogName }) }
  Write-ForensicLog "[*] Exporting $($rawLogs.Count) event log channel(s) as raw .evtx$(if ($exportAllChannels) { ' (every channel holding events)' } else { ' (logChannels.channels only)' })" -Level INFO -Section "EVENTLOGS"

  $rawExported = 0
  $usedNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
  foreach($log in $rawLogs){
    $leaf = if($log.LogFilePath){ Split-Path ([Environment]::ExpandEnvironmentVariables($log.LogFilePath)) -Leaf } else { "$($log.LogName -replace '/', '%4').evtx" }
    $leaf = $leaf -replace '[\\/:*?"<>|]', '_'
    if(-not $usedNames.Add($leaf)){
      # Two channels sharing one custom log file: name the second by channel.
      $leaf = "$(($log.LogName -replace '/', '%4') -replace '[\\/:*?"<>|]', '_').evtx"
      [void]$usedNames.Add($leaf)
    }
    $rawOut = Join-Path $destinationpath $leaf
    $eplOutput = & wevtutil.exe epl $log.LogName $rawOut /ow:true 2>&1
    if($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $rawOut)){
      $rawExported++
      & $addEvtxRecord $log.LogName $rawOut $log.RecordCount 'Exported'
    } else {
      & $addEvtxRecord $log.LogName '' $log.RecordCount 'Failed' "wevtutil exit $LASTEXITCODE`: $(($eplOutput | Out-String).Trim())"
      Write-ForensicLog "[!] Raw export failed for channel '$($log.LogName)' (exit $LASTEXITCODE)" -Level WARN -Section "EVENTLOGS" -Detail (($eplOutput | Out-String).Trim())
    }
  }

  $archivedCopied = 0
  if($exportAllChannels){
    $attached = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach($log in $allLogs){ if($log.LogFilePath){ [void]$attached.Add([Environment]::ExpandEnvironmentVariables($log.LogFilePath)) } }
    $archivedOut = Join-Path $destinationpath 'Archived'
    foreach($file in @(Get-ChildItem -LiteralPath "$env:SystemRoot\System32\winevt\Logs" -Filter '*.evtx' -File -ErrorAction SilentlyContinue)){
      if($attached.Contains($file.FullName)){ continue }
      try {
        if(-not (Test-Path -LiteralPath $archivedOut)){ New-Item -ItemType Directory -Path $archivedOut -Force | Out-Null }
        $dest = Join-Path $archivedOut $file.Name
        Copy-Item -LiteralPath $file.FullName -Destination $dest -Force -ErrorAction Stop
        $archivedCopied++
        & $addEvtxRecord '(archived)' $dest '' 'Copied'
      } catch {
        & $addEvtxRecord '(archived)' '' '' 'Failed' "$($file.Name): $($_.Exception.Message)"
        Write-ForensicLog "[!] Could not copy archived log $($file.Name)" -Level WARN -Section "EVENTLOGS" -Detail $_.Exception.Message
      }
    }
  }

  try {
    $evtxManifest | Export-Csv -LiteralPath (Join-Path $destinationpath 'evtx-export-manifest.csv') -NoTypeInformation -Encoding UTF8
  } catch {
    Write-ForensicLog "[!] Could not write evtx-export-manifest.csv" -Level WARN -Section "EVENTLOGS" -Detail $_.Exception.Message
  }
  $rawBytes = ($evtxManifest | Measure-Object SizeBytes -Sum).Sum
  Write-ForensicLog "[+] Exported $rawExported of $($rawLogs.Count) event log channel(s)$(if ($archivedCopied) { " and copied $archivedCopied archived log(s)" }), $([Math]::Round($rawBytes / 1MB, 1)) MB" -Level SUCCESS -Section "EVENTLOGS" -Detail $destinationpath

  Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EVENTLOGS"
  # End Code

  # Stop Timer
  $StopWatch.Stop()
  $TotalTime = $StopWatch.Elapsed.TotalSeconds
  $TotalTime = [math]::Round($totalTime, 2)

  Write-ForensicLog "[!] Extracting the logs took $TotalTime to Complete." -Level SUCCESS -Section "EVENTLOGS" -Detail "Time taken to extract logs: $TotalTime seconds"


} 
else {

}

#endregion


############################################################
#region GETTING HOLD OF IIS & APACHE WEBLOGS ###############
############################################################

if ($WEBLOGS) {

  Write-ForensicLog ""

  #Lets get hold of some weblogs
  Write-ForensicLog "[*] Lets Get hold of some weblogs" -Level INFO -Section "WEBLOGS"
  Write-ForensicLog "[!] NOTE: This can take a while if you have large Apache/IIS Log Files" -Level INFO -Section "WEBLOGS"

  #checking if logs exists in the IIS Log directory
  if (!(Get-ChildItem C:\inetpub\logs\ *.log)) {
    Write-ForensicLog "[!] Cannot find any logs in IIS Log Directory" -Level WARN -Section "WEBLOGS"
  }
  else {
	
    #create IIS log Dirs
    mkdir "$PSScriptRoot\$env:COMPUTERNAME\artifacts\IISLogs" | Out-Null

    # Copy-Item's Write-Progress bar has real per-item overhead on recursive copies,
    # and Start-Transcript captures its rendering as literal noise text in the log
    # (e.g. "Copied X of Y files [...]") since it has no timestamp/section prefix.
    $PriorProgressPreference = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    Copy-Item -Path 'C:\inetpub\logs\*' -Destination "$PSScriptRoot\$env:COMPUTERNAME\artifacts\IISLogs" -Recurse | Out-Null
    $ProgressPreference = $PriorProgressPreference

	
  }


  #checking for Tomcat and try to get log files


  mkdir "$PSScriptRoot\$env:COMPUTERNAME\artifacts\TomCatLogs" | Out-Null
  # Define the destination directory where you want to copy the logs
  $destinationDirectory = "$PSScriptRoot\$env:COMPUTERNAME\artifacts\TomCatLogs"

  # Check if Tomcat is installed by checking the registry
  $regKey = "HKLM:\SOFTWARE\Apache Software Foundation\Tomcat"
  if (Test-Path $regKey) {
    Write-ForensicLog "Tomcat is installed. Proceeding with log file copy."
    
    # Get Tomcat installation directory from registry
    $tomcatInstallDir = (Get-ItemProperty -Path $regKey).InstallPath

    # Construct the source directory for Tomcat logs
    $sourceDirectory = Join-Path -Path $tomcatInstallDir -ChildPath "logs"

    # Check if the logs directory exists
    if (Test-Path $sourceDirectory) {
      # Create the destination directory if it doesn't exist
      if (-not (Test-Path $destinationDirectory)) {
        New-Item -ItemType Directory -Path $destinationDirectory | Out-Null
      }

      # Copy the Tomcat log files to the destination directory
      $PriorProgressPreference = $ProgressPreference
      $ProgressPreference = 'SilentlyContinue'
      Copy-Item -Path "$sourceDirectory\*.log" -Destination $destinationDirectory -Force -Recurse | Out-Null
      $ProgressPreference = $PriorProgressPreference

      Write-ForensicLog "TomCat Log files copied successfully to $destinationDirectory" -Level SUCCESS -Section "WEBLOGS"
    }
    else {
      Write-ForensicLog "Tomcat logs directory not found. Cannot proceed with log file copy." -Level WARN -Section "WEBLOGS"
    }
  }
  else {
    Write-ForensicLog "Tomcat is not installed. Cannot proceed with log file copy." -Level WARN -Section "WEBLOGS"
  }


} 
else {

}

#endregion


# -LOG4J (a scan for one CVE, Log4Shell) was removed in v4.4.0: detections tied to one
# vulnerability age out. Sigma rules, IOC feeds and Forensicator Core's rules cover exploitation
# behaviour instead. The flag is still accepted so older command lines keep working.
if ($LOG4J) {
  Write-ForensicLog "[!] -LOG4J was removed in v4.4.0 and is ignored: the collection goes on without it" -Level WARN -Section "CORE"
}

#endregion




if ($HASHCHECK) {
  
Write-ForensicLog ""

#############################################################################################################
#region   MALWARE HASH LOOKUP — OPTIMISED
#############################################################################################################

Write-ForensicLog "Starting malware hash lookup" -Level INFO -Section "HASHLOOKUP"

# ---------------------------------------------------------
# SCAN TARGET CONFIGURATION
# Prioritised paths — most likely locations for malware
# Scanned in order, most suspicious first
# Add or remove paths to suit your environment
# ---------------------------------------------------------
$scanConfig = [ordered]@{

    # Tier 1 — Highest priority, always scan
    # These are the most common malware staging locations
    "UserWritable" = @{
        Paths = @(
            "$env:SystemDrive\Users",
            "$env:TEMP",
            "$env:SystemRoot\Temp",
            "$env:ProgramData"
        )
        Priority  = 1
        Recurse   = $true
        MaxAgeDays = 90     # only files modified in last 90 days
    }

    # Tier 2 — High priority system locations
    # Legitimate software rarely drops new files here
    "SystemBinaries" = @{
        Paths = @(
            "$env:SystemRoot\System32",
            "$env:SystemRoot\SysWOW64",
            "$env:SystemRoot\Tasks"
        )
        Priority   = 2
        Recurse    = $false  # non-recursive — legit files are not in subdirs
        MaxAgeDays = 180
    }

    # Tier 3 — Program directories
    # Slower, more false positives but catches trojanised installs
    "ProgramFiles" = @{
        Paths = @(
            $env:ProgramFiles,
            ${env:ProgramFiles(x86)}
        )
        Priority   = 3
        Recurse    = $true
        MaxAgeDays = 60
    }

    # Tier 4 — Full drive scan (optional, slowest)
    # Only enable if Tier 1-3 clean and deeper analysis needed
    # Comment out if you want faster results
    <#
    "FullScan" = @{
        Paths = @( "$env:SystemDrive\" )
        Priority   = 4
        Recurse    = $true
        MaxAgeDays = 365
    }
    #>
}



# Paths to always skip regardless of scan tier
# Add any known-clean noisy directories here
$skipPaths = @(
    "$env:SystemRoot\WinSxS",
    "$env:SystemRoot\servicing",
    "$env:SystemRoot\assembly",
    "$env:SystemRoot\Microsoft.NET",
    "$env:SystemDrive\`$Recycle.Bin",
    "$env:SystemDrive\`$Windows.~WS",
    "$env:SystemDrive\`$Windows.~BT"
)

$skipPathSet = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
$skipPaths | ForEach-Object { [void]$skipPathSet.Add($_) }

$execExtensions = if($null -ne $configData -and $configData.PSObject.Properties["executables_extensions"]){
    $configData.executables_extensions
} else {
    @("*.exe","*.dll","*.bat","*.cmd","*.ps1","*.vbs","*.js","*.hta","*.scr","*.com")
}

$hashSources = if($null -ne $configData -and $configData.PSObject.Properties["hash_source"] -and $configData.hash_source){
    @($configData.hash_source)
} else {
    @("https://mb-api.abuse.ch/v2/files/exports/{ABUSECH_AUTH_KEY}/md5_recent.txt")
}

$hashFilePath = "$PSScriptRoot\Forensicator-Share\md5hashes.txt"
mkdir "$PSScriptRoot\$env:COMPUTERNAME\artifacts\HashMatches" -ErrorAction SilentlyContinue | Out-Null

# ---------------------------------------------------------
# HASH FILE — download or refresh if stale
# ---------------------------------------------------------
$needsDownload = -not (Test-Path $hashFilePath)
if(-not $needsDownload){
    $ageDays = (New-TimeSpan -Start (Get-Item $hashFilePath).LastWriteTime -End (Get-Date)).TotalDays
    if($ageDays -gt 7){
        $needsDownload = $true
        Write-ForensicLog "Hash file is $([Math]::Round($ageDays,0)) days old — refreshing" `
                          -Level WARN -Section "HASHLOOKUP"
    }
}

if($needsDownload){
    if(Save-MergedThreatIntelFeed -Sources $hashSources -OutputPath $hashFilePath -Section "HASHLOOKUP" -TimeoutSec 60){
        Write-ForensicLog "Hash file downloaded" -Level SUCCESS -Section "HASHLOOKUP"
    }
    else{
        Write-ForensicLog "Hash file download failed — all configured hash_source(s) unreachable or failed" -Level ERROR -Section "HASHLOOKUP"
    }
}

if(-not (Test-Path $hashFilePath)){
    Write-ForensicLog "No hash file available — cannot proceed" -Level ERROR -Section "HASHLOOKUP" -Detail "Hash lookup stage requires a local hash file. Attempted to download from $($hashSources -join ', ') but failed. Check network connectivity and try again."
}

# ---------------------------------------------------------
# LOAD HASHES INTO HASHSET
# ---------------------------------------------------------
Write-ForensicLog "Loading hash database" -Level INFO -Section "HASHLOOKUP"

$knownBadHashes = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
Get-Content $hashFilePath |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and -not $_.StartsWith("#") } |
    ForEach-Object { [void]$knownBadHashes.Add($_.Trim().ToLower()) }

# ---------------------------------------------------------
# LOAD OPERATOR CUSTOM HASHES (never auto-overwritten)
# Append MD5 or SHA256 hashes here — one per line
# Lines starting with # are treated as comments
# ---------------------------------------------------------
$customHashFilePath = "$PSScriptRoot\Forensicator-Share\custom_hashes.txt"
if(Test-Path $customHashFilePath){
    $beforeCustom = $knownBadHashes.Count
    Get-Content $customHashFilePath |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and -not $_.StartsWith("#") } |
        ForEach-Object { [void]$knownBadHashes.Add($_.Trim().ToLower()) }
    $customAdded = $knownBadHashes.Count - $beforeCustom
    if($customAdded -gt 0){
        Write-ForensicLog "Loaded $customAdded custom operator hash(es) from custom_hashes.txt" -Level INFO -Section "HASHLOOKUP"
    }
}

Write-ForensicLog "Loaded $($knownBadHashes.Count) known-bad hashes (feed + custom)" -Level INFO -Section "HASHLOOKUP"

# ---------------------------------------------------------
# FILE COLLECTION
# Gather candidate files across all tiers before hashing
# Applying all filters here means the hash stage only touches
# files that actually need checking
# ---------------------------------------------------------
Write-ForensicLog "Collecting candidate files across scan tiers" -Level INFO -Section "HASHLOOKUP"

$candidateFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$cutoffDates    = @{}

foreach($tier in $scanConfig.GetEnumerator() | Sort-Object { $_.Value.Priority }){

    $tierName  = $tier.Key
    $tierConf  = $tier.Value
    $cutoff    = (Get-Date).AddDays(-$tierConf.MaxAgeDays)
    $cutoffDates[$tierName] = $cutoff

    Write-ForensicLog "Collecting Tier $($tierConf.Priority) — $tierName" `
                      -Level INFO -Section "HASHLOOKUP"

    foreach($path in $tierConf.Paths){
        if(-not (Test-Path $path)){ continue }

        foreach($ext in $execExtensions){
            try{
                Get-ChildItem -Path $path `
                              -Filter $ext `
                              -Recurse:$tierConf.Recurse `
                              -Force `
                              -ErrorAction SilentlyContinue |
                Where-Object {
                    -not $_.PSIsContainer           -and
                    $_.Length -gt 0                 -and
                    $_.Length -le 500MB             -and
                    $_.LastWriteTime -gt $cutoff    -and
                    # Skip files in excluded paths
                    -not ($skipPathSet | Where-Object { $_.FullName -like "$_*" })
                } |
                ForEach-Object { $candidateFiles.Add($_) }
            }
            catch{ }
        }
    }
}

# Deduplicate by full path — a file may be caught by multiple tiers
$candidateFiles = $candidateFiles |
                  Sort-Object FullName -Unique

Write-ForensicLog "Candidate files to hash: $($candidateFiles.Count)" `
                  -Level INFO -Section "HASHLOOKUP"

# ---------------------------------------------------------
# PARALLEL HASHING
# Uses runspaces for PS5.1 compatibility
# ForEach-Object -Parallel requires PS7 — runspaces work on both
# ---------------------------------------------------------
$hashResults  = [System.Collections.Concurrent.ConcurrentBag[PSCustomObject]]::new()
$threadCount  = [Math]::Min([Environment]::ProcessorCount, 8)  # cap at 8 threads

Write-ForensicLog "Hashing with $threadCount parallel threads" -Level INFO -Section "HASHLOOKUP"

$scriptBlock = {
    param($FilePath, $KnownBadHashes)

    try{
        $md5Alg    = [System.Security.Cryptography.MD5]::Create()
        $sha256Alg = [System.Security.Cryptography.SHA256]::Create()
        $stream    = [System.IO.File]::OpenRead($FilePath)

        $md5Hash    = ([BitConverter]::ToString($md5Alg.ComputeHash($stream))    -replace "-","").ToLower()
        $stream.Position = 0
        $sha256Hash = ([BitConverter]::ToString($sha256Alg.ComputeHash($stream)) -replace "-","").ToLower()

        $stream.Dispose()
        $md5Alg.Dispose()
        $sha256Alg.Dispose()

        $md5Match    = $KnownBadHashes.Contains($md5Hash)
        $sha256Match = $KnownBadHashes.Contains($sha256Hash)

        if($md5Match -or $sha256Match){
            return [PSCustomObject]@{
                FilePath    = $FilePath
                MD5         = $md5Hash
                SHA256      = $sha256Hash
                MD5Match    = $md5Match
                SHA256Match = $sha256Match
            }
        }
    }
    catch{ }
    return $null
}

# Runspace pool
$pool    = [RunspaceFactory]::CreateRunspacePool(1, $threadCount)
$pool.Open()
$jobs    = [System.Collections.Generic.List[hashtable]]::new()
$total   = $candidateFiles.Count
$counter = 0

foreach($file in $candidateFiles){
    $counter++

    if($counter % 200 -eq 0){
        Write-Progress -Activity "Hashing files" `
                       -Status "[$counter / $total] $($file.Name)" `
                       -PercentComplete ([Math]::Round(($counter / $total) * 100))
    }

    $ps = [PowerShell]::Create()
    $ps.RunspacePool = $pool
    [void]$ps.AddScript($scriptBlock)
    [void]$ps.AddArgument($file.FullName)
    [void]$ps.AddArgument($knownBadHashes)

    $jobs.Add(@{
        PS     = $ps
        Handle = $ps.BeginInvoke()
        File   = $file
    })

    # Collect completed jobs in batches to keep memory controlled
    if($jobs.Count -ge $threadCount * 4){
        $completed = $jobs | Where-Object { $_.Handle.IsCompleted }
        foreach($job in $completed){
            $result = $job.PS.EndInvoke($job.Handle)
            if($result){ $hashResults.Add($result) }
            $job.PS.Dispose()
            [void]$jobs.Remove($job)
        }
    }
}

# Collect remaining jobs
foreach($job in $jobs){
    $job.Handle.AsyncWaitHandle.WaitOne() | Out-Null
    $result = $job.PS.EndInvoke($job.Handle)
    if($result){ $hashResults.Add($result) }
    $job.PS.Dispose()
}

$pool.Close()
$pool.Dispose()
Write-Progress -Activity "Hashing files" -Completed

# ---------------------------------------------------------
# ENRICH MATCHES with file metadata
# Done after hashing — only on matched files (hopefully few)
# ---------------------------------------------------------
$hashMatches = foreach($match in $hashResults){
    try{
        $fileInfo = Get-Item $match.FilePath -ErrorAction Stop
        $owner    = (Get-Acl $match.FilePath -ErrorAction SilentlyContinue).Owner

        [PSCustomObject]@{
            DetectedFile  = $match.FilePath
            FileName      = $fileInfo.Name
            Extension     = $fileInfo.Extension
            FileSizeKB    = [Math]::Round($fileInfo.Length / 1KB, 1)
            MD5           = $match.MD5
            SHA256        = $match.SHA256
            MD5Match      = $match.MD5Match
            SHA256Match   = $match.SHA256Match
            LastModified  = $fileInfo.LastWriteTimeUTC.ToString("yyyy-MM-dd HH:mm:ss")
            CreationTime  = $fileInfo.CreationTimeUTC.ToString("yyyy-MM-dd HH:mm:ss")
            Owner         = $owner
        }
    }
    catch{ }
}

Write-ForensicLog "Scan complete — Scanned: $total | Matches: $($hashMatches.Count)" `
                  -Level $(if($hashMatches.Count -gt 0){ "FINDING" } else { "SUCCESS" }) `
                  -Section "HASHLOOKUP" `
                  -Detail "Threads: $threadCount"

# ---------------------------------------------------------
# HTML OUTPUT
# ---------------------------------------------------------


if($hashMatches.Count -gt 0){
    foreach($m in $hashMatches){
        $HashMatchFragment += "<tr>"
        $HashMatchFragment += "<td>$($m.DetectedFile)</td>"
        $HashMatchFragment += "<td>$($m.Extension)</td>"
        $HashMatchFragment += "<td>$($m.FileSizeKB)</td>"
        $HashMatchFragment += "<td><code>$($m.MD5)</code></td>"
        $HashMatchFragment += "<td><code>$($m.SHA256)</code></td>"
        $HashMatchFragment += "<td>$(if($m.MD5Match)   {'&#9888; YES'} else {''})</td>"
        $HashMatchFragment += "<td>$(if($m.SHA256Match){'&#9888; YES'} else {''})</td>"
        $HashMatchFragment += "<td>$($m.LastModified)</td>"
        $HashMatchFragment += "<td>$($m.CreationTime)</td>"
        $HashMatchFragment += "<td>$($m.Owner)</td>"
        $HashMatchFragment += "</tr>"
    }

    $hashMatches | Export-Csv `
        "$PSScriptRoot\$env:COMPUTERNAME\artifacts\HashMatches\MalwareHashMatch.csv" `
        -NoTypeInformation -Encoding UTF8

    Write-ForensicLog "$($hashMatches.Count) malware match(es) found" `
                      -Level FINDING -Section "HASHLOOKUP"
}
else{
    #$HashMatchFragment += "<tr><td colspan='10' style='text-align:center;color:#27ae60;'>No hash matches found across $total files scanned</td></tr>"
}




Write-ForensicLog "Hash lookup complete" -Level SUCCESS -Section "HASHLOOKUP"



} 
else {
  $HashMatchFragment += "<tr><td colspan='10' style='text-align:center;color:#27ae60;'>Hash lookup skipped or nothing found</td></tr>"

}

#endregion

Write-ForensicLog ""


#####################################################################################################################
######################################################################################################################
#region     EVENT LOG ANALYSIS SECTION		     	     #################################################################
######################################################################################################################
######################################################################################################################


# configuration file path
$configFile = "$PSScriptRoot\config.json"

# Read and parse the configuration file. -Raw required — see the detailed
# comment on the first $configData read near the top of this file.
$configData = Get-Content $configFile -Raw | ConvertFrom-Json


function ConvertTo-ConfigStringArray {
  param($Value)

  if($null -eq $Value){
    return @()
  }

  return @(
    @($Value) |
      ForEach-Object { [string]$_ } |
      Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
      Select-Object -Unique
  )
}

function ConvertTo-ConfigPositiveInt {
  param(
    $Value,
    [int]$Default,
    [string]$Name
  )

  $parsed = 0
  if($null -ne $Value -and [int]::TryParse([string]$Value, [ref]$parsed) -and $parsed -gt 0){
    return $parsed
  }

  if($null -ne $Value){
    Write-ForensicLog "Invalid $Name in config.json — using default" -Level WARN -Section "CONFIG" -Detail "Configured value: $Value | Default: $Default"
  }

  return $Default
}

$eventLogConfig = $null
if($null -ne $configData -and $null -ne $configData.eventlog){
  $eventLogConfig = $configData.eventlog
}
elseif($null -ne $configData -and $null -ne $configData.event_log){
  $eventLogConfig = $configData.event_log
}

$script:EventLogDaysBack = 30
if($null -ne $eventLogConfig -and $null -ne $eventLogConfig.days_back){
  $script:EventLogDaysBack = ConvertTo-ConfigPositiveInt -Value $eventLogConfig.days_back -Default 30 -Name "eventlog.days_back"
}
elseif($null -ne $configData -and $null -ne $configData.sigma -and $null -ne $configData.sigma.days_back){
  $script:EventLogDaysBack = ConvertTo-ConfigPositiveInt -Value $configData.sigma.days_back -Default 30 -Name "sigma.days_back"
}

$script:EventLogEndTime   = Get-Date
$script:EventLogStartTime = $script:EventLogEndTime.AddDays(-$script:EventLogDaysBack)
$script:ForensicEventDateFormat = "yyyy-MM-dd HH:mm:ss"

function Format-ForensicEventTime {
  param($Value)

  if($null -eq $Value){
    return ""
  }

  $dateTime = [datetime]::MinValue
  if($Value -is [datetime]){
    $dateTime = [datetime]$Value
  }
  elseif(-not [datetime]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dateTime)){
    return [string]$Value
  }

  if($dateTime.Kind -eq [System.DateTimeKind]::Utc){
    $dateTime = $dateTime.ToLocalTime()
  }

  return $dateTime.ToString($script:ForensicEventDateFormat, [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-ForensicWinEvent {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)]
    [string]$LogName,
    [int[]]$Id,
    [string]$ProviderName,
    [switch]$UseProviderFilter,
    [datetime]$StartTime = $script:EventLogStartTime,
    [datetime]$EndTime = $script:EventLogEndTime,
    [int]$MaxEvents = 0
  )

  $safeLogName = [System.Security.SecurityElement]::Escape($LogName)
  $systemClauses = [System.Collections.Generic.List[string]]::new()

  $eventIdClauses = @($Id | Where-Object { $_ -gt 0 } | ForEach-Object { "EventID=$([int]$_)" })
  if($eventIdClauses.Count -gt 0){
    $systemClauses.Add("(" + ($eventIdClauses -join " or ") + ")")
  }

  if($UseProviderFilter -and -not [string]::IsNullOrWhiteSpace($ProviderName)){
    $safeProviderName = [System.Security.SecurityElement]::Escape($ProviderName)
    $systemClauses.Add("Provider[@Name='$safeProviderName']")
  }

  if($null -ne $StartTime){
    $startTimeUtc = $StartTime.ToUniversalTime().ToString("o", [System.Globalization.CultureInfo]::InvariantCulture)
    $systemClauses.Add("TimeCreated[@SystemTime&gt;='$startTimeUtc']")
  }

  if($null -ne $EndTime){
    $endTimeUtc = $EndTime.ToUniversalTime().ToString("o", [System.Globalization.CultureInfo]::InvariantCulture)
    $systemClauses.Add("TimeCreated[@SystemTime&lt;='$endTimeUtc']")
  }

  $systemFilter = $systemClauses -join " and "
  if([string]::IsNullOrWhiteSpace($systemFilter)){
    $systemFilter = "*"
  }

  $query = [xml]@"
<QueryList>
  <Query Id="0" Path="$safeLogName">
    <Select Path="$safeLogName">*[System[$systemFilter]]</Select>
  </Query>
</QueryList>
"@

  $queryParams = @{
    FilterXml   = $query
    ErrorAction = "Stop"
  }
  if($MaxEvents -gt 0){
    $queryParams.MaxEvents = $MaxEvents
  }

  try{
    return @(Get-WinEvent @queryParams)
  }
  catch{
    if($_.Exception.Message -match "No events were found|No matching events|No matches found"){
      return @()
    }
    throw
  }
}

Write-ForensicLog "EventLog lookback resolved" -Level INFO -Section "EventLog" -Detail "DaysBack: $script:EventLogDaysBack | Start: $(Format-ForensicEventTime $script:EventLogStartTime) | End: $(Format-ForensicEventTime $script:EventLogEndTime)"


<#
$logonTypeMap = @{
    "2"  = @{ Name="Interactive";        Risk="Medium"; Note="Console/RunAs logon" }
    "3"  = @{ Name="Network";            Risk="Medium"; Note="SMB/WMI/net use" }
    "4"  = @{ Name="Batch";              Risk="Low";    Note="Scheduled task" }
    "5"  = @{ Name="Service";            Risk="Low";    Note="Service account" }
    "7"  = @{ Name="Unlock";             Risk="Medium"; Note="Workstation unlock" }
    "8"  = @{ Name="NetworkCleartext";   Risk="High";   Note="Plaintext credentials over network" }
    "9"  = @{ Name="NewCredentials";     Risk="High";   Note="RunAs /netonly — lateral movement" }
    "10" = @{ Name="RemoteInteractive";  Risk="Medium"; Note="RDP" }
    "11" = @{ Name="CachedInteractive";  Risk="Medium"; Note="Cached credentials" }
}


$failureReasons = @{
    "0xC000005E" = "No logon servers available"
    "0xC0000064" = "Username does not exist"
    "0xC000006A" = "Wrong password"
    "0xC000006D" = "Bad username or auth package"
    "0xC000006E" = "Account restriction"
    "0xC000006F" = "Outside allowed logon hours"
    "0xC0000070" = "Workstation restriction"
    "0xC0000071" = "Password expired"
    "0xC0000072" = "Account disabled"
    "0xC0000193" = "Account expired"
    "0xC0000224" = "Password must change"
    "0xC0000234" = "Account locked out
    "0xC00002EE" = "An error occurred during logon"
}

#>

#############################################################################################################
#region   EVENT LOG ANALYSIS — GROUP ENUMERATION (4798 / 4799)
#############################################################################################################





Write-ForensicLog "[*] Checking for user/group enumeration events" -Level INFO -Section "EventLog"

$GroupMembershipID = @(
  4798,
  4799

)
$GroupMembership = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $GroupMembershipID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $GroupMembershipEventXml = ([xml]$_.ToXml()).Event
  $GroupMembershipEnumAccount = ($GroupMembershipEventXml.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
  $GroupMembershipPerformedBy = ($GroupMembershipEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  $GroupMembershipPerformedLogon = ($GroupMembershipEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectLogonId' }).'#text'
  $GroupMembershipPerformedPID = ($GroupMembershipEventXml.EventData.Data | Where-Object { $_.Name -eq 'CallerProcessId' }).'#text'
  $GroupMembershipPerformedPName = ($GroupMembershipEventXml.EventData.Data | Where-Object { $_.Name -eq 'CallerProcessName' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time        = Format-ForensicEventTime $_.TimeCreated
    PerformedOn = $GroupMembershipEnumAccount
    PerformedBy = $GroupMembershipPerformedBy
    LogonType   = $GroupMembershipPerformedLogon
    PID         = $GroupMembershipPerformedPID
    ProcessName = $GroupMembershipPerformedPName
  }
} 

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $GroupMembership) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; performed_on = $Entry.PerformedOn; performed_by = $Entry.PerformedBy; logon_type = $Entry.LogonType; pid = "$($Entry.PID)"; process_name = $Entry.ProcessName })
}
$Finding = New-ForensicatorFinding -ArtifactKey "group-enum" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\group-enum-finding.json"
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\events" | Out-Null
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Group Enumeration Events JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"

$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='7' style='text-align:center;color:#27ae60;'>No group enumeration events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.time)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.performed_on)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.performed_by)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.logon_type)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.pid)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.process_name)</td>")
        [void]$sb.Append("</tr>")
    }
}
$GroupMembershipFragment = $sb.ToString()

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

#endregion



###############################################################################
### RDP Logins                        #########################################
###############################################################################

Write-ForensicLog "[*] Fetching RDP Logins" -Level INFO -Section "EventLog"

$RDPLoginsGroupIDs = @(4624, 4778)

$RDPLogins = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $RDPLoginsGroupIDs | ForEach-Object {
    $eventId = $_.Id
    $xml     = ([xml]$_.ToXml()).Event
    $data    = $xml.EventData.Data

    # Extract LogonType safely
    $logonType = ($data | Where-Object { $_.Name -eq 'LogonType' }).'#text'
    $targetUser = ($data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'

    # Only keep RDP logons (LogonType 10) for 4624
   if ($eventId -eq 4624) {
    if ($logonType -notin @('3','10')) { return }
}
	
	if ($targetUser -like "*$") { return }

    # Select correct IP field
    $ipField = if ($eventId -eq 4624) { 'IpAddress' } else { 'ClientAddress' }

    [PSCustomObject]@{
        EventID         = $eventId
        Type            = if ($eventId -eq 4624) { 'New Session' } else { 'Reconnect' }
        Time            = Format-ForensicEventTime $_.TimeCreated
        LogonUser       = $targetUser
        LogonUserDomain = ($data | Where-Object { $_.Name -eq 'TargetDomainName' }).'#text'
        LogonIP         = ($data | Where-Object { $_.Name -eq $ipField }).'#text'
    }
}

# Build HTML
$Evidence = [System.Collections.Generic.List[object]]::new()
if ($RDPLogins) {
    foreach ($Entry in $RDPLogins) { $Evidence.Add(@{ event_id = "$($Entry.EventID)"; type = $Entry.Type; time = "$($Entry.Time)"; logon_user = $Entry.LogonUser; logon_user_domain = $Entry.LogonUserDomain; logon_ip = $Entry.LogonIP }) }
}
$Finding = New-ForensicatorFinding -ArtifactKey "rdp-logins" -Evidence $Evidence
$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\rdp-logins-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] RDP Logins JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if (!$RDPLogins) {
    [void]$sb.Append("<tr><td colspan='6' style='text-align:center;color:#27ae60;'>No RDP logins found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.event_id)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.type)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.time)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.logon_user)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.logon_user_domain)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.logon_ip)</td>")
        [void]$sb.Append("</tr>")
    }
}
$RDPLoginsFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

#endregion

###############################################################################
### RDP Logins All History            #########################################
###############################################################################

Write-ForensicLog "[*] Fetching History of All RDP Logons to this system" -Level INFO -Section "EventLog"

$RDPAuthsFragment = ''

try {
    $RDPAuths = Get-ForensicWinEvent -LogName 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' -Id 1149

    $EventData = foreach ($evt in $RDPAuths) {
        $xml = ([xml]$evt.ToXml()).Event
        $user   = $xml.UserData.EventXML.Param1
        $domain = $xml.UserData.EventXML.Param2
        $client = $xml.UserData.EventXML.Param3

        # Skip machine accounts and blank users — usually noise
        if ([string]::IsNullOrWhiteSpace($user) -or $user -match '\$$') { continue }

        [PSCustomObject]@{
            TimeCreated = Format-ForensicEventTime $evt.TimeCreated
            User        = $user
            Domain      = $domain
            Client      = $client
        }
    }

    if (!$EventData -or $EventData.Count -eq 0) {
        $RDPAuthsFragment = "<tr><td colspan='4' style='text-align:center;color:#27ae60;'>No RDP authentication events found</td></tr>"
    } else {
                $Evidence = [System.Collections.Generic.List[object]]::new()
        foreach ($Entry in $EventData) {
            $Evidence.Add(@{ time_created = "$($Entry.TimeCreated)"; user = $Entry.User; domain = $Entry.Domain; client = $Entry.Client })
        }
        $FindingRDPAuths = New-ForensicatorFinding -ArtifactKey "rdp-auths" -Evidence $Evidence

        $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\rdp-auths-finding.json"
        $FindingRDPAuths | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
        #Write-ForensicLog "[!] RDP Auth History JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
        $sb = New-Object System.Text.StringBuilder
        foreach ($Item in $FindingRDPAuths.evidence) {
            [void]$sb.Append("<tr>")
            [void]$sb.Append("<td>$(Encode-Cell $Item.time_created)</td>")
            [void]$sb.Append("<td>$(Encode-Cell $Item.user)</td>")
            [void]$sb.Append("<td>$(Encode-Cell $Item.domain)</td>")
            [void]$sb.Append("<td>$(Encode-Cell $Item.client)</td>")
            [void]$sb.Append("</tr>")
        }
        $RDPAuthsFragment = $sb.ToString()
    }
} catch {
    # Log is disabled or RDP was never enabled on this machine
    Write-ForensicLog "TerminalServices-RemoteConnectionManager log unavailable: $($_.Exception.Message)" -Level WARN -Section "EventLog"
    #$RDPAuthsFragment = "<tr><td colspan='4' style='text-align:center;color:#e67e22;'>RDP operational log unavailable or empty</td></tr>"
}


Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

###############################################################################
### Outgoing RDP Connections            #########################################
###############################################################################

Write-ForensicLog "[*] Fetching All outgoing RDP connection History" -Level INFO -Section "EventLog"


# Define the properties array properly
$properties = @(
  @{n = 'TimeStamp'; e = { Format-ForensicEventTime $_.TimeCreated } }
  @{n = 'LocalUser'; e = { [System.Security.Principal.SecurityIdentifier]::new($_.UserID).Translate([System.Security.Principal.NTAccount]).Value } }
  @{n = 'Target RDP host'; e = { $_.Properties[1].Value } }
)

# Retrieve the events
$OutRDP = Get-ForensicWinEvent -LogName 'Microsoft-Windows-TerminalServices-RDPClient/Operational' -Id 1102 | Select-Object $properties

# Initialize the HTML fragment
$Evidence = [System.Collections.Generic.List[object]]::new()
if ($OutRDP.Count -eq 0) {
    # Leave $Evidence empty — no placeholder row — so the case summary's
    # zero-evidence exclusion correctly treats this as "nothing found"
    # instead of a real finding.
} else {
    foreach ($event in $OutRDP) {
        $Evidence.Add(@{ timestamp = "$($event.TimeStamp)"; local_user = "$($event.LocalUser)"; target_rdp_host = "$($event.'Target RDP host')" })
    }
}
$OutRDPFinding = New-ForensicatorFinding -ArtifactKey "outgoing-rdp" -Evidence $Evidence
$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\outgoing-rdp-finding.json"
$OutRDPFinding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Outgoing RDP JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($OutRDP.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No outgoing RDP connection events found</td></tr>")
} else {
    foreach ($Item in $OutRDPFinding.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.timestamp)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.local_user)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.target_rdp_host)</td>")
        [void]$sb.Append("</tr>")
    }
}
$OutRDPFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

###############################################################################
### Created Users                 #############################################
###############################################################################


Write-ForensicLog "[*] Fetching Created Users" -Level INFO -Section "EventLog"

$CreatedUsersGroupID = @(
  4720
)

$CreatedUsers = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $CreatedUsersGroupID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $CreatedUsersEventXml = ([xml]$_.ToXml()).Event
  $CreatedUser = ($CreatedUsersEventXml.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
  $CreatedUsersTarget = ($CreatedUsersEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time        = Format-ForensicEventTime $_.TimeCreated
    CreatedUser = $CreatedUser
    CreatedBy   = $CreatedUsersTarget
  }
} # | ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $CreatedUsers) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; created_user = $Entry.CreatedUser; created_by = $Entry.CreatedBy })
}
$Finding = New-ForensicatorFinding -ArtifactKey "created-users" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\created-users-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Created Users JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No user creation events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr><td>$(Encode-Cell $Item.time)</td><td>$(Encode-Cell $Item.created_user)</td><td>$(Encode-Cell $Item.created_by)</td></tr>")
    }
}
$CreatedUsersFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"


###############################################################################
### Password Resets               #############################################
###############################################################################


Write-ForensicLog "[*] Checking for password resets" -Level INFO -Section "EventLog"

$PassResetGroupID = @(
  4724
)

$PassReset = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $PassResetGroupID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $PassResetEventXml = ([xml]$_.ToXml()).Event
  $PassResetTargetUser = ($PassResetEventXml.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
  $PassResetActionedBy = ($PassResetEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time       = Format-ForensicEventTime $_.TimeCreated
    TargetUser = $PassResetTargetUser
    ActionedBy = $PassResetActionedBy
  }
} #| ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $PassReset) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; target_user = $Entry.TargetUser; actioned_by = $Entry.ActionedBy })
}
$Finding = New-ForensicatorFinding -ArtifactKey "pass-reset" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\pass-reset-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Password Reset Events JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No password reset events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr><td>$(Encode-Cell $Item.time)</td><td>$(Encode-Cell $Item.target_user)</td><td>$(Encode-Cell $Item.actioned_by)</td></tr>")
    }
}
$PassResetFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"


###############################################################################
### Added users to Group          #############################################
###############################################################################

Write-ForensicLog "[*] Checking for user, group, object access and credential manager actions" -Level INFO -Section "EventLog"

$AddedUsersFragment = ''

try {
    $AddedUsers = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id @(4728, 4732) | ForEach-Object {

        $xml     = ([xml]$_.ToXml()).Event
        $addedBy = ($xml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
        $group   = ($xml.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName'  }).'#text'
        $sid     = ($xml.EventData.Data | Where-Object { $_.Name -eq 'MemberSid'       }).'#text'

        # Resolve SID to account name — gracefully fall back to raw SID
        # if the account is deleted, from an unreachable domain, or a well-known built-in
        $targetName = $sid  # default to raw SID
        if (-not [string]::IsNullOrWhiteSpace($sid)) {
            try {
                $targetName = (New-Object System.Security.Principal.SecurityIdentifier($sid))
                                .Translate([System.Security.Principal.NTAccount]).Value
            } catch {
                $targetName = "$sid (deleted/unknown account)"   # keep raw SID — don't crash
            }
        }

        [PSCustomObject]@{
            Time    = Format-ForensicEventTime $_.TimeCreated
            AddedBy = $addedBy
            Group   = $group
            Target  = $targetName
        }
    }

    if (-not $AddedUsers -or $AddedUsers.Count -eq 0) {
        $AddedUsersFragment = "<tr><td colspan='4' style='text-align:center;color:#27ae60;'>No group membership change events found in the last $script:EventLogDaysBack days</td></tr>"
    } else {
                $Evidence = [System.Collections.Generic.List[object]]::new()
        foreach ($Entry in $AddedUsers) {
            $Evidence.Add(@{ time = "$($Entry.Time)"; added_by = $Entry.AddedBy; group = $Entry.Group; target = $Entry.Target })
        }
        $FindingAddedUsers = New-ForensicatorFinding -ArtifactKey "added-users" -Evidence $Evidence

        $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\added-users-finding.json"
        $FindingAddedUsers | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
        #Write-ForensicLog "[!] Added Users JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
        $sb = New-Object System.Text.StringBuilder
        foreach ($Item in $FindingAddedUsers.evidence) {
            [void]$sb.Append("<tr>")
            [void]$sb.Append("<td>$(Encode-Cell $Item.time)</td>")
            [void]$sb.Append("<td>$(Encode-Cell $Item.added_by)</td>")
            [void]$sb.Append("<td>$(Encode-Cell $Item.group)</td>")
            [void]$sb.Append("<td>$(Encode-Cell $Item.target)</td>")
            [void]$sb.Append("</tr>")
        }
        $AddedUsersFragment = $sb.ToString()
    }
} catch {
    Write-ForensicLog "Failed to query group membership events: $($_.Exception.Message)" -Level WARN -Section "EventLog"
    $AddedUsersFragment = "<tr><td colspan='4' style='text-align:center;color:#e67e22;'>Could not retrieve group membership events</td></tr>"
}

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

###############################################################################
### Enabled Users                 #############################################
###############################################################################

Write-ForensicLog "[*] Checking for enabled users" -Level INFO -Section "EventLog"

$EnabledUsersGroupID = @(
  4722

)
$EnabledUsers = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $EnabledUsersGroupID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $EnabledUsersEventXml = ([xml]$_.ToXml()).Event
  $EnabledBy = ($EnabledUsersEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  $EnabledTarget = ($EnabledUsersEventXml.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time           = Format-ForensicEventTime $_.TimeCreated
    EnabledBy      = $EnabledBy
    EnabledAccount = $EnabledTarget
  }
}# | ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $EnabledUsers) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; enabled_by = $Entry.EnabledBy; enabled_account = $Entry.EnabledAccount })
}
$Finding = New-ForensicatorFinding -ArtifactKey "enabled-users" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\enabled-users-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Enabled Users JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No user enablement events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr><td>$(Encode-Cell $Item.time)</td><td>$(Encode-Cell $Item.enabled_by)</td><td>$(Encode-Cell $Item.enabled_account)</td></tr>")
    }
}
$EnabledUsersFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

###############################################################################
### Disabled Users                #############################################
###############################################################################

Write-ForensicLog "[*] Checking for disabled users" -Level INFO -Section "EventLog"

$DisabledUsersGroupID = @(
  4723

)
$DisabledUsers = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $DisabledUsersGroupID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $DisabledUsersEventXml = ([xml]$_.ToXml()).Event
  $DisabledBy = ($DisabledUsersEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  $DisabledTarget = ($DisabledUsersEventXml.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time       = Format-ForensicEventTime $_.TimeCreated
    DisabledBy = $DisabledBy
    Disabled   = $DisabledTarget
  }
}# | ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $DisabledUsers) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; disabled_by = $Entry.DisabledBy; disabled_account = $Entry.Disabled })
}
$Finding = New-ForensicatorFinding -ArtifactKey "disabled-users" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\disabled-users-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Disabled Users JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No user disablement events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr><td>$(Encode-Cell $Item.time)</td><td>$(Encode-Cell $Item.disabled_by)</td><td>$(Encode-Cell $Item.disabled_account)</td></tr>")
    }
}
$DisabledUsersFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

###############################################################################
### Deleted Users                #############################################
###############################################################################

Write-ForensicLog "[*] Checking for deleted users" -Level INFO -Section "EventLog"

$DeletedUsersGroupID = @(
  4726

)
$DeletedUsers = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $DeletedUsersGroupID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $DeletedUsersEventXml = ([xml]$_.ToXml()).Event
  $DeletedBy = ($DeletedUsersEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  $DeletedTarget = ($DeletedUsersEventXml.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time           = Format-ForensicEventTime $_.TimeCreated
    DeletedBy      = $DeletedBy
    DeletedAccount = $DeletedTarget
  }
} #| ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $DeletedUsers) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; deleted_by = $Entry.DeletedBy; deleted_account = $Entry.DeletedAccount })
}
$Finding = New-ForensicatorFinding -ArtifactKey "deleted-users" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\deleted-users-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Deleted Users JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No user deletion events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr><td>$(Encode-Cell $Item.time)</td><td>$(Encode-Cell $Item.deleted_by)</td><td>$(Encode-Cell $Item.deleted_account)</td></tr>")
    }
}
$DeletedUsersFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

###############################################################################
### Account Lockout               #############################################
###############################################################################

Write-ForensicLog "[*] Checking for account lockout events" -Level INFO -Section "EventLog"

$LockOutGroupID = @(
  4740

)
$LockOut = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $LockOutGroupID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $LockOutEventXml = ([xml]$_.ToXml()).Event
  $LockedOutAcct = ($LockOutEventXml.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
  $System = ($LockOutEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time             = Format-ForensicEventTime $_.TimeCreated
    LockedOutAccount = $LockedOutAcct
    System           = $System
  }
}# | ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $LockOut) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; locked_out_account = $Entry.LockedOutAccount; system = $Entry.System })
}
$Finding = New-ForensicatorFinding -ArtifactKey "account-lockout" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\account-lockout-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Account Lockout JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No account lockout events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr><td>$(Encode-Cell $Item.time)</td><td>$(Encode-Cell $Item.locked_out_account)</td><td>$(Encode-Cell $Item.system)</td></tr>")
    }
}
$LockOutFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

###############################################################################
### Credential Manager Backup                   ###############################
###############################################################################

Write-ForensicLog "[*] Checking for credential manager backup events" -Level INFO -Section "EventLog"

$CredManBackupGroupID = @(
  5376

)
$CredManBackup = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $CredManBackupGroupID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $CredManBackupEventXml = ([xml]$_.ToXml()).Event
  $CredManBackupAcct = ($CredManBackupEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  $CredManBackupAcctLogon = ($CredManBackupEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectLogonId' }).'#text'
  $CredManBackupFileName = ($CredManBackupEventXml.EventData.Data | Where-Object { $_.Name -eq 'BackupFileName' }).'#text'
  $CredManBackupProcessID = ($CredManBackupEventXml.EventData.Data | Where-Object { $_.Name -eq 'ClientProcessId' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time             = Format-ForensicEventTime $_.TimeCreated
    BackupAccount    = $CredManBackupAcct
    AccountLogonType = $CredManBackupAcctLogon
    BackupFileName   = $CredManBackupFileName
    ProcessID        = $CredManBackupProcessID
  }
}

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $CredManBackup) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; backup_account = $Entry.BackupAccount; account_logon_type = $Entry.AccountLogonType; backup_file_name = $Entry.BackupFileName; process_id = "$($Entry.ProcessID)" })
}
$Finding = New-ForensicatorFinding -ArtifactKey "credman-backup" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\credman-backup-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] CredMan Backup JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='5' style='text-align:center;color:#27ae60;'>No credential manager backup events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr><td>$(Encode-Cell $Item.time)</td><td>$(Encode-Cell $Item.backup_account)</td><td>$(Encode-Cell $Item.account_logon_type)</td><td>$(Encode-Cell $Item.backup_file_name)</td><td>$(Encode-Cell $Item.process_id)</td></tr>")
    }
}
$CredManBackupFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

###############################################################################
### Credential Manager Restore                  ###############################
###############################################################################

Write-ForensicLog "[*] Checking for credential manager restore events" -Level INFO -Section "EventLog"

$CredManRestoreGroupID = @(
  5377

)
$CredManRestore = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $CredManRestoreGroupID | ForEach-Object {
  # convert the event to XML and grab the Event node
  $CredManRestoreEventXml = ([xml]$_.ToXml()).Event
  $RestoredAcct = ($CredManRestoreEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
  $CredManRestoreAcctLogon = ($CredManRestoreEventXml.EventData.Data | Where-Object { $_.Name -eq 'SubjectLogonId' }).'#text'
  # output the properties you need
  [PSCustomObject]@{
    Time             = Format-ForensicEventTime $_.TimeCreated
    RestoredAccount  = $RestoredAcct
    AccountLogonType = $CredManRestoreAcctLogon

  }
}# | ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($Entry in $CredManRestore) {
    $Evidence.Add(@{ time = "$($Entry.Time)"; restored_account = $Entry.RestoredAccount; account_logon_type = $Entry.AccountLogonType })
}
$Finding = New-ForensicatorFinding -ArtifactKey "credman-restore" -Evidence $Evidence

$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\credman-restore-finding.json"
$Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] CredMan Restore JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder
if ($Finding.evidence.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No credential manager restore events found</td></tr>")
} else {
    foreach ($Item in $Finding.evidence) {
        [void]$sb.Append("<tr><td>$(Encode-Cell $Item.time)</td><td>$(Encode-Cell $Item.restored_account)</td><td>$(Encode-Cell $Item.account_logon_type)</td></tr>")
    }
}
$CredManRestoreFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

#endregion


#############################################################################################################
#region   EVENT LOG ANALYSIS   LOGON EVENTS           #######################################################
#############################################################################################################

Write-ForensicLog "[*] Checking for logon events" -Level INFO -Section "EventLog"

# SUCCESSFUL LOGON EVENTS

# Define variables for the event log name and event ID
$logName = "Security"
$eventID = 4624
#$eventID = 4625

# Query the event log for logon events
$logonEvents = Get-ForensicWinEvent -LogName $logName -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $eventID

# Create an array to hold the logon event details
$logonDetails = foreach ($logonEvent in $logonEvents) {
  $xml = ([xml]$logonEvent.ToXml()).Event
  $data = @{}
  foreach($node in @($xml.EventData.Data)){
    if($node.Name){ $data[[string]$node.Name] = [string]$node.'#text' }
  }

  [PSCustomObject]@{
    Time                 = Format-ForensicEventTime $logonEvent.TimeCreated
    User                 = $data["TargetUserName"]
    LogonType            = $data["LogonType"]
    SourceNetworkAddress = $data["IpAddress"]
    Status               = "Success"
  }
}

# Convert the logon details to HTML
#$Successhtml = $logonDetails #| ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($logonDetails.Count -gt 0) {
    foreach ($Entry in $logonDetails) { $Evidence.Add(@{ time = "$($Entry.Time)"; user = $Entry.User; logon_type = $Entry.LogonType; source_network_address = $Entry.SourceNetworkAddress; status = $Entry.Status }) }
}
$FindingLogon = New-ForensicatorFinding -ArtifactKey "logon-events" -Evidence $Evidence

$sb = New-Object System.Text.StringBuilder
if ($logonDetails.Count -eq 0) {
    [void]$sb.Append("<tr><td colspan='5' style='text-align:center;color:#27ae60;'>No logon events found</td></tr>")
} else {
    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\logon-events-finding.json"
    $FindingLogon | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
    Write-ForensicLog "[!] Logon Events JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
    foreach ($Item in $FindingLogon.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.time)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.user)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.logon_type)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.source_network_address)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.status)</td>")
        [void]$sb.Append("</tr>")
    }
}
$logonEventsFragment = $sb.ToString()
Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

#endregion


#############################################################################################
#region FAILED LOGON EVENTS           #######################################################
#############################################################################################

Write-ForensicLog "[*] Checking for failed logon events" -Level INFO -Section "EventLog"

# Define variables for the event log name and event ID
$logName = "Security"
#$eventID = 4624
$eventID = 4625

# Query the event log for logon events


    $Events = $null
    try{
        $Events = $logonEventsFailed = Get-ForensicWinEvent -LogName $logName -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $eventID
        Write-ForensicLog "[*] Retrieved $($Events.Count) failed logon event(s)" -Level SUCCESS -Section "EventLog" -Detail "Failed Logon Retrieved $($Events.Count) events"
    }
    catch [System.Exception]{
        if($_.Exception.Message -match "No matches found"){
            Write-ForensicLog "[!] No failed logon events found" -Level WARN -Section "EventLog" -Detail "Failed Logon Retrieved 0 events"
            Write-ForensicLog "[!] This is expected if failed logon auditing is not configured" -Level WARN -Section "EventLog"
            $logonEventsFailedFragment += "<tr><td colspan='10' style='text-align:center;color:#27ae60;'>No failed logon events found</td></tr>"
        }
        else{
            Write-ForensicLog "[!] Query failed: $($_.Exception.Message)" -Level ERROR -Section "EventLog" -Detail "Failed Logon Query Failed"
        }
    }

# Create an array to hold the logon event details
$logonDetails = foreach ($logonEvent in $logonEventsFailed) {
  $xml = ([xml]$logonEvent.ToXml()).Event
  $data = @{}
  foreach($node in @($xml.EventData.Data)){
    if($node.Name){ $data[[string]$node.Name] = [string]$node.'#text' }
  }

  [PSCustomObject]@{
    Time                 = Format-ForensicEventTime $logonEvent.TimeCreated
    User                 = $data["TargetUserName"]
    LogonType            = $data["LogonType"]
    SourceNetworkAddress = $data["IpAddress"]
    Status               = $data["Status"]
  }
}

# Convert the logon details to HTML
#$Failedhtml = $logonDetails | ConvertTo-Html -As LIST -fragment | Select-Object -Skip 1 | Select-Object -SkipLast 1



if ($logonDetails.Count -eq 0 -and [string]::IsNullOrWhiteSpace($logonEventsFailedFragment)) {
    $Evidence = [System.Collections.Generic.List[object]]::new()
    $FindingFailedLogon = New-ForensicatorFinding -ArtifactKey "logon-failed" -Evidence $Evidence
    $logonEventsFailedFragment += "<tr><td colspan='10' style='text-align:center;color:#27ae60;'>No failed logon events found</td></tr>"
} else {
    $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($Entry in $logonDetails) {
        $Evidence.Add(@{
            time                   = "$($Entry.Time)"
            user                   = $Entry.User
            logon_type             = $Entry.LogonType
            source_network_address = $Entry.SourceNetworkAddress
            status                 = $Entry.Status
        })
    }
    $FindingFailedLogon = New-ForensicatorFinding -ArtifactKey "logon-failed" -Evidence $Evidence
    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\logon-failed-finding.json"
    $FindingFailedLogon | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
    Write-ForensicLog "[!] Failed Logon Events JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
    $sb = New-Object System.Text.StringBuilder([string]$logonEventsFailedFragment)
    foreach ($Item in $FindingFailedLogon.evidence) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.time)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.user)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.logon_type)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.source_network_address)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.status)</td>")
        [void]$sb.Append("</tr>")
    }
    $logonEventsFailedFragment = $sb.ToString()
}

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

#endregion

#############################################################################################################
#region   EVENT LOG ANALYSIS   OBJECT ACCESS          #######################################################
#############################################################################################################

Write-ForensicLog "[*] Checking for object access events" -Level INFO -Section "EventLog"

# ---------------------------------------------------------
# OBJECT ACCESS EVENTS — 4656 (handle requested) 
#                         4663 (object accessed)
# Requires: Audit Object Access enabled in Local Security Policy
# Requires: Elevated privileges to read Security log
# ---------------------------------------------------------

$StartTime = $script:EventLogStartTime
$EndTime   = $script:EventLogEndTime
$EventLog  = "Security"
$EventIDs  = @(4656, 4663)

# ---------------------------------------------------------
# CHECK 1 — confirm we can read the Security log at all
# ---------------------------------------------------------
$canReadLog = $false
try{
    Get-WinEvent -LogName $EventLog -MaxEvents 1 -ErrorAction Stop | Out-Null
    $canReadLog = $true
}
catch [System.UnauthorizedAccessException]{
    Write-ForensicLog "[!] Access denied reading Security log — run as Administrator" -Level ERROR -Section "EventLog" -Detail "Object Access Log Access Denied"
}
catch{
    Write-ForensicLog "[!] Cannot access Security log: $($_.Exception.Message)" -Level ERROR -Section "EventLog" -Detail "Object Access Log Access Failed"
}

# ---------------------------------------------------------
# CHECK 2 — confirm Object Access auditing is actually enabled
# Without this 4656/4663 will never be generated regardless
# of how far back you look
# ---------------------------------------------------------
if($canReadLog){
    try{
        $auditPol = & auditpol /get /subcategory:"File System" 2>$null
        if($auditPol -notmatch "Success|Failure"){
            Write-ForensicLog "[!] Object Access auditing (File System) does not appear to be enabled" -Level WARN -Section "EventLog"
        }
    }
    catch{ }
}



if($canReadLog){

    $Query = @"
<QueryList>
  <Query Path="$EventLog">
    <Select Path="$EventLog">*[System[(EventID=$($EventIDs[0]) or EventID=$($EventIDs[1])) and TimeCreated[@SystemTime&gt;='$($StartTime.ToUniversalTime().ToString("o"))' and @SystemTime&lt;='$($EndTime.ToUniversalTime().ToString("o"))']]]</Select>
  </Query>
</QueryList>
"@

    $Events = $null
    try{
        $Events = Get-WinEvent -FilterXml $Query -ErrorAction Stop
        Write-ForensicLog "[*] Retrieved $($Events.Count) object access event(s)" -Level SUCCESS -Section "EventLog" -Detail "Object Access Retrieved $($Events.Count) events (FilterXml) in the last $((New-TimeSpan -Start $StartTime -End $EndTime).Days) days"
    }
    catch [System.Exception]{
        if($_.Exception.Message -match "No events were found"){
            Write-ForensicLog "[!] No object access events found in the last $((New-TimeSpan -Start $StartTime -End $EndTime).Days) days" -Level WARN -Section "EventLog" -Detail "Object Access Retrieved 0 events (FilterXml) in the last $((New-TimeSpan -Start $StartTime -End $EndTime).Days) days"
            Write-ForensicLog "[!] This is expected if Object Access auditing is not configured" -Level WARN -Section "EventLog"
            $ObjectHtmlTable1 += "<tr><td colspan='10' style='text-align:center;color:#27ae60;'>No object access events found in the last $((New-TimeSpan -Start $StartTime -End $EndTime).Days) days</td></tr>"
        }
        else{
            Write-ForensicLog "[!] Query failed: $($_.Exception.Message)" -Level ERROR -Section "EventLog" -Detail "Object Access Query Failed"
        }
    }

    $ObjectAccessData = [System.Collections.Generic.List[hashtable]]::new()

    foreach($Event in $Events){
        # Parse via XML instead of property index — property offsets
        # differ between 4656 and 4663 and vary by Windows version
        try{
            $xml  = [xml]$Event.ToXml()
            $data = @{}
            foreach($node in $xml.Event.EventData.Data){
                if($node.Name){ $data[$node.Name] = $node.'#text' }
            }

            $time       = $Event.TimeCreated.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
            $eventId    = $Event.Id
            $user       = $data["SubjectUserName"]
            $domain     = $data["SubjectDomainName"]
            $objectName = $data["ObjectName"]
            $objectType = $data["ObjectType"]
            $access     = $data["AccessMask"]
            $process    = $data["ProcessName"]

            # Translate common access masks to readable names
            $accessLabel = switch($access){
                "0x1"    { "ReadData" }
                "0x2"    { "WriteData" }
                "0x4"    { "AppendData" }
                "0x20"   { "Execute" }
                "0x10000"{ "Delete" }
                "0x40000"{ "Write DAC" }
                "0x80000"{ "Write Owner" }
                default  { $access }
            }

            # Skip noisy system accounts — focus on real user activity
            if($user -match '^\$|^SYSTEM$|^LOCAL SERVICE$|^NETWORK SERVICE$'){ continue }

            # Skip registry and pipe objects — file objects are the signal
            if($objectType -match 'Key|Pipe|Token'){ continue }

            $ObjectAccessData.Add(@{
                time        = $time
                event_id    = "$eventId"
                user        = $user
                domain      = $domain
                object_name = $objectName
                object_type = $objectType
                access      = $accessLabel
                process     = $process
            })
        }
        catch{
            Write-ForensicLog "[!] Failed to parse event $($Event.Id): $($_.Exception.Message)" -Level ERROR -Section "EventLog"
        }
    }

    $FindingObjAccess = New-ForensicatorFinding -ArtifactKey "object-access" -Evidence $ObjectAccessData.ToArray()
    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\object-access-finding.json"
    $FindingObjAccess | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
    #Write-ForensicLog "[!] Object Access JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
    $sb = New-Object System.Text.StringBuilder([string]$ObjectHtmlTable1)
    foreach ($Item in $ObjectAccessData) {
        [void]$sb.Append("<tr>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.time)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.event_id)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.user)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.domain)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.object_name)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.object_type)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.access)</td>")
        [void]$sb.Append("<td>$(Encode-Cell $Item.process)</td>")
        [void]$sb.Append("</tr>")
    }
    $ObjectHtmlTable1 = $sb.ToString()
}


Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"

#endregion


#############################################################################################################
#region   EVENT LOG ANALYSIS — PROCESS EXECUTION (CLEAN)
#############################################################################################################

Write-ForensicLog "[*] Collecting process execution events" -Level INFO -Section "EventLog"

# ---------------------------------------------------------
# HELPER — convert hex PID strings (e.g. 0x66d4) to decimal
# ---------------------------------------------------------
function ConvertFrom-HexId {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    try { [Convert]::ToInt32($Value.Trim(), 16) } catch { $Value }
}

# ---------------------------------------------------------
# SYSTEM ACCOUNTS TO SKIP (reduce noise)
# ---------------------------------------------------------
$systemAccounts = @('SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE')

# ---------------------------------------------------------
# QUERY (RESILIENT — handles malformed events)
# ---------------------------------------------------------
$startDate = $script:EventLogStartTime
$endDate   = $script:EventLogEndTime
$events    = $null

try {
    $events = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id 4688 -StartTime $startDate -EndTime $endDate

    Write-ForensicLog "[*] Retrieved $($events.Count) events (FilterXml)" -Level INFO -Section "EventLog" -Detail "Process Execution Retrieved $($events.Count) events (FilterXml)"
}
catch {
    Write-ForensicLog "[!] Filter failed — falling back to XPath" -Level WARN -Section "EventLog"

    try {
        $fallbackStartUtc = $startDate.ToUniversalTime().ToString("o", [System.Globalization.CultureInfo]::InvariantCulture)
        $fallbackEndUtc   = $endDate.ToUniversalTime().ToString("o", [System.Globalization.CultureInfo]::InvariantCulture)
        $fallbackQuery = [xml]@"
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4688) and TimeCreated[@SystemTime&gt;='$fallbackStartUtc' and @SystemTime&lt;='$fallbackEndUtc']]]</Select>
  </Query>
</QueryList>
"@
        $events = Get-WinEvent -FilterXml $fallbackQuery -ErrorAction Stop

        Write-ForensicLog "[*] Retrieved $($events.Count) events (FilterXml fallback)" -Level INFO -Section "EventLog" -Detail "Process Execution Retrieved $($events.Count) events (FilterXml fallback)"
    }
    catch {
        Write-ForensicLog "[!] Failed to query events: $($_.Exception.Message)" -Level ERROR -Section "EventLog"
    }
}

$ProcessExecData = [System.Collections.Generic.List[hashtable]]::new()

if (-not $events) {
    Write-ForensicLog "[!] No events found" -Level WARN -Section "EventLog"
    $ObjectHtmlTable2 += "<tr><td colspan='8' style='text-align:center;color:#27ae60;'>No process execution events found in the last $((New-TimeSpan -Start $startDate -End $endDate).Days) days</td></tr>"
}

# ---------------------------------------------------------
# PROCESS EVENTS
# ---------------------------------------------------------
foreach ($event in $events) {
    try {
        $xml  = [xml]$event.ToXml()
        $data = @{}

        foreach ($node in $xml.Event.EventData.Data) {
            if ($node.Name) { $data[$node.Name] = $node.'#text' }
        }

        $user   = $data["SubjectUserName"]
        $domain = $data["SubjectDomainName"]

        # Skip system noise
        if ($systemAccounts -contains $user) { continue }
        if ($user -match '\$$') { continue }

        $time        = $event.TimeCreated.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
        $processName = $data["NewProcessName"]
        $processId   = ConvertFrom-HexId $data["NewProcessId"]
        $parentName  = $data["ParentProcessName"]
        $parentId    = ConvertFrom-HexId $data["ProcessId"]
        $commandLine = $data["CommandLine"]

        $ProcessExecData.Add(@{
            time         = $time
            user         = $user
            domain       = $domain
            process_name = $processName
            process_id   = "$processId"
            parent_name  = $parentName
            parent_id    = "$parentId"
            command_line = $commandLine
        })
    }
    catch {
        Write-ForensicLog "[!] Failed to parse event: $($_.Exception.Message)" -Level ERROR -Section "EventLog"
        continue
    }
}

$FindingProcExec = New-ForensicatorFinding -ArtifactKey "process-exec" -Evidence $ProcessExecData.ToArray()
$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\events\process-exec-finding.json"
$FindingProcExec | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] Process Execution JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "EventLog"
$sb = New-Object System.Text.StringBuilder([string]$ObjectHtmlTable2)
foreach ($Item in $ProcessExecData) {
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.time)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.user)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.domain)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.process_name)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.process_id)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.parent_name)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.parent_id)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.command_line)</td>")
    [void]$sb.Append("</tr>")
}
$ObjectHtmlTable2 = $sb.ToString()



Write-ForensicLog "[!] Done" -Level SUCCESS -Section "EventLog"



#endregion



Write-ForensicLog ""

#############################################################################################################
#region   ACTIVE DIRECTORY CHECKS
#############################################################################################################

Write-ForensicLog "[*] Checking whether this host is a Domain Controller" -Level INFO -Section "AD"

function Get-ADFirstNonNull {
    param([object[]]$Values)
    foreach($v in $Values){ if($null -ne $v -and "$v" -ne ""){ return $v } }
    return $null
}

function Test-IsDomainController {

    $isDC = $false
    $detectionMethod = "not detected"

    # Method 1 — registry ProductType (LanmanNT = Domain Controller)
    try{
        $productType = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions" -ErrorAction Stop).ProductType
        if($productType -eq "LanmanNT"){
            $isDC = $true
            $detectionMethod = "registry (ProductType=LanmanNT)"
        }
    }
    catch{}

    # Method 2 — WMI DomainRole (4=Backup DC, 5=Primary DC)
    if(-not $isDC){
        try{
            $domainRole = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole
            if($domainRole -ge 4){
                $isDC = $true
                $detectionMethod = "WMI (DomainRole=$domainRole)"
            }
        }
        catch{}
    }

    # Method 3 — ntds.dit presence
    if(-not $isDC){
        if(Test-Path "$env:SystemRoot\NTDS\ntds.dit"){
            $isDC = $true
            $detectionMethod = "ntds.dit present"
        }
    }

    # Method 4 — NTDS service running
    if(-not $isDC){
        try{
            $ntdsService = Get-Service NTDS -ErrorAction Stop
            if($ntdsService.Status -eq "Running"){
                $isDC = $true
                $detectionMethod = "NTDS service running"
            }
        }
        catch{}
    }

    return [PSCustomObject]@{ IsDC = $isDC; Method = $detectionMethod }
}

$ADDetection        = Test-IsDomainController
$IsDomainController = $ADDetection.IsDC

# Populated only when running on a Domain Controller — the HTML template
# interpolates these as-is, so leaving them empty means the AD nav entry
# and view simply don't exist in the report for non-DC hosts.
$AD_SidebarHtml = ""
$AD_ViewHtml    = ""

if($IsDomainController){

    Write-ForensicLog "[!] Domain Controller detected — running Active Directory checks" -Level SUCCESS -Section "AD" -Detail "Detection method: $($ADDetection.Method)"

    New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad" | Out-Null
    $ADArtifactsRoot = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad"

    # ---------------------------------------------------------------------
    # AD.0 — Domain Controller overview
    # ---------------------------------------------------------------------
    $adDomainName = $null
    $adForestName = $null
    $adSiteName   = "Unknown"

    try{
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $adDomainName = $cs.Domain
    }
    catch{}

    try{
        $rootDse      = [ADSI]"LDAP://RootDSE"
        $adDomainDN   = [string]$rootDse.defaultNamingContext
        $adForestDN   = [string]$rootDse.rootDomainNamingContext
    }
    catch{
        $adDomainDN = $null
        $adForestDN = $null
    }

    try{
        $nltestSite = & nltest "/server:$env:COMPUTERNAME" /dsgetsite 2>$null
        if($nltestSite -and $nltestSite[0] -notmatch "error|failed"){
            $adSiteName = ([string]$nltestSite[0]).Trim()
        }
    }
    catch{}

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Detection Method</div><div class='kv-list-v'>$(Encode-Cell $ADDetection.Method)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Hostname</div><div class='kv-list-v'>$(Encode-Cell $env:COMPUTERNAME)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Domain</div><div class='kv-list-v'>$(Encode-Cell $adDomainName)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Domain DN</div><div class='kv-list-v'>$(Encode-Cell $adDomainDN)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Forest Root DN</div><div class='kv-list-v'>$(Encode-Cell $adForestDN)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>AD Site</div><div class='kv-list-v'>$(Encode-Cell $adSiteName)</div></div>")
    $AD_DCInfoFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # AD.1 — NTDS database integrity / metadata
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Collecting NTDS database metadata" -Level INFO -Section "AD"

    $ntdsPath  = "$env:SystemRoot\NTDS"
    $ntdsFiles = @()
    if(Test-Path $ntdsPath){
        $ntdsFiles = @(Get-ChildItem -Path $ntdsPath -File -ErrorAction SilentlyContinue |
                       Where-Object { $_.Name -match '^(ntds\.dit|edb.*\.log|tmp\.edb|res.*\.log)$' })
    }

    $Evidence = [System.Collections.Generic.List[object]]::new()
    if($ntdsFiles.Count -gt 0){
        foreach($f in $ntdsFiles){
            $Evidence.Add(@{
                name             = $f.Name
                full_path        = $f.FullName
                size_mb          = [Math]::Round($f.Length/1MB, 2)
                creation_time    = $f.CreationTime.ToString("o")
                last_write_time  = $f.LastWriteTime.ToString("o")
            })
        }
    }
    else{
        $Evidence.Add(@{ note = "ntds.dit not found — unexpected on a Domain Controller" })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-ntds" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\ntds-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($ntdsFiles.Count -gt 0){
        foreach($item in $Finding.evidence){
            [void]$sb.Append("<tr><td>$(Encode-Cell $item.name)</td><td>$(Encode-Cell $item.full_path)</td><td>$(Encode-Cell $item.size_mb)</td><td>$(Encode-Cell $item.creation_time)</td><td>$(Encode-Cell $item.last_write_time)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='5' style='text-align:center;color:#e74c3c;'>ntds.dit not found — unexpected on a Domain Controller</td></tr>")
    }
    $AD_NTDSFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # AD.2 — SYSVOL / Group Policy script analysis
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Scanning SYSVOL for suspicious scripts" -Level INFO -Section "AD"

    $sysvolPath = "$env:SystemRoot\SYSVOL\domain"

    $adConfig = $null
    if($null -ne $configData -and $null -ne $configData.ad){
        $adConfig = $configData.ad
    }

    # No hardcoded fallback here on purpose — a literal list of attacker
    # tool/technique names baked into this script's own bytes is exactly
    # the kind of content Windows Defender's AMSI script-content scan
    # flags on sight, independent of anything in config.json. Keyword
    # matching only runs once you populate ad.sysvol_suspicious_keywords
    # yourself; until then, this check is skipped cleanly (file collection
    # and extension scanning still happen, there's just no keyword hit).
    $suspiciousKeywords = @()
    if($null -ne $adConfig -and $null -ne $adConfig.sysvol_suspicious_keywords){
        $configuredKeywords = ConvertTo-ConfigStringArray $adConfig.sysvol_suspicious_keywords
        if($configuredKeywords.Count -gt 0){ $suspiciousKeywords = $configuredKeywords }
    }
    if($suspiciousKeywords.Count -eq 0){
        Write-ForensicLog "[i] No ad.sysvol_suspicious_keywords configured in config.json — SYSVOL files are still collected and listed, but none will be flagged by keyword" -Level INFO -Section "AD"
    }

    $sysvolExtensions = @('*.bat','*.ps1','*.psm1','*.psd1','*.vbs','*.vbe','*.wsf','*.hta','*.exe','*.dll','*.cmd','*.js','*.xml')
    if($null -ne $adConfig -and $null -ne $adConfig.sysvol_scan_extensions){
        $configuredExtensions = ConvertTo-ConfigStringArray $adConfig.sysvol_scan_extensions
        if($configuredExtensions.Count -gt 0){ $sysvolExtensions = $configuredExtensions }
    }

    $sysvolFindingsList = [System.Collections.Generic.List[object]]::new()

    if(Test-Path $sysvolPath){
        foreach($ext in $sysvolExtensions){
            Get-ChildItem -Path $sysvolPath -Recurse -Filter $ext -File -ErrorAction SilentlyContinue |
            Where-Object { $_.DirectoryName -match '\\(Policies|Scripts|Startup|Shutdown|Logon|Logoff)(\\|$)' } |
            ForEach-Object {

                $file = $_
                $matchedKeywords = [System.Collections.Generic.List[string]]::new()

                if($file.Extension -notin @('.exe','.dll') -and $file.Length -lt 2MB){
                    try{
                        $content = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
                        foreach($kw in $suspiciousKeywords){
                            if($content -match [regex]::Escape($kw)){
                                [void]$matchedKeywords.Add($kw)
                            }
                        }
                    }
                    catch{}
                }

                $sysvolFindingsList.Add([PSCustomObject]@{
                    Name            = $file.Name
                    FullPath        = $file.FullName
                    Extension       = $file.Extension
                    SizeKB          = [Math]::Round($file.Length/1KB, 2)
                    LastWriteTime   = $file.LastWriteTime
                    MatchedKeywords = ($matchedKeywords -join ", ")
                })
            }
        }
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $sysvolFindingsList) {
        $Evidence.Add(@{
            name             = $item.Name
            full_path        = $item.FullPath
            extension        = $item.Extension
            size_kb          = $item.SizeKB
            last_write_time  = $item.LastWriteTime.ToString("o")
            matched_keywords = $item.MatchedKeywords
        })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-sysvol" -Evidence $Evidence


    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\sysvol-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($sysvolFindingsList.Count -gt 0){
        foreach($item in $sysvolFindingsList){
            $rowStyle = if($item.MatchedKeywords){ " style='background-color:#3a1a1a;'" } else { "" }
            [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $item.Name)</td><td>$(Encode-Cell $item.FullPath)</td><td>$(Encode-Cell $item.Extension)</td><td>$(Encode-Cell $item.SizeKB)</td><td>$(Encode-Cell $item.LastWriteTime)</td><td>$(Encode-Cell $item.MatchedKeywords)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='6' style='text-align:center;color:#27ae60;'>No scripts found under SYSVOL Policies/Scripts/Startup/Shutdown/Logon/Logoff</td></tr>")
    }
    $AD_SysvolFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # AD.2a — GPO/SYSVOL inventory, integrity, and legacy password checks
    # GPO settings are split between AD (GPC) and SYSVOL (GPT); inventory
    # both. Never emit the cpassword value itself into the report.
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Building Group Policy and SYSVOL forensic inventory" -Level INFO -Section "AD"
    $gpoRows = [System.Collections.Generic.List[object]]::new()
    $gpoAclRows = [System.Collections.Generic.List[object]]::new()
    $sysvolArtifactRows = [System.Collections.Generic.List[object]]::new()
    $gppPasswordRows = [System.Collections.Generic.List[object]]::new()
    $ADSysvolCollectionRoot = "$PSScriptRoot\$env:COMPUTERNAME\artifacts\ActiveDirectory\SYSVOL"
    New-Item -ItemType Directory -Force -Path $ADSysvolCollectionRoot -ErrorAction SilentlyContinue | Out-Null
    $AD_GPOFragment = "<tr><td colspan='6'>GPO inventory unavailable</td></tr>"
    $AD_ACLFragment = "<tr><td colspan='5'>AD ACL review unavailable</td></tr>"
    $AD_GPPPasswordFragment = "<tr><td colspan='3'>No Group Policy Preferences cpassword entries detected</td></tr>"
    try {
        Add-Type -AssemblyName System.DirectoryServices -ErrorAction SilentlyContinue
        $gpoBase = [ADSI]"LDAP://CN=Policies,CN=System,$adDomainDN"
        $gpoSearcher = New-Object System.DirectoryServices.DirectorySearcher($gpoBase)
        $gpoSearcher.Filter = '(objectClass=groupPolicyContainer)'
        $gpoSearcher.PageSize = 500
        [void]$gpoSearcher.PropertiesToLoad.AddRange(@('displayName','name','gPCFileSysPath','versionNumber','whenChanged','distinguishedName'))
        $gpoResults = $gpoSearcher.FindAll()
        foreach($gpoResult in $gpoResults){
            $p = $gpoResult.Properties
            $gpoName = if($p['displayname'].Count){ [string]$p['displayname'][0] } else { [string]$p['name'][0] }
            $gptIni = "$sysvolPath\Policies\$([string]$p['name'][0])\GPT.INI"
            $gptVersion = ''
            if(Test-Path -LiteralPath $gptIni){
                $gptVersionLine = Get-Content -LiteralPath $gptIni -ErrorAction SilentlyContinue | Where-Object { $_ -match '^Version\s*=' } | Select-Object -First 1
                if($gptVersionLine){ $gptVersion = ($gptVersionLine -replace '^Version\s*=\s*','').Trim() }
            }
            $adVersion = if($p['versionnumber'].Count){ [string]$p['versionnumber'][0] } else { '' }
            $gpoRows.Add([PSCustomObject]@{
                Name = $gpoName
                Guid = [string]$p['name'][0]
                SysvolPath = if($p['gpcfilesyspath'].Count){ [string]$p['gpcfilesyspath'][0] } else { '' }
                Version = $adVersion
                GPTVersion = $gptVersion
                VersionMatch = if($gptVersion -and $adVersion){ ($adVersion -eq $gptVersion) } else { $false }
                WhenChanged = if($p['whenchanged'].Count){ [string]$p['whenchanged'][0] } else { '' }
                DistinguishedName = if($p['distinguishedname'].Count){ [string]$p['distinguishedname'][0] } else { $gpoResult.Path }
            })
            try {
                $de = $gpoResult.GetDirectoryEntry()
                $acl = $de.ObjectSecurity
                foreach($ace in $acl.GetAccessRules($true,$true,[System.Security.Principal.NTAccount])){
                    $rights = [int]$ace.ActiveDirectoryRights
                    $writeMask = [int]([System.DirectoryServices.ActiveDirectoryRights]::GenericAll -bor
                        [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite -bor
                        [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl -bor
                        [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner -bor
                        [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty -bor
                        [System.DirectoryServices.ActiveDirectoryRights]::CreateChild -bor
                        [System.DirectoryServices.ActiveDirectoryRights]::DeleteChild)
                    if($ace.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and ($rights -band $writeMask) -ne 0){
                        $gpoAclRows.Add([PSCustomObject]@{
                            Object = $gpoName
                            DistinguishedName = [string]$de.Properties['distinguishedName'].Value
                            Principal = [string]$ace.IdentityReference
                            Rights = [string]$ace.ActiveDirectoryRights
                            Inherited = [bool]$ace.IsInherited
                            Review = 'Potential write/control right; validate principal and intended GPO delegation'
                        })
                    }
                }
                $de.Dispose()
            } catch {
                Write-ForensicLog "[!] Could not inspect security descriptor for GPO '$gpoName'" -Level WARN -Section "AD" -Detail $_.Exception.Message
            }
            $gpoSysvolDirectory = "$sysvolPath\Policies\$([string]$p['name'][0])"
            if(Test-Path -LiteralPath $gpoSysvolDirectory){
                try {
                    $fsAcl = Get-Acl -LiteralPath $gpoSysvolDirectory -ErrorAction Stop
                    $fsWriteMask = [int]([System.Security.AccessControl.FileSystemRights]::Write -bor
                        [System.Security.AccessControl.FileSystemRights]::Modify -bor
                        [System.Security.AccessControl.FileSystemRights]::FullControl -bor
                        [System.Security.AccessControl.FileSystemRights]::Delete -bor
                        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
                        [System.Security.AccessControl.FileSystemRights]::TakeOwnership)
                    foreach($rule in $fsAcl.Access){
                        if($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and (([int]$rule.FileSystemRights -band $fsWriteMask) -ne 0)){
                            $gpoAclRows.Add([PSCustomObject]@{
                                Object = "SYSVOL GPO files: $gpoName"
                                DistinguishedName = $gpoSysvolDirectory
                                Principal = [string]$rule.IdentityReference
                                Rights = [string]$rule.FileSystemRights
                                Inherited = [bool]$rule.IsInherited
                                Review = 'Potential SYSVOL write permission; validate principal and intended delegation'
                            })
                        }
                    }
                } catch {
                    Write-ForensicLog "[!] Could not inspect SYSVOL ACL for GPO '$gpoName'" -Level WARN -Section "AD" -Detail $_.Exception.Message
                }
            }
        }
        $gpoResults.Dispose()
        $gpoSearcher.Dispose()
    } catch {
        Write-ForensicLog "[!] GPO directory inventory failed" -Level WARN -Section "AD" -Detail $_.Exception.Message
    }

    # Hash and inventory all policy files (not just executable/script types).
    # File hashing is bounded per file via config; metadata is always retained.
    $sysvolHashCapMb = 10
    $sysvolCollectCapMb = 25
    $sysvolCollectTotalCapMb = 500
    $sysvolCollectedBytes = [long]0
    if($null -ne $adConfig -and $null -ne $adConfig.sysvol_hash_max_file_mb){
        $parsedCap = 0
        if([int]::TryParse([string]$adConfig.sysvol_hash_max_file_mb,[ref]$parsedCap) -and $parsedCap -gt 0){ $sysvolHashCapMb = $parsedCap }
    }
    if($null -ne $adConfig -and $null -ne $adConfig.sysvol_collect_max_file_mb){
        $parsedCollectCap = 0
        if([int]::TryParse([string]$adConfig.sysvol_collect_max_file_mb,[ref]$parsedCollectCap) -and $parsedCollectCap -gt 0){ $sysvolCollectCapMb = $parsedCollectCap }
    }
    if($null -ne $adConfig -and $null -ne $adConfig.sysvol_collect_max_total_mb){
        $parsedTotalCap = 0
        if([int]::TryParse([string]$adConfig.sysvol_collect_max_total_mb,[ref]$parsedTotalCap) -and $parsedTotalCap -gt 0){ $sysvolCollectTotalCapMb = $parsedTotalCap }
    }
    $gpoFileRoots = @("$sysvolPath\Policies", "$sysvolPath\Scripts") | Where-Object { Test-Path -LiteralPath $_ }
    foreach($fileRoot in $gpoFileRoots){
        foreach($file in @(Get-ChildItem -LiteralPath $fileRoot -Recurse -File -Force -ErrorAction SilentlyContinue)){
            $sha256 = ''
            if($file.Length -le ($sysvolHashCapMb * 1MB)){
                try { $sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
            }
            $sysvolArtifactRows.Add([PSCustomObject]@{
                Name = $file.Name
                FullPath = $file.FullName
                RelativePath = $file.FullName.Substring($sysvolPath.Length).TrimStart('\')
                SizeBytes = $file.Length
                LastWriteTimeUtc = $file.LastWriteTimeUtc.ToString('o')
                SHA256 = $sha256
                HashSkippedOverCap = ($file.Length -gt ($sysvolHashCapMb * 1MB))
            })
            if($file.Length -le ($sysvolCollectCapMb * 1MB) -and ($sysvolCollectedBytes + $file.Length) -le ($sysvolCollectTotalCapMb * 1MB)){
                $relative = $file.FullName.Substring($sysvolPath.Length).TrimStart('\')
                $destination = Join-Path $ADSysvolCollectionRoot $relative
                try {
                    $destinationDir = Split-Path -Parent $destination
                    New-Item -ItemType Directory -Force -Path $destinationDir -ErrorAction Stop | Out-Null
                    Copy-Item -LiteralPath $file.FullName -Destination $destination -Force -ErrorAction Stop
                    $sysvolCollectedBytes += [long]$file.Length
                } catch {
                    Write-ForensicLog "[!] Could not collect SYSVOL file $relative" -Level WARN -Section "AD" -Detail $_.Exception.Message
                }
            } elseif($file.Length -gt ($sysvolCollectCapMb * 1MB)){
                Write-ForensicLog "[!] SYSVOL file exceeds per-file collection cap; inventory retained without copying" -Level WARN -Section "AD" -Detail "$($file.FullName) ($([math]::Round($file.Length/1MB,1)) MB > $sysvolCollectCapMb MB)"
            } else {
                Write-ForensicLog "[!] SYSVOL total collection cap reached; remaining files inventoried but not copied" -Level WARN -Section "AD" -Detail "$sysvolCollectTotalCapMb MB total cap"
            }
            if($file.Extension -ieq '.xml' -and $file.Length -le 5MB){
                try {
                    $xmlText = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
                    if($xmlText -match '(?i)\bcpassword\s*='){
                        $gppPasswordRows.Add([PSCustomObject]@{
                            File = $file.FullName
                            LastWriteTimeUtc = $file.LastWriteTimeUtc.ToString('o')
                            Finding = 'GPP cpassword attribute present (value intentionally omitted)'
                        })
                    }
                } catch {}
            }
        }
    }
    if($gpoRows.Count){ $gpoRows | Export-Csv -LiteralPath "$ADArtifactsRoot\gpo-inventory.csv" -NoTypeInformation -Encoding UTF8 }
    if($sysvolArtifactRows.Count){ $sysvolArtifactRows | Export-Csv -LiteralPath "$ADArtifactsRoot\sysvol-file-inventory.csv" -NoTypeInformation -Encoding UTF8 }
    if($gpoAclRows.Count){ $gpoAclRows | Export-Csv -LiteralPath "$ADArtifactsRoot\gpo-write-acl-review.csv" -NoTypeInformation -Encoding UTF8 }
    if($gppPasswordRows.Count){ $gppPasswordRows | Export-Csv -LiteralPath "$ADArtifactsRoot\gpp-cpassword-findings.csv" -NoTypeInformation -Encoding UTF8 }
    if($gpoRows.Count){
        $sb = New-Object System.Text.StringBuilder
        foreach($row in $gpoRows){ $versionStyle = if($row.GPTVersion -and -not $row.VersionMatch){" style='background-color:#3a1a1a;'"}else{''}; [void]$sb.Append("<tr$versionStyle><td>$(Encode-Cell $row.Name)</td><td>$(Encode-Cell $row.Guid)</td><td>$(Encode-Cell $row.Version)</td><td>$(Encode-Cell $row.GPTVersion)</td><td>$(Encode-Cell $row.WhenChanged)</td><td>$(Encode-Cell $row.SysvolPath)</td></tr>") }
        $AD_GPOFragment = $sb.ToString()
    }
    if($gpoAclRows.Count){
        $sb = New-Object System.Text.StringBuilder
        foreach($row in $gpoAclRows){ [void]$sb.Append("<tr><td>$(Encode-Cell $row.Object)</td><td>$(Encode-Cell $row.Principal)</td><td>$(Encode-Cell $row.Rights)</td><td>$(Encode-Cell $row.Inherited)</td><td>$(Encode-Cell $row.Review)</td></tr>") }
        $AD_ACLFragment = $sb.ToString()
    }
    if($gppPasswordRows.Count){
        $sb = New-Object System.Text.StringBuilder
        foreach($row in $gppPasswordRows){ [void]$sb.Append("<tr style='background-color:#3a1a1a;'><td>$(Encode-Cell $row.File)</td><td>$(Encode-Cell $row.LastWriteTimeUtc)</td><td>$(Encode-Cell $row.Finding)</td></tr>") }
        $AD_GPPPasswordFragment = $sb.ToString()
    }
    Write-ForensicLog "[+] GPO/SYSVOL inventory complete" -Level SUCCESS -Section "AD" -Detail "GPOs: $($gpoRows.Count); files inventoried: $($sysvolArtifactRows.Count); cpassword files: $($gppPasswordRows.Count); candidate write ACEs: $($gpoAclRows.Count)"

    # ---------------------------------------------------------------------
    # AD.2b — Forest trusts, replication health, DNS zones, and key ACLs
    # ---------------------------------------------------------------------
    $adTrustRows = [System.Collections.Generic.List[object]]::new()
    $adReplicationText = [System.Collections.Generic.List[string]]::new()
    $adDnsZoneRows = [System.Collections.Generic.List[object]]::new()
    $adCriticalAclRows = [System.Collections.Generic.List[object]]::new()
    try {
        $trustBase = [ADSI]"LDAP://CN=System,$adDomainDN"
        $trustSearcher = New-Object System.DirectoryServices.DirectorySearcher($trustBase)
        $trustSearcher.Filter = '(objectClass=trustedDomain)'
        $trustSearcher.PageSize = 500
        [void]$trustSearcher.PropertiesToLoad.AddRange(@('trustPartner','trustDirection','trustType','whenChanged','distinguishedName'))
        foreach($tr in $trustSearcher.FindAll()){
            $p = $tr.Properties
            $adTrustRows.Add([PSCustomObject]@{
                Partner = if($p['trustpartner'].Count){ [string]$p['trustpartner'][0] } else { '' }
                Direction = if($p['trustdirection'].Count){ [string]$p['trustdirection'][0] } else { '' }
                Type = if($p['trusttype'].Count){ [string]$p['trusttype'][0] } else { '' }
                WhenChanged = if($p['whenchanged'].Count){ [string]$p['whenchanged'][0] } else { '' }
                DistinguishedName = if($p['distinguishedname'].Count){ [string]$p['distinguishedname'][0] } else { '' }
            })
        }
        $trustSearcher.Dispose()
    } catch { Write-ForensicLog "[!] Trust inventory failed" -Level WARN -Section "AD" -Detail $_.Exception.Message }

    try {
        $repOutput = & repadmin.exe replsummary 2>&1
        $adReplicationText.Add('### repadmin replsummary')
        foreach($line in $repOutput){ $adReplicationText.Add([string]$line) }
    } catch { $adReplicationText.Add("repadmin replsummary failed: $($_.Exception.Message)") }
    try {
        $repOutput = & repadmin.exe showrepl $env:COMPUTERNAME /csv 2>&1
        $adReplicationText.Add("### repadmin showrepl $env:COMPUTERNAME /csv")
        foreach($line in $repOutput){ $adReplicationText.Add([string]$line) }
    } catch { $adReplicationText.Add("repadmin showrepl failed: $($_.Exception.Message)") }
    if($adReplicationText.Count){ $adReplicationText | Set-Content -LiteralPath "$ADArtifactsRoot\replication-health.txt" -Encoding UTF8 }

    try {
        if(Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue){
            foreach($zone in @(Get-DnsServerZone -ErrorAction Stop)){
                $adDnsZoneRows.Add([PSCustomObject]@{ ZoneName=$zone.ZoneName; ZoneType=[string]$zone.ZoneType; IsDsIntegrated=[bool]$zone.IsDsIntegrated; IsReverseLookupZone=[bool]$zone.IsReverseLookupZone; DynamicUpdate=[string]$zone.DynamicUpdate })
            }
        } elseif(Get-Command dnscmd.exe -ErrorAction SilentlyContinue){
            foreach($line in @(& dnscmd.exe /enumzones 2>&1)){ $adDnsZoneRows.Add([PSCustomObject]@{ RawOutput=[string]$line }) }
        }
    } catch { Write-ForensicLog "[!] DNS zone inventory failed" -Level WARN -Section "AD" -Detail $_.Exception.Message }

    # Review write/control ACEs on especially sensitive directory objects.
    $criticalDns = @(
        $adDomainDN,
        "CN=AdminSDHolder,CN=System,$adDomainDN"
    )
    try {
        $dcOuSearch = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$adDomainDN")
        $dcOuSearch.Filter = '(&(objectCategory=organizationalUnit)(ou=Domain Controllers))'
        [void]$dcOuSearch.PropertiesToLoad.Add('distinguishedName')
        foreach($ou in $dcOuSearch.FindAll()){ if($ou.Properties['distinguishedname'].Count){ $criticalDns += [string]$ou.Properties['distinguishedname'][0] } }
        $dcOuSearch.Dispose()
    } catch {}
    foreach($targetDn in $criticalDns){
        try {
            $entry = [ADSI]"LDAP://$targetDn"
            $security = $entry.ObjectSecurity
            foreach($ace in $security.GetAccessRules($true,$true,[System.Security.Principal.NTAccount])){
                $rights = [int]$ace.ActiveDirectoryRights
                $riskMask = [int]([System.DirectoryServices.ActiveDirectoryRights]::GenericAll -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty)
                if($ace.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and ($rights -band $riskMask) -ne 0){
                    $adCriticalAclRows.Add([PSCustomObject]@{ Object=$targetDn; Principal=[string]$ace.IdentityReference; Rights=[string]$ace.ActiveDirectoryRights; Inherited=[bool]$ace.IsInherited })
                }
            }
            $entry.Dispose()
        } catch { Write-ForensicLog "[!] Could not inspect ACL on $targetDn" -Level WARN -Section "AD" -Detail $_.Exception.Message }
    }
    if($adTrustRows.Count){ $adTrustRows | Export-Csv -LiteralPath "$ADArtifactsRoot\trust-inventory.csv" -NoTypeInformation -Encoding UTF8 }
    if($adDnsZoneRows.Count){ $adDnsZoneRows | Export-Csv -LiteralPath "$ADArtifactsRoot\dns-zone-inventory.csv" -NoTypeInformation -Encoding UTF8 }
    if($adCriticalAclRows.Count){ $adCriticalAclRows | Export-Csv -LiteralPath "$ADArtifactsRoot\critical-object-acl-review.csv" -NoTypeInformation -Encoding UTF8 }

    # ---------------------------------------------------------------------
    # AD.2c — enterprise AD CS configuration plus local CA audit events
    # ---------------------------------------------------------------------
    $adcsInstalled = [bool](Get-Service CertSvc -ErrorAction SilentlyContinue)
    $adcsTemplateRows = [System.Collections.Generic.List[object]]::new()
    $adcsAuthorityRows = [System.Collections.Generic.List[object]]::new()
    $adcsEventRows = [System.Collections.Generic.List[object]]::new()
    try {
            $configurationDn = "CN=Configuration,$adForestDN"
            $caBase = [ADSI]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$configurationDn"
            $caSearcher = New-Object System.DirectoryServices.DirectorySearcher($caBase)
            $caSearcher.Filter = '(objectClass=pKIEnrollmentService)'
            [void]$caSearcher.PropertiesToLoad.AddRange(@('cn','dNSHostName','certificateTemplates','whenChanged','distinguishedName'))
            foreach($ca in $caSearcher.FindAll()){
                $p=$ca.Properties
                $adcsAuthorityRows.Add([PSCustomObject]@{ Name=if($p['cn'].Count){[string]$p['cn'][0]}else{''}; Host=if($p['dnshostname'].Count){[string]$p['dnshostname'][0]}else{''}; Templates=(@($p['certificatetemplates']) -join ';'); WhenChanged=if($p['whenchanged'].Count){[string]$p['whenchanged'][0]}else{''}; DistinguishedName=if($p['distinguishedname'].Count){[string]$p['distinguishedname'][0]}else{''} })
            }
            $caSearcher.Dispose()
            $templateBase = [ADSI]"LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configurationDn"
            $templateSearcher = New-Object System.DirectoryServices.DirectorySearcher($templateBase)
            $templateSearcher.Filter = '(objectClass=pKICertificateTemplate)'
            $templateSearcher.PageSize = 500
            [void]$templateSearcher.PropertiesToLoad.AddRange(@('cn','displayName','msPKI-Certificate-Name-Flag','msPKI-Enrollment-Flag','msPKI-Private-Key-Flag','pKIExtendedKeyUsage','whenChanged','distinguishedName'))
            foreach($template in $templateSearcher.FindAll()){
                $p=$template.Properties
                $templateName = if($p['displayname'].Count){[string]$p['displayname'][0]}elseif($p['cn'].Count){[string]$p['cn'][0]}else{''}
                $templateDn = if($p['distinguishedname'].Count){[string]$p['distinguishedname'][0]}else{''}
                $adcsTemplateRows.Add([PSCustomObject]@{ Name=$templateName; NameFlags=if($p['mspki-certificate-name-flag'].Count){[string]$p['mspki-certificate-name-flag'][0]}else{''}; EnrollmentFlags=if($p['mspki-enrollment-flag'].Count){[string]$p['mspki-enrollment-flag'][0]}else{''}; PrivateKeyFlags=if($p['mspki-private-key-flag'].Count){[string]$p['mspki-private-key-flag'][0]}else{''}; EKUs=(@($p['pkiextendedkeyusage']) -join ';'); WhenChanged=if($p['whenchanged'].Count){[string]$p['whenchanged'][0]}else{''}; DistinguishedName=$templateDn })
                try {
                    $templateEntry = $template.GetDirectoryEntry()
                    foreach($ace in $templateEntry.ObjectSecurity.GetAccessRules($true,$true,[System.Security.Principal.NTAccount])){
                        $rights = [int]$ace.ActiveDirectoryRights
                        $templateRiskMask = [int]([System.DirectoryServices.ActiveDirectoryRights]::GenericAll -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty -bor [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight)
                        if($ace.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and ($rights -band $templateRiskMask) -ne 0){
                            $adCriticalAclRows.Add([PSCustomObject]@{ Object="AD CS template: $templateName ($templateDn)"; Principal=[string]$ace.IdentityReference; Rights=[string]$ace.ActiveDirectoryRights; Inherited=[bool]$ace.IsInherited })
                        }
                    }
                    $templateEntry.Dispose()
                } catch { Write-ForensicLog "[!] Could not inspect ACL on AD CS template '$templateName'" -Level WARN -Section "AD" -Detail $_.Exception.Message }
            }
            $templateSearcher.Dispose()
    } catch { Write-ForensicLog "[!] AD CS LDAP inventory failed" -Level WARN -Section "AD" -Detail $_.Exception.Message }
    if($adcsInstalled){
        try {
            foreach($evt in @(Get-ForensicWinEvent -LogName Security -ProviderName Microsoft-Windows-Security-Auditing -Id @(4886,4887,4888) -MaxEvents 2000)){
                $adcsEventRows.Add([PSCustomObject]@{ Time=Format-ForensicEventTime $evt.TimeCreated; EventId=$evt.Id; RecordId=$evt.RecordId; Xml=$evt.ToXml() })
            }
        } catch { Write-ForensicLog "[!] AD CS audit event collection failed" -Level WARN -Section "AD" -Detail $_.Exception.Message }
        if($adcsEventRows.Count){ $adcsEventRows | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$ADArtifactsRoot\adcs-audit-events.json" -Encoding UTF8 }
    }
    if($adcsAuthorityRows.Count){ $adcsAuthorityRows | Export-Csv -LiteralPath "$ADArtifactsRoot\adcs-authorities.csv" -NoTypeInformation -Encoding UTF8 }
    if($adcsTemplateRows.Count){ $adcsTemplateRows | Export-Csv -LiteralPath "$ADArtifactsRoot\adcs-templates.csv" -NoTypeInformation -Encoding UTF8 }
    if($adCriticalAclRows.Count){ $adCriticalAclRows | Export-Csv -LiteralPath "$ADArtifactsRoot\critical-object-acl-review.csv" -NoTypeInformation -Encoding UTF8 }
    Write-ForensicLog "[*] AD CS role detected: $adcsInstalled; authorities: $($adcsAuthorityRows.Count); templates: $($adcsTemplateRows.Count); issuance events: $($adcsEventRows.Count)" -Level INFO -Section "AD"

    # 4662 can provide directory-access evidence, but only if suitable
    # Directory Service Access auditing and object SACLs were configured.
    $adDsAccessRows = [System.Collections.Generic.List[object]]::new()
    try {
        foreach($evt in @(Get-ForensicWinEvent -LogName Security -ProviderName Microsoft-Windows-Security-Auditing -Id 4662 -MaxEvents 2000)){
            $adDsAccessRows.Add([PSCustomObject]@{ Time=Format-ForensicEventTime $evt.TimeCreated; EventId=$evt.Id; RecordId=$evt.RecordId; Xml=$evt.ToXml() })
        }
    } catch { Write-ForensicLog "[!] Directory Service Access event collection failed" -Level WARN -Section "AD" -Detail $_.Exception.Message }
    if($adDsAccessRows.Count){ $adDsAccessRows | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$ADArtifactsRoot\directory-service-access-4662.json" -Encoding UTF8 }
    $AD_DSAccessStatus = if($adDsAccessRows.Count){
        "Collected $($adDsAccessRows.Count) event(s); full XML: investigation\ad\directory-service-access-4662.json"
    } else {
        "No 4662 events returned. Directory Service Access auditing and matching SACLs must be configured for these events to exist."
    }

    # ---------------------------------------------------------------------
    # AD.3 — Privileged group membership
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Enumerating privileged AD group membership" -Level INFO -Section "AD"

    function Get-NetGroupMembersDomain {
        param([string]$GroupName)

        $output = & net group "$GroupName" /domain 2>$null
        if(-not $output){ return @() }

        $members  = [System.Collections.Generic.List[string]]::new()
        $inMembers = $false
        foreach($line in $output){
            if($line -match '^-+$'){ $inMembers = $true; continue }
            if($inMembers){
                if([string]::IsNullOrWhiteSpace($line) -or $line -match 'The command completed successfully'){ break }
                ($line -split '\s{2,}') | Where-Object { $_ } | ForEach-Object { $members.Add($_.Trim()) }
            }
        }
        return $members
    }

    $privilegedGroups = @('Domain Admins','Enterprise Admins','Schema Admins','Administrators','Backup Operators','Account Operators','Server Operators','Print Operators')
    $privGroupMembers = [System.Collections.Generic.List[object]]::new()

    foreach($grp in $privilegedGroups){
        foreach($member in (Get-NetGroupMembersDomain -GroupName $grp)){
            $privGroupMembers.Add([PSCustomObject]@{ Group = $grp; Member = $member })
        }
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $privGroupMembers) {
        $Evidence.Add(@{ group = $item.Group; member = $item.Member })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-priv-groups" -Evidence $Evidence


    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\priv-groups-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($privGroupMembers.Count -gt 0){
        foreach($item in $privGroupMembers){
            [void]$sb.Append("<tr><td>$(Encode-Cell $item.Group)</td><td>$(Encode-Cell $item.Member)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='2' style='text-align:center;color:#e67e22;'>No members enumerated — 'net group /domain' may have failed or returned no data</td></tr>")
    }
    $AD_PrivGroupsFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # AD.4 — KRBTGT account age
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Checking KRBTGT account password age" -Level INFO -Section "AD"

    $krbtgtPwdLastSet = $null
    try{
        $krbtgtInfo = & net user krbtgt /domain 2>$null
        $line = $krbtgtInfo | Where-Object { $_ -match 'Password last set' } | Select-Object -First 1
        if($line -match 'Password last set\s+(.+)$'){
            $raw = $matches[1].Trim()
            $parsedDate = [datetime]::MinValue
            if([datetime]::TryParse($raw, [ref]$parsedDate)){
                $krbtgtPwdLastSet = $parsedDate
            }
        }
    }
    catch{}

    $krbtgtAgeDays = if($krbtgtPwdLastSet){ [Math]::Round(((Get-Date) - $krbtgtPwdLastSet).TotalDays, 1) } else { $null }
    $krbtgtRisk    = if($null -eq $krbtgtAgeDays){ "Unknown" } elseif($krbtgtAgeDays -gt 180){ "High — password older than 180 days" } else { "Low" }

    # Capped at 55 (Medium), not 85 (Critical) — per policy, an aged KRBTGT
    # password is not a confirmed IOC match or a high-severity Sigma match,
    # so it can't be allowed to read Critical/High regardless of how
    # legitimately concerning it is on its own.
    $krbtgtScoreOverride = $(if($krbtgtRisk -like "High*"){55}elseif($krbtgtRisk -eq "Unknown"){40}else{15})
    $Evidence = [System.Collections.Generic.List[object]]::new()
    $Evidence.Add(@{
        password_last_set = $(if($krbtgtPwdLastSet){ $krbtgtPwdLastSet.ToString("o") } else { "Unknown" })
        age_days           = $(if($null -ne $krbtgtAgeDays){ "$krbtgtAgeDays" } else { "Unknown" })
        risk               = $krbtgtRisk
    })
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-krbtgt" -Evidence $Evidence -ScoreOverride $krbtgtScoreOverride `
        -ReasoningOverride @("KRBTGT password age directly bounds how long a forged Golden Ticket built from a stolen KRBTGT hash remains valid.", "Measured age: $(if($null -ne $krbtgtAgeDays){"$krbtgtAgeDays days"}else{"unknown"}) ($krbtgtRisk)")

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\krbtgt-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Password Last Set</div><div class='kv-list-v'>$(Encode-Cell $(if($krbtgtPwdLastSet){$krbtgtPwdLastSet}else{'Unknown'}))</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Age (days)</div><div class='kv-list-v'>$(Encode-Cell $(if($null -ne $krbtgtAgeDays){$krbtgtAgeDays}else{'Unknown'}))</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Risk</div><div class='kv-list-v'>$(Encode-Cell $krbtgtRisk)</div></div>")
    $AD_KrbtgtFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # AD.5 — Password policy, FSMO roles, LDAP/SMB signing (cheap wins)
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Collecting domain password policy and FSMO role owners" -Level INFO -Section "AD"

    $sb = New-Object System.Text.StringBuilder
    try{
        $pwdPolicyOutput = & net accounts /domain 2>$null
        if($pwdPolicyOutput){
            foreach($line in $pwdPolicyOutput){
                if($line -match '^(.+?):\s+(.+)$'){
                    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>$(Encode-Cell $matches[1].Trim())</div><div class='kv-list-v'>$(Encode-Cell $matches[2].Trim())</div></div>")
                }
            }
        }
    }
    catch{}
    if($sb.Length -eq 0){ [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-v' style='color:#e67e22;'>Could not retrieve domain password policy ('net accounts /domain' failed)</div></div>") }
    $AD_PwdPolicyFragment = $sb.ToString()

    $sb = New-Object System.Text.StringBuilder
    try{
        $fsmoOutput = & netdom query fsmo 2>$null
        if($fsmoOutput){
            foreach($line in $fsmoOutput){
                if($line -match '^(.+?master.*?)\s{2,}(\S.+)$'){
                    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>$(Encode-Cell $matches[1].Trim())</div><div class='kv-list-v'>$(Encode-Cell $matches[2].Trim())</div></div>")
                }
            }
        }
    }
    catch{}
    if($sb.Length -eq 0){ [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-v' style='color:#e67e22;'>Could not retrieve FSMO role owners ('netdom query fsmo' failed)</div></div>") }
    $AD_FSMOFragment = $sb.ToString()

    Write-ForensicLog "[*] Checking LDAP and SMB signing configuration" -Level INFO -Section "AD"

    $ldapIntegrity       = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LDAPServerIntegrity" -ErrorAction SilentlyContinue).LDAPServerIntegrity
    $ldapChannelBinding  = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LdapEnforceChannelBinding" -ErrorAction SilentlyContinue).LdapEnforceChannelBinding
    $smbSigningRequired  = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" -Name "RequireSecuritySignature" -ErrorAction SilentlyContinue).RequireSecuritySignature

    $ldapIntegrityText = switch($ldapIntegrity){ 2 {"Require signing (secure)"} 1 {"None (insecure — unsigned LDAP allowed)"} default {"Not configured (default = None, insecure)"} }
    $channelBindingText = switch($ldapChannelBinding){ 2 {"Always (secure)"} 1 {"When supported"} 0 {"Never (insecure)"} default {"Not configured (default = disabled, insecure)"} }
    $smbSigningText = switch($smbSigningRequired){ 1 {"Required (secure)"} 0 {"Not required (insecure — relay risk)"} default {"Not configured (default = not required, insecure)"} }

    $Evidence = [System.Collections.Generic.List[object]]::new()
    $Evidence.Add(@{
        ldap_server_integrity = $ldapIntegrityText
        ldap_channel_binding  = $channelBindingText
        smb_signing           = $smbSigningText
    })
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-ldap-smb-signing" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\ldap-smb-signing-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>LDAP Server Integrity (Signing)</div><div class='kv-list-v'>$(Encode-Cell $ldapIntegrityText)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>LDAP Channel Binding</div><div class='kv-list-v'>$(Encode-Cell $channelBindingText)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>SMB Signing</div><div class='kv-list-v'>$(Encode-Cell $smbSigningText)</div></div>")
    $AD_LDAPSigningFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # AD.6 — SPNs / Kerberoasting candidates, AD.7 — Delegation, AD.8 — DCSync
    # (all via ADSI/LDAP — gracefully skipped if LDAP is unreachable)
    # ---------------------------------------------------------------------
    $AD_SPNFragment        = "<tr><td colspan='6' style='text-align:center;color:#e67e22;'>LDAP query unavailable — skipped</td></tr>"
    $AD_DelegationFragment = "<tr><td colspan='4' style='text-align:center;color:#e67e22;'>LDAP query unavailable — skipped</td></tr>"
    $AD_DCSyncFragment     = "<tr><td colspan='3' style='text-align:center;color:#e67e22;'>dsacls query unavailable — skipped</td></tr>"

    if($adDomainDN){

        try{ Add-Type -AssemblyName System.DirectoryServices -ErrorAction SilentlyContinue } catch{}

        # --- AD.6 SPN enumeration / Kerberoasting candidates ---
        Write-ForensicLog "[*] Enumerating Service Principal Names (Kerberoasting exposure)" -Level INFO -Section "AD"

        $spnRows = [System.Collections.Generic.List[object]]::new()
        try{
            $searcher = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$adDomainDN")
            $searcher.Filter     = "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))"
            $searcher.PageSize   = 1000
            [void]$searcher.PropertiesToLoad.AddRange(@('sAMAccountName','servicePrincipalName','adminCount','userAccountControl'))
            $spnResults = $searcher.FindAll()

            foreach($r in $spnResults){
                $props   = $r.Properties
                $uac     = if($props['useraccountcontrol'].Count -gt 0){ [int]$props['useraccountcontrol'][0] } else { 0 }
                $pwdNeverExpires = (($uac -band 0x10000) -ne 0)
                $accountDisabled = (($uac -band 0x2) -ne 0)
                $isPrivileged    = ($props['admincount'].Count -gt 0 -and [int]$props['admincount'][0] -eq 1)
                $spns = @($props['serviceprincipalname'])

                $spnRows.Add([PSCustomObject]@{
                    SamAccountName   = "$($props['samaccountname'])"
                    SPNs             = ($spns -join ", ")
                    Privileged       = $isPrivileged
                    PasswordNeverExpires = $pwdNeverExpires
                    Disabled         = $accountDisabled
                })
            }
            $spnResults.Dispose()
            $searcher.Dispose()
        }
        catch{
            Write-ForensicLog "[!] SPN enumeration failed: $($_.Exception.Message)" -Level WARN -Section "AD"
        }

                $Evidence = [System.Collections.Generic.List[object]]::new()
        foreach ($row in $spnRows) {
            $Evidence.Add(@{
                sam_account_name        = $row.SamAccountName
                spns                    = $row.SPNs
                privileged               = "$($row.Privileged)"
                password_never_expires   = "$($row.PasswordNeverExpires)"
                disabled                 = "$($row.Disabled)"
            })
        }
        $Finding = New-ForensicatorFinding -ArtifactKey "ad-spn" -Evidence $Evidence

        $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\spn-finding.json"
        $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

        if($spnRows.Count -gt 0){
            $sb = New-Object System.Text.StringBuilder
            foreach($row in $spnRows){
                $rowStyle = if($row.Privileged){ " style='background-color:#3a1a1a;'" } else { "" }
                [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $row.SamAccountName)</td><td>$(Encode-Cell $row.SPNs)</td><td>$(Encode-Cell $row.Privileged)</td><td>$(Encode-Cell $row.PasswordNeverExpires)</td><td>$(Encode-Cell $row.Disabled)</td></tr>")
            }
            $AD_SPNFragment = $sb.ToString()
        }
        else{
            $AD_SPNFragment = "<tr><td colspan='5' style='text-align:center;color:#27ae60;'>No user accounts with Service Principal Names found</td></tr>"
        }

        # --- AD.7 Kerberos delegation (unconstrained / constrained / RBCD) ---
        Write-ForensicLog "[*] Enumerating Kerberos delegation configuration" -Level INFO -Section "AD"

        $delegationRows = [System.Collections.Generic.List[object]]::new()
        try{
            $searcher = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$adDomainDN")
            $searcher.Filter   = "(&(|(objectCategory=person)(objectCategory=computer))(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*)))"
            $searcher.PageSize = 1000
            [void]$searcher.PropertiesToLoad.AddRange(@('sAMAccountName','userAccountControl','msDS-AllowedToDelegateTo','objectCategory'))
            $delegResults = $searcher.FindAll()

            foreach($r in $delegResults){
                $props = $r.Properties
                $uac   = if($props['useraccountcontrol'].Count -gt 0){ [int]$props['useraccountcontrol'][0] } else { 0 }

                $types = [System.Collections.Generic.List[string]]::new()
                if(($uac -band 0x80000) -ne 0){ [void]$types.Add("Unconstrained") }
                if(($uac -band 0x1000000) -ne 0){ [void]$types.Add("Constrained (protocol transition)") }
                if($props['msds-allowedtodelegateto'].Count -gt 0){ [void]$types.Add("Constrained") }
                if($r.Properties.PropertyNames -contains 'msds-allowedtoactonbehalfofotheridentity'){ [void]$types.Add("Resource-Based Constrained Delegation") }

                $delegationRows.Add([PSCustomObject]@{
                    SamAccountName = "$($props['samaccountname'])"
                    ObjectType     = ("$($props['objectcategory'])" -replace '^CN=([^,]+),.*$','$1')
                    DelegationType = ($types -join ", ")
                    AllowedTo      = ($props['msds-allowedtodelegateto'] -join ", ")
                })
            }
            $delegResults.Dispose()
            $searcher.Dispose()
        }
        catch{
            Write-ForensicLog "[!] Delegation enumeration failed: $($_.Exception.Message)" -Level WARN -Section "AD"
        }

                $Evidence = [System.Collections.Generic.List[object]]::new()
        foreach ($row in $delegationRows) {
            $Evidence.Add(@{
                sam_account_name = $row.SamAccountName
                object_type      = $row.ObjectType
                delegation_type  = $row.DelegationType
                allowed_to       = $row.AllowedTo
            })
        }
        $Finding = New-ForensicatorFinding -ArtifactKey "ad-delegation" -Evidence $Evidence

        $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\delegation-finding.json"
        $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

        if($delegationRows.Count -gt 0){
            $sb = New-Object System.Text.StringBuilder
            foreach($row in $delegationRows){
                $rowStyle = if($row.DelegationType -match 'Unconstrained'){ " style='background-color:#3a1a1a;'" } else { "" }
                [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $row.SamAccountName)</td><td>$(Encode-Cell $row.ObjectType)</td><td>$(Encode-Cell $row.DelegationType)</td><td>$(Encode-Cell $row.AllowedTo)</td></tr>")
            }
            $AD_DelegationFragment = $sb.ToString()
        }
        else{
            $AD_DelegationFragment = "<tr><td colspan='4' style='text-align:center;color:#27ae60;'>No accounts configured for Kerberos delegation</td></tr>"
        }

        # --- AD.8 DCSync rights (Replicating Directory Changes / All) ---
        Write-ForensicLog "[*] Checking for DCSync rights on the domain object" -Level INFO -Section "AD"

        $expectedDCSyncPrincipals = @(
            'ENTERPRISE DOMAIN CONTROLLERS', 'DOMAIN ADMINS', 'ENTERPRISE ADMINS',
            'ADMINISTRATORS', 'SYSTEM', 'DOMAIN CONTROLLERS'
        )
        $dcSyncRows = [System.Collections.Generic.List[object]]::new()

        try{
            $dsaclsOutput = & dsacls "$adDomainDN" 2>$null
            foreach($line in $dsaclsOutput){
                if($line -match 'Replicating Directory Changes'){
                    $aceType  = "Unknown"
                    $principal = $line.Trim()
                    if($line -match '^\s*(Allow|Deny)\s+(.*?)\s{2,}'){
                        $aceType   = $matches[1]
                        $principal = $matches[2].Trim()
                    }

                    $rightText = if($line -match 'Replicating Directory Changes All'){ "Replicating Directory Changes All" }
                                 elseif($line -match 'Replicating Directory Changes In Filtered Set'){ "Replicating Directory Changes In Filtered Set" }
                                 else{ "Replicating Directory Changes" }

                    $principalUpper = $principal.ToUpperInvariant()
                    $isExpected = $false
                    foreach($expected in $expectedDCSyncPrincipals){
                        if($principalUpper -like "*$expected*"){ $isExpected = $true; break }
                    }

                    $dcSyncRows.Add([PSCustomObject]@{
                        AceType   = $aceType
                        Principal = $principal
                        Right     = $rightText
                        Expected  = $isExpected
                    })
                }
            }
        }
        catch{
            Write-ForensicLog "[!] dsacls query failed: $($_.Exception.Message)" -Level WARN -Section "AD"
        }

                $Evidence = [System.Collections.Generic.List[object]]::new()
        foreach ($row in $dcSyncRows) {
            $Evidence.Add(@{
                ace_type  = $row.AceType
                principal = $row.Principal
                right     = $row.Right
                expected  = "$($row.Expected)"
            })
        }
        $Finding = New-ForensicatorFinding -ArtifactKey "ad-dcsync" -Evidence $Evidence

        $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\dcsync-finding.json"
        $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

        if($dcSyncRows.Count -gt 0){
            $sb = New-Object System.Text.StringBuilder
            foreach($row in $dcSyncRows){
                $rowStyle = if(-not $row.Expected -and $row.AceType -eq "Allow"){ " style='background-color:#3a1a1a;'" } else { "" }
                [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $row.AceType)</td><td>$(Encode-Cell $row.Principal)</td><td>$(Encode-Cell $row.Right)</td><td>$(Encode-Cell $(if($row.Expected){'Standard'}else{'Review'}))</td></tr>")
            }
            $AD_DCSyncFragment = $sb.ToString()
        }
        else{
            $AD_DCSyncFragment = "<tr><td colspan='4' style='text-align:center;color:#e67e22;'>Could not enumerate DCSync rights — dsacls may have failed or returned no matching ACEs</td></tr>"
        }
    }

    # ---------------------------------------------------------------------
    # AD.9 — DC-specific Security & Kerberos events, directory object changes
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Collecting DC-specific privileged/Kerberos security events" -Level INFO -Section "AD"

    $adPrivEventIds = @(4648, 4672, 4735, 4738, 4742, 4756, 4768, 4769, 4771, 4776, 4781)
    $adPrivEvents = [System.Collections.Generic.List[object]]::new()
    try{
        $events = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $adPrivEventIds -MaxEvents 2000
        foreach($evt in $events){
            $xml  = ([xml]$evt.ToXml()).Event
            $data = @{}
            foreach($node in @($xml.EventData.Data)){
                if($node.Name){ $data[[string]$node.Name] = [string]$node.'#text' }
            }
            $adPrivEvents.Add([PSCustomObject]@{
                Time     = Format-ForensicEventTime $evt.TimeCreated
                EventId  = $evt.Id
                User     = Get-ADFirstNonNull @($data["TargetUserName"], $data["SubjectUserName"])
                Detail   = Get-ADFirstNonNull @($data["ServiceName"], $data["TargetSid"], $data["PrivilegeList"], $data["TargetDomainName"])
            })
        }
    }
    catch{
        Write-ForensicLog "[!] Failed to collect AD privileged/Kerberos events: $($_.Exception.Message)" -Level WARN -Section "AD"
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $adPrivEvents) {
        $Evidence.Add(@{ time = "$($row.Time)"; event_id = "$($row.EventId)"; user = $row.User; detail = $row.Detail })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-priv-events" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\priv-events-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($adPrivEvents.Count -gt 0){
        foreach($row in $adPrivEvents){
            [void]$sb.Append("<tr><td>$(Encode-Cell $row.Time)</td><td>$(Encode-Cell $row.EventId)</td><td>$(Encode-Cell $row.User)</td><td>$(Encode-Cell $row.Detail)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='4' style='text-align:center;color:#27ae60;'>No matching events in the configured lookback window</td></tr>")
    }
    $AD_PrivEventsFragment = $sb.ToString()

    Write-ForensicLog "[*] Collecting directory object change events" -Level INFO -Section "AD"

    $adObjEventIds = @(5136, 5137, 5139, 5141)
    $adObjEvents = [System.Collections.Generic.List[object]]::new()
    try{
        $events = Get-ForensicWinEvent -LogName 'Security' -ProviderName 'Microsoft-Windows-Security-Auditing' -Id $adObjEventIds -MaxEvents 2000
        foreach($evt in $events){
            $xml  = ([xml]$evt.ToXml()).Event
            $data = @{}
            foreach($node in @($xml.EventData.Data)){
                if($node.Name){ $data[[string]$node.Name] = [string]$node.'#text' }
            }
            $adObjEvents.Add([PSCustomObject]@{
                Time       = Format-ForensicEventTime $evt.TimeCreated
                EventId    = $evt.Id
                SubjectUser = $data["SubjectUserName"]
                ObjectDN   = Get-ADFirstNonNull @($data["ObjectDN"], $data["ObjectName"])
                Class      = $data["ObjectClass"]
            })
        }
    }
    catch{
        Write-ForensicLog "[!] Failed to collect directory object change events: $($_.Exception.Message)" -Level WARN -Section "AD"
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $adObjEvents) {
        $Evidence.Add(@{ time = "$($row.Time)"; event_id = "$($row.EventId)"; subject_user = $row.SubjectUser; object_dn = $row.ObjectDN; class = $row.Class })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-object-changes" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\object-changes-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($adObjEvents.Count -gt 0){
        foreach($row in $adObjEvents){
            [void]$sb.Append("<tr><td>$(Encode-Cell $row.Time)</td><td>$(Encode-Cell $row.EventId)</td><td>$(Encode-Cell $row.SubjectUser)</td><td>$(Encode-Cell $row.ObjectDN)</td><td>$(Encode-Cell $row.Class)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='5' style='text-align:center;color:#27ae60;'>No directory object change events found (Audit Directory Service Changes may not be enabled)</td></tr>")
    }
    $AD_ObjectChangesFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # AD.10 — WMI permanent event subscriptions (DC persistence)
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Checking for WMI permanent event subscriptions" -Level INFO -Section "AD"

    $wmiSubs = [System.Collections.Generic.List[object]]::new()
    try{
        $filters   = @(Get-CimInstance -Namespace root\subscription -Class __EventFilter -ErrorAction Stop)
        $consumers = @(Get-CimInstance -Namespace root\subscription -Class __EventConsumer -ErrorAction SilentlyContinue)

        foreach($f in $filters){
            $wmiSubs.Add([PSCustomObject]@{ Type = "EventFilter"; Name = "$($f.Name)"; Detail = "$($f.Query)" })
        }
        foreach($c in $consumers){
            $detail = if($c.CommandLineTemplate){ "$($c.CommandLineTemplate)" } elseif($c.ScriptText){ "$($c.ScriptText)" } else { "" }
            $wmiSubs.Add([PSCustomObject]@{ Type = "EventConsumer"; Name = "$($c.Name)"; Detail = $detail })
        }
    }
    catch{
        Write-ForensicLog "[!] Could not enumerate WMI event subscriptions: $($_.Exception.Message)" -Level WARN -Section "AD"
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $wmiSubs) {
        $Evidence.Add(@{ type = $row.Type; name = $row.Name; detail = $row.Detail })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-wmi-subs" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\wmi-subs-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($wmiSubs.Count -gt 0){
        foreach($row in $wmiSubs){
            [void]$sb.Append("<tr style='background-color:#3a1a1a;'><td>$(Encode-Cell $row.Type)</td><td>$(Encode-Cell $row.Name)</td><td>$(Encode-Cell $row.Detail)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No permanent WMI event subscriptions found</td></tr>")
    }
    $AD_WMISubsFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # AD.11 — Known attacker-tool process cross-check (reuses already
    # collected process list — no re-collection needed)
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Cross-checking running processes for known AD attack tooling" -Level INFO -Section "AD"

    # No hardcoded fallback here either — same reasoning as the SYSVOL
    # keyword list above. Populate ad.known_attack_tool_names in
    # config.json to enable this cross-check.
    $knownBadToolNames = @()
    if($null -ne $adConfig -and $null -ne $adConfig.known_attack_tool_names){
        $configuredToolNames = ConvertTo-ConfigStringArray $adConfig.known_attack_tool_names
        if($configuredToolNames.Count -gt 0){ $knownBadToolNames = $configuredToolNames }
    }
    if($knownBadToolNames.Count -eq 0){
        Write-ForensicLog "[i] No ad.known_attack_tool_names configured in config.json — process cross-check running with 0 tool names to match" -Level INFO -Section "AD"
    }

    $suspiciousDCProcesses = @($ProcessFragment | Where-Object {
        $procName = "$($_.Name)".ToLower()
        $procPath = "$($_.ExecutablePath)".ToLower()
        $hit = $false
        foreach($tool in $knownBadToolNames){
            if($procName -like "*$tool*" -or $procPath -like "*$tool*"){ $hit = $true; break }
        }
        $hit
    })

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($proc in $suspiciousDCProcesses) {
        $Evidence.Add(@{
            name             = $proc.Name
            pid              = "$($proc.PID)"
            executable_path  = $proc.ExecutablePath
            command_line     = $proc.CommandLine
        })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "ad-suspicious-proc" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ad\suspicious-proc-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($suspiciousDCProcesses.Count -gt 0){
        foreach($proc in $suspiciousDCProcesses){
            [void]$sb.Append("<tr style='background-color:#3a1a1a;'><td>$(Encode-Cell $proc.Name)</td><td>$(Encode-Cell $proc.PID)</td><td class='path-cell'>$(Encode-Cell $proc.ExecutablePath)</td><td class='cmd-cell'>$(Encode-Cell $proc.CommandLine)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='4' style='text-align:center;color:#27ae60;'>No known AD attack tooling found in the running process list</td></tr>")
    }
    $AD_SuspiciousProcFragment = $sb.ToString()

    $AD_TrustFragment = "<tr><td colspan='4'>No trust objects found or LDAP query unavailable</td></tr>"
    if($adTrustRows.Count){
        $sb = New-Object System.Text.StringBuilder
        foreach($row in $adTrustRows){ [void]$sb.Append("<tr><td>$(Encode-Cell $row.Partner)</td><td>$(Encode-Cell $row.Direction)</td><td>$(Encode-Cell $row.Type)</td><td>$(Encode-Cell $row.WhenChanged)</td></tr>") }
        $AD_TrustFragment = $sb.ToString()
    }
    $AD_DnsFragment = "<tr><td colspan='3'>DNS Server module unavailable or no zones returned</td></tr>"
    if($adDnsZoneRows.Count){
        $sb = New-Object System.Text.StringBuilder
        foreach($row in $adDnsZoneRows){ [void]$sb.Append("<tr><td>$(Encode-Cell $row.ZoneName)</td><td>$(Encode-Cell $row.ZoneType)</td><td>$(Encode-Cell $row.IsDsIntegrated)</td></tr>") }
        $AD_DnsFragment = $sb.ToString()
    }
    $AD_CriticalACLFragment = "<tr><td colspan='4'>No candidate write/control ACEs returned; this is not a definitive clean bill of health</td></tr>"
    if($adCriticalAclRows.Count){
        $sb = New-Object System.Text.StringBuilder
        foreach($row in $adCriticalAclRows){ [void]$sb.Append("<tr><td>$(Encode-Cell $row.Object)</td><td>$(Encode-Cell $row.Principal)</td><td>$(Encode-Cell $row.Rights)</td><td>$(Encode-Cell $row.Inherited)</td></tr>") }
        $AD_CriticalACLFragment = $sb.ToString()
    }
    $AD_ADCSFragment = if($adcsInstalled){
        if($adcsAuthorityRows.Count){
            $sb = New-Object System.Text.StringBuilder
            foreach($row in $adcsAuthorityRows){ [void]$sb.Append("<tr><td>$(Encode-Cell $row.Name)</td><td>$(Encode-Cell $row.Host)</td><td>$(Encode-Cell $row.Templates)</td><td>$(Encode-Cell $row.WhenChanged)</td></tr>") }
            $sb.ToString()
        } else { "<tr><td colspan='4'>Certificate Services detected, but no enterprise CA objects were returned</td></tr>" }
    } else { "<tr><td colspan='4'>AD CS Certification Authority service not installed on this DC</td></tr>" }
    $AD_ADCSStatus = "Installed: $adcsInstalled | authorities: $($adcsAuthorityRows.Count) | templates: $($adcsTemplateRows.Count) | request/issue events: $($adcsEventRows.Count)"
    $AD_ReplicationFragment = "<tr><td>No repadmin output. Check that repadmin.exe is installed and accessible.</td></tr>"
    if($adReplicationText.Count){
        $sb = New-Object System.Text.StringBuilder
        foreach($line in ($adReplicationText | Select-Object -First 80)){ [void]$sb.Append("<tr><td><pre>$(Encode-Cell $line)</pre></td></tr>") }
        $AD_ReplicationFragment = $sb.ToString()
    }

    # ---------------------------------------------------------------------
    # Build sidebar entry + full view section
    # ---------------------------------------------------------------------
    $AD_SidebarHtml = @"

  <div class="sb-divider"></div>

  <div class="sb-section">
    <div class="sb-label">Active Directory</div>
    <div class="sb-link" onclick="nav('ad')">
      <i class="sb-icon">🏛</i> Active Directory
    </div>
  </div>
"@

    $AD_ViewHtml = @"
<div class="view" id="view-ad">

  <div class="view-header">
    <div>
      <div class="view-title">Active Directory</div>
      <div class="view-sub">Domain Controller detected — AD-specific checks (NTDS, SYSVOL, privileged groups, Kerberos, DCSync, persistence)</div>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🏛 Domain Controller Overview</div></div>
      <div class="kv-list">$AD_DCInfoFragment</div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🔑 KRBTGT Account</div></div>
      <div class="kv-list">$AD_KrbtgtFragment</div>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🔒 Domain Password Policy</div></div>
      <div class="kv-list">$AD_PwdPolicyFragment</div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">👑 FSMO Role Owners</div></div>
      <div class="kv-list">$AD_FSMOFragment</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🔏 LDAP / SMB Signing</div></div>
    <div class="kv-list">$AD_LDAPSigningFragment</div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">💾 NTDS Database Metadata <span class="panel-count" id="ad-ntds-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>File</th><th>Path</th><th>Size (MB)</th><th>Created</th><th>Modified</th></tr></thead>
        <tbody id="ad-ntds-tbody">$AD_NTDSFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">📜 SYSVOL Script Analysis <span class="panel-count" id="ad-sysvol-count">0</span></div></div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, keyword match..." oninput="filterTable('ad-sysvol-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Name</th><th>Path</th><th>Extension</th><th>Size (KB)</th><th>Modified</th><th>Matched Keywords</th></tr></thead>
        <tbody id="ad-sysvol-tbody">$AD_SysvolFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">👥 Privileged Group Membership <span class="panel-count" id="ad-priv-groups-count">0</span></div></div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by group or member..." oninput="filterTable('ad-priv-groups-tbody', this.value, [0,1])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Group</th><th>Member</th></tr></thead>
        <tbody id="ad-priv-groups-tbody">$AD_PrivGroupsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🎫 Service Principal Names (Kerberoasting) <span class="panel-count" id="ad-spn-count">0</span></div></div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by account or SPN..." oninput="filterTable('ad-spn-tbody', this.value, [0,1])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Account</th><th>SPNs</th><th>Privileged (adminCount)</th><th>Password Never Expires</th><th>Disabled</th></tr></thead>
        <tbody id="ad-spn-tbody">$AD_SPNFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🔀 Kerberos Delegation <span class="panel-count" id="ad-delegation-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Account</th><th>Object Type</th><th>Delegation Type</th><th>Allowed To Delegate To</th></tr></thead>
        <tbody id="ad-delegation-tbody">$AD_DelegationFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🩸 DCSync Rights <span class="panel-count" id="ad-dcsync-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>ACE Type</th><th>Principal</th><th>Right</th><th>Status</th></tr></thead>
        <tbody id="ad-dcsync-tbody">$AD_DCSyncFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🎟 Privileged &amp; Kerberos Events <span class="panel-count" id="ad-priv-events-count">0</span></div></div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by event ID, user, detail..." oninput="filterTable('ad-priv-events-tbody', this.value, [0,1,2,3])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Time</th><th>Event ID</th><th>User</th><th>Detail</th></tr></thead>
        <tbody id="ad-priv-events-tbody">$AD_PrivEventsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🗂 Directory Object Changes <span class="panel-count" id="ad-object-changes-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Time</th><th>Event ID</th><th>Subject User</th><th>Object DN</th><th>Class</th></tr></thead>
        <tbody id="ad-object-changes-tbody">$AD_ObjectChangesFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🧬 WMI Permanent Event Subscriptions <span class="panel-count" id="ad-wmi-subs-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Type</th><th>Name</th><th>Detail</th></tr></thead>
        <tbody id="ad-wmi-subs-tbody">$AD_WMISubsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">☠ Known AD Attack Tooling <span class="panel-count" id="ad-suspicious-proc-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Name</th><th>PID</th><th>Path</th><th>Command Line</th></tr></thead>
        <tbody id="ad-suspicious-proc-tbody">$AD_SuspiciousProcFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🗂 Group Policy Inventory <span class="panel-count">$($gpoRows.Count)</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>GPO</th><th>GUID</th><th>AD Version</th><th>GPT Version</th><th>AD Changed</th><th>SYSVOL Path</th></tr></thead>
        <tbody>$AD_GPOFragment</tbody>
      </table>
    </div>
    <div class="kv-list">
      <div class="kv-list-row"><div class="kv-list-k">SYSVOL files inventoried</div><div class="kv-list-v">$($sysvolArtifactRows.Count); SHA-256 cap $sysvolHashCapMb MB/file; collection caps $sysvolCollectCapMb MB/file and $sysvolCollectTotalCapMb MB total; copied $([math]::Round($sysvolCollectedBytes/1MB,1)) MB</div></div>
      <div class="kv-list-row"><div class="kv-list-k">Full file inventory</div><div class="kv-list-v">artifacts\ActiveDirectory\SYSVOL and investigation\ad\sysvol-file-inventory.csv</div></div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">⚠ Group Policy Preferences Password Artifacts <span class="panel-count">$($gppPasswordRows.Count)</span></div></div>
    <div class="tbl-wrap"><table class="std"><thead><tr><th>File</th><th>Last Modified (UTC)</th><th>Finding</th></tr></thead><tbody>$AD_GPPPasswordFragment</tbody></table></div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🔐 Candidate GPO Write Permissions</div></div>
      <div class="tbl-wrap"><table class="std"><thead><tr><th>GPO</th><th>Principal</th><th>Rights</th><th>Inherited</th><th>Review</th></tr></thead><tbody>$AD_ACLFragment</tbody></table></div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🛡 Candidate Critical-Object Write Permissions</div></div>
      <div class="tbl-wrap"><table class="std"><thead><tr><th>Object DN</th><th>Principal</th><th>Rights</th><th>Inherited</th></tr></thead><tbody>$AD_CriticalACLFragment</tbody></table></div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">📜 AD CS Certificate Authorities <span class="panel-count">$($adcsAuthorityRows.Count)</span></div></div>
    <div class="kv-list"><div class="kv-list-row"><div class="kv-list-k">Collection status</div><div class="kv-list-v">$AD_ADCSStatus</div></div></div>
    <div class="tbl-wrap"><table class="std"><thead><tr><th>CA</th><th>Host</th><th>Published Templates</th><th>Changed</th></tr></thead><tbody>$AD_ADCSFragment</tbody></table></div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🔗 Domain Trusts</div></div>
      <div class="tbl-wrap"><table class="std"><thead><tr><th>Partner</th><th>Direction</th><th>Type</th><th>Changed</th></tr></thead><tbody>$AD_TrustFragment</tbody></table></div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🌐 DNS Zones</div></div>
      <div class="tbl-wrap"><table class="std"><thead><tr><th>Zone</th><th>Type</th><th>AD Integrated</th></tr></thead><tbody>$AD_DnsFragment</tbody></table></div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🔄 AD Replication Health (repadmin)</div></div>
    <div class="tbl-wrap"><table class="std"><tbody>$AD_ReplicationFragment</tbody></table></div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🧾 Directory Service Access Audit (4662)</div></div>
    <div class="kv-list"><div class="kv-list-row"><div class="kv-list-k">Status</div><div class="kv-list-v">$AD_DSAccessStatus</div></div></div>
  </div>

</div><!-- /ad -->
"@

    Write-ForensicLog "[!] Active Directory checks complete" -Level SUCCESS -Section "AD"
}
else{
    Write-ForensicLog "[!] Not a Domain Controller ($($ADDetection.Method)) — skipping Active Directory checks" -Level INFO -Section "AD"
}

#endregion



Write-ForensicLog ""

#############################################################################################################
#region   MSSQL SERVER CHECKS
#############################################################################################################

Write-ForensicLog "[*] Checking whether Microsoft SQL Server is installed" -Level INFO -Section "MSSQL"

function Test-IsMSSQLServer {

    $installed = $false
    $method    = "not detected"
    $instances = @()

    try{
        $regInstances = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL" -ErrorAction Stop
        $instances = @($regInstances.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $_.Name })
        if($instances.Count -gt 0){
            $installed = $true
            $method    = "registry (Instance Names\SQL)"
        }
    }
    catch{}

    if(-not $installed){
        $svc = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "MSSQL*" -or $_.DisplayName -like "SQL Server (*" }
        if($svc){
            $installed = $true
            $method    = "service enumeration"
        }
    }

    if($installed -and $instances.Count -eq 0){ $instances = @("MSSQLSERVER") }

    return [PSCustomObject]@{ Installed = $installed; Method = $method; Instances = $instances }
}

$MSSQLDetection = Test-IsMSSQLServer
$IsMSSQLServer  = $MSSQLDetection.Installed

$MSSQL_SidebarHtml = ""
$MSSQL_ViewHtml     = ""

if($IsMSSQLServer){

    Write-ForensicLog "[!] Microsoft SQL Server detected — running MSSQL checks" -Level SUCCESS -Section "MSSQL" -Detail "Detection method: $($MSSQLDetection.Method) | Instances: $($MSSQLDetection.Instances -join ', ')"

    New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql" | Out-Null

    $mssqlConfig = $null
    if($null -ne $configData -and $null -ne $configData.mssql){ $mssqlConfig = $configData.mssql }

    $mssqlAgentSuspiciousSubsystems = @('CmdExec','ActiveScripting','PowerShell')
    if($null -ne $mssqlConfig -and $null -ne $mssqlConfig.agent_job_suspicious_subsystems){
        $configuredSubsystems = ConvertTo-ConfigStringArray $mssqlConfig.agent_job_suspicious_subsystems
        if($configuredSubsystems.Count -gt 0){ $mssqlAgentSuspiciousSubsystems = $configuredSubsystems }
    }

    $mssqlAgentSuspiciousKeywords = @('cmd.exe','powershell','certutil','bitsadmin','-enc','-encodedcommand','downloadstring','downloadfile','iex(','xp_cmdshell','mshta','regsvr32','rundll32')
    if($null -ne $mssqlConfig -and $null -ne $mssqlConfig.agent_job_suspicious_keywords){
        $configuredKeywords = ConvertTo-ConfigStringArray $mssqlConfig.agent_job_suspicious_keywords
        if($configuredKeywords.Count -gt 0){ $mssqlAgentSuspiciousKeywords = $configuredKeywords }
    }

    # ---------------------------------------------------------------------
    # MSSQL.1 — service inventory
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Collecting SQL Server service inventory" -Level INFO -Section "MSSQL"

    $mssqlServices = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -like 'MSSQL*' -or $_.Name -like 'SQLAgent*' -or $_.Name -eq 'SQLBrowser' -or $_.Name -eq 'SQLWriter' -or $_.Name -like 'MsDtsServer*' -or $_.Name -like 'ReportServer*'
    })

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($svc in $mssqlServices) {
        $Evidence.Add(@{ name = $svc.Name; display_name = $svc.DisplayName; state = $svc.State; start_mode = $svc.StartMode; start_name = $svc.StartName })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "mssql-services" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql\services-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($mssqlServices.Count -gt 0){
        foreach($svc in $mssqlServices){
            $rowStyle = if($svc.StartName -match 'LocalSystem|NT AUTHORITY\\SYSTEM'){ " style='background-color:#3a2a1a;'" } else { "" }
            [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $svc.Name)</td><td>$(Encode-Cell $svc.DisplayName)</td><td>$(Encode-Cell $svc.State)</td><td>$(Encode-Cell $svc.StartMode)</td><td>$(Encode-Cell $svc.StartName)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='5' style='text-align:center;color:#e67e22;'>No SQL Server services enumerated</td></tr>")
    }
    $MSSQL_ServicesFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # sqlcmd discovery — every subsequent check needs this
    # ---------------------------------------------------------------------
    $sqlcmdPath = $null
    $sqlcmdCmd  = Get-Command sqlcmd.exe -ErrorAction SilentlyContinue
    if($sqlcmdCmd){ $sqlcmdPath = $sqlcmdCmd.Source }
    if(-not $sqlcmdPath){
        $sqlcmdCandidates = @(Get-ChildItem "C:\Program Files\Microsoft SQL Server\*\Tools\Binn\SQLCMD.EXE" -ErrorAction SilentlyContinue) +
                            @(Get-ChildItem "C:\Program Files (x86)\Microsoft SQL Server\*\Tools\Binn\SQLCMD.EXE" -ErrorAction SilentlyContinue)
        if($sqlcmdCandidates.Count -gt 0){ $sqlcmdPath = $sqlcmdCandidates[0].FullName }
    }

    function Invoke-MSSQLQuery {
        param([string]$ServerInstance, [string]$Query)

        if(-not $sqlcmdPath){ return @() }
        try{
            $sep    = [char]0x1F
            $output = & $sqlcmdPath -S $ServerInstance -E -Q $Query -h -1 -W -s "$sep" -b 2>$null
            if($LASTEXITCODE -ne 0){ return @() }
            return @($output | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        catch{ return @() }
    }

    function Get-MSSQLServerInstance {
        param([string]$InstanceName)
        if($InstanceName -eq "MSSQLSERVER"){ return $env:COMPUTERNAME }
        return "$env:COMPUTERNAME\$InstanceName"
    }

    if(-not $sqlcmdPath){
        Write-ForensicLog "[!] sqlcmd.exe not found — skipping SQL-query-based checks (xp_cmdshell, CLR, OLE Automation, sysadmin, linked servers, trustworthy DBs, agent jobs, sa account, logins)" -Level WARN -Section "MSSQL"
    }

    $mssqlConfigRows      = [System.Collections.Generic.List[object]]::new()
    $mssqlSysadminRows    = [System.Collections.Generic.List[object]]::new()
    $mssqlLinkedRows      = [System.Collections.Generic.List[object]]::new()
    $mssqlTrustworthyRows = [System.Collections.Generic.List[object]]::new()
    $mssqlAgentJobRows    = [System.Collections.Generic.List[object]]::new()
    $mssqlSaRows          = [System.Collections.Generic.List[object]]::new()
    $mssqlLoginRows       = [System.Collections.Generic.List[object]]::new()

    if($sqlcmdPath){
        foreach($instanceName in $MSSQLDetection.Instances){

            $serverInstance = Get-MSSQLServerInstance -InstanceName $instanceName
            Write-ForensicLog "[*] Querying SQL Server instance $instanceName" -Level INFO -Section "MSSQL"

            # --- dangerous configuration options ---
            $xpCmdshellOut    = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT value_in_use FROM sys.configurations WHERE name = 'xp_cmdshell';"
            $oleAutomationOut = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT value_in_use FROM sys.configurations WHERE name = 'Ole Automation Procedures';"
            $clrEnabledOut    = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT value_in_use FROM sys.configurations WHERE name = 'clr enabled';"

            $mssqlConfigRows.Add([PSCustomObject]@{
                Instance      = $instanceName
                XpCmdshell    = $(if($xpCmdshellOut.Count -gt 0){ $(if($xpCmdshellOut[0].Trim() -eq "1"){"Enabled"}else{"Disabled"}) } else { "Unknown" })
                OleAutomation = $(if($oleAutomationOut.Count -gt 0){ $(if($oleAutomationOut[0].Trim() -eq "1"){"Enabled"}else{"Disabled"}) } else { "Unknown" })
                ClrEnabled    = $(if($clrEnabledOut.Count -gt 0){ $(if($clrEnabledOut[0].Trim() -eq "1"){"Enabled"}else{"Disabled"}) } else { "Unknown" })
            })

            # --- sysadmin role members ---
            $sysadminOut = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT name FROM sys.server_principals WHERE IS_SRVROLEMEMBER('sysadmin', name) = 1 AND type IN ('S','U','G');"
            foreach($login in $sysadminOut){
                $mssqlSysadminRows.Add([PSCustomObject]@{ Instance = $instanceName; Login = $login.Trim() })
            }

            # --- linked servers ---
            $linkedOut = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT name + CHAR(31) + ISNULL(product,'') + CHAR(31) + ISNULL(provider,'') + CHAR(31) + ISNULL(data_source,'') FROM sys.servers WHERE is_linked = 1;"
            foreach($row in $linkedOut){
                $parts = $row -split [char]31
                $mssqlLinkedRows.Add([PSCustomObject]@{
                    Instance   = $instanceName
                    Name       = $(if($parts.Count -gt 0){$parts[0]}else{""})
                    Product    = $(if($parts.Count -gt 1){$parts[1]}else{""})
                    Provider   = $(if($parts.Count -gt 2){$parts[2]}else{""})
                    DataSource = $(if($parts.Count -gt 3){$parts[3]}else{""})
                })
            }

            # --- trustworthy databases ---
            $trustworthyOut = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT name FROM sys.databases WHERE is_trustworthy_on = 1;"
            foreach($db in $trustworthyOut){
                $mssqlTrustworthyRows.Add([PSCustomObject]@{ Instance = $instanceName; Database = $db.Trim() })
            }

            # --- SQL Agent jobs with risky step subsystems (CmdExec/ActiveScripting/PowerShell) ---
            $subsystemList = ($mssqlAgentSuspiciousSubsystems | ForEach-Object { "'$($_)'" }) -join ","
            $agentJobsOut  = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT j.name + CHAR(31) + s.step_name + CHAR(31) + s.subsystem + CHAR(31) + ISNULL(s.command,'') FROM msdb.dbo.sysjobs j JOIN msdb.dbo.sysjobsteps s ON j.job_id = s.job_id WHERE s.subsystem IN ($subsystemList);"
            foreach($row in $agentJobsOut){
                $parts   = $row -split [char]31
                $command = $(if($parts.Count -gt 3){$parts[3]}else{""})
                $matchedKeywords = [System.Collections.Generic.List[string]]::new()
                foreach($kw in $mssqlAgentSuspiciousKeywords){
                    if($command -match [regex]::Escape($kw)){ [void]$matchedKeywords.Add($kw) }
                }
                $mssqlAgentJobRows.Add([PSCustomObject]@{
                    Instance        = $instanceName
                    JobName         = $(if($parts.Count -gt 0){$parts[0]}else{""})
                    StepName        = $(if($parts.Count -gt 1){$parts[1]}else{""})
                    Subsystem       = $(if($parts.Count -gt 2){$parts[2]}else{""})
                    Command         = $command
                    MatchedKeywords = ($matchedKeywords -join ", ")
                })
            }

            # --- sa account status ---
            $saOut = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT name + CHAR(31) + CAST(is_disabled AS VARCHAR(1)) FROM sys.sql_logins WHERE name = 'sa';"
            foreach($row in $saOut){
                $parts = $row -split [char]31
                $mssqlSaRows.Add([PSCustomObject]@{
                    Instance   = $instanceName
                    Name       = $(if($parts.Count -gt 0){$parts[0]}else{"sa"})
                    IsDisabled = $(if($parts.Count -gt 1 -and $parts[1].Trim() -eq "1"){"Yes"}else{"No"})
                })
            }

            # --- SQL logins — recency review ---
            $loginsOut = Invoke-MSSQLQuery -ServerInstance $serverInstance -Query "SET NOCOUNT ON; SELECT name + CHAR(31) + CONVERT(VARCHAR(19),create_date,120) + CHAR(31) + CONVERT(VARCHAR(19),modify_date,120) + CHAR(31) + CAST(is_disabled AS VARCHAR(1)) FROM sys.sql_logins ORDER BY modify_date DESC;"
            foreach($row in $loginsOut){
                $parts = $row -split [char]31
                $mssqlLoginRows.Add([PSCustomObject]@{
                    Instance   = $instanceName
                    Name       = $(if($parts.Count -gt 0){$parts[0]}else{""})
                    CreateDate = $(if($parts.Count -gt 1){$parts[1]}else{""})
                    ModifyDate = $(if($parts.Count -gt 2){$parts[2]}else{""})
                    IsDisabled = $(if($parts.Count -gt 3 -and $parts[3].Trim() -eq "1"){"Yes"}else{"No"})
                })
            }
        }
    }

    # --- config options finding/fragment ---
        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $mssqlConfigRows) {
        $Evidence.Add(@{ instance = $row.Instance; xp_cmdshell = $row.XpCmdshell; ole_automation_procedures = $row.OleAutomation; clr_enabled = $row.ClrEnabled })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "mssql-config" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql\config-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($mssqlConfigRows.Count -gt 0){
        foreach($row in $mssqlConfigRows){
            $rowStyle = if($row.XpCmdshell -eq "Enabled" -or $row.OleAutomation -eq "Enabled" -or $row.ClrEnabled -eq "Enabled"){ " style='background-color:#3a1a1a;'" } else { "" }
            [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $row.Instance)</td><td>$(Encode-Cell $row.XpCmdshell)</td><td>$(Encode-Cell $row.OleAutomation)</td><td>$(Encode-Cell $row.ClrEnabled)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='4' style='text-align:center;color:#e67e22;'>sqlcmd unavailable or query failed — could not check dangerous configuration options</td></tr>")
    }
    $MSSQL_ConfigFragment = $sb.ToString()

    # --- sysadmin members finding/fragment ---
        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $mssqlSysadminRows) {
        $Evidence.Add(@{ instance = $row.Instance; login = $row.Login })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "mssql-sysadmin" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql\sysadmin-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($mssqlSysadminRows.Count -gt 0){
        foreach($row in $mssqlSysadminRows){
            [void]$sb.Append("<tr><td>$(Encode-Cell $row.Instance)</td><td>$(Encode-Cell $row.Login)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='2' style='text-align:center;color:#e67e22;'>sqlcmd unavailable, query failed, or no sysadmin members found</td></tr>")
    }
    $MSSQL_SysadminFragment = $sb.ToString()

    # --- linked servers finding/fragment ---
        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $mssqlLinkedRows) {
        $Evidence.Add(@{ instance = $row.Instance; name = $row.Name; product = $row.Product; provider = $row.Provider; data_source = $row.DataSource })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "mssql-linked" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql\linked-servers-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($mssqlLinkedRows.Count -gt 0){
        foreach($row in $mssqlLinkedRows){
            [void]$sb.Append("<tr><td>$(Encode-Cell $row.Instance)</td><td>$(Encode-Cell $row.Name)</td><td>$(Encode-Cell $row.Product)</td><td>$(Encode-Cell $row.Provider)</td><td>$(Encode-Cell $row.DataSource)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='5' style='text-align:center;color:#27ae60;'>No linked servers configured</td></tr>")
    }
    $MSSQL_LinkedServersFragment = $sb.ToString()

    # --- trustworthy databases finding/fragment ---
        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $mssqlTrustworthyRows) {
        $Evidence.Add(@{ instance = $row.Instance; database = $row.Database })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "mssql-trustworthy" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql\trustworthy-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($mssqlTrustworthyRows.Count -gt 0){
        foreach($row in $mssqlTrustworthyRows){
            [void]$sb.Append("<tr style='background-color:#3a2a1a;'><td>$(Encode-Cell $row.Instance)</td><td>$(Encode-Cell $row.Database)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='2' style='text-align:center;color:#27ae60;'>No databases with TRUSTWORTHY enabled</td></tr>")
    }
    $MSSQL_TrustworthyFragment = $sb.ToString()

    # --- agent jobs finding/fragment ---
        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $mssqlAgentJobRows) {
        $Evidence.Add(@{ instance = $row.Instance; job_name = $row.JobName; step_name = $row.StepName; subsystem = $row.Subsystem; command = $row.Command; matched_keywords = $row.MatchedKeywords })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "mssql-agent-jobs" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql\agent-jobs-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($mssqlAgentJobRows.Count -gt 0){
        foreach($row in $mssqlAgentJobRows){
            $rowStyle = if($row.MatchedKeywords){ " style='background-color:#3a1a1a;'" } else { "" }
            [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $row.Instance)</td><td>$(Encode-Cell $row.JobName)</td><td>$(Encode-Cell $row.StepName)</td><td>$(Encode-Cell $row.Subsystem)</td><td class='cmd-cell'>$(Encode-Cell $row.Command)</td><td>$(Encode-Cell $row.MatchedKeywords)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='6' style='text-align:center;color:#27ae60;'>No Agent jobs with CmdExec/ActiveScripting/PowerShell steps found</td></tr>")
    }
    $MSSQL_AgentJobsFragment = $sb.ToString()

    # --- sa account + logins finding/fragment ---
        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $mssqlSaRows) {
        $Evidence.Add(@{ instance = $row.Instance; name = $row.Name; is_disabled = $row.IsDisabled; type = "sa_status" })
    }
    foreach($row in $mssqlLoginRows){ $Evidence.Add(@{ instance = $row.Instance; name = $row.Name; create_date = $row.CreateDate; modify_date = $row.ModifyDate; is_disabled = $row.IsDisabled; type = "login" }) }
    $Finding = New-ForensicatorFinding -ArtifactKey "mssql-logins" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql\logins-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($mssqlSaRows.Count -gt 0){
        foreach($row in $mssqlSaRows){
            $rowStyle = if($row.IsDisabled -eq "No"){ " style='background-color:#3a2a1a;'" } else { "" }
            [void]$sb.Append("<div class='kv-list-row'$rowStyle><div class='kv-list-k'>sa account ($(Encode-Cell $row.Instance))</div><div class='kv-list-v'>$(if($row.IsDisabled -eq 'No'){'Enabled — review'}else{'Disabled'})</div></div>")
        }
    }
    else{
        [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-v' style='color:#e67e22;'>Could not determine 'sa' account status</div></div>")
    }
    $MSSQL_SaFragment = $sb.ToString()

    $sb = New-Object System.Text.StringBuilder
    if($mssqlLoginRows.Count -gt 0){
        foreach($row in $mssqlLoginRows){
            [void]$sb.Append("<tr><td>$(Encode-Cell $row.Instance)</td><td>$(Encode-Cell $row.Name)</td><td>$(Encode-Cell $row.CreateDate)</td><td>$(Encode-Cell $row.ModifyDate)</td><td>$(Encode-Cell $row.IsDisabled)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='5' style='text-align:center;color:#e67e22;'>sqlcmd unavailable or query failed — could not enumerate SQL logins</td></tr>")
    }
    $MSSQL_LoginsFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # MSSQL.2 — SQL Server login failure events (18456) from Application log
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Collecting SQL Server login failure events" -Level INFO -Section "MSSQL"

    $mssqlLoginFailures = [System.Collections.Generic.List[object]]::new()
    try{
        $events = Get-ForensicWinEvent -LogName 'Application' -Id 18456 -MaxEvents 1000
        foreach($evt in $events){
            $mssqlLoginFailures.Add([PSCustomObject]@{
                Time    = Format-ForensicEventTime $evt.TimeCreated
                Source  = "$($evt.ProviderName)"
                Message = ($evt.Message -replace '\s+',' ')
            })
        }
    }
    catch{
        Write-ForensicLog "[!] Failed to collect SQL Server login failure events: $($_.Exception.Message)" -Level WARN -Section "MSSQL"
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $mssqlLoginFailures) {
        $Evidence.Add(@{ time = "$($row.Time)"; source = $row.Source; message = $row.Message })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "mssql-login-failures" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\mssql\login-failures-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($mssqlLoginFailures.Count -gt 0){
        foreach($row in $mssqlLoginFailures){
            [void]$sb.Append("<tr><td>$(Encode-Cell $row.Time)</td><td>$(Encode-Cell $row.Source)</td><td>$(Encode-Cell $row.Message)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='3' style='text-align:center;color:#27ae60;'>No SQL Server login failure events (18456) found in the configured lookback window</td></tr>")
    }
    $MSSQL_LoginFailuresFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # Build sidebar entry + full view section
    # ---------------------------------------------------------------------
    $MSSQL_SidebarHtml = @"

  <div class="sb-divider"></div>

  <div class="sb-section">
    <div class="sb-label">MSSQL Server</div>
    <div class="sb-link" onclick="nav('mssql')">
      <i class="sb-icon">🗄</i> MSSQL Server
    </div>
  </div>
"@

    $MSSQL_ViewHtml = @"
<div class="view" id="view-mssql">

  <div class="view-header">
    <div>
      <div class="view-title">Microsoft SQL Server</div>
      <div class="view-sub">SQL Server detected — dangerous configuration, sysadmin membership, linked servers, Agent jobs, login review</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🗄 SQL Server Services <span class="panel-count" id="mssql-services-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Name</th><th>Display Name</th><th>State</th><th>Start Mode</th><th>Start Name</th></tr></thead>
        <tbody id="mssql-services-tbody">$MSSQL_ServicesFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">☣ Dangerous Configuration Options <span class="panel-count" id="mssql-config-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Instance</th><th>xp_cmdshell</th><th>Ole Automation Procedures</th><th>CLR Enabled</th></tr></thead>
        <tbody id="mssql-config-tbody">$MSSQL_ConfigFragment</tbody>
      </table>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">👑 sysadmin Role Members <span class="panel-count" id="mssql-sysadmin-count">0</span></div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Instance</th><th>Login</th></tr></thead>
          <tbody id="mssql-sysadmin-tbody">$MSSQL_SysadminFragment</tbody>
        </table>
      </div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🔑 sa Account Status</div></div>
      <div class="kv-list">$MSSQL_SaFragment</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🔀 Linked Servers <span class="panel-count" id="mssql-linked-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Instance</th><th>Name</th><th>Product</th><th>Provider</th><th>Data Source</th></tr></thead>
        <tbody id="mssql-linked-tbody">$MSSQL_LinkedServersFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🩹 TRUSTWORTHY Databases <span class="panel-count" id="mssql-trustworthy-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Instance</th><th>Database</th></tr></thead>
        <tbody id="mssql-trustworthy-tbody">$MSSQL_TrustworthyFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">⏱ Agent Jobs (Risky Steps) <span class="panel-count" id="mssql-agent-jobs-count">0</span></div></div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by job, step, command..." oninput="filterTable('mssql-agent-jobs-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Instance</th><th>Job</th><th>Step</th><th>Subsystem</th><th>Command</th><th>Matched Keywords</th></tr></thead>
        <tbody id="mssql-agent-jobs-tbody">$MSSQL_AgentJobsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">👤 SQL Logins <span class="panel-count" id="mssql-logins-count">0</span></div></div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by login name..." oninput="filterTable('mssql-logins-tbody', this.value, [0,1])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Instance</th><th>Login</th><th>Created</th><th>Modified</th><th>Disabled</th></tr></thead>
        <tbody id="mssql-logins-tbody">$MSSQL_LoginsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🚫 Login Failures (Event 18456) <span class="panel-count" id="mssql-login-failures-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Time</th><th>Source</th><th>Message</th></tr></thead>
        <tbody id="mssql-login-failures-tbody">$MSSQL_LoginFailuresFragment</tbody>
      </table>
    </div>
  </div>

</div><!-- /mssql -->
"@

    Write-ForensicLog "[!] MSSQL Server checks complete" -Level SUCCESS -Section "MSSQL"
}
else{
    Write-ForensicLog "[!] Microsoft SQL Server not detected — skipping MSSQL checks" -Level INFO -Section "MSSQL"
}

#endregion



Write-ForensicLog ""

#############################################################################################################
#region   SHAREPOINT SERVER CHECKS
#############################################################################################################

Write-ForensicLog "[*] Checking whether Microsoft SharePoint Server is installed" -Level INFO -Section "SHAREPOINT"

function Test-IsSharePointServer {

    $installed = $false
    $method    = "not detected"
    $version   = $null
    $farmServices = [System.Collections.Generic.List[string]]::new()

    foreach($svcName in @('SPTimerV4','SPAdminV4','SPWriterV4','SPUserCodeV4')){
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if($svc){
            [void]$farmServices.Add("$svcName ($($svc.Status))")
            if(-not $installed){
                $installed = $true
                $method    = "service ($svcName)"
            }
        }
    }

    $verRoot = "HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions"
    if(-not $installed -and (Test-Path $verRoot)){
        $installed = $true
        $method    = "registry (Web Server Extensions)"
    }

    if($installed -and (Test-Path $verRoot)){
        try{
            $verKey = Get-ChildItem $verRoot -ErrorAction SilentlyContinue |
                      Where-Object { $_.PSChildName -match '^\d+\.\d+$' } |
                      Sort-Object { [double]$_.PSChildName } -Descending |
                      Select-Object -First 1
            if($verKey){
                $buildProp = Get-ItemProperty "$($verKey.PSPath)\WSS" -Name "BuildVersion" -ErrorAction SilentlyContinue
                $version   = $(if($buildProp){ $buildProp.BuildVersion } else { $verKey.PSChildName })
            }
        }
        catch{}
    }

    return [PSCustomObject]@{ Installed = $installed; Method = $method; Version = $version; FarmServices = $farmServices }
}

$SPDetection      = Test-IsSharePointServer
$IsSharePointServer = $SPDetection.Installed

$SP_SidebarHtml = ""
$SP_ViewHtml    = ""

if($IsSharePointServer){

    Write-ForensicLog "[!] Microsoft SharePoint Server detected — running SharePoint checks" -Level SUCCESS -Section "SHAREPOINT" -Detail "Detection method: $($SPDetection.Method) | Version: $($SPDetection.Version)"

    New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\sharepoint" | Out-Null

    $spConfig = $null
    if($null -ne $configData -and $null -ne $configData.sharepoint){ $spConfig = $configData.sharepoint }

    $spWebshellExtensions = @('*.aspx','*.ashx','*.asmx','*.dll','*.asax')
    if($null -ne $spConfig -and $null -ne $spConfig.webshell_scan_extensions){
        $configured = ConvertTo-ConfigStringArray $spConfig.webshell_scan_extensions
        if($configured.Count -gt 0){ $spWebshellExtensions = $configured }
    }

    $spWebshellKeywords = @('eval(','request.form','request.querystring','process.start','system.diagnostics.process','cmd.exe','powershell','frombase64string','getstring(','shell_exec','runtime.getruntime','assembly.load','unsafe','webshell')
    if($null -ne $spConfig -and $null -ne $spConfig.webshell_suspicious_keywords){
        $configured = ConvertTo-ConfigStringArray $spConfig.webshell_suspicious_keywords
        if($configured.Count -gt 0){ $spWebshellKeywords = $configured }
    }

    $spSuspiciousUriPatterns = @('toolpane.aspx','spinstall0.aspx','spinstall.aspx','/_layouts/15/toolpane.aspx','/_layouts/16/toolpane.aspx','/_vti_bin/','spfileshell','cmd.aspx')
    if($null -ne $spConfig -and $null -ne $spConfig.suspicious_iis_uri_patterns){
        $configured = ConvertTo-ConfigStringArray $spConfig.suspicious_iis_uri_patterns
        if($configured.Count -gt 0){ $spSuspiciousUriPatterns = $configured }
    }

    # ---------------------------------------------------------------------
    # SP.0 — overview
    # ---------------------------------------------------------------------
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Detection Method</div><div class='kv-list-v'>$(Encode-Cell $SPDetection.Method)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Build Version</div><div class='kv-list-v'>$(Encode-Cell $SPDetection.Version)</div></div>")
    [void]$sb.Append("<div class='kv-list-row'><div class='kv-list-k'>Farm Services Present</div><div class='kv-list-v'>$(Encode-Cell $(if($SPDetection.FarmServices.Count -gt 0){$SPDetection.FarmServices -join ', '}else{'None running'}))</div></div>")
    $SP_OverviewFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # SP.1 — service / IIS app pool account exposure
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Collecting SharePoint service and IIS app pool accounts" -Level INFO -Section "SHAREPOINT"

    $spAccountRows = [System.Collections.Generic.List[object]]::new()

    $spServices = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -in @('SPTimerV4','SPAdminV4','SPWriterV4','SPUserCodeV4','SPSearchHostController','OSearch16','SPTraceV4') })
    foreach($svc in $spServices){
        $spAccountRows.Add([PSCustomObject]@{ Type = "Windows Service"; Name = $svc.Name; Account = $svc.StartName; State = $svc.State })
    }

    try{
        Import-Module WebAdministration -ErrorAction Stop
        $appPools = @(Get-ChildItem "IIS:\AppPools" -ErrorAction SilentlyContinue)
        foreach($pool in $appPools){
            try{
                $identity = (Get-ItemProperty "IIS:\AppPools\$($pool.Name)" -Name processModel -ErrorAction SilentlyContinue).userName
                $identityType = (Get-ItemProperty "IIS:\AppPools\$($pool.Name)" -Name processModel -ErrorAction SilentlyContinue).identityType
                $account = $(if($identity){ $identity } else { "$identityType" })
                $spAccountRows.Add([PSCustomObject]@{ Type = "IIS App Pool"; Name = $pool.Name; Account = $account; State = "$($pool.State)" })
            }
            catch{}
        }
    }
    catch{
        Write-ForensicLog "[!] WebAdministration module unavailable — skipping IIS app pool identity enumeration" -Level WARN -Section "SHAREPOINT"
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $spAccountRows) {
        $Evidence.Add(@{ type = $row.Type; name = $row.Name; account = "$($row.Account)"; state = "$($row.State)" })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "sp-accounts" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\sharepoint\accounts-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($spAccountRows.Count -gt 0){
        foreach($row in $spAccountRows){
            [void]$sb.Append("<tr><td>$(Encode-Cell $row.Type)</td><td>$(Encode-Cell $row.Name)</td><td>$(Encode-Cell $row.Account)</td><td>$(Encode-Cell $row.State)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='4' style='text-align:center;color:#e67e22;'>No SharePoint services or IIS app pools enumerated</td></tr>")
    }
    $SP_AccountsFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # SP.2 — suspicious w3wp.exe (IIS worker process) child processes
    # Classic webshell / in-memory RCE execution signature
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Checking for suspicious IIS worker process (w3wp.exe) child processes" -Level INFO -Section "SHAREPOINT"

    $suspiciousChildNames = @('cmd.exe','powershell.exe','powershell_ise.exe','cscript.exe','wscript.exe','certutil.exe','mshta.exe','rundll32.exe','regsvr32.exe','bitsadmin.exe','whoami.exe','net.exe','net1.exe','nltest.exe')
    $w3wpPids = @($ProcessFragment | Where-Object { "$($_.Name)" -ieq 'w3wp.exe' } | ForEach-Object { "$($_.PID)" })

    $spSuspiciousChildren = @($ProcessFragment | Where-Object {
        $w3wpPids -contains "$($_.PPID)" -and (@($suspiciousChildNames) -icontains "$($_.Name)")
    })

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($proc in $spSuspiciousChildren) {
        $Evidence.Add(@{ name = $proc.Name; pid = "$($proc.PID)"; ppid = "$($proc.PPID)"; executable_path = $proc.ExecutablePath; command_line = $proc.CommandLine })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "sp-w3wp-children" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\sharepoint\w3wp-children-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($spSuspiciousChildren.Count -gt 0){
        foreach($proc in $spSuspiciousChildren){
            [void]$sb.Append("<tr style='background-color:#3a1a1a;'><td>$(Encode-Cell $proc.Name)</td><td>$(Encode-Cell $proc.PID)</td><td>$(Encode-Cell $proc.PPID)</td><td class='path-cell'>$(Encode-Cell $proc.ExecutablePath)</td><td class='cmd-cell'>$(Encode-Cell $proc.CommandLine)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='5' style='text-align:center;color:#27ae60;'>No suspicious w3wp.exe child processes found</td></tr>")
    }
    $SP_SuspiciousChildFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # SP.3 — webshell scan (LAYOUTS + SharePoint IIS virtual directories)
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Scanning SharePoint LAYOUTS and web application folders for webshells" -Level INFO -Section "SHAREPOINT"

    $spScanPaths = [System.Collections.Generic.List[string]]::new()
    if($env:CommonProgramFiles){
        [void]$spScanPaths.Add((Join-Path $env:CommonProgramFiles "Microsoft Shared\Web Server Extensions"))
    }
    [void]$spScanPaths.Add("C:\inetpub\wwwroot\wss\VirtualDirectories")

    $spWebshellFindingsList = [System.Collections.Generic.List[object]]::new()

    foreach($scanRoot in $spScanPaths){
        if(-not (Test-Path $scanRoot)){ continue }

        foreach($ext in $spWebshellExtensions){
            Get-ChildItem -Path $scanRoot -Recurse -Filter $ext -File -ErrorAction SilentlyContinue |
            ForEach-Object {

                $file = $_
                $matchedKeywords = [System.Collections.Generic.List[string]]::new()

                if($file.Extension -notin @('.dll') -and $file.Length -lt 3MB){
                    try{
                        $content = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
                        foreach($kw in $spWebshellKeywords){
                            if($content -match [regex]::Escape($kw)){ [void]$matchedKeywords.Add($kw) }
                        }
                    }
                    catch{}
                }

                # Only surface files that are either flagged by keyword or modified in the last 30 days —
                # LAYOUTS ships thousands of legitimate .aspx files; noise control matters here.
                $recentlyModified = $file.LastWriteTime -gt (Get-Date).AddDays(-30)
                if($matchedKeywords.Count -gt 0 -or $recentlyModified){
                    $spWebshellFindingsList.Add([PSCustomObject]@{
                        Name             = $file.Name
                        FullPath         = $file.FullName
                        Extension        = $file.Extension
                        SizeKB           = [Math]::Round($file.Length/1KB, 2)
                        LastWriteTime    = $file.LastWriteTime
                        MatchedKeywords  = ($matchedKeywords -join ", ")
                    })
                }
            }
        }
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $spWebshellFindingsList) {
        $Evidence.Add(@{ name = $item.Name; full_path = $item.FullPath; extension = $item.Extension; size_kb = $item.SizeKB; last_write_time = $item.LastWriteTime.ToString("o"); matched_keywords = $item.MatchedKeywords })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "sp-webshell" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\sharepoint\webshell-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($spWebshellFindingsList.Count -gt 0){
        foreach($item in $spWebshellFindingsList){
            $rowStyle = if($item.MatchedKeywords){ " style='background-color:#3a1a1a;'" } else { "" }
            [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $item.Name)</td><td>$(Encode-Cell $item.FullPath)</td><td>$(Encode-Cell $item.Extension)</td><td>$(Encode-Cell $item.SizeKB)</td><td>$(Encode-Cell $item.LastWriteTime)</td><td>$(Encode-Cell $item.MatchedKeywords)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='6' style='text-align:center;color:#27ae60;'>No recently modified or keyword-flagged files found</td></tr>")
    }
    $SP_WebshellFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # SP.4 — web.config security review (machineKey / ViewState MAC)
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Reviewing SharePoint web.config files for ViewState/machineKey misconfiguration" -Level INFO -Section "SHAREPOINT"

    $spWebConfigRows = [System.Collections.Generic.List[object]]::new()

    foreach($scanRoot in $spScanPaths){
        if(-not (Test-Path $scanRoot)){ continue }

        Get-ChildItem -Path $scanRoot -Recurse -Filter "web.config" -File -ErrorAction SilentlyContinue |
        ForEach-Object {
            $file = $_
            try{
                [xml]$xml = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop

                $machineKeyNode = $xml.SelectSingleNode("//machineKey")
                $pagesNode      = $xml.SelectSingleNode("//pages")

                $hasMachineKey = $null -ne $machineKeyNode
                $validation    = $(if($hasMachineKey){ "$($machineKeyNode.validation)" } else { "" })
                $viewStateMac  = $(if($pagesNode -and $pagesNode.enableViewStateMac){ "$($pagesNode.enableViewStateMac)" } else { "true (default)" })

                $spWebConfigRows.Add([PSCustomObject]@{
                    Path            = $file.FullName
                    HasMachineKey   = $hasMachineKey
                    Validation      = $validation
                    ViewStateMac    = $viewStateMac
                    ViewStateMacOff = ($viewStateMac -ieq "false")
                })
            }
            catch{}
        }
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $spWebConfigRows) {
        $Evidence.Add(@{ path = $row.Path; has_machine_key = "$($row.HasMachineKey)"; validation = $row.Validation; enable_view_state_mac = $row.ViewStateMac })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "sp-webconfig" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\sharepoint\webconfig-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($spWebConfigRows.Count -gt 0){
        foreach($row in $spWebConfigRows){
            $rowStyle = if($row.ViewStateMacOff){ " style='background-color:#3a1a1a;'" } else { "" }
            [void]$sb.Append("<tr$rowStyle><td>$(Encode-Cell $row.Path)</td><td>$(Encode-Cell $row.HasMachineKey)</td><td>$(Encode-Cell $row.Validation)</td><td>$(Encode-Cell $row.ViewStateMac)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='4' style='text-align:center;color:#e67e22;'>No web.config files discovered under the scanned SharePoint paths</td></tr>")
    }
    $SP_WebConfigFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # SP.5 — IIS log scan for known exploit URI patterns
    # ---------------------------------------------------------------------
    Write-ForensicLog "[*] Scanning recent IIS logs for known SharePoint exploit URI patterns" -Level INFO -Section "SHAREPOINT"

    $spIisHitRows = [System.Collections.Generic.List[object]]::new()
    $iisLogRoot   = "C:\inetpub\logs\LogFiles"

    if(Test-Path $iisLogRoot){
        $recentLogs = @(Get-ChildItem -Path $iisLogRoot -Recurse -Filter "*.log" -File -ErrorAction SilentlyContinue |
                        Sort-Object LastWriteTime -Descending |
                        Select-Object -First 20)

        $patternRegex = ($spSuspiciousUriPatterns | ForEach-Object { [regex]::Escape($_) }) -join "|"

        foreach($logFile in $recentLogs){
            try{
                Select-String -Path $logFile.FullName -Pattern $patternRegex -SimpleMatch:$false -ErrorAction SilentlyContinue |
                Select-Object -First 200 |
                ForEach-Object {
                    $spIisHitRows.Add([PSCustomObject]@{
                        LogFile = $logFile.Name
                        Line    = $_.Line.Trim()
                    })
                }
            }
            catch{}
        }
    }

        $Evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $spIisHitRows) {
        $Evidence.Add(@{ log_file = $row.LogFile; line = $row.Line })
    }
    $Finding = New-ForensicatorFinding -ArtifactKey "sp-iis-exploit-uri" -Evidence $Evidence

    $JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\sharepoint\iis-exploit-uri-finding.json"
    $Finding | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8

    $sb = New-Object System.Text.StringBuilder
    if($spIisHitRows.Count -gt 0){
        foreach($row in $spIisHitRows){
            [void]$sb.Append("<tr style='background-color:#3a1a1a;'><td>$(Encode-Cell $row.LogFile)</td><td class='cmd-cell'>$(Encode-Cell $row.Line)</td></tr>")
        }
    }
    else{
        [void]$sb.Append("<tr><td colspan='2' style='text-align:center;color:#27ae60;'>No matches found in the most recent IIS log files (or IIS logging is not enabled/collected)</td></tr>")
    }
    $SP_IISExploitFragment = $sb.ToString()

    # ---------------------------------------------------------------------
    # Build sidebar entry + full view section
    # ---------------------------------------------------------------------
    $SP_SidebarHtml = @"

  <div class="sb-divider"></div>

  <div class="sb-section">
    <div class="sb-label">SharePoint</div>
    <div class="sb-link" onclick="nav('sharepoint')">
      <i class="sb-icon">📘</i> SharePoint
    </div>
  </div>
"@

    $SP_ViewHtml = @"
<div class="view" id="view-sharepoint">

  <div class="view-header">
    <div>
      <div class="view-title">Microsoft SharePoint Server</div>
      <div class="view-sub">SharePoint detected — webshell scan, web.config review, suspicious IIS worker process children, exploit URI matches</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">📘 Farm Overview</div></div>
    <div class="kv-list">$SP_OverviewFragment</div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">👤 Service &amp; App Pool Accounts <span class="panel-count" id="sp-accounts-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Type</th><th>Name</th><th>Account</th><th>State</th></tr></thead>
        <tbody id="sp-accounts-tbody">$SP_AccountsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">☠ Suspicious IIS Worker Process Children <span class="panel-count" id="sp-suspicious-child-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Name</th><th>PID</th><th>PPID</th><th>Path</th><th>Command Line</th></tr></thead>
        <tbody id="sp-suspicious-child-tbody">$SP_SuspiciousChildFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🐚 Webshell / Dropped File Scan <span class="panel-count" id="sp-webshell-count">0</span></div></div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, keyword match..." oninput="filterTable('sp-webshell-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Name</th><th>Path</th><th>Extension</th><th>Size (KB)</th><th>Modified</th><th>Matched Keywords</th></tr></thead>
        <tbody id="sp-webshell-tbody">$SP_WebshellFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">🔐 web.config ViewState / machineKey Review <span class="panel-count" id="sp-webconfig-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Path</th><th>Has machineKey</th><th>Validation</th><th>enableViewStateMac</th></tr></thead>
        <tbody id="sp-webconfig-tbody">$SP_WebConfigFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 IIS Log Exploit URI Matches <span class="panel-count" id="sp-iis-exploit-count">0</span></div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Log File</th><th>Matched Line</th></tr></thead>
        <tbody id="sp-iis-exploit-tbody">$SP_IISExploitFragment</tbody>
      </table>
    </div>
  </div>

</div><!-- /sharepoint -->
"@

    Write-ForensicLog "[!] SharePoint Server checks complete" -Level SUCCESS -Section "SHAREPOINT"
}
else{
    Write-ForensicLog "[!] Microsoft SharePoint Server not detected — skipping SharePoint checks" -Level INFO -Section "SHAREPOINT"
}

#endregion



Write-ForensicLog ""

#############################################################################################################
#region   BITLOCKER KEY EXTRACTION
#############################################################################################################

Write-ForensicLog "[*] Checking BitLocker encryption status and extracting recovery keys" -Level INFO -Section "BitLocker"

$Cmd_BitLocker = @{
    Display = "manage-bde -protectors -get C:"
}

# ---------------------------------------------------------
# REQUIRES ELEVATION
# BitLocker key material is only accessible as Administrator
# ---------------------------------------------------------
$isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if(-not $isElevated){
    Write-ForensicLog "[!] BitLocker key extraction requires Administrator privileges" -Level ERROR -Section "BitLocker"
}

# ---------------------------------------------------------
# CHECK BITLOCKER MODULE AVAILABILITY
# BitLocker cmdlets require the BitLocker feature/module
# Available on: Win 8+/Server 2012+ with BitLocker feature
# Falls back to WMI if module not available
# ---------------------------------------------------------
$useBitLockerModule = $false
if(Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue){
    $useBitLockerModule = $true
    Write-ForensicLog "[*] BitLocker PowerShell module available, I will use it" -Level Info -Section "BitLocker"
}
else{
    Write-ForensicLog "[!] BitLocker module not available — falling back to WMI/manage-bde" -Level WARN -Section "BitLocker"
}

# ---------------------------------------------------------
# KEY PROTECTOR TYPE MAP
# ---------------------------------------------------------
$protectorTypeMap = @{
    "Tpm"                       = "TPM"
    "TpmPin"                    = "TPM + PIN"
    "TpmStartupKey"             = "TPM + Startup Key"
    "TpmPinStartupKey"          = "TPM + PIN + Startup Key"
    "RecoveryPassword"          = "Recovery Password (48-digit)"
    "Password"                  = "Password"
    "ExternalKey"               = "External Key (USB)"
    "Certificate"               = "Certificate"
    "SidProtector"              = "Active Directory SID"
    "Unknown"                   = "Unknown"
}

$BitLockerResults = @()

# ---------------------------------------------------------
# METHOD 1 — BitLocker PowerShell module
# Most complete — returns all protectors including passwords
# ---------------------------------------------------------
if($useBitLockerModule){

    $volumes = Get-BitLockerVolume -ErrorAction SilentlyContinue

    foreach($vol in $volumes){

        $mountPoint     = $vol.MountPoint
        $encryptionPct  = $vol.EncryptionPercentage
        $protectionStatus = $vol.ProtectionStatus
        $encryptionMethod = $vol.EncryptionMethod
        $lockStatus     = $vol.LockStatus
        $volumeType     = $vol.VolumeType

        # Skip volumes with no encryption at all
        if($vol.VolumeStatus -eq "FullyDecrypted" -and $protectionStatus -eq "Off"){ continue }

        foreach($protector in $vol.KeyProtector){

            $protectorType  = $protector.KeyProtectorType.ToString()
            $protectorId    = $protector.KeyProtectorId
            $protectorLabel = if($protectorTypeMap.ContainsKey($protectorType)){ $protectorTypeMap[$protectorType] } else { $protectorType }

            # Recovery password is the key material we care most about
            $keyMaterial = switch($protectorType){
                "RecoveryPassword" { $protector.RecoveryPassword }
                "ExternalKey"      { $protector.KeyFileName       }
                "Certificate"      { $protector.CertificateThumbprint }
                "Password"         { "** Present but not extractable via module **" }
                default            { "N/A" }
            }

            $BitLockerResults += [PSCustomObject]@{
                MountPoint        = $mountPoint
                VolumeType        = $volumeType
                VolumeStatus      = $vol.VolumeStatus
                EncryptionMethod  = $encryptionMethod
                EncryptionPct     = $encryptionPct
                ProtectionStatus  = $protectionStatus
                LockStatus        = $lockStatus
                ProtectorType     = $protectorLabel
                ProtectorId       = $protectorId
                KeyMaterial       = $keyMaterial
            }
        }

        # If no key protectors enumerated but volume is encrypted
        # note it so the investigator knows to use manage-bde manually
        if($vol.KeyProtector.Count -eq 0 -and $vol.VolumeStatus -ne "FullyDecrypted"){
            $BitLockerResults += [PSCustomObject]@{
                MountPoint        = $mountPoint
                VolumeType        = $volumeType
                VolumeStatus      = $vol.VolumeStatus
                EncryptionMethod  = $encryptionMethod
                EncryptionPct     = $encryptionPct
                ProtectionStatus  = $protectionStatus
                LockStatus        = $lockStatus
                ProtectorType     = "None enumerated"
                ProtectorId       = "N/A"
                KeyMaterial       = "Run: manage-bde -protectors -get $mountPoint"
            }
        }
    }
}

# ---------------------------------------------------------
# METHOD 2 — manage-bde fallback
# Works even without the BitLocker module
# Parses text output — less structured but universally available
# ---------------------------------------------------------
else{

    # Confirm manage-bde.exe is actually present before looping over drives —
    # avoids spamming a CommandNotFoundException per drive with a confusing message
    if(-not (Get-Command manage-bde.exe -ErrorAction SilentlyContinue)){
        Write-ForensicLog "[!] manage-bde.exe not found on this system — BitLocker recovery key collection via manage-bde is unavailable. This is expected on editions/environments without the BitLocker administration tools (e.g. Windows Home, some locked-down or Server Core installs), or if System32 is missing from PATH. Skipping this fallback." -Level WARN -Section "BITLOCKER"
    }
    else{

    # Get all fixed and removable drive letters
    $drives = Get-CimInstance Win32_LogicalDisk |
              Where-Object { $_.DriveType -in @(2,3) } |
              Select-Object -ExpandProperty DeviceID

    foreach($drive in $drives){
        try{
            $bdeOutput = & manage-bde -protectors -get $drive 2>$null
            if(-not $bdeOutput){ continue }

            $bdeText = $bdeOutput -join "`n"

            # Skip if not encrypted
            if($bdeText -match "No key protectors"){ continue }
            if($bdeText -match "BitLocker Drive Encryption: Volume $drive" -and
               $bdeText -match "Protection Status:\s+Protection Off" -and
               $bdeText -notmatch "Recovery Password"){ continue }

            # Get volume status separately
            $statusOutput = & manage-bde -status $drive 2>$null
            $statusText   = $statusOutput -join "`n"

            $encMethod   = if($statusText -match "Encryption Method:\s+(.+)"){   $matches[1].Trim() } else { "N/A" }
            $encPct      = if($statusText -match "Percentage Encrypted:\s+(.+)"){ $matches[1].Trim() } else { "N/A" }
            $lockStatus  = if($statusText -match "Lock Status:\s+(.+)"){          $matches[1].Trim() } else { "N/A" }
            $protection  = if($statusText -match "Protection Status:\s+(.+)"){    $matches[1].Trim() } else { "N/A" }

            # Extract each protector block from manage-bde output
            # manage-bde separates protectors with blank lines and labels
            $protectorBlocks = $bdeText -split "(?=\n\s{4}[A-Z])"

            foreach($block in $protectorBlocks){

                $pType = if($block -match "Numerical Password")        { "Recovery Password (48-digit)" }
                         elseif($block -match "TPM And PIN")           { "TPM + PIN" }
                         elseif($block -match "TPM And Startup Key")   { "TPM + Startup Key" }
                         elseif($block -match "TPM")                   { "TPM" }
                         elseif($block -match "External Key")          { "External Key (USB)" }
                         elseif($block -match "Password")              { "Password" }
                         elseif($block -match "Certificate")           { "Certificate" }
                         else                                          { continue }

                # Extract ID
                $pIdd  = if($block -match "ID:\s+(\{[^}]+\})"){ $matches[1] } else { "N/A" }

                # Extract recovery password if present
                $pKey = if($block -match "Password:\s+([\d-]{54,})"){
                            $matches[1].Trim()
                        }
                        elseif($block -match "Key File Name:\s+(.+)"){
                            $matches[1].Trim()
                        }
                        else{ "N/A" }

                $BitLockerResults += [PSCustomObject]@{
                    MountPoint        = $drive
                    VolumeType        = "N/A"
                    VolumeStatus      = "N/A"
                    EncryptionMethod  = $encMethod
                    EncryptionPct     = $encPct
                    ProtectionStatus  = $protection
                    LockStatus        = $lockStatus
                    ProtectorType     = $pType
                    ProtectorId       = $pIdd
                    KeyMaterial       = $pKey
                }
            }
        }
        catch{
            Write-ForensicLog "[!] manage-bde failed on $drive — $($_.Exception.Message)" -Level ERROR -Section "BITLOCKER"
        }
    }
    }
}

# ---------------------------------------------------------
# ALSO CHECK ACTIVE DIRECTORY IF DOMAIN JOINED
# Recovery keys are often escrowed to AD — retrieve them
# Requires AD module and appropriate permissions
# ---------------------------------------------------------
$isDomainJoined = (Get-CimInstance Win32_ComputerSystem).PartOfDomain

if($isDomainJoined){
    Write-ForensicLog "[*] Domain joined — checking AD for escrowed recovery keys" -Level INFO -Section "BITLOCKER"

    if(Get-Command Get-ADObject -ErrorAction SilentlyContinue){
        try{
            $computerName = $env:COMPUTERNAME
            $adComputer   = Get-ADComputer $computerName -ErrorAction Stop

            # BitLocker recovery info is stored in msFVE-RecoveryInformation child objects
            $recoveryObjects = Get-ADObject -Filter * `
                                            -SearchBase $adComputer.DistinguishedName `
                                            -Properties "msFVE-RecoveryPassword","msFVE-RecoveryGuid","whenCreated" `
                                            -ErrorAction SilentlyContinue |
                               Where-Object { $_.ObjectClass -eq "msFVE-RecoveryInformation" }

            foreach($obj in $recoveryObjects){
                $BitLockerResults += [PSCustomObject]@{
                    MountPoint        = "AD Escrowed Key"
                    VolumeType        = "N/A"
                    VolumeStatus      = "Stored in Active Directory"
                    EncryptionMethod  = "N/A"
                    EncryptionPct     = "N/A"
                    ProtectionStatus  = "N/A"
                    LockStatus        = "N/A"
                    ProtectorType     = "Recovery Password (AD Escrow)"
                    ProtectorId       = $obj."msFVE-RecoveryGuid"
                    KeyMaterial       = $obj."msFVE-RecoveryPassword"
                }
            }

            Write-ForensicLog "[*] Found $($recoveryObjects.Count) AD escrowed key(s)" -Level SUCCESS -Section "BITLOCKER"
        }
        catch{
            Write-ForensicLog "[!] Could not retrieve AD escrowed keys: $($_.Exception.Message)" -Level WARN -Section "BITLOCKER"
        }
    }
    else{
        Write-ForensicLog "[!] AD module not available — skipping AD escrow check" -Level WARN -Section "BITLOCKER"
    }
}

# ---------------------------------------------------------
# BUILD FINDING & HTML
# ---------------------------------------------------------

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($r in $BitLockerResults) {
    $Evidence.Add(@{
        mount_point       = "$($r.MountPoint)"
        volume_type       = "$($r.VolumeType)"
        volume_status     = "$($r.VolumeStatus)"
        encryption_method = "$($r.EncryptionMethod)"
        encryption_pct    = "$($r.EncryptionPct)"
        protection_status = "$($r.ProtectionStatus)"
        lock_status       = "$($r.LockStatus)"
        protector_type    = "$($r.ProtectorType)"
        protector_id      = "$($r.ProtectorId)"
        key_material      = "$($r.KeyMaterial)"
    })
}
$FindingBitLocker = New-ForensicatorFinding -ArtifactKey "bitlocker" -Evidence $Evidence


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\files\bitlocker-finding.json"
$FindingBitLocker | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8
#Write-ForensicLog "[!] BitLocker JSON finding exported to: $JsonOutputPath" -Level SUCCESS -Section "BITLOCKER"

$sb = New-Object System.Text.StringBuilder
foreach ($Item in $FindingBitLocker.evidence) {
    $keyDisplay = if ($Item.key_material -and $Item.key_material -ne "N/A" -and $Item.key_material -ne "") {
        "<code>$(Encode-Cell $Item.key_material)</code>"
    } else {
        "<span style='color:#999;'>Not available</span>"
    }
    [void]$sb.Append("<tr>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.mount_point)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.volume_type)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.volume_status)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.encryption_method)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.encryption_pct)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.protection_status)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.lock_status)</td>")
    [void]$sb.Append("<td>$(Encode-Cell $Item.protector_type)</td>")
    [void]$sb.Append("<td><code>$(Encode-Cell $Item.protector_id)</code></td>")
    [void]$sb.Append("<td>$keyDisplay</td>")
    [void]$sb.Append("</tr>")
}

$recoveryKeys = $BitLockerResults | Where-Object { $_.ProtectorType -match "Recovery Password" }
Write-ForensicLog "[!] $($BitLockerResults.Count) BitLocker protector(s) found across $(@($BitLockerResults.MountPoint | Sort-Object -Unique).Count) volume(s)"
if($recoveryKeys.Count -gt 0){
    Write-ForensicLog "[!] $($recoveryKeys.Count) recovery password(s) extracted — store securely" -Level SUCCESS -Section "BITLOCKER"
} else {
    Write-ForensicLog "[!] No recovery passwords found — if volumes are encrypted, keys may not be extractable via PowerShell" -Level WARN -Section "BITLOCKER"
    Write-ForensicLog "[!] Check the HTML report for details and consider using manage-bde manually if needed" -Level WARN -Section "BITLOCKER"
    [void]$sb.Append("<tr><td colspan='12' style='text-align:center;color:#27ae60;'>No BitLocker protectors found or no recovery passwords extractable</td></tr>")
}
$BitLockerFragment = $sb.ToString()

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "BITLOCKER"

#endregion

Write-ForensicLog ""

#############################################################################################################
#region   SIGMA RULE ENGINE
#############################################################################################################

# ---------------------------------------------------------
# SHIPPED SIGMA RUNTIME
# End-user execution uses the shipped runtime and the
# structured JSON rules folder only.
# ---------------------------------------------------------
$sigmaRulesRoot   = "$PSScriptRoot\Forensicator-Share\rules"
$sigmaRuntimePath = "$PSScriptRoot\Forensicator-Share\SigmaRuntime.ps1"
$sigmaConfig      = $configData.sigma
# Off by default — a real-time scan of Security/System/Sysmon event logs
# against ~1,400 community Sigma rules adds meaningful runtime and log-
# query load, so this requires an explicit opt-in (config.json:
# sigma.enabled), same "disabled unless turned on" posture as Forensicator
# AI's own ai.enabled.
$sigmaEnabled     = $false
if($null -ne $sigmaConfig -and $null -ne $sigmaConfig.enabled){
    $sigmaEnabled = [bool]$sigmaConfig.enabled
}
$sigmaDaysBack    = 30
$sigmaMinLevel    = "medium"
$sigmaEnableSysmon = $true
$sigmaMaxEventsPerSource = 0
$sigmaIncludeSourceIds = @()
$sigmaExcludeSourceIds = @()
$sigmaIncludeLogNames  = @()
$sigmaExcludeLogNames  = @()
$sigmaIncludeCategories = @()
$sigmaExcludeCategories = @()

if($null -ne $sigmaConfig){
    if($null -ne $sigmaConfig.days_back){
        $parsedSigmaDaysBack = 0
        if([int]::TryParse([string]$sigmaConfig.days_back, [ref]$parsedSigmaDaysBack) -and $parsedSigmaDaysBack -gt 0){
            $sigmaDaysBack = $parsedSigmaDaysBack
        }
        else{
            Write-ForensicLog "Invalid sigma.days_back in config.json — using default" -Level WARN -Section "SIGMA" -Detail "Configured value: $($sigmaConfig.days_back) | Default: 30"
        }
    }

    if($null -ne $sigmaConfig.min_level){
        $configuredMinLevel = [string]$sigmaConfig.min_level
        if(@("critical","high","medium","low","informational") -contains $configuredMinLevel){
            $sigmaMinLevel = $configuredMinLevel
        }
        else{
            Write-ForensicLog "Invalid sigma.min_level in config.json — using default" -Level WARN -Section "SIGMA" -Detail "Configured value: $configuredMinLevel | Default: medium"
        }
    }

    if($null -ne $sigmaConfig.enable_sysmon){
        $sigmaEnableSysmon = [bool]$sigmaConfig.enable_sysmon
    }

    if($null -ne $sigmaConfig.max_events_per_source){
        $parsedSigmaMaxEvents = 0
        if([int]::TryParse([string]$sigmaConfig.max_events_per_source, [ref]$parsedSigmaMaxEvents) -and $parsedSigmaMaxEvents -ge 0){
            $sigmaMaxEventsPerSource = $parsedSigmaMaxEvents
        }
        else{
            Write-ForensicLog "Invalid sigma.max_events_per_source in config.json — using unbounded scan" -Level WARN -Section "SIGMA" -Detail "Configured value: $($sigmaConfig.max_events_per_source)"
        }
    }

    $sigmaIncludeSourceIds  = ConvertTo-ConfigStringArray $sigmaConfig.include_source_ids
    $sigmaExcludeSourceIds  = ConvertTo-ConfigStringArray $sigmaConfig.exclude_source_ids
    $sigmaIncludeLogNames   = ConvertTo-ConfigStringArray $sigmaConfig.include_log_names
    $sigmaExcludeLogNames   = ConvertTo-ConfigStringArray $sigmaConfig.exclude_log_names
    $sigmaIncludeCategories = ConvertTo-ConfigStringArray $sigmaConfig.include_categories
    $sigmaExcludeCategories = ConvertTo-ConfigStringArray $sigmaConfig.exclude_categories
}

if(-not $sigmaEnableSysmon){
    $sigmaExcludeLogNames = @(
        $sigmaExcludeLogNames +
        @("Microsoft-Windows-Sysmon/Operational")
    ) | Select-Object -Unique
}

if($sigmaEnabled){

Write-ForensicLog "Initialising Sigma detection engine" -Level INFO -Section "SIGMA"
$sigmaMaxEventsLabel = if($sigmaMaxEventsPerSource -gt 0){ [string]$sigmaMaxEventsPerSource } else { "unbounded" }
Write-ForensicLog "Sigma configuration resolved" -Level INFO -Section "SIGMA" -Detail "DaysBack: $sigmaDaysBack | MinLevel: $sigmaMinLevel | SysmonEnabled: $sigmaEnableSysmon | MaxEventsPerSource: $sigmaMaxEventsLabel"

if(Test-Path $sigmaRuntimePath){
    # Use the shipped runtime and structured rule set instead of the legacy in-file parser above.
    . $sigmaRuntimePath
    $sigmaScanParams = @{
        RulesRoot = $sigmaRulesRoot
        DaysBack  = $sigmaDaysBack
        MinLevel  = $sigmaMinLevel
        MaxEventsPerSource = $sigmaMaxEventsPerSource
    }

    if($sigmaIncludeSourceIds.Count -gt 0){ $sigmaScanParams.IncludeSourceIds = $sigmaIncludeSourceIds }
    if($sigmaExcludeSourceIds.Count -gt 0){ $sigmaScanParams.ExcludeSourceIds = $sigmaExcludeSourceIds }
    if($sigmaIncludeLogNames.Count  -gt 0){ $sigmaScanParams.IncludeLogNames  = $sigmaIncludeLogNames }
    if($sigmaExcludeLogNames.Count  -gt 0){ $sigmaScanParams.ExcludeLogNames  = $sigmaExcludeLogNames }
    if($sigmaIncludeCategories.Count -gt 0){ $sigmaScanParams.IncludeCategories = $sigmaIncludeCategories }
    if($sigmaExcludeCategories.Count -gt 0){ $sigmaScanParams.ExcludeCategories = $sigmaExcludeCategories }

    # ---------------------------------------------------------
    # SIGMA IOC SYNC
    # Inject custom_iocs.txt entries into the two operator IOC
    # Sigma rules before the scan loads them.
    #
    # NOTE: malicious_URLs.txt is intentionally excluded here.
    # That feed contains specific file paths on shared hosting
    # domains (e.g. raw.githubusercontent.com/user/repo/evil.exe).
    # Extracting the domain would flag every GitHub visit as
    # malicious. The feed is only used for exact browser-history
    # URL matching via Test-MaliciousUrl, not in Sigma rules.
    # ---------------------------------------------------------
    $sigmaIocRuleIds = @(
        "custom-ps-ioc-scriptblock-001",
        "custom-net-ioc-001"
    )

    # Build IOC value sets from custom_iocs.txt only
    $iocDomains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $iocIps     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $iocIpPattern = '^\d{1,3}(\.\d{1,3}){3}$'

    foreach($iocSource in @(
        "$PSScriptRoot\Forensicator-Share\custom_iocs.txt"
    )){
        if(-not (Test-Path $iocSource)){ continue }
        Get-Content $iocSource |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and -not $_.TrimStart().StartsWith("#") } |
            ForEach-Object {
                $raw = $_.Trim().ToLower()
                # Extract bare domain/IP for full URL entries
                $iocHost = if($raw -match '^https?://'){
                    try{ ([System.Uri]$raw).Host } catch{ $null }
                } else { $raw }

                if([string]::IsNullOrWhiteSpace($iocHost)){ return }

                # Strip port if present (e.g. 1.2.3.4:8080 -> 1.2.3.4)
                $iocHost = ($iocHost -split ':')[0]

                if($iocHost -match $iocIpPattern){
                    [void]$iocIps.Add($iocHost)
                } else {
                    [void]$iocDomains.Add($iocHost)
                }
            }
    }

    $allIocValues  = @($iocDomains) + @($iocIps)  # for script block text search
    $domainValues  = @($iocDomains)
    $ipValues      = @($iocIps)

    if($allIocValues.Count -gt 0){
        # Locate and patch each IOC rule JSON file on disk before the engine reads them
        $iocRuleFiles = @(Get-ChildItem -Path $sigmaRulesRoot -Recurse -File -Filter "*.json" -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notlike "*sources.json" })

        foreach($ruleFile in $iocRuleFiles){
            try{
                $ruleObj = Get-Content $ruleFile.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            } catch { continue }

            $rules = if($ruleObj -is [System.Array]){ $ruleObj } else { @($ruleObj) }
            $changed = $false

            foreach($rule in $rules){
                if(-not $sigmaIocRuleIds.Contains([string]$rule.rule_id)){ continue }

                switch([string]$rule.rule_id){
                    "custom-ps-ioc-scriptblock-001" {
                        if($rule.items.PSObject.Properties["ioc_in_script"]){
                            $rule.items.ioc_in_script.values = $allIocValues
                            $changed = $true
                        }
                    }
                    "custom-net-ioc-001" {
                        if($rule.items.PSObject.Properties["bad_hostname"] -and $domainValues.Count -gt 0){
                            $rule.items.bad_hostname.values = $domainValues
                            $changed = $true
                        }
                        if($rule.items.PSObject.Properties["bad_ip"] -and $ipValues.Count -gt 0){
                            $rule.items.bad_ip.values = $ipValues
                            $changed = $true
                        }
                    }
                }
            }

            if($changed){
                try{
                    $toWrite = if($ruleObj -is [System.Array]){ $rules } else { $rules[0] }
                    $toWrite | ConvertTo-Json -Depth 20 | Set-Content $ruleFile.FullName -Encoding UTF8 -ErrorAction Stop
                    Write-ForensicLog "Forensicator custom rule sync: updated $($ruleFile.Name) with $($allIocValues.Count) IOC value(s)" -Level INFO -Section "SIGMA"
                } catch {
                    Write-ForensicLog "Forensicator custom rule sync: failed to write $($ruleFile.Name) — $($_.Exception.Message)" -Level WARN -Section "SIGMA"
                }
            }
        }
    } else {
        Write-ForensicLog "Forensicator custom rule sync: no IOC values found in feed files — skipping rule patch" -Level INFO -Section "SIGMA"
    }
    # ---------------------------------------------------------

    $sigmaFindings = Invoke-SigmaScan @sigmaScanParams
}
else{
    Write-ForensicLog "Sigma runtime file missing — skipping detection" -Level ERROR -Section "SIGMA" -Detail "Expected runtime at $sigmaRuntimePath"
    $sigmaFindings = [System.Collections.Generic.List[PSCustomObject]]::new()
}

# ---------------------------------------------------------
# SIGMA DATA — serialised as inline JSON for Discover page
# ---------------------------------------------------------
$sigmaJsonData = '[]'
$script:SigmaOverviewRows = ''
$script:SigmaDetectionRows = ''
if($sigmaFindings.Count -gt 0){
    $orderedFindings = $sigmaFindings | Sort-Object {
        switch($_.RuleLevel){
            "critical"{"0"} "high"{"1"} "medium"{"2"} "low"{"3"} default{"4"}
        }
    }

  $toSigmaRow = {
    param($finding)
    $timeCreated = [System.Net.WebUtility]::HtmlEncode([string]($finding.TimeCreated))
    $ruleLevel   = [System.Net.WebUtility]::HtmlEncode([string]($finding.RuleLevel))
    $ruleTitle   = [System.Net.WebUtility]::HtmlEncode([string]($finding.RuleTitle))
    $eventId     = [System.Net.WebUtility]::HtmlEncode([string]($finding.EventId))
    $userName    = [System.Net.WebUtility]::HtmlEncode([string]($finding.User))
    $processName = [System.Net.WebUtility]::HtmlEncode([string]($finding.Process))
    "<tr><td></td><td>$timeCreated</td><td>$ruleLevel</td><td>$ruleTitle</td><td>$eventId</td><td>$userName</td><td>$processName</td></tr>"
  }

  $script:SigmaDetectionRows = (($orderedFindings | ForEach-Object { & $toSigmaRow $_ }) -join "`n")
  $script:SigmaOverviewRows  = (($orderedFindings | Select-Object -First 12 | ForEach-Object { & $toSigmaRow $_ }) -join "`n")

    $sigmaJsonData = ($orderedFindings | ConvertTo-Json -Depth 3 -Compress)
    # Always wrap as array even for single finding
    if($sigmaJsonData -notmatch '^\['){
        $sigmaJsonData = "[$sigmaJsonData]"
    }

    # Export findings for external analysis
    #$sigmaFindings | Export-Csv `
     #   "$PSScriptRoot\$env:COMPUTERNAME\SigmaFindings.csv" `
      #  -NoTypeInformation -Encoding UTF8
}

# sigma JSON investigation data export
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\sigma" | Out-Null

$Evidence = [System.Collections.Generic.List[object]]::new()
foreach ($sigmaHit in $sigmaFindings) {
    $Evidence.Add(@{
        time         = if ($sigmaHit.TimeCreated) { "$($sigmaHit.TimeCreated)" } else { "" }
        rule_id      = if ($sigmaHit.RuleId)      { "$($sigmaHit.RuleId)" }      else { "" }
        rule_title   = if ($sigmaHit.RuleTitle)   { "$($sigmaHit.RuleTitle)" }   else { "" }
        rule_level   = if ($sigmaHit.RuleLevel)   { "$($sigmaHit.RuleLevel)" }   else { "" }
        rule_tags    = if ($sigmaHit.RuleTags)    { "$($sigmaHit.RuleTags)" }    else { "" }
        rule_file    = if ($sigmaHit.RuleFile)    { "$($sigmaHit.RuleFile)" }    else { "" }
        event_id     = if ($sigmaHit.EventId)     { "$($sigmaHit.EventId)" }     else { "" }
        log_name     = if ($sigmaHit.LogName)     { "$($sigmaHit.LogName)" }     else { "" }
        user         = if ($sigmaHit.User)        { "$($sigmaHit.User)" }        else { "" }
        process      = if ($sigmaHit.Process)     { "$($sigmaHit.Process)" }     else { "" }
        command_line = if ($sigmaHit.CommandLine) { "$($sigmaHit.CommandLine)" } else { "" }
    })
}

# Severity must reflect the actual matched rule(s), not a blanket per-type value —
# take the highest-severity rule level seen across this run's matches.
# critical/high both cap at 79 (top of the High band, never Critical) — per
# policy, only a confirmed IOC match (hash-match/ioc-url) may read Critical;
# a Sigma match, however the rule author labeled it, tops out at High.
$sigmaLevelScores = @{ critical = 79; high = 72; medium = 50; low = 25; informational = 10 }
$sigmaScoreOverride = -1
$sigmaTopRuleTitle = $null
foreach ($sigmaHit in $sigmaFindings) {
    $lvl = "$($sigmaHit.RuleLevel)".ToLower()
    if ($sigmaLevelScores.ContainsKey($lvl) -and $sigmaLevelScores[$lvl] -gt $sigmaScoreOverride) {
        $sigmaScoreOverride = $sigmaLevelScores[$lvl]
        $sigmaTopRuleTitle = $sigmaHit.RuleTitle
    }
}
if ($sigmaScoreOverride -ge 0) {
    $sigmaJsonFindings = New-ForensicatorFinding -ArtifactKey "sigma" -Evidence $Evidence -ScoreOverride $sigmaScoreOverride `
        -ReasoningOverride @("Highest-severity matched rule: '$sigmaTopRuleTitle'.", "$($sigmaFindings.Count) total Sigma rule match(es) in this collection.")
} else {
    $sigmaJsonFindings = New-ForensicatorFinding -ArtifactKey "sigma" -Evidence $Evidence
}



$sigmaJsonInvestigationPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\sigma\sigma-findings.json"
$sigmaJsonFindings | ConvertTo-Json -Depth 10 | Out-File $sigmaJsonInvestigationPath -Encoding utf8



# HTML-safe: prevent </script> in command lines from breaking the page
$script:sigmaJsonSafe = $sigmaJsonData -replace '</', '\/'

}
else{
    Write-ForensicLog "Sigma rule scanning disabled (config.json: sigma.enabled=false) — skipping" -Level INFO -Section "SIGMA"
    $sigmaFindings = [System.Collections.Generic.List[PSCustomObject]]::new()
    $sigmaJsonData = '[]'
    $script:SigmaOverviewRows  = ''
    $script:SigmaDetectionRows = ''
    $script:sigmaJsonSafe = '[]'

    New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\sigma" | Out-Null
    $sigmaJsonInvestigationPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\sigma\sigma-findings.json"
    $sigmaDisabledEvidence = [System.Collections.Generic.List[object]]::new()
    (New-ForensicatorFinding -ArtifactKey "sigma" -Evidence $sigmaDisabledEvidence) | ConvertTo-Json -Depth 10 | Out-File $sigmaJsonInvestigationPath -Encoding utf8
}

# ── HASH_DATA ── map $hashMatches into the same schema JS expects
$hashJsonData = if ($hashMatches -and $hashMatches.Count -gt 0) {
    $hashMatches | ForEach-Object {
        [PSCustomObject]@{
            RuleTitle   = "Hash Match: $($_.DetectedFile)"
            RuleLevel   = "high"
            TimeCreated = "$($_.LastModified)"
            User        = "$($_.Owner)"
            Process     = "$($_.DetectedFile)"
            CommandLine = "MD5=$($_.MD5) | SHA256=$($_.SHA256)"
            RuleFile    = "$($_.Extension)"
        }
    } | ConvertTo-Json -Depth 2 -Compress
} else { '[]' }
if ($hashJsonData -notmatch '^\[') { $hashJsonData = "[$hashJsonData]" }
$script:hashJsonSafe = $hashJsonData -replace '</', '\/'

# hash JSON investigation data export
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\hash" | Out-Null

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($hashMatches -and $hashMatches.Count -gt 0) {
    foreach ($hashHit in $hashMatches) {
        $Evidence.Add(@{
            time          = if ($hashHit.LastModified)  { "$($hashHit.LastModified)" }  else { "" }
            detected_file = if ($hashHit.DetectedFile)  { "$($hashHit.DetectedFile)" }  else { "" }
            extension     = if ($hashHit.Extension)     { "$($hashHit.Extension)" }     else { "" }
            owner         = if ($hashHit.Owner)         { "$($hashHit.Owner)" }         else { "" }
            md5           = if ($hashHit.MD5)           { "$($hashHit.MD5)" }           else { "" }
            sha256        = if ($hashHit.SHA256)        { "$($hashHit.SHA256)" }        else { "" }
        })
    }
}

# A single confirmed-malicious hash match is already Important/Critical by
# definition (see KB base_risk_score) — scale upward, never downward, as the
# number of distinct malicious files grows, since that signals a broader
# compromise rather than one isolated artifact.
$hashMatchCount = @($hashMatches).Count
$hashScoreOverride = if ($hashMatchCount -gt 0) { [Math]::Min(100, 88 + [Math]::Min($hashMatchCount, 4) * 3) } else { -1 }
if ($hashScoreOverride -ge 0) {
    $hashJsonFindings = New-ForensicatorFinding -ArtifactKey "hash-match" -Evidence $Evidence -ScoreOverride $hashScoreOverride `
        -ReasoningOverride @("$hashMatchCount distinct file(s) matched known-malicious hashes — confirmed presence of catalogued malware or threat tools.", "Severity scales with match count: more distinct malicious files indicates a broader compromise.")
} else {
    $hashJsonFindings = New-ForensicatorFinding -ArtifactKey "hash-match" -Evidence $Evidence
}

$hashJsonInvestigationPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\hash\hash-match-finding.json"
$hashJsonFindings | ConvertTo-Json -Depth 10 | Out-File $hashJsonInvestigationPath -Encoding utf8



# ── IOC_DATA ── malicious browser URLs collected during history scan
$iocJsonData = if ($script:IocHits -and $script:IocHits.Count -gt 0) {
    $script:IocHits | ForEach-Object {
        [PSCustomObject]@{
            RuleTitle   = "Malicious URL"
            RuleLevel   = "high"
            TimeCreated = "$($_.LastVisit)"
            User        = "$($_.User)"
            Process     = "$($_.Browser)"
            CommandLine = "$($_.URL)"
            RuleFile    = "$($_.Profile)"
        }
    } | ConvertTo-Json -Depth 2 -Compress
} else { '[]' }
if ($iocJsonData -notmatch '^\[') { $iocJsonData = "[$iocJsonData]" }
$script:iocJsonSafe = $iocJsonData -replace '</', '\/'

# IOC JSON investigation data export
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\$env:COMPUTERNAME\investigation\ioc" | Out-Null

$Evidence = [System.Collections.Generic.List[object]]::new()
if ($script:IocHits -and $script:IocHits.Count -gt 0) {
    foreach ($iocHit in $script:IocHits) {
        $Evidence.Add(@{
            time    = if ($iocHit.LastVisit) { "$($iocHit.LastVisit)" } else { "" }
            url     = if ($iocHit.URL)       { "$($iocHit.URL)" }       else { "" }
            user    = if ($iocHit.User)      { "$($iocHit.User)" }      else { "" }
            browser = if ($iocHit.Browser)   { "$($iocHit.Browser)" }   else { "" }
            profile = if ($iocHit.Profile)   { "$($iocHit.Profile)" }   else { "" }
        })
    }
}

# Scale upward (never downward) with the number of distinct malicious-URL
# hits — repeated contact across sessions is a stronger signal than one hit.
$iocHitCount = @($script:IocHits).Count
$iocScoreOverride = if ($iocHitCount -gt 0) { [Math]::Min(100, 80 + [Math]::Min($iocHitCount, 5) * 3) } else { -1 }
if ($iocScoreOverride -ge 0) {
    $iocJsonFindings = New-ForensicatorFinding -ArtifactKey "ioc-url" -Evidence $Evidence -ScoreOverride $iocScoreOverride `
        -ReasoningOverride @("$iocHitCount distinct malicious URL hit(s) confirmed against the threat intelligence feed.", "Severity scales with hit count: repeated contact indicates sustained C2 communication or repeated malicious redirection.")
} else {
    $iocJsonFindings = New-ForensicatorFinding -ArtifactKey "ioc-url" -Evidence $Evidence
}

$iocJsonInvestigationPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\ioc\ioc-url-finding.json"
$iocJsonFindings | ConvertTo-Json -Depth 10 | Out-File $iocJsonInvestigationPath -Encoding utf8



Write-ForensicLog "Sigma scan complete — $($sigmaFindings.Count) finding(s)" `
                  -Level $(if($sigmaFindings.Count -gt 0){ "FINDING" } else { "SUCCESS" }) `
                  -Section "SIGMA"

#endregion

Write-ForensicLog ""




#######################################################################################
## Tooltip    -  Forensicator Info Panel (FI Panel)                                  ##
#######################################################################################


function Get-ForensicatorDetectionCommandsMap {
  # Keyed by ArtifactKey (the same key New-ForensicatorFinding/the KB uses) so
  # this map, FI_TITLE_MAP, and ForensicatorKbPanelData below all share one
  # naming scheme — no more separate "doc key" vocabulary or alias layer to
  # keep in sync by hand.
  return [ordered]@{

    # Users & Accounts
    'local-users' = $Cmd_LocalUserAccounts.Display
    'active-logon' = $Cmd_logonsession.Display
    'admin-group' = $Cmd_Administrators.Display
    'local-groups' = $Cmd_LocalGroup.Display
    'user-profiles' = $Cmd_UserProfiles.Display

    # System Information
    'os-info' = $Cmd_OSinfo.Display
    'logical-drives'   = $Cmd_LogicalDrives.Display
    'env-vars' = $Cmd_interestingenv.Display
    'hotfixes' = $Cmd_Hotfixes.Display
    'installed-apps' = $Cmd_InstalledApps.Display
    'win-defender' = $Cmd_WinDefender.Display

    # Processes
    'processes' = $Cmd_Processes.Display
    'startup-progs' = $Cmd_StartupProgs.Display

    # Network
    'tcp-connections' = $Cmd_NetTCPConnect.Display
    'listening-ports'   = $Cmd_ListeningPorts.Display
    'dns-cache' = $Cmd_DnsCache.Display
    'ip-config' = $Cmd_IPConfiguration.Display
    'net-ip-address' = $Cmd_NetIPAddress.Display
    'net-connect-profile' = $Cmd_NetConnectProfile.Display
    'net-interface' = $Cmd_NetAdapter.Display
    'net-neighbor' = $Cmd_NetNeighbor.Display
    'wifi-passwords' = $Cmd_WlanPasswords.Display
    'smb-shares' = $Cmd_SMBShares.Display
    'net-adapter' = $Cmd_NetworkAdapter.Display
    'firewall-rules' = $Cmd_FirewallRule.Display
    'outbound-smb' = $Cmd_OutboundSmbSessions.Display
    'smb-sessions' = $Cmd_SMBSessions.Display
    'net-hops' = $Cmd_NetHops.Display
    'adapter-hops' = $Cmd_AdaptHops.Display
    'ip-hops' = $Cmd_IpHops.Display

    # Services
    'services' = $Cmd_Services.Display

    # Scheduled Tasks
    'scheduled-tasks' = $Cmd_ScheduledTasks.Display

    # Event Logs
    'group-enum' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id @(4798, 4799)'
    'rdp-logins' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id @(4624, 4778)'
    'rdp-auths' = 'Get-ForensicWinEvent -LogName ''Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'' -Id 1149'
    'outgoing-rdp' = 'Get-ForensicWinEvent -LogName ''Microsoft-Windows-TerminalServices-RDPClient/Operational'' -Id 1102 | Select-Object $properties'
    'created-users' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4720'
    'pass-reset' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4724'
    'added-users' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id @(4732, 4728)'
    'enabled-users' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4722'
    'disabled-users' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4723'
    'deleted-users' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4726'
    'account-lockout' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4740'
    'credman-backup' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 5376'
    'credman-restore' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 5377'
    'logon-events' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4624'
    'logon-failed' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4625'
    'object-access' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id @(4656, 4663)'
    'process-exec' = 'Get-ForensicWinEvent -LogName ''Security'' -ProviderName ''Microsoft-Windows-Security-Auditing'' -Id 4688'

    # Files & USB
    'usb-devices' = $Cmd_USBDevices.Display
    'image-devices' = $Cmd_Imagedevice.Display
    'upnp-devices' = $Cmd_UPNPDevices.Display
    'unknown-drives' = $Cmd_UnknownDrives.Display
    'new-files'    = $Cmd_NewFiles.Display
    'link-files' = $Cmd_LinkFiles.Display
    'downloads' = $Cmd_Downloads.Display
    'hidden-execs-temp' = $Cmd_HiddenExecs1.Display
    'hidden-execs-ctemp' = $Cmd_HiddenExecs2.Display
    'hidden-execs-perflogs' = $Cmd_HiddenExecs3.Display
    'hidden-execs-docs' = $Cmd_HiddenExecs4.Display
    'ps-history' = $Cmd_PSHistory.Display
    'bitlocker' = $Cmd_BitLocker.Display

  }
}

# Panel content (Overview + Analysis tabs) sourced directly from the
# collector's own ArtifactKnowledgeBase — the exact same data
# New-ForensicatorFinding already uses to build every finding. Replaces the
# old runtime fetch to a GitHub-hosted JSON doc per artifact type: this
# ships with the collector, works fully offline, and can never drift from
# what the report says elsewhere about the same finding (it's the same
# source of truth).
function Get-ForensicatorKbPanelData {
  $panelData = [ordered]@{}
  foreach ($artifactKey in $Script:ArtifactKnowledgeBase.Keys) {
    $kb = $Script:ArtifactKnowledgeBase[$artifactKey]

    $mitreDescription = "$($kb.mitre_tactic): $($kb.mitre_technique)"
    if ($kb.mitre_sub_technique) { $mitreDescription += " ($($kb.mitre_sub_technique))" }
    if ($kb.mitre_detection_notes) { $mitreDescription += " — $($kb.mitre_detection_notes)" }

    $panelData[$artifactKey] = [ordered]@{
      title = $kb.title
      overview = [ordered]@{
        summary        = $kb.description
        why_it_matters = $kb.why_this_matters
      }
      analysis = [ordered]@{
        what_to_look_out_for = $kb.suspicious_behaviour
        mitre_mapping = @(
          [ordered]@{
            tactic      = $kb.mitre_technique_id
            description = $mitreDescription
          }
        )
      }
    }
  }
  return $panelData
}

$ForensicatorDetectionCommandsJson = Get-ForensicatorDetectionCommandsMap | ConvertTo-Json -Depth 6
$ForensicatorKbPanelDataJson = Get-ForensicatorKbPanelData | ConvertTo-Json -Depth 6 -Compress

# Local, per-instance Forensicator AI verdicts produced during THIS collection
# run (see ForensicatorAiClient.ps1) — empty unless config.json's "ai" block
# is enabled. Rendered into the report as ForensicatorAiVerdicts (see below).
if ($Script:ForensicatorAiVerdicts -and $Script:ForensicatorAiVerdicts.Count -gt 0) {
    $ForensicatorAiVerdictsJson = $Script:ForensicatorAiVerdicts | ConvertTo-Json -Depth 4 -Compress
} else {
    $ForensicatorAiVerdictsJson = "{}"
}

# Why findings with no local verdict don't have one this run (disabled,
# unreachable, unknown provider, etc.) — shown in the AI Analysis tab instead
# of the static external doc's placeholder text. $null when AI was never
# initialised at all (e.g. config.json missing the "ai" block).
$ForensicatorAiUnavailableReasonJson = if ($Script:ForensicatorAiUnavailableReason) {
    $Script:ForensicatorAiUnavailableReason | ConvertTo-Json -Compress
} else {
    "null"
}

# ---- JAVASCRIPT (MAPPING + RENDERER) ----
$Global:FI_Scripts = @'
<script>

// Overview + Analysis tab content — sourced directly from the collector's
// own ArtifactKnowledgeBase (ForensicatorArtifactKnowledgeBase.ps1), keyed
// by ArtifactKey. This ships with the collector and works fully offline —
// no runtime fetch to an external doc host, and it can never drift from
// what the rest of the report already says about the same finding.
const ForensicatorKbPanelData = __FI_KB_PANEL_DATA__;

const ForensicatorDetectionCommands = __FI_DETECTION_COMMANDS__;

// Local, per-instance Forensicator AI verdicts for THIS collection run —
// keyed by ArtifactKey (finding_id prefix, e.g. "dns-cache"). Empty object
// when config.json's "ai" block is disabled (the default) or a given
// finding's verdict call failed/was skipped.
const ForensicatorAiVerdicts = __FI_AI_VERDICTS__;

// Why findings with no local verdict don't have one this run (disabled,
// unreachable, unknown provider, empty response, etc.) — null when
// Forensicator AI was never initialised at all this run.
const ForensicatorAiUnavailableReason = __FI_AI_UNAVAILABLE_REASON__;

function resolveKbPanelData(artifactKey) {
  return (typeof ForensicatorKbPanelData !== "undefined" && ForensicatorKbPanelData[artifactKey]) || null;
}

function resolveDetectionCommand(artifactKey) {
  return ForensicatorDetectionCommands[artifactKey] || null;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, function (char) {
    return {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;"
    }[char];
  });
}

function hasContent(value) {
  if (value === null || value === undefined) {
    return false;
  }
  if (typeof value === "string") {
    return value.trim().length > 0;
  }
  if (Array.isArray(value)) {
    return value.some(item => hasContent(item));
  }
  if (typeof value === "object") {
    return Object.keys(value).length > 0;
  }
  return true;
}

function renderMitreItem(item) {
  if (!item || typeof item !== "object") {
    return `<li>${escapeHtml(item)}</li>`;
  }
  const tactic = escapeHtml(item.tactic || "");
  const description = escapeHtml(item.description || "");
  if (tactic && description) {
    return `<li><strong>${tactic}</strong>: ${description}</li>`;
  }
  return `<li>${tactic || description}</li>`;
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }

  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "absolute";
  textarea.style.left = "-9999px";
  document.body.appendChild(textarea);
  textarea.select();
  document.execCommand("copy");
  document.body.removeChild(textarea);
}

function setCopyState(button, label) {
  if (!button.dataset.originalLabel) {
    button.dataset.originalLabel = button.textContent.trim() || "Copy";
  }

  button.textContent = label;
  button.classList.add("copied");
  window.clearTimeout(button._copyTimer);
  button._copyTimer = window.setTimeout(() => {
    button.textContent = button.dataset.originalLabel;
    button.classList.remove("copied");
  }, 1600);
}

function normalizeSection(section) {
  const source = section && typeof section === "object" ? section : {};
  const overview = source.overview && typeof source.overview === "object" ? source.overview : {};
  const analysis = source.analysis && typeof source.analysis === "object" ? source.analysis : {};
  const aiAnalysis = source.ai_analysis && typeof source.ai_analysis === "object" ? source.ai_analysis : {};

  return {
    title: source.title || "Detection Details",
    overview: {
      summary: overview.summary ?? null,
      why_it_matters: overview.why_it_matters ?? null
    },
    analysis: {
      detection: analysis.detection ?? null,
      what_to_look_out_for: analysis.what_to_look_out_for ?? null,
      mitre_mapping: analysis.mitre_mapping ?? null
    },
    ai_analysis: {
      forensicator_ai: aiAnalysis.forensicator_ai ?? null
    }
  };
}

function renderTextBlock(title, value) {
  if (!hasContent(value)) {
    return "";
  }
  if (Array.isArray(value)) {
    return renderListBlock(title, value);
  }
  const safeValue = escapeHtml(value).replace(/\r?\n/g, "<br>");
  return `<div class="fi-block">
    <h3>${escapeHtml(title)}</h3>
    <p>${safeValue}</p>
  </div>`;
}

function renderCodeBlock(title, value) {
  if (!hasContent(value)) {
    return "";
  }
  const safeValue = escapeHtml(String(value).replace(/\r\n/g, "\n"));
  return `<div class="fi-block">
    <div class="fi-block-header">
      <h3>${escapeHtml(title)}</h3>
      <button type="button" class="fi-copy-btn">Copy</button>
    </div>
    <pre class="fi-code"><code>${safeValue}</code></pre>
  </div>`;
}

function renderListBlock(title, values) {
  const items = (Array.isArray(values) ? values : [values]).filter(item => hasContent(item));
  if (!items.length) {
    return "";
  }
  return `<div class="fi-block">
    <h3>${escapeHtml(title)}</h3>
    <ul>
      ${items.map(item => `<li>${escapeHtml(item)}</li>`).join("")}
    </ul>
  </div>`;
}

function renderMitreBlock(title, values) {
  const items = (Array.isArray(values) ? values : [values]).filter(item => hasContent(item));
  if (!items.length) {
    return "";
  }
  return `<div class="fi-block">
    <h3>${escapeHtml(title)}</h3>
    <ul>
      ${items.map(item => renderMitreItem(item)).join("")}
    </ul>
  </div>`;
}

function buildTabs(artifactKey) {
  const normalized = normalizeSection(artifactKey ? resolveKbPanelData(artifactKey) : null);
  const detectionCommand = artifactKey ? resolveDetectionCommand(artifactKey) : null;
  if (hasContent(detectionCommand)) {
    normalized.analysis.detection = detectionCommand;
  }
  // Real per-instance AI verdict from THIS run if one was produced,
  // otherwise the specific reason none was (disabled, unreachable, etc.).
  if (artifactKey) {
    normalized.ai_analysis.forensicator_ai = resolveAiPanelText(artifactKey);
  }
  const tabs = [];

  const overviewHtml =
    renderTextBlock("Summary", normalized.overview.summary) +
    renderTextBlock("Why It Matters", normalized.overview.why_it_matters);

  if (overviewHtml) {
    tabs.push({
      id: "overview",
      label: "Overview",
      html: overviewHtml
    });
  }

  const analysisHtml =
    renderCodeBlock("Detection", normalized.analysis.detection) +
    renderListBlock("What to Look Out For", normalized.analysis.what_to_look_out_for) +
    renderMitreBlock("Mitre Mapping", normalized.analysis.mitre_mapping);

  if (analysisHtml) {
    tabs.push({
      id: "analysis",
      label: "Analysis",
      html: analysisHtml
    });
  }

  const aiHtml = renderTextBlock("Forensicator AI", normalized.ai_analysis.forensicator_ai);

  if (aiHtml) {
    tabs.push({
      id: "ai-analysis",
      label: "AI Analysis",
      html: aiHtml
    });
  }

  return {
    normalized,
    tabs
  };
}

function setActiveTab(tabId) {
  document.querySelectorAll("#fi-panel-tabs .fi-tab").forEach(button => {
    button.classList.toggle("active", button.dataset.tab === tabId);
  });
  document.querySelectorAll("#fi-panel-content .fi-tab-panel").forEach(panel => {
    panel.classList.toggle("active", panel.dataset.tabPanel === tabId);
  });
}

function renderPanelState(title, tabs, fallbackHtml) {
  const tabsContainer = document.getElementById("fi-panel-tabs");
  const content = document.getElementById("fi-panel-content");

  document.getElementById("fi-panel-title").innerText = title;

  if (!tabs.length) {
    tabsContainer.innerHTML = "";
    content.innerHTML = `<div class="fi-message">${fallbackHtml}</div>`;
    return;
  }

  tabsContainer.innerHTML = tabs.map((tab, index) => `
    <button type="button" class="fi-tab${index === 0 ? " active" : ""}" data-tab="${tab.id}">
      ${escapeHtml(tab.label)}
    </button>
  `).join("");

  content.innerHTML = tabs.map((tab, index) => `
    <div class="fi-tab-panel${index === 0 ? " active" : ""}" data-tab-panel="${tab.id}">
      ${tab.html}
    </div>
  `).join("");
}

function showPanelMessage(title, html) {
  const panel = document.getElementById("fi-panel");
  panel.classList.add("open");
  document.getElementById("fi-backdrop").classList.add("open");
  renderPanelState(title, [], html);
}

// Everything this panel needs (KB content, detection command, AI verdict)
// is already embedded in the page — no fetch, no loading state, no network
// failure path. Synchronous by design.
function openInfoPanel(title, artifactKey) {
  const panel = document.getElementById("fi-panel");
  panel.classList.add("open");
  document.getElementById("fi-backdrop").classList.add("open");

  const panelState = buildTabs(artifactKey);
  const displayTitle = panelState.normalized.title !== "Detection Details" ? panelState.normalized.title : title;
  renderPanelState(displayTitle, panelState.tabs, "No documentation found.");
}

function closePanel() {
  document.getElementById("fi-panel").classList.remove("open");
  document.getElementById("fi-backdrop").classList.remove("open");
}

// Global click handler (NO HARDCODING IN HTML)
document.addEventListener("click", function(e) {
  if (e.target.id === "fi-backdrop") { closePanel(); return; }

  const copyButton = e.target.closest(".fi-copy-btn");
  if (copyButton) {
    const codeNode = copyButton.closest(".fi-block")?.querySelector(".fi-code code");
    if (!codeNode) {
      return;
    }

    copyTextToClipboard(codeNode.innerText)
      .then(() => setCopyState(copyButton, "Copied"))
      .catch(() => setCopyState(copyButton, "Copy failed"));
    return;
  }

  const tab = e.target.closest(".fi-tab");
  if (tab) {
    setActiveTab(tab.dataset.tab);
    return;
  }

  const el = e.target.closest(".fd-info-trigger");
  if (!el) return;

  const artifactKey = el.dataset.artifactKey || null;

  if (!artifactKey) {
    showPanelMessage("Detection Details", "No documentation mapping configured for this panel.");
    console.warn("No artifact key for panel:", el.dataset.panelTitle);
    return;
  }

  openInfoPanel(el.dataset.panelTitle || "Detection Details", artifactKey);
});

function initializeForensicatorExportTables() {
  if (!window.jQuery || !jQuery.fn || !jQuery.fn.DataTable) {
    return;
  }

  jQuery("table.data-table-export").each(function () {
    if (jQuery.fn.DataTable.isDataTable(this)) {
      return;
    }

    jQuery(this).DataTable({
      dom: "Bfrtip",
      pageLength: 25,
      responsive: true,
      buttons: [
        { extend: "csvHtml5", titleAttr: "Export CSV" },
        { extend: "pdfHtml5", titleAttr: "Export PDF" },
        { extend: "print", titleAttr: "Print" }
      ]
    });
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initializeForensicatorExportTables);
} else {
  initializeForensicatorExportTables();
}

// Section accordion toggle — works on all report pages
(function () {
  function initAccordion() {
    document.querySelectorAll('.det-card-head').forEach(function (h) {
      // skip sigma discover topbar (has its own click handling)
      if (h.closest('.discover-wrapper')) return;
      if (h.dataset.accordionInit) return;
      h.dataset.accordionInit = '1';
      h.addEventListener('click', function () {
        var body = h.nextElementSibling;
        if (!body || !body.classList.contains('det-card-body')) return;
        var isOpen = body.style.display !== 'none';
        body.style.display = isOpen ? 'none' : '';
        h.classList.toggle('collapsed', isOpen);
      });
    });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAccordion);
  } else {
    initAccordion();
  }
}());

// ── FI AUTO-ICON INJECTION ─────────────────────────────────────────────────────
// Icons are injected automatically — no HTML data-attributes needed.
// Maps substrings of .panel-title text to ArtifactKeys — the single key
// used throughout: into ForensicatorKbPanelData (Overview/Analysis content),
// ForensicatorDetectionCommands (the literal collection command), and
// ForensicatorAiVerdicts (this run's local AI verdict, when enabled).
const FI_TITLE_MAP = [
  // Users & accounts
  ['Local User Account',            'local-users'],
  ['Admin Group Members',           'admin-group'],
  ['Active Logon Sessions',         'active-logon'],
  ['Important Users & Groups',      'local-groups'],
  ['Historical User Presence',      'user-profiles'],

  // System info
  ['OS Details',                    'os-info'],
  ['Drives & Storage',              'logical-drives'],
  ['Environment Variables',         'env-vars'],
  ['Hotfix',                        'hotfixes'],
  ['Installed Software',            'installed-apps'],
  ['Windows Defender Status',       'win-defender'],

  // Processes
  ['Process List',                  'processes'],
  ['Startup Programs',              'startup-progs'],

  // Network
  ['TCP Connections',               'tcp-connections'],
  ['Listening Ports',               'listening-ports'],
  ['DNS Cache',                     'dns-cache'],
  ['IP Configuration',              'ip-config'],
  ['Net IP Address',                'net-ip-address'],
  ['Net Connection Profiles',       'net-connect-profile'],
  ['Net Interfaces',                'net-interface'],
  ['Net Neigbour',                  'net-neighbor'],
  ['WIFI Passwords',                'wifi-passwords'],
  ['Network Shares',                'smb-shares'],
  ['Network Adapters',              'net-adapter'],
  ['Firewall Rules',                'firewall-rules'],
  ['Outbound SMB Sessions',         'outbound-smb'],
  ['All SMB Sessions',              'smb-sessions'],
  ['Network Hops',                  'net-hops'],
  ['Adapter Hops',                  'adapter-hops'],
  ['IP Hops',                       'ip-hops'],

  // Services / tasks
  ['Service List',                  'services'],
  ['Task List',                     'scheduled-tasks'],

  // Event log analysis
  ['Group Enumeration',             'group-enum'],
  ['RDP Logins',                    'rdp-logins'],
  ['RDP Auths',                     'rdp-auths'],
  ['Outgoing RDP Connections',      'outgoing-rdp'],
  ['Created Users',                 'created-users'],
  ['Password Resets',               'pass-reset'],
  ['Added users to Group',          'added-users'],
  ['Enabled Users',                 'enabled-users'],
  ['Disabled Users',                'disabled-users'],
  ['Deleted Users',                 'deleted-users'],
  ['Locked Out Users',              'account-lockout'],
  ['Credential Manager Backup',     'credman-backup'],
  ['Credential Manager Restore',    'credman-restore'],
  ['Failed Logon Events',           'logon-failed'],
  ['Logon Events',                  'logon-events'],
  ['Object Access Events',          'object-access'],
  ['Process Execution Events',      'process-exec'],

  // Browser
  ['Visited URLs',                  'browser-history'],

  // Devices & files
  ['USB Devices',                   'usb-devices'],
  ['Image Devices',                 'image-devices'],
  ['UPNP Devices',                  'upnp-devices'],
  ['Unknown Drives',                'unknown-drives'],
  ['Recent Files',                  'new-files'],
  ['Link Files',                    'link-files'],
  ['Executables in Downloads',      'downloads'],
  ['User Temp Folders',             'hidden-execs-temp'],
  ['System Temp Folders',           'hidden-execs-ctemp'],
  ['Executables in Perflogs',       'hidden-execs-perflogs'],
  ['User Document Folder',          'hidden-execs-docs'],
  ['PowerShell History',            'ps-history'],
  ['BitLocker Key',                 'bitlocker'],

  // Detection engine
  ['Detection Engine',              'sigma'],
  ['Hash Match Results',            'hash-match'],
  ['IOC URL Results',               'ioc-url'],

  // Active Directory
  ['KRBTGT Account',                'ad-krbtgt'],
  ['LDAP / SMB Signing',            'ad-ldap-smb-signing'],
  ['NTDS Database Metadata',        'ad-ntds'],
  ['SYSVOL Script Analysis',        'ad-sysvol'],
  ['Privileged Group Membership',   'ad-priv-groups'],
  ['Service Principal Names',       'ad-spn'],
  ['Kerberos Delegation',           'ad-delegation'],
  ['DCSync Rights',                 'ad-dcsync'],
  ['Privileged & Kerberos Events',  'ad-priv-events'],
  ['Directory Object Changes',      'ad-object-changes'],
  ['WMI Permanent Event Subscriptions', 'ad-wmi-subs'],
  ['Known AD Attack Tooling',       'ad-suspicious-proc'],

  // MSSQL
  ['SQL Server Services',           'mssql-services'],
  ['Dangerous Configuration Options', 'mssql-config'],
  ['sysadmin Role Members',         'mssql-sysadmin'],
  ['sa Account Status',             'mssql-logins'],
  ['Linked Servers',                'mssql-linked'],
  ['TRUSTWORTHY Databases',         'mssql-trustworthy'],
  ['Agent Jobs (Risky Steps)',      'mssql-agent-jobs'],
  ['SQL Logins',                    'mssql-logins'],
  ['Login Failures (Event 18456)',  'mssql-login-failures'],

  // SharePoint
  ['Service & App Pool Accounts',   'sp-accounts'],
  ['Suspicious IIS Worker Process Children', 'sp-w3wp-children'],
  ['Webshell / Dropped File Scan',  'sp-webshell'],
  ['web.config ViewState',          'sp-webconfig'],
  ['IIS Log Exploit URI Matches',   'sp-iis-exploit-uri']
];

function resolveAiVerdict(key) {
  return (typeof ForensicatorAiVerdicts !== "undefined" && ForensicatorAiVerdicts[key]) || null;
}

// Text for the AI Analysis tab: the real per-instance verdict if one was
// produced this run, otherwise the specific reason none was (disabled,
// unreachable, unknown provider, empty response), otherwise a generic
// fallback (e.g. config.json has no "ai" block at all this run).
function resolveAiPanelText(key) {
  var verdict = resolveAiVerdict(key);
  if (verdict) return verdict;
  if (typeof ForensicatorAiUnavailableReason !== "undefined" && ForensicatorAiUnavailableReason) {
    return ForensicatorAiUnavailableReason;
  }
  return "Forensicator AI did not produce a verdict for this finding during this run.";
}

function injectFiIcons() {
  document.querySelectorAll('.panel-title').forEach(function(el) {
    if (el.querySelector('.fd-info-trigger')) return;
    var rawText = el.textContent || '';
    var text = rawText.toLowerCase();

    var artifactKey = null;
    for (var i = 0; i < FI_TITLE_MAP.length; i++) {
      if (text.indexOf(FI_TITLE_MAP[i][0].toLowerCase()) !== -1) {
        artifactKey = FI_TITLE_MAP[i][1];
        break;
      }
    }

    if (!artifactKey) return;

    var icon = document.createElement('span');
    icon.className = 'fd-info-trigger';
    icon.dataset.artifactKey = artifactKey;
    icon.dataset.panelTitle = rawText.trim();
    icon.title = 'View investigation guidance + Forensicator AI verdict';
    icon.textContent = '🤖';
    el.appendChild(icon);
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', injectFiIcons);
} else {
  injectFiIcons();
}

</script>
'@

$Global:FI_Scripts = $Global:FI_Scripts.Replace('__FI_KB_PANEL_DATA__', $ForensicatorKbPanelDataJson)
$Global:FI_Scripts = $Global:FI_Scripts.Replace('__FI_DETECTION_COMMANDS__', $ForensicatorDetectionCommandsJson)
$Global:FI_Scripts = $Global:FI_Scripts.Replace('__FI_AI_VERDICTS__', $ForensicatorAiVerdictsJson)
$Global:FI_Scripts = $Global:FI_Scripts.Replace('__FI_AI_UNAVAILABLE_REASON__', $ForensicatorAiUnavailableReasonJson)

# ---- HELPER FUNCTION (ICON) ----
function New-FIIcon {
    param($Key)

    return "<span class='fd-info-trigger' data-detection='$Key' data-tooltip='View investigation guidance'>ⓘ</span>"
}




###########################################################################################################
#region ########################## CREATING AND FORMATTING THE HTML FILES  ################################
###########################################################################################################

Write-ForensicLog "[*] Creating and Formatting the HTML files" -Level INFO -Section "CORE"


$ArtifactRootPath = "$PSScriptRoot\$env:COMPUTERNAME"

###########################################################################################################
#region ############################# INVESTIGATION SUMMARY  ##############################################
###########################################################################################################
#
# A cross-finding case rollup, built AFTER every finding this run has been
# written to investigation/**/*.json. Every number, timestamp, and list on
# this page is computed directly from that data (Get-ForensicatorCaseSummary,
# ForensicatorFindingBuilder.ps1) — the only AI-generated content is the two
# narrative paragraphs (Get-ForensicatorCaseSummaryNarrative), which are fed
# the already-computed facts rather than generating them independently.

Write-ForensicLog "[*] Building Investigation Summary" -Level INFO -Section "CASE_SUMMARY"

function Get-ForensicatorCaseSeverityColor {
    param([string]$Level)
    switch ($Level) {
        "Critical" { return "#ef4444" }
        "High"     { return "#f97316" }
        "Medium"   { return "#eab308" }
        "Low"      { return "#22c55e" }
        default    { return "#3b82f6" }
    }
}

# Known collection gaps this function can see directly from script state —
# combined inside Get-ForensicatorCaseSummary with per-finding gaps (e.g.
# checks that returned zero evidence) it can see from the finding JSON.
$CaseSummaryGaps = [System.Collections.Generic.List[string]]::new()
if (-not $RAM)      { $CaseSummaryGaps.Add("RAM was not captured this run (-RAM not specified) — volatile memory artifacts (injected DLLs, in-memory-only malware, decrypted secrets) are unavailable.") }
if (-not $PCAP)     { $CaseSummaryGaps.Add("No network traffic capture was taken this run (-PCAP not specified) — live C2 traffic, if any, was not recorded.") }
if (-not $EVTX)     { $CaseSummaryGaps.Add("Raw EVTX files were not exported this run (-EVTX not specified) — only the parsed subset of events above is preserved for offline re-analysis.") }
if (-not (Test-IsAdministrator)) { $CaseSummaryGaps.Add("Forensicator did not run with administrative rights this run — some artifacts may be incomplete.") }
if ($IsMSSQLServer -and -not $sqlcmdPath) { $CaseSummaryGaps.Add("sqlcmd.exe was not found — SQL-query-based MSSQL checks (xp_cmdshell, sysadmin membership, linked servers, logins) were skipped.") }

$CaseSummary = Get-ForensicatorCaseSummary -InvestigationPath "$PSScriptRoot\$env:COMPUTERNAME\investigation" -AdditionalGaps @($CaseSummaryGaps)
$CaseSummaryNarrative = Get-ForensicatorCaseSummaryNarrative -CaseSummary $CaseSummary

Write-ForensicLog "[*] Investigation Summary computed" -Level INFO -Section "CASE_SUMMARY" -Detail "Score: $($CaseSummary.OverallScore)/100 ($($CaseSummary.OverallLevel)) | Findings: $($CaseSummary.TotalFindings) | Correlated: $($CaseSummary.Correlated) | Narrative source: $($CaseSummaryNarrative.Source)"

# Persisted alongside the other structured findings so Forensicator
# Core can ingest the same rollup, not just the HTML report.
try {
    $caseSummaryExport = [ordered]@{
        overall_score      = $CaseSummary.OverallScore
        overall_level      = $CaseSummary.OverallLevel
        confidence         = $CaseSummary.Confidence
        total_findings     = $CaseSummary.TotalFindings
        risk_breakdown     = $CaseSummary.RiskBreakdown
        confirmed          = $CaseSummary.Confirmed
        high_confidence    = $CaseSummary.HighConfidence
        correlated         = $CaseSummary.Correlated
        gaps               = $CaseSummary.Gaps
        timeline           = $CaseSummary.Timeline
        attack_chain       = $CaseSummary.AttackChain
        top_priorities     = $CaseSummary.TopPriorities
        correlation_pairs  = $CaseSummary.CorrelationPairs
        next_steps         = $CaseSummary.NextSteps
        why_tier           = $CaseSummaryNarrative.WhyTier
        narrative          = $CaseSummaryNarrative.Narrative
        narrative_source   = $CaseSummaryNarrative.Source
    }
    $caseSummaryExport | ConvertTo-Json -Depth 10 | Out-File "$PSScriptRoot\$env:COMPUTERNAME\investigation\case-summary.json" -Encoding utf8
}
catch {
    Write-ForensicLog "[!] Could not export case-summary.json: $($_.Exception.Message)" -Level WARN -Section "CASE_SUMMARY"
}

function Get-ForensicatorCaseSummaryHtml {
    param($CaseSummary, $Narrative)

    if (-not $CaseSummary.HasData) {
        return @"
<div class="view" id="view-case-summary">
  <div class="view-header">
    <div>
      <div class="view-title">Investigation Summary</div>
      <div class="view-sub">Cross-finding case rollup</div>
    </div>
  </div>
  <div class="panel"><div class="cs-empty-note">No findings were collected this run to summarize.</div></div>
</div><!-- /case-summary -->
"@
    }

    $accentColor = Get-ForensicatorCaseSeverityColor -Level $CaseSummary.OverallLevel
    $tierUpper = "$($CaseSummary.OverallLevel)".ToUpper()

    $riskBarsHtml = if ($CaseSummary.RiskBreakdown.Count -gt 0) {
        $maxBucketScore = ($CaseSummary.RiskBreakdown | Measure-Object -Property Score -Maximum).Maximum
        $rows = foreach ($b in $CaseSummary.RiskBreakdown) {
            $pct = if ($maxBucketScore -gt 0) { [Math]::Round(($b.Score / $maxBucketScore) * 100) } else { 0 }
            $color = Get-ForensicatorCaseSeverityColor -Level $b.Level
            $label = (Get-Culture).TextInfo.ToTitleCase($b.Bucket)
            "<div class='bar-row'><div class='bar-label'>$(Encode-Cell $label)</div><div class='bar-track'><div class='bar-fill' style='width:${pct}%;background:$color'></div></div><div class='bar-val'>$(Encode-Cell $b.Level)</div></div>"
        }
        $rows -join "`n"
    } else {
        "<div class='cs-empty-note'>No findings scored high enough to break down by category.</div>"
    }

    $statusHtml = @"
<div class='kv-list-row'><div class='kv-list-k'>Confirmed findings</div><div class='kv-list-v'>$($CaseSummary.Confirmed)</div></div>
<div class='kv-list-row'><div class='kv-list-k'>High confidence</div><div class='kv-list-v'>$($CaseSummary.HighConfidence)</div></div>
<div class='kv-list-row'><div class='kv-list-k'>Correlated</div><div class='kv-list-v'>$($CaseSummary.Correlated)</div></div>
<div class='kv-list-row'><div class='kv-list-k'>Investigation gaps</div><div class='kv-list-v'>$($CaseSummary.Gaps.Count)</div></div>
"@

    $timelineHtml = if ($CaseSummary.Timeline.Count -gt 0) {
        $rows = foreach ($e in $CaseSummary.Timeline) {
            $eventBand = Get-ForensicatorSeverityForScore -Score $e.Score
            $color = Get-ForensicatorCaseSeverityColor -Level $eventBand.level
            "<div class='cs-tl-row'><div class='cs-tl-time'>$($e.Time.ToString('HH:mm'))</div><div class='cs-tl-dot' style='background:$color'></div><div class='cs-tl-body'><div class='cs-tl-tactic' style='color:$color'>$(Encode-Cell $e.Tactic)</div><div class='cs-tl-title'>$(Encode-Cell $e.Title)</div></div></div>"
        }
        $rows -join "`n"
    } else {
        "<div class='cs-empty-note'>No two findings shared a resolvable event timestamp this run — nothing to sequence.</div>"
    }

    $chainHtml = if ($CaseSummary.AttackChain.Count -gt 0) {
        $nodes = for ($i = 0; $i -lt $CaseSummary.AttackChain.Count; $i++) {
            "<div class='cs-chain-node'>$(Encode-Cell $CaseSummary.AttackChain[$i])</div>"
            if ($i -lt $CaseSummary.AttackChain.Count - 1) { "<div class='cs-chain-arrow'>&rarr;</div>" }
        }
        $nodes -join "`n"
    } else {
        "<div class='cs-empty-note'>Not enough sequenced findings to establish an attack chain.</div>"
    }

    $prioritiesHtml = if ($CaseSummary.TopPriorities.Count -gt 0) {
        $rows = foreach ($p in $CaseSummary.TopPriorities) {
            $color = Get-ForensicatorCaseSeverityColor -Level $p.Level
            "<div class='cs-priority-row'><div class='cs-priority-dot' style='background:$color'></div><div class='cs-priority-title'>$(Encode-Cell $p.Title)</div><div class='cs-priority-score' style='color:$color'>$($p.Score)</div></div>"
        }
        $rows -join "`n"
    } else {
        "<div class='cs-empty-note'>Nothing scored high enough to prioritize.</div>"
    }

    $correlationHtml = if ($CaseSummary.CorrelationPairs.Count -gt 0) {
        $rows = foreach ($p in $CaseSummary.CorrelationPairs) {
            "<div class='cs-correlation-row'><div><div class='cs-correlation-title'>$(Encode-Cell $p.A) &harr; $(Encode-Cell $p.B)</div><div class='cs-correlation-shared'>shared: $(Encode-Cell $p.Shared)</div></div></div>"
        }
        $rows -join "`n"
    } else {
        "<div class='cs-empty-note'>No findings this run shared a common indicator (user, IP, hash, or file).</div>"
    }

    $gapsHtml = if ($CaseSummary.Gaps.Count -gt 0) {
        "<ul class='cs-gaps-list'>" + (($CaseSummary.Gaps | ForEach-Object { "<li>$(Encode-Cell $_)</li>" }) -join "`n") + "</ul>"
    } else {
        "<div class='cs-empty-note'>No specific collection gaps identified this run.</div>"
    }

    $stepsHtml = if ($CaseSummary.NextSteps.Count -gt 0) {
        "<ol class='cs-steps-list'>" + (($CaseSummary.NextSteps | ForEach-Object { "<li>$(Encode-Cell $_)</li>" }) -join "`n") + "</ol>"
    } else {
        "<div class='cs-empty-note'>No specific next steps surfaced from the top findings — review manually.</div>"
    }

    $narrativeBadge = if ($Narrative.Source -eq "ai") { "<span class='cs-ai-badge'>AI-drafted</span>" } else { "<span class='cs-template-badge'>Computed</span>" }

    return @"
<div class="view" id="view-case-summary">

  <div class="view-header">
    <div>
      <div class="view-title">Investigation Summary</div>
      <div class="view-sub">Score, breakdown, timeline, priorities, and correlation below are computed directly from this run's $($CaseSummary.TotalFindings) finding(s) — only the two narrative paragraphs are AI-drafted (see badge).</div>
    </div>
  </div>

  <div class="cs-header-box" style="--cs-accent:$accentColor">
    <div class="cs-header-title">Investigation Summary</div>
    <div class="cs-header-grid">
      <div class="cs-score-block">
        <div class="cs-score-num">$($CaseSummary.OverallScore)<span class="cs-score-max">/100</span></div>
        <div class="cs-score-label">Overall Risk</div>
      </div>
      <div class="cs-tier-block">
        <div class="cs-tier-badge" style="background:$accentColor">$tierUpper</div>
        <div class="cs-confidence-label">Confidence: $($CaseSummary.Confidence)%</div>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">&#10067; Why ${tierUpper}? $narrativeBadge</div></div>
    <div class="cs-prose">$(Encode-Cell $Narrative.WhyTier)</div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">&#128214; What Probably Happened $narrativeBadge</div></div>
    <div class="cs-prose">$(Encode-Cell $Narrative.Narrative)</div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">&#128202; Risk Breakdown</div></div>
      <div class="bar-chart">$riskBarsHtml</div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">&#128269; Investigation Status</div></div>
      <div class="kv-list">$statusHtml</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">&#128337; Investigation Timeline <span class="cs-template-badge">Computed</span></div></div>
    <div class="cs-timeline">$timelineHtml</div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">&#9939; Attack Chain <span class="cs-template-badge">Computed</span></div></div>
    <div class="cs-chain">$chainHtml</div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">&#127919; Top Investigation Priorities</div></div>
    <div class="cs-priority-list">$prioritiesHtml</div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">&#128279; Evidence Correlation</div></div>
    <div class="cs-correlation-list">$correlationHtml</div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">&#9888; What We Don't Know</div></div>
    $gapsHtml
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">&#9989; Recommended Next Steps</div></div>
    $stepsHtml
  </div>

</div><!-- /case-summary -->
"@
}

$CaseSummaryViewHtml = Get-ForensicatorCaseSummaryHtml -CaseSummary $CaseSummary -Narrative $CaseSummaryNarrative

Write-ForensicLog "[!] Done" -Level SUCCESS -Section "CASE_SUMMARY"

#endregion

function New-ExtrasArtifactRow {
  param(
    [string]$Label,
    [string]$Folder,
    [string[]]$Patterns
  )

  $folderPath = Join-Path $ArtifactRootPath $Folder
  $exists = Test-Path $folderPath

  $browseCell = if ($exists) {
    $folderUri = ([Uri](Get-Item -Path $folderPath).FullName).AbsoluteUri
    "<a class='btn' href='$folderUri' target='_blank' rel='noopener'>Open Folder</a>"
  } else {
    "<span class='dim-cell'>Not collected</span>"
  }

  $allFiles = @()
  $latestFile = $null
  if ($exists) {
    $allFiles = @(Get-ChildItem -Path $folderPath -Recurse -File -ErrorAction SilentlyContinue)
    if ($Patterns -and $Patterns.Count -gt 0) {
      $latestFile = $allFiles |
        Where-Object {
          $name = $_.Name.ToLowerInvariant()
          $matched = $false
          foreach ($pattern in $Patterns) {
            if ($name -like $pattern.ToLowerInvariant()) {
              $matched = $true
              break
            }
          }
          $matched
        } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    }
  }

  $latestCell = if ($latestFile) {
    $latestUri = ([Uri]$latestFile.FullName).AbsoluteUri
    "<a class='btn' href='$latestUri' target='_blank' rel='noopener'>Open Latest</a>"
  } else {
    "<span class='dim-cell'>N/A</span>"
  }

  $statusCell = if ($exists) { "<span class='ok-cell'>Collected</span>" } else { "<span class='dim-cell'>Missing</span>" }
  $fileCount = if ($exists) { $allFiles.Count } else { 0 }

  return "<tr><td>$Label</td><td class='mono-cell'>$Folder/</td><td>$browseCell $latestCell</td><td>$statusCell</td><td class='mono-cell'>$fileCount</td></tr>"
}

$ExtrasArtifactsFragment = @(
  (New-ExtrasArtifactRow -Label 'RAM Capture'                 -Folder 'artifacts\RAM'              -Patterns @('*.raw','*.dmp','*.vmem')),
  (New-ExtrasArtifactRow -Label 'Network Capture'             -Folder 'artifacts\PCAP'             -Patterns @('*.pcap','*.pcapng','*.etl')),
#  (New-ExtrasArtifactRow -Label 'Forensicator Logs' -Folder 'LOGS'             -Patterns @('*.csv','*.json','*.txt')),
  (New-ExtrasArtifactRow -Label 'Hash Matches'                -Folder 'artifacts\HashMatches'      -Patterns @('*.csv','*.json','*.txt')),
  (New-ExtrasArtifactRow -Label 'Group Policy Report'         -Folder 'artifacts\GroupPolicy'      -Patterns @('*.html')),
  (New-ExtrasArtifactRow -Label 'EVTX Logs'                   -Folder 'artifacts\EVTX'             -Patterns @('*.evtx')),
  (New-ExtrasArtifactRow -Label 'IIS Logs'                    -Folder 'artifacts\IISLogs'          -Patterns @('*.log')),
  (New-ExtrasArtifactRow -Label 'TomCat Logs'                 -Folder 'artifacts\TomCatLogs'       -Patterns @('*.log')),
  (New-ExtrasArtifactRow -Label 'Windows Artifact Analysis'   -Folder 'artifacts\WindowsArtifacts' -Patterns @('*.pf','*.lnk','*.hve','SYSTEM','SOFTWARE','SECURITY','NTUSER.DAT','UsrClass.dat','*.automaticDestinations-ms','*.customDestinations-ms','$mft','$j','srudb.dat','wpndatabase.db','appdb.dat','windows.edb','windows.db','windows-gather.db','windows-gather.db-wal','windows-gather.db-shm','qmgr*.dat','qmgr.db','*.dmp','$i*','activitiescache.db','*.log1','*.log2'))

  
) -join "`n"



function HTMLFiles {

@"



<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Live Forensicator — $Hostname</title>
<style>
/* ═══════════════════════════════════════════════════════════════════════════
   FORENSICATOR REPORT TEMPLATE  —  Elastic / Wazuh Discover Style
   ═══════════════════════════════════════════════════════════════════════════ */
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600&family=IBM+Plex+Sans:wght@300;400;500;600;700&display=swap');

:root {
  /* surfaces */
  --bg:        #07090f;
  --surface:   #0d111a;
  --surface2:  #111827;
  --surface3:  #161e2e;
  --border:    #1e2d42;
  --border2:   #243650;

  /* brand */
  --blue:      #3b82f6;
  --blue-dim:  #1d4ed8;
  --blue-bg:   rgba(59,130,246,.08);

  /* severity */
  --crit:      #ef4444;
  --high:      #f97316;
  --med:       #eab308;
  --low:       #22c55e;
  --info:      #3b82f6;

  /* text */
  --text:      #e2e8f0;
  --text2:     #94a3b8;
  --text3:     #4b6278;

  /* sidebar */
  --sb-w:      220px;
  --topbar-h:  52px;

  --font:      'IBM Plex Sans',  system-ui, sans-serif;
  --mono:      'IBM Plex Mono', monospace;
}

*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html { scroll-behavior: smooth; }

body {
  font-family: var(--font);
  background:  var(--bg);
  color:       var(--text);
  font-size:   13px;
  line-height: 1.5;
  display: flex;
  flex-direction: column;
  min-height: 100vh;
}

/* ── TOPBAR ────────────────────────────────────────────────────────────────── */
#topbar {
  position: fixed; top:0; left:0; right:0;
  height: var(--topbar-h);
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  display: flex; align-items: center;
  padding: 0 16px 0 0;
  z-index: 300;
  gap: 0;
}

.topbar-brand {
  width: var(--sb-w);
  flex-shrink: 0;
  display: flex; align-items: center; gap: 10px;
  padding: 0 16px;
  border-right: 1px solid var(--border);
  height: 100%;
  text-decoration: none;
}

.brand-icon {
  width: 28px; height: 28px;
  background: var(--blue);
  border-radius: 6px;
  display: flex; align-items: center; justify-content: center;
  font-size: 14px; flex-shrink: 0;
}

.brand-text {
  font-size: 13px; font-weight: 700;
  color: var(--text);
  letter-spacing: -.3px;
}

.brand-text span { color: var(--blue); }

.topbar-meta {
  display: flex; align-items: center; gap: 0;
  padding: 0 20px;
  flex: 1;
}

.meta-chip {
  display: flex; align-items: center; gap: 6px;
  padding: 4px 12px;
  background: var(--surface2);
  border: 1px solid var(--border);
  border-radius: 4px;
  font-size: 11px;
  color: var(--text2);
  margin-right: 8px;
  font-family: var(--mono);
}

.meta-chip strong { color: var(--text); }

.topbar-right {
  margin-left: auto;
  display: flex; align-items: center; gap: 8px;
}

.version-pill {
  background: rgba(59,130,246,.15);
  border: 1px solid rgba(59,130,246,.3);
  color: var(--blue);
  font-size: 10px; font-weight: 600;
  padding: 3px 9px; border-radius: 12px;
  letter-spacing: .06em;
}

/* ── SIDEBAR ───────────────────────────────────────────────────────────────── */
#sidebar {
  position: fixed;
  top: var(--topbar-h); left: 0; bottom: 0;
  width: var(--sb-w);
  background: var(--surface);
  border-right: 1px solid var(--border);
  overflow-y: auto;
  z-index: 200;
  padding: 16px 0 40px;
  scrollbar-width: thin;
  scrollbar-color: var(--border2) transparent;
}

.sb-section { margin-bottom: 4px; }

.sb-label {
  font-size: 10px; font-weight: 600;
  letter-spacing: .14em; text-transform: uppercase;
  color: var(--text3);
  padding: 10px 16px 5px;
}

.sb-link {
  display: flex; align-items: center; gap: 9px;
  padding: 7px 16px;
  color: var(--text2);
  cursor: pointer;
  border-left: 2px solid transparent;
  transition: all .12s;
  user-select: none;
  font-size: 13px;
}

.sb-link:hover { color: var(--text); background: rgba(255,255,255,.03); }

.sb-link.active {
  color: var(--blue);
  border-left-color: var(--blue);
  background: var(--blue-bg);
}

.sb-icon { width: 16px; text-align: center; font-style: normal; flex-shrink: 0; }

.sb-badge {
  margin-left: auto;
  background: var(--crit);
  color: #fff;
  font-size: 10px; font-weight: 700;
  padding: 1px 6px; border-radius: 10px;
  display: none;
}

.sb-badge.show { display: inline-block; }

.sb-divider {
  height: 1px; background: var(--border);
  margin: 10px 0;
}

/* ── MAIN LAYOUT ───────────────────────────────────────────────────────────── */
#main {
  margin-left: var(--sb-w);
  margin-top: var(--topbar-h);
  flex: 1;
  min-width: 0;
}

/* ── VIEWS ─────────────────────────────────────────────────────────────────── */
.view { display: none; padding: 24px 28px 60px; }
.view.active { display: block; }

.view-header {
  display: flex; align-items: flex-start;
  justify-content: space-between;
  margin-bottom: 24px;
  gap: 16px;
  flex-wrap: wrap;
}

.view-title {
  font-size: 18px; font-weight: 700;
  color: var(--text);
  letter-spacing: -.3px;
}

.view-sub {
  font-size: 12px; color: var(--text2);
  margin-top: 3px;
}

/* ── STAT CARDS ────────────────────────────────────────────────────────────── */
.stat-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 24px;
}

.stat-card {
  background: var(--surface2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px;
  cursor: pointer;
  transition: border-color .15s, transform .15s;
  position: relative;
  overflow: hidden;
}

.stat-card::before {
  content: '';
  position: absolute;
  top: 0; left: 0; right: 0;
  height: 2px;
  background: var(--accent, var(--blue));
  opacity: .6;
}

.stat-card:hover {
  border-color: var(--accent, var(--blue));
  transform: translateY(-1px);
}

.stat-num {
  font-size: 28px; font-weight: 700;
  color: var(--accent, var(--blue));
  line-height: 1;
  font-family: var(--mono);
}

.stat-label {
  font-size: 11px; color: var(--text2);
  text-transform: uppercase; letter-spacing: .08em;
  margin-top: 5px;
}

.stat-trend {
  font-size: 10px; color: var(--text3);
  margin-top: 3px;
}

/* ── PANEL ─────────────────────────────────────────────────────────────────── */
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  margin-bottom: 20px;
  overflow: hidden;
}

.panel-head {
  display: flex; align-items: center;
  justify-content: space-between;
  padding: 12px 16px;
  background: var(--surface2);
  border-bottom: 1px solid var(--border);
  gap: 12px;
}

.panel-title {
  font-size: 13px; font-weight: 600;
  color: var(--text);
  display: flex; align-items: center; gap: 8px;
}

.panel-count {
  font-family: var(--mono);
  font-size: 11px; color: var(--text2);
  background: var(--surface3);
  border: 1px solid var(--border);
  padding: 2px 8px; border-radius: 4px;
}

.panel-actions { display: flex; gap: 6px; align-items: center; }

/* ── SEARCH BAR ────────────────────────────────────────────────────────────── */
.search-bar {
  display: flex; align-items: center; gap: 8px;
  padding: 10px 16px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}

.search-wrap { flex: 1; position: relative; }

.search-wrap input {
  width: 100%;
  background: var(--surface2);
  border: 1px solid var(--border2);
  color: var(--text);
  font-family: var(--mono);
  font-size: 12px;
  padding: 7px 12px 7px 32px;
  border-radius: 5px;
  outline: none;
  transition: border-color .15s;
}

.search-wrap input:focus { border-color: var(--blue); }
.search-wrap input::placeholder { color: var(--text3); }

.search-ico {
  position: absolute; left: 10px; top: 50%;
  transform: translateY(-50%);
  color: var(--text3); font-size: 12px;
  pointer-events: none;
}

.hits-lbl {
  font-size: 11px; color: var(--text2);
  font-family: var(--mono);
  white-space: nowrap;
  min-width: 55px;
}

/* ── FILTER PILLS ──────────────────────────────────────────────────────────── */
.filter-row {
  display: flex; gap: 6px; flex-wrap: wrap;
  padding: 8px 16px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
}

.f-pill {
  display: flex; align-items: center; gap: 5px;
  padding: 4px 10px;
  border-radius: 20px;
  font-size: 11px; font-weight: 600;
  border: 1px solid;
  cursor: pointer;
  transition: all .12s;
  user-select: none;
}

.f-pill:hover { filter: brightness(1.2); }
.f-pill.active { filter: brightness(1.15); }

.f-num { font-family: var(--mono); font-size: 13px; font-weight: 700; }

/* ── SEVERITY BADGES ───────────────────────────────────────────────────────── */
.sev {
  display: inline-block;
  padding: 2px 7px; border-radius: 3px;
  font-size: 10px; font-weight: 700;
  letter-spacing: .05em; text-transform: uppercase;
  white-space: nowrap;
}

/* ── DISCOVER TABLE ────────────────────────────────────────────────────────── */
.disc-wrap { overflow-x: auto; }

table.disc {
  width: 100%; border-collapse: collapse;
  font-size: 12px;
}

.disc thead th {
  background: var(--surface2);
  color: var(--text3);
  font-size: 10px; font-weight: 600;
  text-transform: uppercase; letter-spacing: .06em;
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
  text-align: left;
}

.disc tbody tr.d-row {
  border-bottom: 1px solid var(--surface2);
  cursor: pointer;
  transition: background .08s;
}

.disc tbody tr.d-row:hover { background: var(--surface2); }

.disc td {
  padding: 8px 12px;
  color: var(--text);
  vertical-align: middle;
}

.d-expand { width: 20px; color: var(--text3); font-size: 10px; text-align: center; }
.d-time   { font-family: var(--mono); font-size: 11px; color: var(--text2); white-space: nowrap; }
.d-rule   { max-width: 280px; font-weight: 500; }
.d-evid   { font-family: var(--mono); font-size: 11px; color: #7dd3fc; text-align: center; width: 55px; }
.d-user   { font-size: 11px; color: #c4b5fd; max-width: 160px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.d-proc   { font-family: var(--mono); font-size: 11px; color: #93c5fd; max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.d-flag   { width: 8px; padding: 0; }

/* KV detail panel */
tr.d-detail td { background: var(--surface3) !important; padding: 0 !important; border: none !important; }

.kv-panel { border-top: 1px solid var(--border2); }

.kv-panel table { width: 100%; border-collapse: collapse; }

.kv-panel tr { border-bottom: 1px solid var(--border); }

.kv-panel td { padding: 6px 20px; vertical-align: top; font-size: 12px; }

.kv-k { color: var(--text2); font-family: var(--mono); width: 230px; white-space: nowrap; font-weight: 500; }

.kv-v { color: var(--text); font-family: var(--mono); word-break: break-all; }

.kv-v code {
  background: var(--surface);
  padding: 3px 7px; border-radius: 3px;
  font-size: 11px; display: inline-block;
  border: 1px solid var(--border);
}

/* ── STANDARD TABLE ────────────────────────────────────────────────────────── */
.tbl-wrap { overflow-x: auto; }

table.std {
  width: 100%; border-collapse: collapse;
  font-size: 12px;
}

.std thead th {
  background: var(--surface2);
  color: var(--text3);
  font-size: 10px; font-weight: 600;
  text-transform: uppercase; letter-spacing: .06em;
  padding: 9px 14px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
  text-align: left;
}

.std tbody tr { border-bottom: 1px solid var(--surface2); transition: background .08s; }
.std tbody tr:hover { background: var(--surface2); }
.std td { padding: 8px 14px; color: var(--text); vertical-align: top; }

/* Browser history URL column wrap guard */
#view-browser .url-cell {
  white-space: normal;
  word-break: break-word;
  overflow-wrap: anywhere;
  max-width: 560px;
}

/* Process path and command line cell wrapping */
.path-cell, .cmd-cell {
  white-space: normal;
  word-break: break-word;
  overflow-wrap: anywhere;
  max-width: 400px;
}

.cmd-cell { max-width: 500px; }

.mono-cell { font-family: var(--mono); font-size: 11px; color: #93c5fd; }
.flag-cell { color: var(--crit) !important; font-weight: 600; }
.warn-cell { color: var(--high) !important; }
.ok-cell   { color: var(--low)  !important; }
.dim-cell  { color: var(--text2); }

/* ── BAR CHART (pure CSS) ──────────────────────────────────────────────────── */
.bar-chart { padding: 12px 16px 16px; }

.bar-row {
  display: flex; align-items: center;
  gap: 10px; margin-bottom: 9px;
}

.bar-label { width: 160px; font-size: 12px; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; flex-shrink: 0; }

.bar-track {
  flex: 1; height: 16px;
  background: var(--surface2);
  border-radius: 3px; overflow: hidden;
  border: 1px solid var(--border);
}

.bar-fill {
  height: 100%; border-radius: 3px;
  background: var(--blue);
  transition: width .4s ease;
}

.bar-val { width: 40px; text-align: right; font-family: var(--mono); font-size: 11px; color: var(--text2); }

/* ── TIMELINE ──────────────────────────────────────────────────────────────── */
.timeline { padding: 0 16px 16px; display: flex; align-items: flex-end; gap: 3px; height: 80px; }

.tl-bar {
  flex: 1; background: rgba(59,130,246,.3);
  border-radius: 2px 2px 0 0;
  border: 1px solid rgba(59,130,246,.5);
  cursor: pointer;
  transition: background .12s;
  position: relative;
}

.tl-bar:hover { background: rgba(59,130,246,.6); }

.tl-bar::after {
  content: attr(data-label);
  position: absolute; bottom: -16px; left: 50%;
  transform: translateX(-50%);
  font-size: 9px; color: var(--text3);
  white-space: nowrap;
}

/* ── GRID LAYOUTS ──────────────────────────────────────────────────────────── */
.grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 20px;
  margin-bottom: 20px;
}

@media (max-width: 1024px) { .grid-2 { grid-template-columns: 1fr; } }

/* ── EMPTY STATE ───────────────────────────────────────────────────────────── */
.empty {
  text-align: center;
  padding: 48px 20px;
  color: var(--text3);
}

.empty-icon { font-size: 32px; margin-bottom: 10px; }
.empty-msg  { font-size: 13px; }

/* ── BUTTONS / CONTROLS ────────────────────────────────────────────────────── */
.btn {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 5px 12px;
  border-radius: 5px;
  font-family: var(--font);
  font-size: 12px; font-weight: 500;
  border: 1px solid var(--border2);
  background: var(--surface2);
  color: var(--text2);
  cursor: pointer;
  transition: all .12s;
  white-space: nowrap;
}

.btn:hover { border-color: var(--blue); color: var(--text); }
.btn.primary { background: var(--blue); border-color: var(--blue); color: #fff; }
.btn.primary:hover { background: var(--blue-dim); }

/* ── ALERT BANNER ──────────────────────────────────────────────────────────── */
.alert-banner {
  border-left: 3px solid;
  padding: 10px 14px;
  border-radius: 0 5px 5px 0;
  font-size: 12px;
  margin-bottom: 12px;
}

.alert-banner.crit  { background: rgba(239,68,68,.08);  border-color: var(--crit); color: #fca5a5; }
.alert-banner.high  { background: rgba(249,115,22,.08); border-color: var(--high); color: #fdba74; }
.alert-banner.info  { background: rgba(59,130,246,.08); border-color: var(--blue); color: #93c5fd; }

/* ── DETAIL KEY/VALUE LIST ─────────────────────────────────────────────────── */
.kv-list { padding: 12px 0; }

.kv-list-row {
  display: flex; gap: 0;
  border-bottom: 1px solid var(--border);
  padding: 7px 16px;
}

.kv-list-row:last-child { border-bottom: none; }

.kv-list-k {
  width: 200px; flex-shrink: 0;
  color: var(--text2); font-family: var(--mono);
  font-size: 11px; font-weight: 500;
}

.kv-list-v {
  color: var(--text); font-size: 12px;
  word-break: break-all;
}

/* ── SCROLLBAR ─────────────────────────────────────────────────────────────── */
::-webkit-scrollbar { width: 5px; height: 5px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: var(--border2); border-radius: 3px; }

/* ── NO-PRINT CONTROLS ─────────────────────────────────────────────────────── */
@media print {
  #sidebar, #topbar { display: none; }
  #main { margin: 0; }
  .view { display: block !important; page-break-before: always; }
  .view:first-of-type { page-break-before: avoid; }
}


/* ── PAGINATION BAR ────────────────────────────────────────────────────────── */
.pg-bar {
  display: flex; align-items: center; justify-content: space-between;
  padding: 9px 16px;
  border-top: 1px solid var(--border);
  background: var(--surface2);
  gap: 12px; flex-wrap: wrap;
}

.pg-info {
  font-size: 11px; color: var(--text2);
  font-family: var(--mono);
  white-space: nowrap;
}

.pg-controls { display: flex; align-items: center; gap: 3px; }

.pg-btn {
  background: var(--surface3);
  border: 1px solid var(--border2);
  color: var(--text2);
  font-family: var(--mono);
  font-size: 12px;
  padding: 4px 9px; border-radius: 4px;
  cursor: pointer;
  transition: all .12s;
  min-width: 30px; text-align: center;
  line-height: 1.4;
}

.pg-btn:hover:not([disabled]) { border-color: var(--blue); color: var(--blue); }
.pg-btn.pg-active { background: var(--blue); border-color: var(--blue); color: #fff; }
.pg-btn[disabled] { opacity: .28; cursor: not-allowed; }

.pg-ellipsis { padding: 0 5px; color: var(--text3); font-size: 12px; line-height: 1.8; }

.pg-select {
  background: var(--surface3);
  border: 1px solid var(--border2);
  color: var(--text2);
  font-family: var(--mono);
  font-size: 11px;
  padding: 4px 7px; border-radius: 4px;
  cursor: pointer; outline: none;
  margin-right: 10px;
}

.pg-select:focus { border-color: var(--blue); }


/* ── FORENSICATOR INFO PANEL ─────────────────────────────────────────────────── */
#fi-backdrop {
  position: fixed; inset: 0;
  z-index: 499;
  background: rgba(0,0,0,.4);
  display: none;
}
#fi-backdrop.open { display: block; }

#fi-panel {
  position: fixed;
  top: var(--topbar-h);
  right: -500px;
  bottom: 0;
  width: 480px;
  max-width: calc(100vw - 40px);
  background: var(--surface2);
  border-left: 1px solid var(--border);
  z-index: 500;
  display: flex;
  flex-direction: column;
  transition: right .28s cubic-bezier(.4,0,.2,1);
  overflow: hidden;
}
#fi-panel.open { right: 0; }

#fi-panel-header {
  display: flex; align-items: center;
  justify-content: space-between;
  padding: 13px 16px;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0; gap: 10px;
  background: var(--surface3);
}

#fi-panel-title {
  font-size: 12px; font-weight: 700;
  color: var(--text);
  flex: 1; overflow: hidden;
  text-overflow: ellipsis; white-space: nowrap;
  letter-spacing: -.1px;
}

#fi-panel-close {
  background: none;
  border: 1px solid var(--border2);
  color: var(--text2);
  cursor: pointer;
  padding: 4px 10px;
  border-radius: 4px;
  font-size: 11px;
  flex-shrink: 0;
  transition: border-color .15s, color .15s;
}
#fi-panel-close:hover { border-color: var(--blue); color: var(--blue); }

#fi-panel-tabs {
  display: flex; gap: 0;
  padding: 0 16px;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
  background: var(--surface2);
}

.fi-tab {
  background: none;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--text2);
  cursor: pointer;
  font-family: var(--font);
  font-size: 11px; font-weight: 500;
  padding: 8px 12px 10px;
  transition: color .15s, border-color .15s;
  white-space: nowrap;
}
.fi-tab.active  { color: var(--blue); border-bottom-color: var(--blue); }
.fi-tab:hover:not(.active) { color: var(--text); }

#fi-panel-content {
  flex: 1;
  overflow-y: auto;
  padding: 16px;
  scrollbar-width: thin;
  scrollbar-color: var(--border2) transparent;
}
.fi-tab-panel          { display: none; }
.fi-tab-panel.active   { display: block; }

.fi-block              { margin-bottom: 20px; }
.fi-block:last-child   { margin-bottom: 0; }

.fi-block h3 {
  font-size: 10px; font-weight: 700;
  text-transform: uppercase;
  letter-spacing: .1em;
  color: var(--text3);
  margin-bottom: 8px;
  padding-bottom: 5px;
  border-bottom: 1px solid var(--border);
}

.fi-block p {
  font-size: 12px;
  color: var(--text2);
  line-height: 1.7;
}

.fi-block ul {
  padding-left: 14px; margin: 0;
}
.fi-block ul li {
  font-size: 12px;
  color: var(--text2);
  line-height: 1.65;
  margin-bottom: 5px;
}
.fi-block ul li strong { color: var(--text); }

.fi-block-header {
  display: flex; align-items: center;
  justify-content: space-between;
  margin-bottom: 6px;
}
.fi-block-header h3 { margin-bottom: 0; border: none; padding: 0; }

.fi-code {
  background: var(--surface3);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 10px 12px;
  font-family: var(--mono);
  font-size: 11px;
  color: #7dd3fc;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
  line-height: 1.55;
}

.fi-copy-btn {
  background: var(--surface3);
  border: 1px solid var(--border);
  color: var(--text2);
  cursor: pointer;
  font-size: 10px;
  padding: 3px 8px;
  border-radius: 4px;
  white-space: nowrap;
  transition: border-color .15s, color .15s;
}
.fi-copy-btn:hover  { border-color: var(--blue); color: var(--blue); }
.fi-copy-btn.copied { color: var(--low); border-color: var(--low); }

.fi-message {
  font-size: 12px;
  color: var(--text3);
  padding: 24px 0;
  text-align: center;
}

/* ── TRIGGER ICON ───────────────────────────────────────────────────────────── */
.fd-info-trigger {
  display: inline-flex;
  align-items: center; justify-content: center;
  width: 15px; height: 15px;
  margin-left: 7px;
  border-radius: 50%;
  background: rgba(59,130,246,.12);
  border: 1px solid rgba(59,130,246,.22);
  color: var(--blue);
  font-size: 9px;
  cursor: pointer;
  vertical-align: middle;
  flex-shrink: 0;
  transition: background .15s, border-color .15s;
  font-style: normal;
  line-height: 1;
  user-select: none;
}
.fd-info-trigger:hover {
  background: rgba(59,130,246,.28);
  border-color: var(--blue);
}

/* ── CASE SUMMARY (Investigation Summary) ─────────────────────────────── */
.cs-header-box {
  background: linear-gradient(135deg, var(--surface2), var(--surface3));
  border: 1px solid var(--border2);
  border-radius: 10px;
  padding: 22px 28px;
  margin-bottom: 20px;
}
.cs-header-title {
  font-size: 11px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase;
  color: var(--text3); margin-bottom: 16px;
}
.cs-header-grid { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 20px; }
.cs-score-num { font-family: var(--mono); font-size: 42px; font-weight: 700; color: var(--cs-accent, var(--blue)); line-height: 1; }
.cs-score-max { font-size: 20px; color: var(--text3); font-weight: 500; }
.cs-score-label { font-size: 12px; color: var(--text2); margin-top: 6px; text-transform: uppercase; letter-spacing: .06em; }
.cs-tier-block { text-align: right; }
.cs-tier-badge {
  display: inline-block; font-family: var(--mono); font-size: 22px; font-weight: 700;
  padding: 6px 18px; border-radius: 6px; letter-spacing: .05em;
  background: var(--cs-accent, var(--blue)); color: #fff;
}
.cs-confidence-label { font-size: 12px; color: var(--text2); margin-top: 8px; }
.cs-ai-badge {
  font-size: 9px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase;
  background: rgba(59,130,246,.15); color: var(--blue); border: 1px solid rgba(59,130,246,.3);
  padding: 2px 7px; border-radius: 10px; margin-left: 8px; vertical-align: middle;
}
.cs-template-badge {
  font-size: 9px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase;
  background: var(--surface3); color: var(--text3); border: 1px solid var(--border2);
  padding: 2px 7px; border-radius: 10px; margin-left: 8px; vertical-align: middle;
}
.cs-prose { padding: 14px 18px; font-size: 13px; line-height: 1.75; color: var(--text2); }
.cs-timeline { padding: 6px 18px 16px; }
.cs-tl-row { display: flex; align-items: flex-start; gap: 14px; padding: 9px 0; border-bottom: 1px solid var(--surface2); }
.cs-tl-row:last-child { border-bottom: none; }
.cs-tl-time { font-family: var(--mono); font-size: 12px; color: var(--text2); width: 52px; flex-shrink: 0; padding-top: 1px; }
.cs-tl-dot { width: 9px; height: 9px; border-radius: 50%; margin-top: 4px; flex-shrink: 0; background: var(--cs-dot, var(--blue)); }
.cs-tl-body { flex: 1; }
.cs-tl-tactic { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: var(--cs-dot, var(--blue)); }
.cs-tl-title { font-size: 13px; color: var(--text); margin-top: 2px; }
.cs-chain { padding: 18px; display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.cs-chain-node {
  font-size: 12px; font-weight: 600; padding: 6px 14px; border-radius: 20px;
  background: var(--surface3); border: 1px solid var(--border2); color: var(--text);
}
.cs-chain-arrow { color: var(--text3); font-size: 14px; }
.cs-priority-list, .cs-gaps-list, .cs-steps-list, .cs-correlation-list { padding: 8px 0; }
.cs-priority-row, .cs-correlation-row {
  display: flex; align-items: center; gap: 12px; padding: 9px 18px; border-bottom: 1px solid var(--surface2);
}
.cs-priority-row:last-child, .cs-correlation-row:last-child { border-bottom: none; }
.cs-priority-dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; background: var(--cs-dot, var(--blue)); }
.cs-priority-title { flex: 1; font-size: 13px; color: var(--text); }
.cs-priority-score { font-family: var(--mono); font-size: 12px; color: var(--text2); }
.cs-correlation-title { font-size: 13px; color: var(--text); }
.cs-correlation-shared { font-size: 11px; color: var(--text3); margin-top: 2px; }
.cs-gaps-list li, .cs-steps-list li {
  list-style: none; padding: 9px 18px; border-bottom: 1px solid var(--surface2);
  font-size: 13px; color: var(--text2); line-height: 1.55; display: flex; gap: 10px;
}
.cs-gaps-list li:last-child, .cs-steps-list li:last-child { border-bottom: none; }
.cs-gaps-list ul, .cs-steps-list ol { margin: 0; padding: 0; }
.cs-steps-list { counter-reset: cs-step; }
.cs-steps-list li::before { content: counter(cs-step); counter-increment: cs-step; font-family: var(--mono); color: var(--blue); font-weight: 700; flex-shrink: 0; }
.cs-gaps-list li::before { content: "⚠"; color: var(--high); flex-shrink: 0; }
.cs-empty-note { padding: 14px 18px; font-size: 12px; color: var(--text3); }

</style>
</head>
<body>

<!-- ── FORENSICATOR INFO PANEL ─────────────────────────────────────────────── -->
<div id="fi-backdrop"></div>
<div id="fi-panel">
  <div id="fi-panel-header">
    <span id="fi-panel-title">Detection Details</span>
    <button id="fi-panel-close" onclick="closePanel()">✕ Close</button>
  </div>
  <div id="fi-panel-tabs"></div>
  <div id="fi-panel-content"></div>
</div>

<script id="forensicator-data">
/* ── INLINE DATA — injected by PowerShell at report generation time ── */
var SIGMA_DATA      = $($script:sigmaJsonSafe);
var HASH_DATA       = $($script:hashJsonSafe);
var IOC_DATA        = $($script:iocJsonSafe);
var EVTLOG_COUNTS   = $($script:evtlogCountsJson);
var TOP_EVENT_IDS   = $($script:topEventIdsJson);
</script>
<script defer src="forensicator-runtime.js"></script>

<!-- ═══════════════════════════════════════════════════════════════════════════
     TOPBAR
═══════════════════════════════════════════════════════════════════════════ -->
<header id="topbar">
  <div class="topbar-brand">
    <div class="brand-icon">🔍</div>
    <div class="brand-text">Live<span>Forensicator</span></div>
  </div>

  <div class="topbar-meta">
    <div class="meta-chip">🖥 <strong id="tb-host">$Hostname</strong></div>
    <div class="meta-chip">👤 <strong id="tb-operator">$Handler</strong></div>
    <div class="meta-chip">📋 <strong id="tb-caseno">$CASENO</strong></div>
    <div class="meta-chip">📁 <strong id="tb-case-title">$CaseTitle</strong></div>
    <div class="meta-chip">🌐 <strong id="tb-loc">$Loc</strong></div>
    <div class="meta-chip">💻 <strong id="tb-device">$Device</strong></div>
    <div class="meta-chip">🕐 <strong id="tb-date">$ForensicatorStartTime </strong></div>
  </div>

  <div class="topbar-right">
    <span class="version-pill">$MyVersion</span>
    <button class="btn" onclick="window.print()">🖨 Print</button>
  </div>
</header>

<!-- ═══════════════════════════════════════════════════════════════════════════
     SIDEBAR
═══════════════════════════════════════════════════════════════════════════ -->
<nav id="sidebar">

  <div class="sb-section">
    <div class="sb-label">Navigation</div>
    <div class="sb-link active" onclick="nav('overview')">
      <i class="sb-icon">📊</i> Overview
    </div>
    <div class="sb-link" onclick="nav('case-summary')">
      <i class="sb-icon">🤖</i> Investigation Summary
    </div>
  </div>

  <div class="sb-divider"></div>

  <div class="sb-section">
    <div class="sb-label">Host Data</div>
    <div class="sb-link" onclick="nav('users')">
      <i class="sb-icon">👤</i> Users &amp; Accounts
    </div>
    <div class="sb-link" onclick="nav('system')">
      <i class="sb-icon">🖥</i> System Info
    </div>
    <div class="sb-link" onclick="nav('processes')">
      <i class="sb-icon">⚙</i> Processes
    </div>
    <div class="sb-link" onclick="nav('network')">
      <i class="sb-icon">🌐</i> Network
    </div>
    <div class="sb-link" onclick="nav('services')">
      <i class="sb-icon">⚡</i> Services
    </div>
    <div class="sb-link" onclick="nav('scheduled')">
      <i class="sb-icon">📅</i> Scheduled Tasks
    </div>
  </div>
$AD_SidebarHtml
$MSSQL_SidebarHtml
$SP_SidebarHtml

  <div class="sb-divider"></div>

  <div class="sb-section">
    <div class="sb-label">Analysis</div>
    <div class="sb-link" onclick="nav('eventlog')">
      <i class="sb-icon">📋</i> Event Log
    </div>
    <div class="sb-link" onclick="nav('browser')">
      <i class="sb-icon">🌍</i> Browser History
    </div>
    <div class="sb-link" onclick="nav('files')">
      <i class="sb-icon">📁</i> Files &amp; USB
    </div>
  </div>

  <div class="sb-divider"></div>

  <div class="sb-section">
    <div class="sb-label">Extras</div>
    <div class="sb-link" onclick="nav('extras')">
      <i class="sb-icon">🧰</i> Extras
    </div>
  </div>

  <div class="sb-divider"></div>

  <div class="sb-section">
    <div class="sb-label">Detections</div>
    <div class="sb-link" onclick="nav('detections')">
      <i class="sb-icon">🚨</i> Sigma / Rules
      <span class="sb-badge" id="badge-detections">0</span>
    </div>
    <div class="sb-link" onclick="nav('hashes')">
      <i class="sb-icon">🦠</i> Hash Matches
      <span class="sb-badge" id="badge-hashes">0</span>
    </div>
    <div class="sb-link" onclick="nav('ioc')">
      <i class="sb-icon">🔗</i> IOC Matches
      <span class="sb-badge" id="badge-ioc">0</span>
    </div>
  </div>

</nav>

<script>
window.nav = window.nav || function(id) {
  document.querySelectorAll('.view').forEach(function(v){ v.classList.remove('active'); });
  document.querySelectorAll('.sb-link').forEach(function(l){ l.classList.remove('active'); });
  var view = document.getElementById('view-' + id);
  if (view) view.classList.add('active');
  document.querySelectorAll('.sb-link').forEach(function(link){
    var handler = link.getAttribute('onclick') || '';
    if (handler.indexOf("'" + id + "'") !== -1) link.classList.add('active');
  });
  window.scrollTo(0,0);
};
</script>

<!-- ═══════════════════════════════════════════════════════════════════════════
     MAIN CONTENT AREA
═══════════════════════════════════════════════════════════════════════════ -->
<main id="main">

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: OVERVIEW
══════════════════════════════════════════════════════════════════════════ -->
<div class="view active" id="view-overview">

  <div class="view-header">
    <div>
      <div class="view-title">Investigation Overview</div>
      <div class="view-sub">Summary of all collected artifacts and detections</div>
    </div>
    <button class="btn primary" onclick="nav('detections')">🚨 View Detections</button>
  </div>

  <!-- Alert banners — shown only when findings exist -->
  <div id="overview-alerts"></div>

  <!-- Summary stat cards -->
  <div class="stat-row" id="overview-stats">
    <div class="js-rendered"></div>
  </div>

  <!-- Detection severity breakdown -->
  <div class="grid-2">
    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">🚨 Detection Breakdown</div>
      </div>
      <div class="bar-chart" id="sev-bars"></div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">📋 Host Summary</div>
      </div>
      <div class="kv-list" id="host-summary">$OSinfoFragment</div>
    </div>
  </div>

  <!-- Top Sigma hits -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🔥 Top Detections</div>
      <button class="btn" onclick="nav('detections')">View all →</button>
    </div>
    <div class="disc-wrap">
      <table class="disc" id="overview-top-hits">
        <thead>
          <tr>
            <th></th><th>Time</th><th>Severity</th>
            <th>Rule</th><th>Evt</th><th>User</th><th>Process</th>
          </tr>
        </thead>
        <tbody id="overview-hits-body">$script:SigmaOverviewRows</tbody>
      </table>
    </div>
  </div>

</div><!-- /overview -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: USERS & ACCOUNTS
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-users">

  <div class="view-header">
    <div>
      <div class="view-title">Users &amp; Accounts </div>
      <div class="view-sub">Local accounts, logon sessions, admin group members</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">👤 Local User Accounts <span class="panel-count" id="users-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, status, description..." oninput="filterTable('users-tbody', this.value, [0,1,3,6,7,8])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead>
          <tr>
            <th>Username</th><th>Enabled</th><th>Last Logon</th>
            <th>Password Last Set</th><th>Password Expires</th><th>Description</th><th>Password Changeable Date</th><th>User May Change Password</th>
          </tr>
        </thead>
        <tbody id="users-tbody">$LocalUserAccountsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">🛡 Admin Group Members <span class="panel-count" id="admins-count">0</span></div>
      </div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Domain/Username</th><th>Type</th><th>Principal Source</th></tr></thead>
          <tbody id="admins-tbody">$adminFragment</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">🔑 Active Logon Sessions <span class="panel-count" id="sessions-count">0</span></div>
      </div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Username</th><th>Domain</th><th>LogonType</th><th>LogonTime</th><th>IdleTime</th></tr></thead>
          <tbody id="sessions-tbody">$logonsessionFragment</tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">🛡 Important Users & Groups <span class="panel-count" id="groups-count">0</span></div>
      </div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Group</th><th>Username</th><th>Domain</th><th>Type</th></tr></thead>
          <tbody id="groups-tbody">$localFragment</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">🔑 Historical User Presence <span class="panel-count" id="history-count">0</span></div>
      </div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Username</th><th>SID</th><th>Last Use Time</th></tr></thead>
          <tbody id="history-tbody">$profileFragment</tbody>
        </table>
      </div>
    </div>
  </div>




</div><!-- /users -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: SYSTEM INFO
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-system">

  <div class="view-header">
    <div>
      <div class="view-title">System Information</div>
      <div class="view-sub">OS details, installed software, startup items</div>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">🖥 OS Details</div></div>
      <div class="kv-list" id="os-details">$OSinfoFragment</div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">💾 Drives &amp; Storage</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Drive</th><th>Label</th><th>Size (GB)</th><th>Free (GB)</th><th>%Free</th></tr></thead>
          <tbody id="drives-tbody">$LogicalDrivesFragment</tbody>
        </table>
      </div>
    </div>
  </div>


  <div class="grid-2">
    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">🛡 Environment Variables </div>
      </div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Variable</th><th>Value</th></tr></thead>
          <tbody id="env-tbody">$envFragment</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">🔑 Hotfix </div>
      </div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Computer Name</th><th>Caption</th><th>Description</th><th>Hotfix ID</th><th>Installed By</th><th>Installed On</th></tr></thead>
          <tbody id="hotfix-tbody">$HotfixesFragment</tbody>
        </table>
      </div>
    </div>
  </div>



  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📦 Installed Software <span class="panel-count" id="software-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter software..." oninput="filterTable('software-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Install Date</th><th>Install Location</th><th>Uninstall String</th></tr></thead>
        <tbody id="software-tbody">$InstalledAppsFragment</tbody>
      </table>
    </div>
  </div>


  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📦 Windows Defender Status <span class="panel-count" id="defender-count">0</span></div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>AM Product Version</th><th>AM Running Mode</th><th>AM Service Enabled</th><th>Antispyware Enabled</th><th>Antispyware Signature LastUpdated</th><th>Antivirus Enabled</th><th>Antivirus Signature LastUpdated</th><th>Behavior Monitor Enabled</th><th>Defender Signatures OutOfDate</th><th>Device Control Policies LastUpdated</th><th>Device Control State</th><th>Tamper Protected</th><th>NIS Signature LastUpdated</th><th>Quick Scan EndTime</th><th>RealTime Protection Enabled</th></tr></thead>
        <tbody id="defender-tbody">$WinDefenderFragment</tbody>
      </table>
    </div>
  </div>


</div><!-- /system -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: PROCESSES
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-processes">

  <div class="view-header">
    <div>
      <div class="view-title">Running Processes</div>
      <div class="view-sub">All processes active at time of collection — flagged items lack a path or match known-bad names</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">⚙ Process List <span class="panel-count" id="procs-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by PID, name, path, company..." oninput="filterTable('procs-tbody', this.value, [0,1,2,3,4,5,6,7,8,9,10])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead>
          <tr>
            <th>Name</th><th>PID</th><th>Parent PID</th><th>User</th><th>Path</th>
            <th>Command Line</th><th>CPU (s)</th><th>RAM (MB)</th><th>Start Time</th><th>Signature</th>
          </tr>
        </thead>
        <tbody id="procs-tbody">$ProcessFragmentrows</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">⚙ Startup Programs <span class="panel-count" id="startup-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, command, location, user..." oninput="filterTable('startup-tbody', this.value, [0,1,2,3])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead>
          <tr>
            <th>Name</th><th>Command</th><th>Location</th><th>User</th>
          </tr>
        </thead>
        <tbody id="startup-tbody">$StartupProgsFragment</tbody>
      </table>
    </div>
  </div>






</div><!-- /processes -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: NETWORK
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-network">

  <div class="view-header">
    <div>
      <div class="view-title">Network</div>
      <div class="view-sub">Active connections, listening ports, DNS cache, ARP table</div>
    </div>
  </div>

  <div class="stat-row">
    <div class="stat-card" style="--accent:var(--blue)" onclick="document.getElementById('net-connections').scrollIntoView()">
      <div class="stat-num" id="net-established-count">0</div>
      <div class="stat-label">Established</div>
    </div>
    <div class="stat-card" style="--accent:var(--low)" onclick="document.getElementById('net-listen').scrollIntoView()">
      <div class="stat-num" id="net-listen-count">0</div>
      <div class="stat-label">Listening</div>
    </div>
    <div class="stat-card" style="--accent:var(--crit)" id="net-external-card">
      <div class="stat-num" id="net-external-count">0</div>
      <div class="stat-label">External Connections</div>
    </div>
  </div>

  <div class="panel" id="net-connections">
    <div class="panel-head">
      <div class="panel-title">🌐 TCP Connections <span class="panel-count" id="net-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by IP, port, process, state..." oninput="filterTable('net-tbody', this.value, [0,1,2,3,4,5,6])"/>
      </div>
      <div class="hits-lbl" id="net-hits"></div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead>
          <tr>
            <th>Local Addr</th><th>L.Port</th><th>Remote Addr</th>
            <th>R.Port</th><th>State</th><th>PID</th><th>Process</th>
          </tr>
        </thead>
        <tbody id="net-tbody">$NetTCPConnectFragment</tbody>
      </table>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel" id="net-ipconfig">
      <div class="panel-head"><div class="panel-title">👂 Listening Ports</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Local Port</th><th>Protocol</th><th>PID</th><th>Process</th></tr></thead>
          <tbody id="listen-tbody">$NetListenFragment</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div class="panel-title">🗃 DNS Cache (Top 50)</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Entry</th><th>Name</th><th>Status</th><th>TTL</th><th>Data</th></tr></thead>
          <tbody id="dns-tbody">$DNSCacheFragment</tbody>
        </table>
      </div>
    </div>
  </div>


  <div class="grid-2">
    <div class="panel" id="net-connection-profile">
      <div class="panel-head"><div class="panel-title">👂 IP Configuration</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Description</th><th>MAC Address</th><th>DNS Domain</th><th>DNS HostName</th><th>DHCP Enabled</th><th>Service Name</th></tr></thead>
          <tbody id="ipconfig-tbody">$IPConfigurationFragment</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div class="panel-title">🗃 Net IP Address</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Name</th><th>Interface Alias</th><th>Network Category</th><th>IPv4</th><th>IPv6</th></tr></thead>
          <tbody id="net-ip-tbody">$NetIPAddressFragment</tbody>
        </table>
      </div>
    </div>
  </div>


    <div class="grid-2">
    <div class="panel" id="net-neighbor">
      <div class="panel-head"><div class="panel-title">👂 Net Connection Profiles</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Name</th><th>Interface Alias</th><th>Network Category</th><th>IPv4 Connectivity</th><th>IPv6 Connectivity</th></tr></thead>
          <tbody id="net-profile-tbody">$NetConnectProfileFragment</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div class="panel-title">🗃 Net Interfaces</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Name</th><th>Interface Description</th><th>Status</th><th>MAC Address</th><th>Link Speed</th></tr></thead>
          <tbody id="net-adapter-tbody">$NetAdapterFragment</tbody>
        </table>
      </div>
    </div>
  </div>



    <div class="grid-2">
    <div class="panel" id="net-listen">
      <div class="panel-head"><div class="panel-title">👂 Net Neigbour</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Interface Alias</th><th>IP Address</th><th>Link Layer Address</th></tr></thead>
          <tbody id="neighbor-tbody">$NetNeighborFragment</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div class="panel-title">🗃 WIFI Passwords</div></div>
      <div class="tbl-wrap">
        <table class="std">
          <thead><tr><th>Profile Name</th><th>Password</th></tr></thead>
          <tbody id="wlan-tbody">$WlanPasswordsFragment</tbody>
        </table>
      </div>
    </div>
  </div>






  <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 Network Shares</div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Description</th><th>Path</th><th>Volume</th></tr></thead>
        <tbody id="shares-tbody">$SMBSharesFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 Network Adapters</div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Adapter Type</th><th>Product Name</th><th>Description</th><th>MAC</th><th>Availability</th><th>Status</th><th>Enabled</th><th>Physical Adapter</th></tr></thead>
        <tbody id="network-adapter-tbody">$NetworkAdapterFragment</tbody>
      </table>
    </div>
  </div>


   <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 Firewall Rules</div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Name</th><th>Display Name</th><th>Description</th><th>Direction</th><th>Action</th><th>Edge Traversal Policy</th><th>Owner</th><th>Enforcement Status</th></tr></thead>
        <tbody id="firewall-tbody">$FirewallRuleFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 Outbound SMB Sessions</div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Local Address</th><th>Local Port</th><th>Remote Address</th><th>Remote Port</th><th>State</th><th>Applied Settings</th><th>Owning Process</th></tr></thead>
        <tbody id="outbound-smb-tbody">$outboundSmbSessionsFragment</tbody>
      </table>
    </div>
  </div>


  <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 All SMB Sessions</div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Session ID</th><th>Client Computer Name</th><th>Client Username</th><th>NumOpens</th></tr></thead>
        <tbody id="smb-sessions-tbody">$SMBSessionsFragment</tbody>
      </table>
    </div>
  </div>


  <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 Network Hops</div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>If Index</th><th>Destination Prefix</th><th>Next Hop</th><th>Route Metric</th><th>Interface Metric</th><th>Interface Alias</th></tr></thead>
        <tbody id="net-hops-tbody">$NetHopsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 Adapter Hops</div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Name</th><th>Interface Description</th><th>If Index</th><th>Status</th><th>MAC Address</th><th>Link Speed</th></tr></thead>
        <tbody id="adapter-hops-tbody">$AdaptHopsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><div class="panel-title">📡 IP Hops</div></div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>If Index</th><th>Destination Prefix</th><th>Next Hop</th><th>Route Metric</th><th>Interface Metric</th><th>Interface Alias</th></tr></thead>
        <tbody id="ip-hops-tbody">$IpHopsFragment</tbody>
      </table>
    </div>
  </div>



</div><!-- /network -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: SERVICES
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-services">

  <div class="view-header">
    <div>
      <div class="view-title">Services</div>
      <div class="view-sub">All installed services with state and startup type</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">⚡ Service List <span class="panel-count" id="svc-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, state, startup type, path..." oninput="filterTable('svc-tbody', this.value, [0,1,2,3,4,5,6,7])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead>
          <tr>
            <th>Name</th><th>Display Name</th><th>State</th>
            <th>Startup</th><th>Start Name</th><th>Command</th><th>Path</th><th>Description</th>
          </tr>
        </thead>
        <tbody id="svc-tbody">$ServicesFragment</tbody>
      </table>
    </div>
  </div>


</div><!-- /services -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: SCHEDULED TASKS
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-scheduled">

  <div class="view-header">
    <div>
      <div class="view-title">Scheduled Tasks</div>
      <div class="view-sub">Tasks registered on this host — non-Microsoft tasks highlighted</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📅 Task List <span class="panel-count" id="tasks-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter tasks..." oninput="filterTable('tasks-tbody', this.value, [0,1,2,3,4,5,6,7])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead>
          <tr>
            <th>Task Name</th><th>Task Path</th><th>State</th><th>Principle</th><th>Actions</th><th>Last Run</th>
            <th>Next Run</th><th>Last Result</th>
          </tr>
        </thead>
        <tbody id="tasks-tbody">$ScheduledTasksFragment</tbody>
      </table>
    </div>
  </div>





</div><!-- /scheduled -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: EVENT LOG
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-eventlog">

  <div class="view-header">
    <div>
      <div class="view-title">Event Log Analysis</div>
      <div class="view-sub">Logon events, account changes, process creation, object access</div>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">📊 Events by Category</div></div>
      <div class="bar-chart" id="evtlog-category-bars"></div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">📊 Top Event IDs</div></div>
      <div class="bar-chart" id="evtlog-evid-bars"></div>
    </div>
  </div>

  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Group Enumeration <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Performed On</th>
            <th>Performed By</th><th>Logon Type</th><th>PID</th><th>Performed</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$GroupMembershipFragment</tbody>
      </table>
    </div>
  </div>



  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 RDP Logins <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Event ID</th><th>Type</th>
            <th>Time</th><th>Logon User</th><th>Logon User Domain</th><th>Logon IP</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$RDPLoginsFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 RDP Auths <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time Created</th>
            <th>User</th><th>Domain</th><th>Client</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$RDPAuthsFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Outgoing RDP Connections <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Local User</th>
            <th>Target Host</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$OutRDPFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Created Users <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Created User</th>
            <th>Actioned By</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$CreatedUsersFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Password Resets <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Target User</th>
            <th>Actioned By</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$PassResetFragment</tbody>
      </table>
    </div>
  </div>

  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Added users to Group <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Added By</th><th>Group</th><th>Target User</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$AddedUsersFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Enabled Users <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Enabled By</th>
            <th>Enabled User</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$EnabledUsersFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Disabled Users <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Disabled By</th>
            <th>Disabled User</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$DisabledUsersFragment</tbody>
      </table>
    </div>
  </div>

  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Deleted Users <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Deleted By</th>
            <th>Deleted User</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$DeletedUsersFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Locked Out Users <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Locked Out User</th>
            <th>System</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$LockOutFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Credential Manager Backup <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Actioned By</th>
            <th>Logon ID</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$CredManBackupFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Credential Manager Restore <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Restored Account</th>
            <th>Credential Manager Restore Account</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$CredManRestoreFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Logon Events <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>User</th>
            <th>Logon Type</th><th>Source Network Address</th><th>Status</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$logonEventsFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Failed Logon Events <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>User</th>
            <th>Logon Type</th><th>Source Network Address</th><th>Status</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$logonEventsFailedFragment</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Object Access Events <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>Event ID</th>
            <th>User</th><th>Domain</th><th>Object Name</th><th>Object Type</th><th>Access Label</th><th>Process</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$ObjectHtmlTable1</tbody>
      </table>
    </div>
  </div>


  <!-- Discover-style event table -->
  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📋 Process Execution Events <span class="panel-count" id="evtlog-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="evtlog-search"
               placeholder="Search by event ID, user, process, message..."
               oninput="renderEventLog(this.value)"/>
      </div>
      <div class="hits-lbl" id="evtlog-hits"></div>
    </div>
    <div class="filter-row" id="evtlog-filters"></div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th>Time</th><th>User</th>
            <th>Domain</th><th>Process Name</th><th>Process ID</th><th>Parent Name</th><th>Parent ID</th><th>Command Line</th>
          </tr>
        </thead>
        <tbody id="evtlog-tbody">$ObjectHtmlTable2</tbody>
      </table>
    </div>
  </div>



</div><!-- /eventlog -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: BROWSER HISTORY
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-browser">

  <div class="view-header">
    <div>
      <div class="view-title">Browser History</div>
      <div class="view-sub">Chrome, Firefox, Edge, IE history and Chromium download history — IOC matches flagged in red</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🌍 Visited URLs <span class="panel-count" id="browser-count">0</span></div>
      <div class="panel-actions">
        <button class="btn" onclick="filterBrowser('ioc')">🔴 Show IOC Only</button>
        <button class="btn" onclick="filterBrowser('all')">Show All</button>
      </div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Search URL, title, browser..." oninput="filterTable('browser-tbody', this.value, [0,1,2,3])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead>
          <tr><th>User</th><th>Browser</th><th>Profile</th><th>URL</th><th>Last Visit</th><th>IOC</th></tr>
        </thead>
        <tbody id="browser-tbody">$($script:BrowserFragmentRows)</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">⬇️ Browser Downloads <span class="panel-count" id="browser-downloads-count">0</span></div>
      <div class="panel-actions">
        <button class="btn" onclick="filterBrowserDownloads('ioc')">🔴 Show IOC Only</button>
        <button class="btn" onclick="filterBrowserDownloads('all')">Show All</button>
      </div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Search URL, saved path, browser..." oninput="filterTable('browser-downloads-tbody', this.value, [0,1,2,3])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead>
          <tr><th>User</th><th>Browser</th><th>Download URL</th><th>Saved To</th><th>Started</th><th>Opened</th><th>Verdict</th><th>IOC</th></tr>
        </thead>
        <tbody id="browser-downloads-tbody">$($script:DownloadFragmentRows)</tbody>
      </table>
    </div>
  </div>

</div><!-- /browser -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: FILES & USB
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-files">

  <div class="view-header">
    <div>
      <div class="view-title">Files &amp; USB Devices</div>
      <div class="view-sub">Recently created files, executables in suspicious paths, USB history</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🔌 USB Devices <span class="panel-count" id="usb-count">0</span></div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Friendly Name</th><th>Driver</th><th>MFG</th><th>Device Description</th></tr></thead>
        <tbody id="usb-tbody">$USBDevicesFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🔌 Image Devices <span class="panel-count" id="image-count">0</span></div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Caption</th><th>Manufacturer</th><th>Status</th><th>Present</th></tr></thead>
        <tbody id="image-tbody">$ImagedeviceFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🔌 UPNP Devices <span class="panel-count" id="upnp-count">0</span></div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Status</th><th>Class</th><th>Friendly Name</th><th>Instance ID</th></tr></thead>
        <tbody id="upnp-tbody">$UPNPDevicesFragment</tbody>
      </table>
    </div>
  </div>

    <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🔌 Unknown Drives <span class="panel-count" id="unknown-drives-count">0</span></div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Friendly Name</th><th>Manufacturer</th><th>Serial Number</th><th>Last Write Time</th></tr></thead>
        <tbody id="unknown-drives-tbody">$UnknownDrivesFragment</tbody>
      </table>
    </div>
  </div>




  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 Recent Files (180 days) <span class="panel-count" id="files-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, extension..." oninput="filterTable('files-tbody', this.value, [0,1,2])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>File Name</th><th>Extension</th><th>Path</th><th>Modified</th><th>Size (KB)</th></tr></thead>
        <tbody id="files-tbody">$NewFiles</tbody>
      </table>
    </div>
  </div>


  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 Link Files <span class="panel-count" id="links-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, created..." oninput="filterTable('links-tbody', this.value, [0,1,2,3,4])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>File Name</th><th>Target</th><th>Arguments</th><th>Last Access</th><th>Created</th></tr></thead>
        <tbody id="links-tbody">$LinkFilesFragment</tbody>
      </table>
    </div>
  </div>


  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 Executables in Downloads <span class="panel-count" id="downloads-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, created..." oninput="filterTable('downloads-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>File Name</th><th>Full Name</th><th>Creation Time</th><th>Last Access Time</th><th>Last Write Time</th><th>Attributes</th></tr></thead>
        <tbody id="downloads-tbody">$DownloadsFragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 Executables in User Temp Folders <span class="panel-count" id="hidden-1-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, created..." oninput="filterTable('hidden-1-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>File Name</th><th>Full Name</th><th>Creation Time</th><th>Last Access Time</th><th>Last Write Time</th><th>Attributes</th></tr></thead>
        <tbody id="hidden-1-tbody">$HiddenExecs1Fragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 Executables in System Temp Folders <span class="panel-count" id="hidden-2-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, created..." oninput="filterTable('hidden-2-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>File Name</th><th>Full Name</th><th>Creation Time</th><th>Last Access Time</th><th>Last Write Time</th><th>Attributes</th></tr></thead>
        <tbody id="hidden-2-tbody">$HiddenExecs2Fragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 Executables in Perflogs <span class="panel-count" id="hidden-3-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, created..." oninput="filterTable('hidden-3-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>File Name</th><th>Full Name</th><th>Creation Time</th><th>Last Access Time</th><th>Last Write Time</th><th>Attributes</th></tr></thead>
        <tbody id="hidden-3-tbody">$HiddenExecs3Fragment</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 Executables in User Document Folder <span class="panel-count" id="hidden-4-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by name, path, created..." oninput="filterTable('hidden-4-tbody', this.value, [0,1,2,3,4,5])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>File Name</th><th>Full Name</th><th>Creation Time</th><th>Last Access Time</th><th>Last Write Time</th><th>Attributes</th></tr></thead>
        <tbody id="hidden-4-tbody">$HiddenExecs4Fragment</tbody>
      </table>
    </div>
  </div>

    <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 PowerShell History <span class="panel-count" id="ps-history-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by user, command..." oninput="filterTable('ps-history-tbody', this.value, [0,1])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>User</th><th>Command</th></tr></thead>
        <tbody id="ps-history-tbody">$PSHistoryFragment</tbody>
      </table>
    </div>
  </div>


    <div class="panel">
    <div class="panel-head">
      <div class="panel-title">📄 BitLocker Key <span class="panel-count" id="bitlocker-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by mount point, status, protector, key..." oninput="filterTable('bitlocker-tbody', this.value, [0,1,2,3,4,5,6,7,8,9])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Mount Point</th><th>Volume Type</th><th>Volume Status</th><th>Encryption Method</th><th>Encryption PCT</th><th>Protection Status</th><th>Lock Status</th><th>Protector Type</th><th>Protector ID</th><th>Key</th></tr></thead>
        <tbody id="bitlocker-tbody">$BitLockerFragment</tbody>
      </table>
    </div>
  </div>



</div><!-- /files -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: EXTRAS
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-extras">

  <div class="view-header">
    <div>
      <div class="view-title">Extras</div>
      <div class="view-sub">Browsable artifact folders (RAM, PCAP, browser exports, logs)</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🧰 Artifact Browser <span class="panel-count" id="extras-count">0</span></div>
    </div>
    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" placeholder="Filter by artifact, folder, status..." oninput="filterTable('extras-tbody', this.value, [0,1,3,4])"/>
      </div>
    </div>
    <div class="tbl-wrap">
      <table class="std">
        <thead><tr><th>Artifact</th><th>Folder</th><th>Browse</th><th>Status</th><th>Files</th></tr></thead>
        <tbody id="extras-tbody">$ExtrasArtifactsFragment</tbody>
      </table>
    </div>
  </div>

</div><!-- /extras -->

$CaseSummaryViewHtml

$AD_ViewHtml

$MSSQL_ViewHtml

$SP_ViewHtml

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: DETECTIONS  (Sigma / Rules — Discover style)
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-detections">

  <div class="view-header">
    <div>
      <div class="view-title">🚨 Sigma / Rule Detections</div>
      <div class="view-sub">Events matched against detection rules and config.json bad-actor lists</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">
        <span style="background:#1d4ed8;width:22px;height:22px;border-radius:4px;display:inline-flex;align-items:center;justify-content:center;font-size:12px;font-weight:900;color:#fff;margin-right:4px">Σ</span>
        Detection Engine — Live Forensicator
      </div>
    </div>

    <!-- Severity filter pills -->
    <div class="filter-row" id="det-filter-row"></div>

    <div class="search-bar">
      <div class="search-wrap">
        <span class="search-ico">⌕</span>
        <input type="text" id="det-search"
               placeholder="Search rule, user, process, command, tags..."
               oninput="renderDetections()"/>
      </div>
      <div class="hits-lbl" id="det-hits"></div>
    </div>

    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th></th><th>Time</th><th>Rule Level</th><th>Rule Title</th>
            <th>Event ID</th><th>Username</th><th>Process Name</th>
          </tr>
        </thead>
        <tbody id="det-tbody">$script:SigmaDetectionRows</tbody>
      </table>
    </div>
  </div>

</div><!-- /detections -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: HASH MATCHES
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-hashes">

  <div class="view-header">
    <div>
      <div class="view-title">🦠 Malicious Hash Matches</div>
      <div class="view-sub">Executables whose SHA256 hash matched abuse.ch or config hash lists</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">Hash Match Results <span class="panel-count" id="hash-count">0</span></div>
    </div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th></th><th>Detected File</th><th>Extension</th><th>File Size (KB)</th>
            <th>MD5</th><th>SHA256</th><th>MD5 Matched</th><th>SHA256 Matched</th><th>Last Modified</th><th>Creation Time</th><th>Owner</th>
          </tr>
        </thead>
        <tbody id="hash-tbody">$HashMatchFragment</tbody>
      </table>
    </div>
  </div>

</div><!-- /hashes -->

<!-- ╔══════════════════════════════════════════════════════════════════════════
     ║  VIEW: IOC MATCHES
══════════════════════════════════════════════════════════════════════════ -->
<div class="view" id="view-ioc">

  <div class="view-header">
    <div>
      <div class="view-title">🔗 IOC Matches</div>
      <div class="view-sub">URLs from browser history and web logs matched against IOC feed</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">IOC URL Results <span class="panel-count" id="ioc-count">0</span></div>
    </div>
    <div class="disc-wrap">
      <table class="disc">
        <thead>
          <tr>
            <th></th><th>Time</th><th>Severity</th><th>URL</th>
            <th>Browser</th><th>IOC Source</th><th>User</th>
          </tr>
        </thead>
        <tbody id="ioc-tbody"></tbody>
      </table>
    </div>
  </div>

</div><!-- /ioc -->

</main><!-- /main -->

<template id="forensicator-inline-runtime-disabled">

/* ═══════════════════════════════════════════════════════════════════════════
   ENGINE — all rendering logic below
═══════════════════════════════════════════════════════════════════════════ */

// severity config
var SEV = {
  critical:      { label:'CRITICAL', bg:'#ef4444', fg:'#fff' },
  high:          { label:'HIGH',     bg:'#f97316', fg:'#fff' },
  medium:        { label:'MEDIUM',   bg:'#eab308', fg:'#111' },
  low:           { label:'LOW',      bg:'#22c55e', fg:'#111' },
  informational: { label:'INFO',     bg:'#3b82f6', fg:'#fff' }
};

function sevCfg(lv) {
  return SEV[(lv||'').toLowerCase()] || { label:(lv||'INFO').toUpperCase(), bg:'#555', fg:'#fff' };
}

function esc(s) {
  return String(s==null?'':s)
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function sevBadge(lv) {
  var c = sevCfg(lv);
  return '<span class="sev" style="background:'+c.bg+';color:'+c.fg+'">'+esc(c.label)+'</span>';
}

/* ── NAV ────────────────────────────────────────────────────────────────────── */
function nav(id) {
  document.querySelectorAll('.view').forEach(function(v){ v.classList.remove('active'); });
  document.querySelectorAll('.sb-link').forEach(function(l){ l.classList.remove('active'); });
  var v = document.getElementById('view-'+id);
  if (v) v.classList.add('active');
  document.querySelectorAll('.sb-link').forEach(function(l){
    if (l.getAttribute('onclick') && l.getAttribute('onclick').includes("'"+id+"'")) l.classList.add('active');
  });
  window.scrollTo(0,0);
}

/* ── TABLE FILTER ───────────────────────────────────────────────────────────── */
/* ══════════════════════════════════════════════════════════════════════════════
   PAGINATION ENGINE
   Usage:  initPagination(tbodyId, filterColIndexes, pageSize)
   All existing  oninput="filterTable('xxx-tbody', ...)"  calls work unchanged —
   filterTable checks the registry and delegates automatically.
══════════════════════════════════════════════════════════════════════════════ */
var _paginators = {};

function PaginatedTable(tbodyId, filterCols, pageSize) {
  this.id        = tbodyId;
  this.cols      = filterCols || [];
  this.pageSize  = pageSize   || 25;
  this.page      = 1;
  this.query     = '';
  this.allRows   = [];
  this.filtered  = [];
  this.footerId  = tbodyId + '-pgbar';

  this._readRows();
  this._ensureBar();
  this.render();
}

PaginatedTable.prototype._readRows = function () {
  var tbody = document.getElementById(this.id);
  this.allRows = [];
  if (!tbody) return;

  var rows = Array.from(tbody.children).filter(function (node) {
    return node.tagName && node.tagName.toLowerCase() === 'tr';
  });
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i];
    if (row.classList.contains('d-detail')) continue;
    if (isPlaceholderRow(row)) continue;

    var item = { row: row, detail: null };
    if (row.classList.contains('d-row') && rows[i + 1] && rows[i + 1].classList.contains('d-detail')) {
      item.detail = rows[i + 1];
      i++;
    }
    this.allRows.push(item);
  }
};

PaginatedTable.prototype._ensureBar = function () {
  if (document.getElementById(this.footerId)) return;
  var tbody = document.getElementById(this.id);
  if (!tbody) return;
  var wrap  = tbody.closest('.tbl-wrap') || tbody.closest('.disc-wrap');
  var panel = tbody.closest('.panel');
  var bar   = document.createElement('div');
  bar.id        = this.footerId;
  bar.className = 'pg-bar';
  if (wrap) {
    /* insert bar after the wrap div, stays inside the panel */
    wrap.parentNode.insertBefore(bar, wrap.nextSibling);
  } else if (panel) {
    /* no tbl-wrap / disc-wrap — append to panel */
    panel.appendChild(bar);
  }
  /* else: no suitable container — skip gracefully (no crash) */
};

PaginatedTable.prototype.filter = function (q) {
  this.query = q;
  this.page  = 1;
  this.render();
};

PaginatedTable.prototype.goPage = function (p) {
  this.page = p;
  this.render();
  var tbody = document.getElementById(this.id);
  if (tbody) {
    var panel = tbody.closest('.panel');
    if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
};

PaginatedTable.prototype.setPageSize = function (n) {
  this.pageSize = n;
  this.page     = 1;
  this.render();
};

PaginatedTable.prototype.reload = function () {
  this._readRows();
  this.page = 1;
  this.render();
};

PaginatedTable.prototype.render = function () {
  var q    = this.query.toLowerCase();
  var cols = this.cols;

  this.filtered = this.allRows.filter(function (item) {
    if (!q) return true;
    var tds = item.row.querySelectorAll('td');
    return cols.map(function (i) {
      return tds[i] ? tds[i].innerText : '';
    }).join(' ').toLowerCase().indexOf(q) !== -1;
  });

  var total = this.filtered.length;
  var pages = Math.max(1, Math.ceil(total / this.pageSize));
  if (this.page > pages) this.page = pages;

  var start = (this.page - 1) * this.pageSize;
  var end   = start + this.pageSize;

  this.allRows.forEach(function (item) {
    item.row.style.display = 'none';
    if (item.detail) item.detail.style.display = 'none';
  });
  this.filtered.forEach(function (item, i) {
    var isVisible = i >= start && i < end;
    item.row.style.display = isVisible ? '' : 'none';
    if (item.detail) {
      item.detail.style.display = isVisible && item.detail.dataset.expanded === 'true' ? 'table-row' : 'none';
    }
  });

  this._renderBar(total, pages, start, end);
  syncLiveBadge(this.id, total);
};

PaginatedTable.prototype._renderBar = function (total, pages, start, end) {
  var bar = document.getElementById(this.footerId);
  if (!bar) return;
  if (total === 0) { bar.innerHTML = ''; return; }

  var self = this;
  var html = '<div class="pg-info">Showing '
    + (start + 1) + '–' + Math.min(end, total)
    + ' of ' + total + ' rows</div>';

  html += '<div class="pg-controls">';
  html += '<select class="pg-select" onchange="_paginators[\'' + this.id + '\'].setPageSize(+this.value);this.blur()">';
  [25, 50, 100, 250].forEach(function (n) {
    html += '<option value="' + n + '"' + (n === self.pageSize ? ' selected' : '') + '>' + n + ' / page</option>';
  });
  html += '</select>';

  html += '<button class="pg-btn" ' + (this.page <= 1 ? 'disabled' : '')
        + ' onclick="_paginators[\'' + this.id + '\'].goPage(' + (this.page - 1) + ')">‹</button>';

  this._pageRange(pages).forEach(function (p) {
    if (p === '…') {
      html += '<span class="pg-ellipsis">…</span>';
    } else {
      html += '<button class="pg-btn' + (p === self.page ? ' pg-active' : '') + '"'
            + ' onclick="_paginators[\'' + self.id + '\'].goPage(' + p + ')">' + p + '</button>';
    }
  });

  html += '<button class="pg-btn" ' + (this.page >= pages ? 'disabled' : '')
        + ' onclick="_paginators[\'' + this.id + '\'].goPage(' + (this.page + 1) + ')">›</button>';

  html += '</div>';
  bar.innerHTML = html;
};

PaginatedTable.prototype._pageRange = function (pages) {
  if (pages <= 7) {
    var r = [];
    for (var i = 1; i <= pages; i++) r.push(i);
    return r;
  }
  var p   = this.page;
  var out = [1];
  if (p > 3)          out.push('…');
  for (var i = Math.max(2, p - 1); i <= Math.min(pages - 1, p + 1); i++) out.push(i);
  if (p < pages - 2)  out.push('…');
  out.push(pages);
  return out;
};

function initPagination(tbodyId, filterCols, pageSize) {
  try {
    _paginators[tbodyId] = new PaginatedTable(tbodyId, filterCols, pageSize || 25);
  } catch(e) { console.error('[Forensicator] initPagination failed:', tbodyId, e); }
}

/* ── TABLE FILTER — routes through paginator if registered ───────────────── */
function filterTable(tbodyId, q, cols) {
  if (_paginators[tbodyId]) {
    _paginators[tbodyId].filter(q);
    return;
  }
  var tbody = document.getElementById(tbodyId);
  if (!tbody) return;
  var count = 0;
  tbody.querySelectorAll('tr').forEach(function (r) {
    var tds  = r.querySelectorAll('td');
    var text = cols.map(function (i) { return tds[i] ? tds[i].innerText : ''; })
                   .join(' ').toLowerCase();
    var show = !q || text.indexOf(q.toLowerCase()) !== -1;
    r.style.display = show ? '' : 'none';
    if (show) count++;
  });
  syncLiveBadge(tbodyId, count);
  return count;
}

function getLinkedCountId(tbodyId) {
  if (!tbodyId || tbodyId.slice(-6) !== '-tbody') return null;
  return tbodyId.slice(0, -6) + '-count';
}

function setCountBadge(countId, countValue) {
  var badge = document.getElementById(countId);
  if (badge) badge.textContent = countValue;
}

function isPlaceholderRow(row) {
  if (!row) return true;
  if (row.classList.contains('d-detail')) return true;
  var cells = row.querySelectorAll('td');
  if (!cells.length) return true;
  if (cells.length === 1 && cells[0].hasAttribute('colspan')) return true;
  var txt = (row.textContent || '').trim().toLowerCase();
  return !txt || txt === 'no data' || txt === 'no data available' || txt.indexOf('no matches found') !== -1 || txt.indexOf('hash lookup skipped') !== -1 || txt.indexOf('not collected') === 0;
}

function refreshPagination(tbodyId) {
  if (_paginators[tbodyId]) {
    _paginators[tbodyId].reload();
    return;
  }
  var countId = getLinkedCountId(tbodyId);
  if (countId) syncCount(tbodyId, countId);
}

function syncLiveBadge(tbodyId, countValue) {
  var countId = getLinkedCountId(tbodyId);
  if (countId) setCountBadge(countId, countValue);
  if (tbodyId === 'net-tbody' || tbodyId === 'listen-tbody') {
    syncNetworkCards(true);
  }
}

function getDataRows(tbody) {
  if (!tbody) return [];
  return Array.from(tbody.querySelectorAll('tr')).filter(function (row) {
    return !isPlaceholderRow(row) && !row.classList.contains('d-detail');
  });
}

function getVisibleDataRows(tbody) {
  return getDataRows(tbody).filter(function (row) {
    return row.style.display !== 'none';
  });
}


/* ── AUTO-COUNT ── reads any tbody and updates its panel-count badge ── */
function syncCount(tbodyId, countId) {
  var tbody = document.getElementById(tbodyId);
  var badge = document.getElementById(countId);
  if (!tbody || !badge) return;
  badge.textContent = getDataRows(tbody).length;
}

function isExternalIp(ip) {
  var value = String(ip || '').trim().toLowerCase();
  if (!value || value === '*' || value === '::' || value === '0.0.0.0') return false;
  if (value === '::1' || value.indexOf('127.') === 0) return false;
  if (value.indexOf('10.') === 0 || value.indexOf('192.168.') === 0 || value.indexOf('169.254.') === 0) return false;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(value)) return false;
  if (value.indexOf('fe80:') === 0 || value.indexOf('fc') === 0 || value.indexOf('fd') === 0) return false;
  if (value === 'localhost') return false;
  return true;
}

function syncNetworkCards(visibleOnly) {
  var picker = visibleOnly ? getVisibleDataRows : getDataRows;
  var netRows = picker(document.getElementById('net-tbody'));
  var listenRows = picker(document.getElementById('listen-tbody'));

  var established = netRows.filter(function (row) {
    var cells = row.querySelectorAll('td');
    return cells[4] && String(cells[4].textContent || '').trim().toLowerCase() === 'established';
  }).length;

  var external = netRows.filter(function (row) {
    var cells = row.querySelectorAll('td');
    return cells[2] && isExternalIp(cells[2].textContent);
  }).length;

  var establishedEl = document.getElementById('net-established-count');
  var listenEl = document.getElementById('net-listen-count');
  var externalEl = document.getElementById('net-external-count');

  if (establishedEl) establishedEl.textContent = established;
  if (listenEl) listenEl.textContent = listenRows.length;
  if (externalEl) externalEl.textContent = external;
}

function normalizeEventLogPanels() {
  var panels = Array.from(document.querySelectorAll('#view-eventlog .panel')).filter(function (panel) {
    return !!panel.querySelector('tbody[id="evtlog-tbody"]');
  });

  panels.forEach(function (panel, idx) {
    var prefix = 'evtlog-' + (idx + 1);
    var tbody = panel.querySelector('tbody[id="evtlog-tbody"]');
    var count = panel.querySelector('span[id="evtlog-count"]');
    var search = panel.querySelector('input[id="evtlog-search"]');
    var hits = panel.querySelector('div[id="evtlog-hits"]');
    var filters = panel.querySelector('div[id="evtlog-filters"]');

    if (!tbody) return;

    tbody.id = prefix + '-tbody';

    if (count) count.id = prefix + '-count';
    if (hits) hits.id = prefix + '-hits';
    if (filters) {
      filters.id = prefix + '-filters';
      filters.innerHTML = '';
    }

    if (search) {
      search.id = prefix + '-search';
      search.setAttribute('oninput', "filterTable('" + tbody.id + "', this.value, [0,1,2,3,4,5,6,7,8])");
    }

    initPagination(tbody.id, [0,1,2,3,4,5,6,7,8], 25);
    if (count) syncCount(tbody.id, count.id);
  });
}


/* ── DETECT RENDER ──────────────────────────────────────────────────────────── */
var detActive = 'all';

function buildDetFilters(data) {
  var cnt = { all: data.length, critical:0, high:0, medium:0, low:0, informational:0 };
  data.forEach(function(d){ var lv=(d.RuleLevel||'informational').toLowerCase(); if(cnt[lv]!==undefined) cnt[lv]++; });
  var pills = [
    ['all','All',cnt.all,'#3b82f6','rgba(59,130,246,.15)'],
    ['critical','Critical',cnt.critical,'#ef4444','rgba(239,68,68,.15)'],
    ['high','High',cnt.high,'#f97316','rgba(249,115,22,.15)'],
    ['medium','Medium',cnt.medium,'#eab308','rgba(234,179,8,.15)'],
    ['low','Low',cnt.low,'#22c55e','rgba(34,197,94,.15)'],
    ['informational','Info',cnt.informational,'#3b82f6','rgba(59,130,246,.15)']
  ];
  return pills.map(function(p){
    var isA = detActive===p[0];
    return '<div class="f-pill" style="border-color:'+p[3]+';background:'+(isA?p[4]:'transparent')+';color:'+p[3]+'" onclick="setDetLevel(\''+p[0]+'\')">'
      +'<span class="f-num">'+p[2]+'</span> '+p[1]+'</div>';
  }).join('');
}

function setDetLevel(lv) {
  detActive = lv;
  renderDetections();
}

function renderDiscoverTable(data, tbodyId, searchId, hitsId, filterRowId, allData) {
  var q = searchId ? (document.getElementById(searchId)||{value:''}).value.toLowerCase() : '';
  var filtered = (allData||data).filter(function(d){
    if (detActive!=='all' && (d.RuleLevel||'informational').toLowerCase()!==detActive) return false;
    if (!q) return true;
    return [d.RuleTitle,d.User,d.Process,d.CommandLine,d.RuleTags,String(d.EventId||'')]
      .join(' ').toLowerCase().indexOf(q)!==-1;
  });

  if (filterRowId) {
    var fr = document.getElementById(filterRowId);
    if (fr) fr.innerHTML = buildDetFilters(allData||data);
  }

  if (hitsId) {
    var h = document.getElementById(hitsId);
    if (h) h.textContent = filtered.length+' hit'+(filtered.length!==1?'s':'');
  }

  var tbody = document.getElementById(tbodyId);
  if (!tbody) return;

  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="7"><div class="empty"><div class="empty-icon">'
      +((allData||data).length===0?'✔':'🔍')+'</div><div class="empty-msg">'
      +((allData||data).length===0?'No findings on this host.':'No results match the current filter.')
      +'</div></div></td></tr>';
    return;
  }

  var rows = [];
  filtered.forEach(function(d,i){
    var uid = tbodyId+'-'+i;
    var c = sevCfg(d.RuleLevel);
    var procFull = String(d.Process||'N/A');
    var procSh = procFull.length>52 ? '&hellip;'+esc(procFull.slice(-52)) : esc(procFull);
    rows.push(
      '<tr class="d-row" style="border-left:3px solid '+c.bg+'" onclick="toggleDRow(\''+uid+'\')">'
      +'<td class="d-expand" id="ico-'+uid+'">▶</td>'
      +'<td class="d-time">'+esc(d.TimeCreated)+'</td>'
      +'<td>'+sevBadge(d.RuleLevel)+'</td>'
      +'<td class="d-rule"><strong>'+esc(d.RuleTitle)+'</strong></td>'
      +'<td class="d-evid">'+esc(String(d.EventId||''))+'</td>'
      +'<td class="d-user">'+esc(d.User||'N/A')+'</td>'
      +'<td class="d-proc" title="'+esc(procFull)+'">'+procSh+'</td>'
      +'</tr>'
    );
    rows.push(
      '<tr id="det-'+uid+'" class="d-detail" style="display:none">'
      +'<td colspan="7"><div class="kv-panel"><table>'
      +kv('rule.title',d.RuleTitle)+kv('rule.level',d.RuleLevel)
      +kv('rule.tags',d.RuleTags)+kv('rule.file',d.RuleFile)
      +kv('event.id',d.EventId)+kv('event.log_name',d.LogName)
      +kv('@timestamp',d.TimeCreated)+kv('user.name',d.User)
      +kv('process.executable',d.Process)+kvCode('process.command_line',d.CommandLine)
      +'</table></div></td></tr>'
    );
  });
  tbody.innerHTML = rows.join('');
}

function kv(k,v){ return '<tr><td class="kv-k">'+esc(k)+'</td><td class="kv-v">'+esc(String(v==null?'N/A':v))+'</td></tr>'; }
function kvCode(k,v){ return '<tr><td class="kv-k">'+esc(k)+'</td><td class="kv-v"><code>'+esc(String(v==null?'N/A':v))+'</code></td></tr>'; }

window.toggleDRow = function(uid) {
  var det = document.getElementById('det-'+uid);
  var ico = document.getElementById('ico-'+uid);
  if (!det) return;
  var open = det.style.display==='none'||!det.style.display;
  det.dataset.expanded = open ? 'true' : 'false';
  det.style.display = open ? 'table-row' : 'none';
  ico.innerHTML = open ? '▼' : '▶';
};

function renderDetections() {
  renderDiscoverTable(SIGMA_DATA, 'det-tbody', 'det-search', 'det-hits', 'det-filter-row', SIGMA_DATA);
  refreshPagination('det-tbody');
}

/* ── EVENT LOG RENDER ───────────────────────────────────────────────────────── */
var evtLogActive = 'all';

function renderEventLog(q) {
  var source = (typeof SAMPLE_EVTLOG_DATA !== 'undefined' && Array.isArray(SAMPLE_EVTLOG_DATA)) ? SAMPLE_EVTLOG_DATA : null;
  if (!source) {
    var existingRows = document.querySelectorAll('#evtlog-tbody tr.d-row').length;
    var hitsEl = document.getElementById('evtlog-hits');
    var countEl = document.getElementById('evtlog-count');
    if (hitsEl) hitsEl.textContent = existingRows + ' events';
    if (countEl) countEl.textContent = existingRows;
    return;
  }

  var filtered = source.filter(function(e){
    if (evtLogActive!=='all' && e.Category!==evtLogActive) return false;
    if (!q) return true;
    return [String(e.EventId),e.User,e.Category,e.Message].join(' ').toLowerCase().indexOf(q.toLowerCase())!==-1;
  });

  document.getElementById('evtlog-hits').textContent = filtered.length+' events';
  document.getElementById('evtlog-count').textContent = filtered.length;

  // Build category filter
  var cats = {};
  source.forEach(function(e){ cats[e.Category]=(cats[e.Category]||0)+1; });
  var catColors = { 'Logon':'#3b82f6','Process Creation':'#f97316','Account Management':'#ef4444','Scheduled Task':'#eab308','Object Access':'#a855f7' };
  var pills = '<div class="f-pill '+(evtLogActive==='all'?'active':'')+'" style="border-color:#3b82f6;color:#3b82f6" onclick="setEvtCat(\'all\')"><span class="f-num">'+source.length+'</span> All</div>';
  Object.keys(cats).forEach(function(c){
    var col = catColors[c]||'#94a3b8';
    pills += '<div class="f-pill '+(evtLogActive===c?'active':'')+'" style="border-color:'+col+';color:'+col+'" onclick="setEvtCat(\''+c+'\')">'
      +'<span class="f-num">'+cats[c]+'</span> '+c+'</div>';
  });
  document.getElementById('evtlog-filters').innerHTML = pills;

  var rows = [];
  filtered.forEach(function(e,i){
    var uid = 'evtlog-'+i;
    rows.push(
      '<tr class="d-row" onclick="toggleDRow(\''+uid+'\')">'
      +'<td class="d-expand" id="ico-'+uid+'">▶</td>'
      +'<td class="d-time">'+esc(e.Time)+'</td>'
      +'<td class="d-evid">'+esc(String(e.EventId))+'</td>'
      +'<td><span style="font-size:11px;color:#94a3b8">'+esc(e.Category)+'</span></td>'
      +'<td class="d-user">'+esc(e.User)+'</td>'
      +'<td class="d-proc">'+esc(e.Computer)+'</td>'
      +'<td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11px;color:#94a3b8">'+esc(e.Message)+'</td>'
      +'</tr>'
    );
    rows.push(
      '<tr id="det-'+uid+'" class="d-detail" style="display:none">'
      +'<td colspan="7"><div class="kv-panel"><table>'
      +kv('event.id',e.EventId)+kv('event.category',e.Category)
      +kv('@timestamp',e.Time)+kv('user.name',e.User)
      +kv('host.name',e.Computer)+kvCode('message',e.Message)
      +'</table></div></td></tr>'
    );
  });
  document.getElementById('evtlog-tbody').innerHTML = rows.join('');
  refreshPagination('evtlog-tbody');

  // Category bars
  buildBars('evtlog-category-bars', cats, catColors);
  // Event ID bars
  var evids = {};
  source.forEach(function(e){ var k='EID '+e.EventId; evids[k]=(evids[k]||0)+1; });
  buildBars('evtlog-evid-bars', evids, {});
}

window.setEvtCat = function(c){ evtLogActive=c; renderEventLog(''); };

/* ── BAR CHART BUILDER ──────────────────────────────────────────────────────── */
function buildBars(containerId, data, colors) {
  var el = document.getElementById(containerId);
  if (!el) return;
  var entries = Object.entries(data).sort(function(a,b){ return b[1]-a[1]; }).slice(0,8);
  var max = entries.reduce(function(m,e){ return Math.max(m,e[1]); }, 1);
  var defaultColors = ['#3b82f6','#f97316','#ef4444','#eab308','#22c55e','#a855f7','#ec4899','#14b8a6'];
  el.innerHTML = entries.map(function(e,i){
    var pct = Math.round(e[1]/max*100);
    var col = colors[e[0]] || defaultColors[i%defaultColors.length];
    return '<div class="bar-row">'
      +'<div class="bar-label" title="'+esc(e[0])+'">'+esc(e[0])+'</div>'
      +'<div class="bar-track"><div class="bar-fill" style="width:'+pct+'%;background:'+col+'"></div></div>'
      +'<div class="bar-val">'+e[1]+'</div>'
      +'</div>';
  }).join('');
}

/* ── BROWSER FILTER ─────────────────────────────────────────────────────────── */
window.filterBrowser = function(mode) {
  var tbody = document.getElementById('browser-tbody');
  var rows = document.querySelectorAll('#browser-tbody tr');
  rows.forEach(function(r){
    if (mode==='ioc') {
      // Rows check .ioc-row on the <tr> itself (set server-side when
      // IsMalicious) — .flag-cell is a defined CSS class but was never
      // actually applied to anything here, so this used to always show
      // zero rows regardless of real IOC hits.
      r.style.display = r.classList.contains('ioc-row') ? '' : 'none';
    } else {
      r.style.display = '';
    }
  });
  syncLiveBadge('browser-tbody', getVisibleDataRows(tbody).length);
};

window.filterBrowserDownloads = function(mode) {
  var tbody = document.getElementById('browser-downloads-tbody');
  var rows = document.querySelectorAll('#browser-downloads-tbody tr');
  rows.forEach(function(r){
    if (mode==='ioc') {
      r.style.display = r.classList.contains('ioc-row') ? '' : 'none';
    } else {
      r.style.display = '';
    }
  });
  syncLiveBadge('browser-downloads-tbody', getVisibleDataRows(tbody).length);
};

/* ── OVERVIEW BUILD ─────────────────────────────────────────────────────────── */
function buildOverview() {
  var totalDet = SIGMA_DATA.length + HASH_DATA.length + IOC_DATA.length;
  var crits = SIGMA_DATA.filter(function(d){ return (d.RuleLevel||'').toLowerCase()==='critical'; }).length
            + HASH_DATA.filter(function(d){ return (d.RuleLevel||'').toLowerCase()==='critical'; }).length;

  // Stat row
  var stats = [
    { n: totalDet,          lbl:'Total Detections', accent:'var(--crit)',  view:'detections' },
    { n: crits,             lbl:'Critical',         accent:'var(--crit)',  view:'detections' },
    { n: SIGMA_DATA.length, lbl:'Sigma Hits',       accent:'var(--high)',  view:'detections' },
    { n: HASH_DATA.length,  lbl:'Hash Matches',     accent:'var(--med)',   view:'hashes'     },
    { n: IOC_DATA.length,   lbl:'IOC Matches',      accent:'var(--blue)',  view:'ioc'        }
  ];
  document.getElementById('overview-stats').innerHTML = stats.map(function(s){
    return '<div class="stat-card" style="--accent:'+s.accent+'" onclick="nav(\''+s.view+'\')">'
      +'<div class="stat-num">'+s.n+'</div>'
      +'<div class="stat-label">'+s.lbl+'</div>'
      +'</div>';
  }).join('');

  // Alert banners
  var banners = '';
  if (crits) banners += '<div class="alert-banner crit">🔴 <strong>'+crits+' CRITICAL</strong> finding'+(crits!==1?'s':'')+' detected — immediate review required.</div>';
  if (SIGMA_DATA.filter(function(d){ return (d.RuleLevel||'').toLowerCase()==='high'; }).length)
    banners += '<div class="alert-banner high">🟠 High-severity Sigma rule matches detected.</div>';
  if (!totalDet) banners = '<div class="alert-banner info">✔ No detections found on this host.</div>';
  document.getElementById('overview-alerts').innerHTML = banners;

  // Severity bars
  var sevCounts = {};
  SIGMA_DATA.concat(HASH_DATA).concat(IOC_DATA).forEach(function(d){
    var lv = (d.RuleLevel||'informational');
    lv = lv.charAt(0).toUpperCase()+lv.slice(1);
    sevCounts[lv] = (sevCounts[lv]||0)+1;
  });
  var sevColors = { Critical:'#ef4444',High:'#f97316',Medium:'#eab308',Low:'#22c55e',Informational:'#3b82f6' };
  buildBars('sev-bars', sevCounts, sevColors);

  // Sidebar badges
  function showBadge(id, n) {
    var b = document.getElementById('badge-'+id);
    if (!b) return;
    b.textContent = n;
    b.classList.toggle('show', n > 0);
  }
  showBadge('detections', SIGMA_DATA.length);
  showBadge('hashes',     HASH_DATA.length);
  showBadge('ioc',        IOC_DATA.length);

  // Top hits table is server-rendered from PowerShell ($sigmaFindings).
}

/* ── HASH & IOC TABLES ──────────────────────────────────────────────────────── */
function renderSimpleDetectTable(data, tbodyId, countId, col4Label, col4Field) {
  var count = document.getElementById(countId);
  var tbody = document.getElementById(tbodyId);
  if (!tbody) return;
  if (count) count.textContent = data.length;
  if (!data.length) {
    if (tbody.querySelectorAll('tr').length) {
      refreshPagination(tbodyId);
      return;
    }
    tbody.innerHTML = '<tr><td colspan="7"><div class="empty"><div class="empty-icon">✔</div><div class="empty-msg">No matches found on this host.</div></div></td></tr>';
    refreshPagination(tbodyId);
    return;
  }
  var rows = [];
  data.forEach(function(d,i){
    var uid = tbodyId+'-'+i;
    var c = sevCfg(d.RuleLevel);
    rows.push(
      '<tr class="d-row" style="border-left:3px solid '+c.bg+'" onclick="toggleDRow(\''+uid+'\')">'
      +'<td class="d-expand" id="ico-'+uid+'">▶</td>'
      +'<td class="d-time">'+esc(d.TimeCreated)+'</td>'
      +'<td>'+sevBadge(d.RuleLevel)+'</td>'
      +'<td class="d-rule"><strong>'+esc(d.RuleTitle)+'</strong></td>'
      +'<td class="d-proc" style="max-width:300px">'+esc(d.Process||'')+'</td>'
      +'<td class="d-proc" style="color:#94a3b8">'+esc(d.CommandLine||'')+'</td>'
      +'<td style="font-size:11px;color:#94a3b8">'+esc(d.RuleFile||'')+'</td>'
      +'</tr>'
    );
    rows.push(
      '<tr id="det-'+uid+'" class="d-detail" style="display:none">'
      +'<td colspan="7"><div class="kv-panel"><table>'
      +kv('rule.title',d.RuleTitle)+kv('rule.level',d.RuleLevel)
      +kv('@timestamp',d.TimeCreated)+kv('user.name',d.User)
      +kv('process.executable',d.Process)+kvCode('details',d.CommandLine)
      +kv('source',d.RuleFile)
      +'</table></div></td></tr>'
    );
  });
  tbody.innerHTML = rows.join('');
  refreshPagination(tbodyId);
}

/* ── EVENT LOG BAR CHARTS ───────────────────────────────────────────────────── */
function buildEventLogBarCharts() {
  // Skip if dynamic SAMPLE_EVTLOG_DATA is available — renderEventLog() handles it
  if (typeof SAMPLE_EVTLOG_DATA !== 'undefined' && Array.isArray(SAMPLE_EVTLOG_DATA) && SAMPLE_EVTLOG_DATA.length > 0) return;

  // ── Category bars: use PowerShell-injected counts (reliable, no DOM scraping) ──
  var cats = {};
  if (typeof EVTLOG_COUNTS === 'object' && EVTLOG_COUNTS !== null) {
    Object.keys(EVTLOG_COUNTS).forEach(function(label) {
      var n = EVTLOG_COUNTS[label];
      if (n > 0) cats[label] = n;
    });
  }
  buildBars('evtlog-category-bars', cats, {});

  // ── Event ID bars: use PowerShell-injected top event IDs (reliable, no DOM scraping) ──
  var evids = {};
  if (typeof TOP_EVENT_IDS === 'object' && TOP_EVENT_IDS !== null) {
    Object.keys(TOP_EVENT_IDS).forEach(function(label) {
      var n = TOP_EVENT_IDS[label];
      if (n > 0) evids[label] = n;
    });
  }
  buildBars('evtlog-evid-bars', evids, {});
}

/* ── BOOT ─────────────────────────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', function() {
  try { normalizeEventLogPanels(); } catch(e) { console.error('[Forensicator] normalizeEventLogPanels:', e); }
  try { buildEventLogBarCharts(); } catch(e) { console.error('[Forensicator] buildEventLogBarCharts:', e); }
  try { buildOverview(); } catch(e) { console.error('[Forensicator] buildOverview:', e); }
  try { renderDetections(); } catch(e) { console.error('[Forensicator] renderDetections:', e); }
  if (typeof SAMPLE_EVTLOG_DATA !== 'undefined' && Array.isArray(SAMPLE_EVTLOG_DATA) && SAMPLE_EVTLOG_DATA.length > 0) {
    renderEventLog('');
  }
  renderSimpleDetectTable(HASH_DATA, 'hash-tbody', 'hash-count');
  renderSimpleDetectTable(IOC_DATA,  'ioc-tbody',  'ioc-count');

// Init pagination first -- reads all rows, hides beyond page 1
  initPagination('det-tbody',            [1, 2, 3, 4, 5, 6],         25);
  initPagination('hash-tbody',           [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 25);
  initPagination('ioc-tbody',            [1, 2, 3, 4, 5, 6],         25);
  initPagination('users-tbody',          [0, 1, 3, 6, 7, 8],         25);
  initPagination('admins-tbody',         [0, 1, 2],                  25);
  initPagination('groups-tbody',         [0, 1, 2, 3],               25);
  initPagination('sessions-tbody',       [0, 1, 2, 3, 4],            25);
  initPagination('history-tbody',        [0, 1, 2],                  25);
  initPagination('drives-tbody',         [0, 1, 2, 3, 4],            25);
  initPagination('env-tbody',            [0, 1],                     25);
  initPagination('hotfix-tbody',         [0, 1, 2, 3, 4, 5],         25);
  initPagination('software-tbody',       [0, 1, 2, 3, 4, 5],         25);
  initPagination('defender-tbody',       [0, 1, 2, 3, 4, 5, 6, 7],   25);
  initPagination('procs-tbody',          [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 25);
  initPagination('startup-tbody',        [0, 1, 2, 3],               25);
  initPagination('net-tbody',            [0, 1, 2, 3, 4, 5, 6],      25);
  initPagination('listen-tbody',         [0, 1, 2, 3],               25);
  initPagination('dns-tbody',            [0, 1, 2, 3, 4],            25);
  initPagination('ipconfig-tbody',       [0, 1, 2, 3, 4, 5],         25);
  initPagination('net-ip-tbody',         [0, 1, 2, 3, 4],            25);
  initPagination('net-profile-tbody',    [0, 1, 2, 3, 4],            25);
  initPagination('net-adapter-tbody',    [0, 1, 2, 3, 4],            25);
  initPagination('neighbor-tbody',       [0, 1, 2],                  25);
  initPagination('wlan-tbody',           [0, 1],                     25);
  initPagination('shares-tbody',         [0, 1, 2],                  25);
  initPagination('network-adapter-tbody',[0, 1, 2, 3, 4, 5, 6, 7],   25);
  initPagination('firewall-tbody',       [0, 1, 2, 3, 4, 5, 6, 7],   25);
  initPagination('outbound-smb-tbody',   [0, 1, 2, 3, 4, 5, 6],      25);
  initPagination('smb-sessions-tbody',   [0, 1, 2, 3],               25);
  initPagination('net-hops-tbody',       [0, 1, 2, 3, 4, 5],         25);
  initPagination('adapter-hops-tbody',   [0, 1, 2, 3, 4, 5],         25);
  initPagination('ip-hops-tbody',        [0, 1, 2, 3, 4, 5],         25);
  initPagination('svc-tbody',            [0, 1, 2, 3, 4],            25);
  initPagination('tasks-tbody',          [0, 1, 2, 3],               25);
  initPagination('browser-tbody',        [0, 1, 2, 3],               25);
  initPagination('browser-downloads-tbody', [0, 1, 2, 3],            25);
  initPagination('usb-tbody',            [0, 1, 2, 3],               25);
  initPagination('image-tbody',          [0, 1, 2, 3],               25);
  initPagination('upnp-tbody',           [0, 1, 2, 3],               25);
  initPagination('unknown-drives-tbody', [0, 1, 2, 3],               25);
  initPagination('files-tbody',          [0, 1, 2],                  50);
  initPagination('links-tbody',          [0, 1, 2, 3, 4],            50);
  initPagination('downloads-tbody',      [0, 1, 2, 3, 4, 5],         50);
  initPagination('hidden-1-tbody',       [0, 1, 2, 3, 4, 5],         50);
  initPagination('hidden-2-tbody',       [0, 1, 2, 3, 4, 5],         50);
  initPagination('hidden-3-tbody',       [0, 1, 2, 3, 4, 5],         50);
  initPagination('hidden-4-tbody',       [0, 1, 2, 3, 4, 5],         50);
  initPagination('ps-history-tbody',     [0, 1],                     50);
  initPagination('bitlocker-tbody',      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 50);
  initPagination('extras-tbody',         [0, 1, 3, 4],               25);

  // Sync count badges after pagination (querySelectorAll counts ALL rows, incl. hidden)
  syncCount('users-tbody',         'users-count');
  syncCount('admins-tbody',        'admins-count');
  syncCount('groups-tbody',        'groups-count');
  syncCount('sessions-tbody',      'sessions-count');
  syncCount('history-tbody',       'history-count');
  syncCount('software-tbody',      'software-count');
  syncCount('defender-tbody',      'defender-count');
  syncCount('procs-tbody',         'procs-count');
  syncCount('startup-tbody',       'startup-count');
  syncCount('net-tbody',           'net-count');
  syncCount('svc-tbody',           'svc-count');
  syncCount('tasks-tbody',         'tasks-count');
  syncCount('browser-tbody',       'browser-count');
  syncCount('browser-downloads-tbody', 'browser-downloads-count');
  syncCount('usb-tbody',           'usb-count');
  syncCount('image-tbody',         'image-count');
  syncCount('upnp-tbody',          'upnp-count');
  syncCount('unknown-drives-tbody','unknown-drives-count');
  syncCount('files-tbody',         'files-count');
  syncCount('links-tbody',         'links-count');
  syncCount('downloads-tbody',     'downloads-count');
  syncCount('hidden-1-tbody',      'hidden-1-count');
  syncCount('hidden-2-tbody',      'hidden-2-count');
  syncCount('hidden-3-tbody',      'hidden-3-count');
  syncCount('hidden-4-tbody',      'hidden-4-count');
  syncCount('ps-history-tbody',    'ps-history-count');
  syncCount('bitlocker-tbody',     'bitlocker-count');
  syncCount('extras-tbody',        'extras-count');
  syncCount('hash-tbody',          'hash-count');
  syncCount('ioc-tbody',           'ioc-count');
  syncNetworkCards();

});

</template>

$($Global:FI_Scripts)

</body>
</html>





"@
}


# ── EVTLOG BAR CHART COUNTS ─────────────────────────────────────────────────
# Count real data rows in each event log fragment (excludes colspan/empty rows)
function Get-EvtlogRowCount {
  param([string]$Frag)
  if ([string]::IsNullOrEmpty($Frag)) { return 0 }
  $tr   = ([regex]::Matches($Frag, '<tr>')).Count
  $span = ([regex]::Matches($Frag, 'colspan')).Count
  return [Math]::Max(0, $tr - $span)
}

$evtlogCountsObj = [ordered]@{
  'Group Enumeration'        = Get-EvtlogRowCount ([string]$GroupMembershipFragment)
  'RDP Logins'               = Get-EvtlogRowCount ([string]$RDPLoginsFragment)
  'RDP Auths'                = Get-EvtlogRowCount ([string]$RDPAuthsFragment)
  'Outgoing RDP'             = Get-EvtlogRowCount ([string]$OutRDPFragment)
  'Created Users'            = Get-EvtlogRowCount ([string]$CreatedUsersFragment)
  'Password Resets'          = Get-EvtlogRowCount ([string]$PassResetFragment)
  'Added to Group'           = Get-EvtlogRowCount ([string]$AddedUsersFragment)
  'Enabled Users'            = Get-EvtlogRowCount ([string]$EnabledUsersFragment)
  'Disabled Users'           = Get-EvtlogRowCount ([string]$DisabledUsersFragment)
  'Deleted Users'            = Get-EvtlogRowCount ([string]$DeletedUsersFragment)
  'Locked Out Users'         = Get-EvtlogRowCount ([string]$LockOutFragment)
  'Cred Manager Backup'      = Get-EvtlogRowCount ([string]$CredManBackupFragment)
  'Cred Manager Restore'     = Get-EvtlogRowCount ([string]$CredManRestoreFragment)
  'Logon Events'             = Get-EvtlogRowCount ([string]$logonEventsFragment)
  'Failed Logon Events'      = Get-EvtlogRowCount ([string]$logonEventsFailedFragment)
  'Object Access Events'     = Get-EvtlogRowCount ([string]$ObjectHtmlTable1)
  'Process Execution Events' = Get-EvtlogRowCount ([string]$ObjectHtmlTable2)
}
$script:evtlogCountsJson = $evtlogCountsObj | ConvertTo-Json -Compress

# ── Top Event IDs: count occurrences of each Windows event ID across all collected fragments ──
$topEventIdsRaw = @{}
foreach ($fragment in @($GroupMembershipFragment, $RDPLoginsFragment, $RDPAuthsFragment, $OutRDPFragment,
                         $CreatedUsersFragment, $PassResetFragment, $AddedUsersFragment,
                         $EnabledUsersFragment, $DisabledUsersFragment, $DeletedUsersFragment,
                         $LockOutFragment, $CredManBackupFragment, $CredManRestoreFragment,
                         $logonEventsFragment, $logonEventsFailedFragment,
                         $ObjectHtmlTable1, $ObjectHtmlTable2)) {
    if (-not $fragment) { continue }
    [regex]::Matches($fragment, '(?<=<td>)(\d{4,5})(?=</td>)') | ForEach-Object {
        $n = [int]$_.Value
        if ($n -ge 1000 -and $n -le 65535) {
            $k = 'EID ' + $_.Value
            $topEventIdsRaw[$k] = ($topEventIdsRaw[$k] -as [int]) + 1
        }
    }
}
$script:topEventIdsJson = if ($topEventIdsRaw.Count -gt 0) { $topEventIdsRaw | ConvertTo-Json -Compress } else { '{}' }

HTMLFiles | Out-File -FilePath $HTMLFiles -Encoding utf8

$ReportRuntimeScriptSource = Join-Path $PSScriptRoot 'forensicator-runtime.js'
$ReportRuntimeScriptTarget = Join-Path "$PSScriptRoot\$env:COMPUTERNAME\reports" 'forensicator-runtime.js'

if (Test-Path -LiteralPath $ReportRuntimeScriptSource) {
    Copy-Item -LiteralPath $ReportRuntimeScriptSource -Destination $ReportRuntimeScriptTarget -Force
} else {
    Write-ForensicLog "[!] Missing report runtime asset: $ReportRuntimeScriptSource" -Level WARN -Section "CORE"
}



Write-ForensicLog "[*] Done" -Level SUCCESS -Section "CORE" -Detail "HTML Report generation complete"

#endregion

Write-ForensicLog ""

# Some metadata fields.

$WinProduct = (Get-ComputerInfo).WindowsProductName + " " + (Get-ComputerInfo).WindowsVersion
$WinBuild = (Get-ComputerInfo).OsBuildNumber
$LocalIPs = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object {
        $_.IPAddress -notmatch '^127\.' -and
        $_.IPAddress -notmatch '^169\.254\.'
    } |
    Select-Object -ExpandProperty IPAddress
$BelongingDomian = (Get-CimInstance Win32_ComputerSystem).Domain
$Timezone = (Get-TimeZone).Id


###### JSON Metadata #####

$Metadata = @{

  investigation_id      = $CASENO
  title                 = $CaseTitle
  operator              = $Handler
  location              = $Loc
  device                = $Device
  hostname              = $env:COMPUTERNAME
  username              = $env:USERNAME
  collection_start_time = $ForensicatorStartTime
  collection_end_time   = $ForensicatorEndTime
  collector_version     = $localVersion
  collector_type        = "Live Forensicator"

  os = @{
    platform = "Windows"
    version  = $WinProduct
    build    = $WinBuild
  }

  network = @{
    hostname = $env:COMPUTERNAME
    local_ip = @($LocalIPs)   # an array even for one address (Core expects one)
    domain   = $BelongingDomian
  }

  timezone = $Timezone

  findingtags = @(
    "data-exfiltration"
    "insider-threat"
    "usb-activity"
    "malware"
    "ransomware"
    "live-response"
    "credential-access"
    "lateral-movement"
    "network-recon"
    "defense-evasion"
    "persistence"
    "privilege-escalation"
  )

  statistics = @{
    total_detections    = ($sigmaFindings.Count + $(if ($hashMatches) { $hashMatches.Count } else { 0 }) + $(if ($script:IocHits) { $script:IocHits.Count } else { 0 }))
    sigma_detections    = $sigmaFindings.Count
    hash_detections     = $(if ($hashMatches) { $hashMatches.Count } else { 0 })
    ioc_detections      = $(if ($script:IocHits) { $script:IocHits.Count } else { 0 })
    critical_detections = @($sigmaFindings | Where-Object { ($_.RuleLevel -or '') -eq 'critical' }).Count
    high_detections     = @($sigmaFindings | Where-Object { ($_.RuleLevel -or '') -eq 'high' }).Count
    medium_detections   = @($sigmaFindings | Where-Object { ($_.RuleLevel -or '') -eq 'medium' }).Count
    low_detections      = @($sigmaFindings | Where-Object { ($_.RuleLevel -or '') -eq 'low' }).Count
  }

}


$JsonOutputPath = "$PSScriptRoot\$env:COMPUTERNAME\investigation\metadata.json"
$Metadata | ConvertTo-Json -Depth 10 | Out-File $JsonOutputPath -Encoding utf8


################################################################################################################################
## FORENSICATOR CORE (-UPLOAD CORE)  ###########################################################################################
################################################################################################################################
# Core gets the findings (an Investigation) and the raw Windows artifacts (a Host Artifacts
# upload) through its API. It cannot read an encrypted archive, so with -ENCRYPTED this runs
# here, before the collection is encrypted; otherwise with the other uploads at the end.

# Chain of custody: who collected what, where, when, with which tool (and its hash).
function Get-ForensicatorCustodyMetadata {
    return [ordered]@{
        case                  = $CASENO
        title                 = $CaseTitle
        operator              = $Handler
        hostname              = $env:COMPUTERNAME
        domain                = $BelongingDomian
        ip_addresses          = @($LocalIPs)
        run_as                = "$env:USERDOMAIN\$env:USERNAME"
        collector             = "Live Forensicator (Windows)"
        collector_version     = $localVersion
        collector_sha256      = $(try { Get-FUFileSha256 $PSCommandPath } catch { $null })
        collection_start_time = $ForensicatorStartTime
        collection_end_time   = (Get-Date -Format $ForensicatorDateFormat)
        timezone              = $Timezone
        encrypted             = [bool]$ENCRYPTED
    }
}

function Send-ForensicatorToCore {
    $coreAllOk = $true
    $coreCase = @{ reference = $CASENO; title = $CaseTitle; hostname = $env:COMPUTERNAME; operator = $Handler }
    $coreMeta = Get-ForensicatorCustodyMetadata
    foreach ($coreDest in $script:CoreDestinations) {
        try {
            if (-not (Invoke-ForensicatorCoreUpload -Dest $coreDest -HostFolder "$PSScriptRoot\$env:COMPUTERNAME" -Case $coreCase -Metadata $coreMeta)) { $coreAllOk = $false }
        } catch {
            $coreAllOk = $false
            Write-ForensicLog "[!] Upload to Forensicator Core failed: $($_.Exception.Message)" -Level ERROR -Section "UPLOAD"
        }
    }
    if (-not $coreAllOk) {
        if ($ENCRYPTED) {
            Write-ForensicLog "[!] Not everything reached Forensicator Core, and the collection is about to be encrypted: to send the rest, decrypt it and use Core's web interface" -Level ERROR -Section "UPLOAD"
        } else {
            Write-ForensicLog "[!] To finish the Forensicator Core upload later (parts already there are not sent again): .\Forensicator.ps1 -UPLOADONLY UPLOADONLY -UPLOAD $(($script:CoreDestinations | ForEach-Object { $_.name.ToUpper() }) -join ',')" -Level ERROR -Section "UPLOAD"
        }
    }
}

if ($ENCRYPTED -and $script:CoreDestinations.Count -gt 0) {
    Write-ForensicLog ''
    Write-ForensicLog "[*] Sending the collection to Forensicator Core before it is encrypted" -Level INFO -Section "UPLOAD"
    Send-ForensicatorToCore
}


################################################################################################################################
## ENCRYPTION SECTION                                       ###################################################################
###############################################################################################################################



# ---------------------------------------------------------
# New-ForensicatorArchive: zips a folder's files (paths relative to it) into $ZipPath,
# skipping $ZipPath itself. Used by -ENCRYPTED and by the upload of an unencrypted run.
# ---------------------------------------------------------
function New-ForensicatorArchive {
param([string]$ArtifactFolder, [string]$ZipPath)

# ---------------------------------------------------------
# ZIP — streaming large file support
# CreateEntryFromFile fails on files >2GB due to .NET 32-bit
# stream length limit. Stream large files manually in chunks.
# Skip compression on binary/already-compressed formats.
# ---------------------------------------------------------
@('System.IO.Compression','System.IO.Compression.FileSystem') |
    ForEach-Object { [void][Reflection.Assembly]::LoadWithPartialName($_) }

# Extensions where compression is pointless or harmful
$noCompressExtensions = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
@('.raw','.img','.dd','.vmem','.dmp','.zip','.gz','.7z',
  '.rar','.mp4','.mp3','.jpg','.jpeg','.png') |
    ForEach-Object { [void]$noCompressExtensions.Add($_) }

# Threshold above which we stream manually instead of CreateEntryFromFile
# Set to 1.8GB to stay safely under the 2GB limit
$largeFileThreshold = [long]1.8GB

Push-Location $ArtifactFolder

# -Force: without it, Get-ChildItem silently omits Hidden/System files —
# belt-and-suspenders alongside Copy-ForensicFile's own attribute
# normalization above, in case anything else ever writes a Hidden/System
# file into the output tree.
# No '*.*' filter: files without an extension (SAM, SYSTEM, $MFT...) belong in the archive too.
$FileList = Get-ChildItem -File -Recurse -Force

try{
    # Use ZipArchiveMode::Update so existing entries are preserved
    # if the zip already partially exists
    $WriteArchive = [IO.Compression.ZipFile]::Open($ZipPath, 'Update')

    foreach($File in $FileList){

        # Skip the zip file itself
        if($File.FullName -eq $ZipPath){ continue }

        $RelativePath   = (Resolve-Path -LiteralPath $File.FullName -Relative) -replace '^.\\'
        $compressionLvl = if($noCompressExtensions.Contains($File.Extension)){
                              [IO.Compression.CompressionLevel]::NoCompression
                          } else {
                              [IO.Compression.CompressionLevel]::Optimal
                          }

        try{
            if($File.Length -gt $largeFileThreshold){

                # Stream manually in 64MB chunks to bypass the 2GB limit
                Write-ForensicLog "[*] Streaming large file: $($File.Name) ($([Math]::Round($File.Length/1GB,2)) GB)" -Level INFO -Section "ARCHIVING" -Detail "Streaming large file: $($File.Name) ($([Math]::Round($File.Length/1GB,2)) GB)"

                $entry      = $WriteArchive.CreateEntry($RelativePath, $compressionLvl)
                $entryStream = $entry.Open()
                $fileStream  = [System.IO.File]::OpenRead($File.FullName)

                try{
                    $bufferSize = 64MB
                    $buffer     = [byte[]]::new($bufferSize)
                    $totalBytes = 0

                    while(($bytesRead = $fileStream.Read($buffer, 0, $buffer.Length)) -gt 0){
                        $entryStream.Write($buffer, 0, $bytesRead)
                        $totalBytes += $bytesRead

                        # Progress indicator for large files
                        $pct = [Math]::Round(($totalBytes / $File.Length) * 100, 0)
                        Write-Progress -Activity "Archiving $($File.Name)" `
                                       -Status "$pct% ($([Math]::Round($totalBytes/1MB,0)) MB / $([Math]::Round($File.Length/1MB,0)) MB)" `
                                       -PercentComplete $pct
                    }

                    Write-Progress -Activity "Archiving $($File.Name)" -Completed
                }
                finally{
                    $entryStream.Dispose()
                    $fileStream.Dispose()
                }

            }
            else{
                # Standard path for files under the threshold
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $WriteArchive,
                    $File.FullName,
                    $RelativePath,
                    $compressionLvl
                ) | Out-Null
            }
        }
        catch{
            Write-ForensicLog "$($File.FullName) could not be archived.`n$($_.Exception.Message)" -Level ERROR -Section "ARCHIVING" -Detail "$($File.FullName) could not be archived. due to error: `n$($_.Exception.Message)"
        }
    }
}
catch{
    Write-Error $_.Exception
}
finally{
    $WriteArchive.Dispose()
    Write-Progress -Activity "Archiving" -Completed -ErrorAction SilentlyContinue
}

Pop-Location
}

if($ENCRYPTED){

    Write-ForensicLog "[*] Archiving artifacts..." -Level INFO -Section "ENCRYPTION" -Detail "Archiving artifacts..."

    $ArtifactFolder = "$PSScriptRoot\$env:COMPUTERNAME"
    $ZipPath        = "$ArtifactFolder\$env:COMPUTERNAME.zip"

New-ForensicatorArchive -ArtifactFolder $ArtifactFolder -ZipPath $ZipPath

# Only the archive stays.
Push-Location $ArtifactFolder
Get-ChildItem * -Exclude *.zip -Recurse | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
Pop-Location

    Write-ForensicLog "[*] Archive complete, encrypting..." -Level INFO -Section "ENCRYPTION" -Detail "Archive complete, encrypting..."

    # ---------------------------------------------------------
    # KEY GENERATION
    # Use RNGCryptoServiceProvider instead of Get-Random
    # Get-Random uses a seeded PRNG — not suitable for key material
    # RNGCryptoServiceProvider uses the OS CSPRNG (same source as
    # CryptGenRandom) which is cryptographically strong
    # ---------------------------------------------------------
    function New-CryptoRandomPassword {
        param([int]$Length = 32)
        $chars  = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        $rng    = [System.Security.Cryptography.RNGCryptoServiceProvider]::new()
        $result = [System.Text.StringBuilder]::new($Length)
        $byte   = [byte[]]::new(1)

        while($result.Length -lt $Length){
            $rng.GetBytes($byte)
            # Discard values outside the usable range to avoid modulo bias
            if($byte[0] -lt ($chars.Length * [Math]::Floor(256 / $chars.Length))){
                [void]$result.Append($chars[$byte[0] % $chars.Length])
            }
        }
        $rng.Dispose()
        return $result.ToString()
    }

    $Password = New-CryptoRandomPassword -Length 32
    $KeyB64   = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Password))

    Write-ForensicLog "[!] ENCRYPTION KEY: $KeyB64" -Level SUCCESS -Section "ENCRYPTION" -Detail "This key is required for decryption — keep it safe!"
    "YOUR ENCRYPTION KEY IS: $KeyB64" | Out-File -Force "$PSScriptRoot\key.txt" -Encoding utf8
    Write-ForensicLog "[!] Key saved to key.txt — keep it safe" -Level INFO -Section "ENCRYPTION" -Detail "Key saved to key.txt — keep it safe"

    # ---------------------------------------------------------
    # ENCRYPT — pure .NET AES-256-CBC, no external module
    # ---------------------------------------------------------
    function Protect-FileNative {
        param(
            [string]$FilePath,
            [string]$KeyB64,
            [string]$Suffix = ".forensicator"
        )

        # Derive a 256-bit key and 128-bit IV from the password
        # using PBKDF2 (Rfc2898DeriveBytes) with a random salt
        # This is far stronger than using the raw password as a key
        $salt       = [byte[]]::new(16)
        $rng        = [System.Security.Cryptography.RNGCryptoServiceProvider]::new()
        $rng.GetBytes($salt)
        $rng.Dispose()

        $password   = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($KeyB64))
        $pbkdf2     = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
                          $password, $salt, 100000,
                          [System.Security.Cryptography.HashAlgorithmName]::SHA256
                      )
        $keyBytes   = $pbkdf2.GetBytes(32)   # AES-256
        $ivBytes    = $pbkdf2.GetBytes(16)   # AES block size
        $pbkdf2.Dispose()

        $aes            = [System.Security.Cryptography.AesManaged]::new()
        $aes.Key        = $keyBytes
        $aes.IV         = $ivBytes
        $aes.Mode       = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding    = [System.Security.Cryptography.PaddingMode]::PKCS7

        $encryptor      = $aes.CreateEncryptor()
        $outPath        = "$FilePath$Suffix"

        try{
            $inStream   = [System.IO.File]::OpenRead($FilePath)
            $outStream  = [System.IO.File]::Create($outPath)

            # Write salt at the top of the file so decryption can re-derive the key
            # Format: [16 bytes salt][encrypted data]
            $outStream.Write($salt, 0, $salt.Length)

            $cryptoStream = [System.Security.Cryptography.CryptoStream]::new(
                                $outStream,
                                $encryptor,
                                [System.Security.Cryptography.CryptoStreamMode]::Write
                            )

            $inStream.CopyTo($cryptoStream)
            $cryptoStream.FlushFinalBlock()
        }
        finally{
            if($cryptoStream){ $cryptoStream.Dispose() }
            if($outStream)   { $outStream.Dispose()    }
            if($inStream)    { $inStream.Dispose()     }
            $encryptor.Dispose()
            $aes.Dispose()
        }

        # Remove source only after confirming output was written
        if(Test-Path $outPath){
            Remove-Item $FilePath -Force
        }
    }

    # Companion decryption function — include this in your documentation
    function Unprotect-FileNative {
        param(
            [string]$FilePath,
            [string]$KeyB64,
            [string]$Suffix = ".forensicator"
        )

        if(-not $FilePath.EndsWith($Suffix)){
            Write-ForensicLog "$FilePath does not have expected suffix $Suffix" -Level ERROR -Section "DECRYPTION" -Detail "No file with suffix $Suffix found for decryption"
        }

        $outPath  = $FilePath -replace [regex]::Escape($Suffix),''
        $password = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($KeyB64))

        try{
            $inStream = [System.IO.File]::OpenRead($FilePath)

            # Read the 16-byte salt written by Protect-FileNative
            $salt = [byte[]]::new(16)
            [void]$inStream.Read($salt, 0, 16)

            $pbkdf2   = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
                            $password, $salt, 100000,
                            [System.Security.Cryptography.HashAlgorithmName]::SHA256
                        )
            $keyBytes = $pbkdf2.GetBytes(32)
            $ivBytes  = $pbkdf2.GetBytes(16)
            $pbkdf2.Dispose()

            $aes         = [System.Security.Cryptography.AesManaged]::new()
            $aes.Key     = $keyBytes
            $aes.IV      = $ivBytes
            $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
            $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7

            $decryptor    = $aes.CreateDecryptor()
            $outStream    = [System.IO.File]::Create($outPath)
            $cryptoStream = [System.Security.Cryptography.CryptoStream]::new(
                                $inStream,
                                $decryptor,
                                [System.Security.Cryptography.CryptoStreamMode]::Read
                            )
            $cryptoStream.CopyTo($outStream)
        }
        finally{
            if($cryptoStream){ $cryptoStream.Dispose() }
            if($outStream)   { $outStream.Dispose()    }
            if($inStream)    { $inStream.Dispose()     }
            if($decryptor)   { $decryptor.Dispose()    }
            if($aes)         { $aes.Dispose()          }
        }

        if(Test-Path $outPath){
            Remove-Item $FilePath -Force
        }
    }

    # ---------------------------------------------------------
    # ENCRYPT ALL ZIP FILES
    # ---------------------------------------------------------
    $FilesToEncrypt = Get-ChildItem -Path "$ArtifactFolder\*" `
                                    -Include '*.zip' `
                                    -Exclude "*forensicator*" `
                                    -Recurse -Force |
                      Where-Object { -not $_.PSIsContainer }

    foreach($file in $FilesToEncrypt){
        Write-ForensicLog "Encrypting $($file.Name)..."
        Protect-FileNative -FilePath $file.FullName -KeyB64 $KeyB64
    }

    Write-ForensicLog "[*] Encryption complete — $($FilesToEncrypt.Count) file(s) encrypted" -Level SUCCESS -Section "ENCRYPTION" -Detail "Files encrypted: $($FilesToEncrypt.Count)"
    Write-ForensicLog "[!] Key is in $PSScriptRoot\key.txt" -Level INFO -Section "ENCRYPTION"

    Set-Location $PSScriptRoot

}else{

}


################################################################################################################################
## INVESTIGATION ARCHIVE (Forensicator Core upload)  ###################################################################
################################################################################################################################

$HostFolder          = "$PSScriptRoot\$env:COMPUTERNAME"
$InvestigationFolder = "$HostFolder\investigation"
$InvestigationZip    = "$HostFolder\investigation.zip"
$ReadmePath          = "$HostFolder\Readme.txt"

if ((Test-Path $InvestigationFolder) -and (Get-ChildItem -Path $InvestigationFolder -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1)) {

    Write-ForensicLog "[*] Creating investigation archive..." -Level INFO -Section "CORE"

    try {
        if (Test-Path $InvestigationZip) {
            Remove-Item $InvestigationZip -Force
        }

        Compress-Archive -Path "$InvestigationFolder\*" -DestinationPath $InvestigationZip -CompressionLevel Optimal -ErrorAction Stop

        $InvestigationHash = (Get-FileHash -Path $InvestigationZip -Algorithm SHA256).Hash

        $ReadmeContent = @"
Forensicator Investigation Archive
===================================

Host      : $env:COMPUTERNAME
Generated : $(Get-Date -Format $ForensicatorDateFormat)
Archive   : investigation.zip
SHA256    : $InvestigationHash

───────────────────────────────────────────────
Forensicator Core

The investigation archive can be uploaded to
Forensicator Core for:

 • Log Analysis
 • IOC enrichment
 • Cross-host correlation
 • Timeline analysis
 • Case management
 • Team collaboration

Learn more:
https://docs.forensicator.io
───────────────────────────────────────────────
"@

        Set-Content -Path $ReadmePath -Value $ReadmeContent -Encoding UTF8

        Write-ForensicLog "Investigation archive created" -Level SUCCESS -Section "CORE" -Detail "Archive: $InvestigationZip | SHA256: $InvestigationHash"

        Write-Host ""
        Write-Host -ForegroundColor Cyan "Investigation archive created."
        Write-Host ""
        Write-Host -ForegroundColor Cyan "Tip: This archive can be uploaded to"
        Write-Host -ForegroundColor Cyan "Forensicator Core for automated analysis."
        Write-Host ""
    }
    catch {
        Write-ForensicLog "[!] Failed to create investigation archive: $($_.Exception.Message)" -Level ERROR -Section "CORE"
    }
}
else {
    Write-ForensicLog "[!] Skipping investigation archive — no investigation files were collected" -Level WARN -Section "CORE"
}



################################################################################################################################
## UPLOAD (-UPLOAD <NAME> or upload.enabled)  ###################################################################################
################################################################################################################################
# Runs last, once collection, analysis, reports and archives are all done. With -ENCRYPTED it
# uploads the encrypted archive and the decryption key as a text file; otherwise one zip of
# the whole <HOSTNAME> folder. A failed upload leaves everything on this host.

if (-not $ENCRYPTED -and $script:CoreDestinations.Count -gt 0) {
    Write-ForensicLog ''
    Write-ForensicLog "[*] Sending the collection to Forensicator Core" -Level INFO -Section "UPLOAD"
    Send-ForensicatorToCore
}

if ($script:UploadDestinations.Count -gt 0) {

    Write-ForensicLog ''
    Write-ForensicLog "[*] Preparing the upload" -Level INFO -Section "UPLOAD"
    $UploadFiles = @()
    $UploadKeyEntry = $null

    try {
        # A manifest left by an earlier run must not end up in this run's archive.
        Remove-Item -LiteralPath "$HostFolder\upload-manifest.json", "$HostFolder\upload-manifest.sha256" -Force -ErrorAction SilentlyContinue

        if ($ENCRYPTED) {
            $UploadFiles = @(Get-ChildItem -LiteralPath $HostFolder -Filter '*.forensicator' -File -Force -ErrorAction SilentlyContinue |
                ForEach-Object { @{ Path = $_.FullName; Name = $_.Name } })
        }
        else {
            $UploadZip = "$HostFolder\$env:COMPUTERNAME.zip"
            if (Test-Path -LiteralPath $UploadZip) { Remove-Item -LiteralPath $UploadZip -Force }
            Write-ForensicLog "[*] Archiving $HostFolder for upload" -Level INFO -Section "UPLOAD"
            New-ForensicatorArchive -ArtifactFolder $HostFolder -ZipPath $UploadZip
            if (Test-Path -LiteralPath $UploadZip) { $UploadFiles = @(@{ Path = $UploadZip; Name = "$env:COMPUTERNAME.zip" }) }
        }
        if ($UploadFiles.Count -eq 0) {
            throw "Nothing to upload: no $(if ($ENCRYPTED) { 'encrypted archive' } else { 'archive' }) in $HostFolder."
        }

        # Additional folders (disk images, application logs...), file by file, as they are.
        if ($script:UploadExtraPaths.Count -gt 0) {
            $UploadFiles = $UploadFiles + @(Get-ForensicatorUploadExtraFiles -Paths $script:UploadExtraPaths)
        }

        $UploadMetadata = Get-ForensicatorCustodyMetadata
        $SendKey = $ENCRYPTED -and $KeyB64 -and $configData.upload.upload_decryption_key -ne $false
        if ($SendKey) { $UploadMetadata.decryption_key_sha256 = Get-ForensicatorKeyFingerprint $KeyB64 }

        $UploadPrefix = Get-ForensicatorUploadPrefix -ConfigData $configData -Values @{
            case = $CASENO; hostname = $env:COMPUTERNAME; operator = $Handler
            timestamp = $LogTimestamp; date = (Get-Date -Format 'yyyy-MM-dd')
        }
        # The manifest is made and hashed here, before anything leaves the host; a copy stays
        # in $HostFolder with upload-receipt.txt.
        $UploadManifestPath = New-ForensicatorUploadManifest -Files $UploadFiles -Prefix $UploadPrefix -Metadata $UploadMetadata -OutDir $HostFolder

        if ($SendKey) {
            $UploadKeyEntry = New-ForensicatorKeyFile -KeyB64 $KeyB64 -Manifest (Read-ForensicatorUploadManifest $UploadManifestPath)
        }

        $UploadAllOk = Invoke-ForensicatorUploadSet -Destinations $script:UploadDestinations -KeyDestination $script:UploadKeyDestination `
            -ManifestPath $UploadManifestPath -KeyEntry $UploadKeyEntry
        if (-not $UploadAllOk) {
            Write-ForensicLog "[!] Not every upload succeeded; the files are still in $HostFolder$(if ($ENCRYPTED) { " and the key in $PSScriptRoot\key.txt" })" -Level ERROR -Section "UPLOAD"
            Write-ForensicLog "[!] To finish it later, without collecting again: .\Forensicator.ps1 -UPLOADONLY UPLOADONLY -UPLOAD $(($script:UploadDestinations | ForEach-Object { $_.name.ToUpper() }) -join ',')" -Level ERROR -Section "UPLOAD"
        }
    }
    catch {
        Write-ForensicLog "[!] Upload failed: $($_.Exception.Message)" -Level ERROR -Section "UPLOAD"
    }
    finally {
        if ($UploadKeyEntry) { Remove-Item -LiteralPath $UploadKeyEntry.Path -Force -ErrorAction SilentlyContinue }
    }
}

Write-ForensicLog ''

Write-ForensicLog "Summarizing Forensicator logs files" -Level INFO -Section "CORE"

#End time date stamp
$ForensicatorEndTime = Get-Date -Format $ForensicatorDateFormat

#############################################################################################################
#region   LOGGING FINALISATION
#############################################################################################################

# Save structured logs
Save-ForensicLogs

Write-ForensicLog "Done" -Level SUCCESS -Section "CORE"

Write-ForensicLog ''

Write-ForensicLog "Stoping Transcript and ending Forensicator" -Level INFO -Section "CORE"

# Stop transcript last — captures the Save-ForensicLogs output too
try{
    Stop-Transcript
}
catch{ }

Write-ForensicLog "Done - Happy Investigation" -Level SUCCESS -Section "CORE"
