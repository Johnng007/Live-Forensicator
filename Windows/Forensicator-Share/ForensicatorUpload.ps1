# Forensicator upload: sends the finished collection where it is analysed or kept.
#
# Destinations (config.json "upload.destinations", picked with -UPLOAD <NAME> or
# upload.enabled + upload.default_destinations):
#   aws         Amazon S3
#   cloudflare  Cloudflare R2 (S3 API)
#   core        a Forensicator Core installation: the findings become an Investigation and the
#               raw Windows artifacts a Host Artifacts upload, in a case (see the Core section)
# A destination with any other name sets "type" to one of the above.
#
# Only short-lived credentials are accepted, because the host they are used on may be
# compromised and whatever Forensicator holds there may be stolen:
#   aws, cloudflare  temporary credentials with a session token, made for this one collection
#                    by New-ForensicatorUploadCredential.ps1 on the analyst's machine
#   core             a collection upload token (fut_...) made on the case page in Core
# They are never read from config.json: only from FORENSICATOR_UPLOAD_<NAME>_<FIELD> (or
# FORENSICATOR_UPLOAD_<FIELD>; AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN for
# S3), or asked for, hidden, when the run starts, and kept in memory only.
#
# Plain .NET only (PowerShell 5.1 and 7); no modules or external tools.

$Script:FUTypes = @('aws', 'cloudflare', 'core')
# Credential fields that config.json must leave empty.
$Script:FUSecretFields = @('access_key_id', 'secret_access_key', 'session_token', 'upload_token', 'api_key')

function Write-FULog {
    param([string]$Message, [string]$Level = 'INFO', [string]$Detail = '')
    if (Get-Command Write-ForensicLog -ErrorAction SilentlyContinue) {
        Write-ForensicLog $Message -Level $Level -Section 'UPLOAD' -Detail $Detail
    } else {
        Write-Host "[$Level] [UPLOAD] $Message$(if ($Detail) { " | $Detail" })"
    }
}

function Get-FUProp {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties | Where-Object { $_.Name -ieq $Name } | Select-Object -First 1
    if ($null -eq $p -or $null -eq $p.Value -or ($p.Value -is [string] -and $p.Value -eq '')) { return $Default }
    return $p.Value
}

function Get-FUEnv {
    param([string[]]$Names)
    foreach ($n in $Names) {
        $v = [Environment]::GetEnvironmentVariable($n)
        if ($v) { return $v }
    }
    return $null
}

function Read-FUSecret {
    param([string]$Prompt)
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

##############################################################################
# Configuration
##############################################################################

# The destination names a run uploads to: from -UPLOAD, else upload.enabled. Empty: no upload.
function Get-ForensicatorUploadTargets {
    param($ConfigData, [string]$Requested)
    $upload = Get-FUProp $ConfigData 'upload'
    $names = @()
    if ($Requested -and $Requested -notmatch '^(?i)(upload|default|enabled|true)$') {
        $names = $Requested -split '[,;\s]+'
    } elseif ($Requested -or (Get-FUProp $upload 'enabled' $false) -eq $true) {
        $names = @(Get-FUProp $upload 'default_destinations' @())
        if (-not $names) { throw 'No destination named: use -UPLOAD AWS (or CLOUDFLARE, CORE), or set upload.default_destinations in config.json.' }
    }
    return @($names | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Select-Object -Unique)
}

# A destination's settings, with its credentials from the environment or asked for.
# Throws with an operator-facing message when something required is missing.
function Resolve-ForensicatorUploadDestination {
    param($ConfigData, [string]$Name, [switch]$NoPrompt)

    $Name = $Name.ToLowerInvariant()
    $upload = Get-FUProp $ConfigData 'upload'
    $cfg = Get-FUProp (Get-FUProp $upload 'destinations') $Name
    if ($null -eq $cfg) { throw "No destination '$Name' in config.json upload.destinations." }
    $type = (Get-FUProp $cfg 'type' $Name).ToLowerInvariant()
    if ($Script:FUTypes -notcontains $type) {
        throw "Destination '$Name': type '$type' is not supported. Forensicator uploads only to aws, cloudflare and core, the destinations that take short-lived credentials made for one collection."
    }
    # Credentials written into config.json stay on the host (and on the media Forensicator ran
    # from) long after the run, readable by whoever controls it.
    $stored = @($Script:FUSecretFields | Where-Object { Get-FUProp $cfg $_ })
    if ($stored.Count -gt 0) {
        throw "Destination '$Name': $($stored -join ', ') must not be stored in config.json. Leave it empty: $(if ($type -eq 'core') { 'make an upload token on the case page in Core' } else { 'make temporary credentials with New-ForensicatorUploadCredential.ps1 on your own machine' }), and set the lines it gives in this PowerShell window, or paste them when Forensicator asks."
    }

    # FORENSICATOR_UPLOAD_<NAME>_<FIELD>, then FORENSICATOR_UPLOAD_<FIELD>.
    $envName = ($Name -replace '[^A-Za-z0-9]', '_').ToUpperInvariant()
    $val = {
        param([string]$field, [string[]]$extraEnv = @())
        $f = $field.ToUpperInvariant()
        $e = Get-FUEnv (@("FORENSICATOR_UPLOAD_${envName}_$f", "FORENSICATOR_UPLOAD_$f") + $extraEnv)
        if ($e) { return $e }
        return Get-FUProp $cfg $field
    }
    $need = {
        param([string]$field, $value)
        if (-not $value) { throw "Destination '$Name': '$field' is not set in config.json." }
        return $value
    }
    # A credential: from the environment, else asked for (hidden).
    $secret = {
        param([string]$field, [string]$label, [string[]]$extraEnv = @())
        $f = $field.ToUpperInvariant()
        $v = Get-FUEnv (@("FORENSICATOR_UPLOAD_${envName}_$f", "FORENSICATOR_UPLOAD_$f") + $extraEnv)
        if ($v) { return $v.Trim() }
        if ($NoPrompt) { throw "Destination '$Name': $label is not set (FORENSICATOR_UPLOAD_${envName}_$f)." }
        try { $v = Read-FUSecret "Upload ($Name): $label" } catch { $v = $null }
        if (-not $v) { throw "Destination '$Name': $label was not given." }
        return $v.Trim()
    }

    $d = [ordered]@{
        name        = $Name
        type        = $type
        retries     = [int](Get-FUProp $cfg 'retries' (Get-FUProp $upload 'retries' 3))
        timeoutSec  = [int](Get-FUProp $cfg 'timeout_seconds' (Get-FUProp $upload 'timeout_seconds' 900))
    }
    switch ($type) {
        { $_ -in 'aws', 'cloudflare' } {
            $d.bucket = & $need 'bucket' (& $val 'bucket')
            $region = & $val 'region' @('AWS_REGION', 'AWS_DEFAULT_REGION')
            $endpoint = & $val 'endpoint'
            if ($type -eq 'cloudflare') {
                if (-not $endpoint) {
                    $account = & $need 'account_id' (& $val 'account_id')
                    $jur = Get-FUProp $cfg 'jurisdiction'
                    $endpoint = "https://$account.$(if ($jur) { "$jur." })r2.cloudflarestorage.com"
                }
                if (-not $region) { $region = 'auto' }
            } else {
                if (-not $region) { $region = 'us-east-1' }
                if (-not $endpoint) { $endpoint = "https://s3.$region.amazonaws.com" }
            }
            $d.endpoint = $endpoint.TrimEnd('/')
            $d.region = $region
            # Path style (endpoint/bucket/key) except for AWS, where it is virtual-hosted
            # (bucket.endpoint/key) unless the bucket name has dots (its TLS name would not match).
            $ps = Get-FUProp $cfg 'path_style'
            if ($null -eq $ps) { $ps = ($type -ne 'aws') -or $d.bucket.Contains('.') }
            $d.pathStyle = [bool]$ps
            $hint = 'from New-ForensicatorUploadCredential.ps1'
            $d.accessKeyId = & $secret 'access_key_id' "access key ID ($hint)" @('AWS_ACCESS_KEY_ID')
            $d.secretAccessKey = & $secret 'secret_access_key' "secret access key ($hint)" @('AWS_SECRET_ACCESS_KEY')
            # Long-lived keys have no session token; a temporary credential always has one.
            try { $d.sessionToken = & $secret 'session_token' "session token ($hint)" @('AWS_SESSION_TOKEN') }
            catch { $d.sessionToken = $null }
            if (-not $d.sessionToken) {
                throw "Destination '$Name' takes only temporary credentials, with a session token: long-lived keys are refused. Make them for this collection with New-ForensicatorUploadCredential.ps1 on your own machine."
            }
            $d.storageClass = Get-FUProp $cfg 'storage_class'
            $mb = [int](Get-FUProp $cfg 'part_size_mb' 64)
            if ($mb -lt 5) { $mb = 5 }
            $d.partSize = [long]$mb * 1MB
        }
        'core' {
            $d.url = (& $need 'url' (& $val 'url')).TrimEnd('/')
            # An upload token can only add data to its case, expires, and is bound to one host. An
            # API key (fk_...) is a whole Core account, so it is not accepted.
            $d.bearer = & $secret 'upload_token' 'upload token (fut_..., from Collector Upload Tokens on the case page in Core)'
            if (-not $d.bearer.StartsWith('fut_')) {
                throw "Destination '$Name': that is not an upload token (fut_...). Core API keys open the whole Core account and are not accepted; make an upload token on the case page in Core (Collector Upload Tokens > New token)."
            }
            $d.sendFindings = [bool](Get-FUProp $cfg 'send_findings' $true)
            $d.sendHostArtifacts = [bool](Get-FUProp $cfg 'send_host_artifacts' $true)
            $pin = [string](& $val 'certificate_sha256')
            $d.pin = ($pin -replace '[:\s]', '').ToUpperInvariant()
            if ($d.pin -and $d.pin -notmatch '^[0-9A-F]{64}$') { throw "Destination '$Name': certificate_sha256 must be the 64 hex digits of the server certificate's SHA-256 fingerprint." }
            if (-not $d.sendFindings -and -not $d.sendHostArtifacts) { throw "Destination '$Name': send_findings and send_host_artifacts are both false; nothing would be sent." }
            # Core parses an upload before it answers; give it longer than storage gets.
            if (-not (Get-FUProp $cfg 'timeout_seconds')) { $d.timeoutSec = [Math]::Max($d.timeoutSec, 1800) }
        }
    }

    # Encrypted transport only, unless the destination says otherwise.
    $plain = switch ($type) {
        { $_ -in 'aws', 'cloudflare' } { if ($d.endpoint -notmatch '^https://') { "its endpoint $($d.endpoint) is not HTTPS" } }
        'core' { if ($d.url -notmatch '^https://') { "its URL $($d.url) is not HTTPS" } }
    }
    if ($plain) {
        if ((Get-FUProp $cfg 'allow_insecure' $false) -ne $true) {
            throw "Destination '$Name' would send credentials and evidence unencrypted: $plain. Use HTTPS, or set ""allow_insecure"": true on it to accept that."
        }
        Write-FULog "Destination '$Name' sends credentials and evidence unencrypted ($plain); allowed by ""allow_insecure""." -Level WARN
    }
    return [pscustomobject]$d
}

# Where the files go under each destination: upload.remote_path with {case}, {hostname},
# {timestamp}, {date}, {operator} filled in; each part reduced to safe characters.
function Get-ForensicatorUploadPrefix {
    param($ConfigData, [hashtable]$Values)
    $template = [string](Get-FUProp (Get-FUProp $ConfigData 'upload') 'remote_path' 'forensicator/{case}/{hostname}/{timestamp}')
    $out = $template
    foreach ($k in $Values.Keys) {
        $v = ConvertTo-FUSafeName ([string]$Values[$k])
        $out = $out -replace [regex]::Escape("{$k}"), $v
    }
    $parts = $out -split '[\\/]+' | Where-Object { $_ -and $_ -ne '.' -and $_ -ne '..' } | ForEach-Object { ConvertTo-FUSafeName $_ }
    return ($parts -join '/')
}

# Additional evidence to upload with the collection (disk images, application logs... collected
# outside Forensicator): -UPLOADFOLDER "D:\Images,E:\Logs" plus upload.additional_folders.
# Throws when a path does not exist, so the run stops before collection.
function Get-ForensicatorUploadExtraPaths {
    param($ConfigData, [string]$Requested)
    $paths = @()
    if ($Requested) { $paths += $Requested -split '[,;]' }
    $paths += @(Get-FUProp (Get-FUProp $ConfigData 'upload') 'additional_folders' @())
    $paths = @($paths | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim().Trim('"') } | Select-Object -Unique)
    foreach ($p in $paths) {
        if (-not (Test-Path -LiteralPath $p)) { throw "Additional upload folder $p does not exist." }
    }
    return $paths
}

# The files under those paths, each named additional/<folder name>/<path inside it>. A path
# may also be a single file. Folders keep their structure; nothing is zipped or copied.
function Get-ForensicatorUploadExtraFiles {
    param([string[]]$Paths)
    $out = [Collections.Generic.List[hashtable]]::new()
    $used = @{}
    foreach ($p in $Paths) {
        $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
        $leaf = ConvertTo-FUSafeName $item.Name
        $base = $leaf; $i = 2
        while ($used.ContainsKey($base.ToLowerInvariant())) { $base = "${leaf}_$i"; $i++ }
        $used[$base.ToLowerInvariant()] = $true
        if (-not $item.PSIsContainer) {
            $out.Add(@{ Path = $item.FullName; Name = "additional/$base"; Source = $item.FullName })
            continue
        }
        $root = $item.FullName.TrimEnd('\', '/')
        foreach ($f in Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction SilentlyContinue) {
            $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
            $safe = ($rel -split '[\\/]' | ForEach-Object { ConvertTo-FUSafeName $_ }) -join '/'
            $out.Add(@{ Path = $f.FullName; Name = "additional/$base/$safe"; Source = $f.FullName })
        }
    }
    return $out.ToArray()
}

function ConvertTo-FUSafeName {
    param([string]$Value)
    $s = ($Value -replace '[^A-Za-z0-9._-]+', '_').Trim('_', '.')
    if (-not $s) { $s = 'unnamed' }
    if ($s.Length -gt 100) { $s = $s.Substring(0, 100) }
    return $s
}

##############################################################################
# Shared helpers
##############################################################################

function Initialize-FUNetwork {
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        } catch {}
    }
    try {
        if ([Net.WebRequest]::DefaultWebProxy) {
            [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials
        }
    } catch {}
}

# A certificate check that accepts exactly one certificate, by the SHA-256 of its DER bytes (the
# "SHA-256 fingerprint" browsers show), whoever issued it. Compiled once: a script block cannot
# run on the thread .NET calls the check on.
function Get-FUCertPinCallback([string]$Sha256) {
    if (-not ('ForensicatorCertPin' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class ForensicatorCertPin {
    public static RemoteCertificateValidationCallback For(string pin) {
        string want = pin.Replace(":", "").Replace(" ", "").ToUpperInvariant();
        return delegate (object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
            if (cert == null) return false;
            using (SHA256 h = SHA256.Create()) {
                return BitConverter.ToString(h.ComputeHash(cert.GetRawCertData())).Replace("-", "") == want;
            }
        };
    }
}
'@
    }
    return [ForensicatorCertPin]::For($Sha256)
}

function Get-FUHex([byte[]]$Bytes) {
    return ([BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function Get-FUSha256 {
    param([byte[]]$Bytes, [int]$Count = -1)
    if ($Count -lt 0) { $Count = $Bytes.Length }
    $h = [Security.Cryptography.SHA256]::Create()
    try { return $h.ComputeHash($Bytes, 0, $Count) } finally { $h.Dispose() }
}

function Get-FUFileSha256 {
    param([string]$Path)
    $h = [Security.Cryptography.SHA256]::Create()
    $s = [IO.File]::OpenRead($Path)
    try { return Get-FUHex $h.ComputeHash($s) } finally { $s.Dispose(); $h.Dispose() }
}

# Runs $Action up to $Tries times, waiting 5s, 10s, 20s... between tries. An exception whose
# Data['NoRetry'] is set (a 4xx answer: wrong credentials, missing bucket) is thrown at once.
function Invoke-FURetry {
    param([scriptblock]$Action, [int]$Tries, [string]$What)
    if ($Tries -lt 1) { $Tries = 1 }
    for ($i = 1; ; $i++) {
        try { return & $Action }
        catch {
            if ($_.Exception.Data['NoRetry'] -or $i -ge $Tries) { throw }
            $wait = 5 * [Math]::Pow(2, $i - 1)
            Write-FULog "$What failed ($($_.Exception.Message)); retrying in $wait s ($i/$Tries)" -Level WARN
            Start-Sleep -Seconds $wait
        }
    }
}

# PowerShell wraps exceptions from .NET method calls; find the WebException inside.
function Get-FUWebException($E) {
    while ($E -and $E -isnot [Net.WebException]) { $E = $E.InnerException }
    return $E
}

function New-FUError {
    param([string]$Message, [bool]$NoRetry = $false, [int]$Status = 0)
    $e = [Exception]::new($Message)
    $e.Data['NoRetry'] = $NoRetry
    $e.Data['Status'] = $Status
    return $e
}

function New-FUChangedError([string]$Key, [string]$Now) {
    return New-FUError "$Key changed after it was hashed for the manifest (its content now hashes to $Now). It was not uploaded: find out why it changed; a new run makes a new manifest." $true
}

function New-FUClashError([string]$Key, [string]$Where) {
    return New-FUError "$Key already exists on $Where with different content. Nothing was replaced: upload to a new remote_path." $true
}

# Copies From to To in 4 MB blocks; returns the SHA-256 (hex) of the bytes copied.
function Copy-FUHashed {
    param([IO.Stream]$From, [IO.Stream]$To, [long]$Size = -1, [string]$Label = '')
    $h = [Security.Cryptography.SHA256]::Create()
    $buf = [byte[]]::new(4MB)
    $total = [long]0; $next = [long]256MB
    try {
        while (($r = $From.Read($buf, 0, $buf.Length)) -gt 0) {
            [void]$h.TransformBlock($buf, 0, $r, $null, 0)
            $To.Write($buf, 0, $r)
            $total += $r
            if ($Label -and $Size -gt 0 -and $total -ge $next) {
                $next += 256MB
                $pct = [int](100 * $total / $Size)
                Write-Progress -Activity "Uploading $Label" -Status "$pct% ($([Math]::Round($total / 1MB)) MB / $([Math]::Round($Size / 1MB)) MB)" -PercentComplete $pct
            }
        }
        [void]$h.TransformFinalBlock([byte[]]::new(0), 0, 0)
        if ($Label) { Write-Progress -Activity "Uploading $Label" -Completed }
        return Get-FUHex $h.Hash
    } finally { $h.Dispose() }
}

# One HTTP request. Body is a byte buffer (first BodyCount bytes) or a file streamed from disk
# (its SHA-256 is computed on the way and returned as Sha256). Returns status, headers and body
# text; throws on a network error or an error status not in AllowStatus.
function Invoke-FUHttp {
    param(
        [string]$Method,
        [string]$Url,
        [hashtable]$Headers = @{},
        [byte[]]$Body,
        [int]$BodyCount = -1,
        [string]$FilePath,
        [string]$ContentType,
        [int]$TimeoutSec = 900,
        [int[]]$AllowStatus = @(),
        # A body written by a script block given the request stream, Length bytes long.
        [scriptblock]$Writer,
        [long]$Length = -1,
        # Accept the server's certificate only if its SHA-256 is this (self-signed servers).
        [string]$PinSha256
    )
    $req = [Net.HttpWebRequest][Net.WebRequest]::Create($Url)
    if ($PinSha256) { $req.ServerCertificateValidationCallback = Get-FUCertPinCallback $PinSha256 }
    $req.Method = $Method
    $req.Timeout = $TimeoutSec * 1000
    $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.AllowWriteStreamBuffering = $false
    $req.KeepAlive = $true
    $req.UserAgent = 'Live-Forensicator'
    if ($ContentType) { $req.ContentType = $ContentType }
    foreach ($k in $Headers.Keys) {
        if ($k -ieq 'Content-Type') { $req.ContentType = $Headers[$k] }
        else { $req.Headers[$k] = $Headers[$k] }
    }
    $sent = $null
    try {
        if ($Writer) {
            $req.ContentLength = $Length
            $dst = $req.GetRequestStream()
            try { & $Writer $dst } finally { $dst.Dispose() }
        } elseif ($FilePath) {
            $len = (Get-Item -LiteralPath $FilePath).Length
            $req.ContentLength = $len
            $src = [IO.File]::OpenRead($FilePath)
            try {
                $dst = $req.GetRequestStream()
                try { $sent = Copy-FUHashed $src $dst $len (Split-Path $FilePath -Leaf) } finally { $dst.Dispose() }
            } finally { $src.Dispose() }
        } elseif ($null -ne $Body -and $Method -notin 'GET', 'HEAD') {
            if ($BodyCount -lt 0) { $BodyCount = $Body.Length }
            $req.ContentLength = $BodyCount
            $dst = $req.GetRequestStream()
            try { $dst.Write($Body, 0, $BodyCount) } finally { $dst.Dispose() }
        } elseif ($Method -in 'PUT', 'POST') {
            $req.ContentLength = 0
        }
        $resp = $req.GetResponse()
    } catch {
        $we = Get-FUWebException $_.Exception
        if ($null -eq $we) { throw }
        $resp = $we.Response
        if ($null -eq $resp) { throw (New-FUError "$Method $($req.RequestUri.Host): $($we.Message)") }
    }
    try {
        $status = [int]$resp.StatusCode
        $reader = [IO.StreamReader]::new($resp.GetResponseStream())
        $text = $reader.ReadToEnd()
        $reader.Dispose()
        $result = [pscustomobject]@{ Status = $status; Headers = $resp.Headers; Body = $text; Sha256 = $sent }
    } finally { $resp.Dispose() }
    if (($status -lt 200 -or $status -ge 300) -and $AllowStatus -notcontains $status) {
        $msg = $text
        if ($text -match '<Code>([^<]+)</Code>') {
            $msg = $Matches[1]
            if ($text -match '<Message>([^<]+)</Message>') { $msg += ": $($Matches[1])" }
        }
        elseif ($text -match '^\s*\{') {
            try {
                $j = $text | ConvertFrom-Json
                if ($j.message) { $msg = "$($j.message)" } elseif ($j.error) { $msg = "$($j.error)" }
            } catch {}
        }
        if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
        $noRetry = $status -ge 400 -and $status -lt 500 -and $status -notin 408, 429
        # 501: not supported. 3xx: S3's PermanentRedirect (bucket in another region); asking again changes nothing.
        if ($status -eq 501 -or ($status -ge 300 -and $status -lt 400)) { $noRetry = $true }
        throw (New-FUError "HTTP $status from $($req.RequestUri.Host): $msg" $noRetry $status)
    }
    return $result
}

##############################################################################
# S3 (AWS, Cloudflare R2): Signature Version 4
##############################################################################

# RFC 3986 encoding as SigV4 wants it: unreserved characters kept, the rest %XX (UTF-8).
function ConvertTo-FUUriEncoded {
    param([string]$Value, [bool]$KeepSlash = $false)
    $sb = [Text.StringBuilder]::new()
    foreach ($b in [Text.Encoding]::UTF8.GetBytes($Value)) {
        $c = [char]$b
        if (($b -ge 0x41 -and $b -le 0x5A) -or ($b -ge 0x61 -and $b -le 0x7A) -or ($b -ge 0x30 -and $b -le 0x39) -or
            $c -eq '-' -or $c -eq '_' -or $c -eq '.' -or $c -eq '~' -or ($KeepSlash -and $c -eq '/')) {
            [void]$sb.Append($c)
        } else {
            [void]$sb.Append('%').Append($b.ToString('X2'))
        }
    }
    return $sb.ToString()
}

function Get-FUHmac([byte[]]$Key, [string]$Data) {
    $h = [Security.Cryptography.HMACSHA256]::new($Key)
    try { return $h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Data)) } finally { $h.Dispose() }
}

# The Authorization header for a request. $Headers holds every header to sign (with host);
# $Query maps names to (unencoded) values. Returns the header value.
function Get-FUSigV4Authorization {
    param(
        [string]$Method, [string]$CanonicalUri, [hashtable]$Query, [hashtable]$Headers,
        [string]$PayloadHash, [string]$AccessKeyId, [string]$SecretAccessKey,
        [string]$Region, [string]$AmzDate, [string]$Service = 's3'
    )
    $date = $AmzDate.Substring(0, 8)
    # Ordinal sorts: SigV4 compares bytes, and Sort-Object is culture-aware.
    $qa = [string[]]@($Query.Keys | ForEach-Object { "$(ConvertTo-FUUriEncoded $_)=$(ConvertTo-FUUriEncoded ([string]$Query[$_]))" })
    [Array]::Sort($qa, [StringComparer]::Ordinal)
    $names = [string[]]@($Headers.Keys | ForEach-Object { $_.ToLowerInvariant() })
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $lower = @{}
    foreach ($k in $Headers.Keys) { $lower[$k.ToLowerInvariant()] = (([string]$Headers[$k]).Trim() -replace '\s+', ' ') }
    $canonHeaders = ($names | ForEach-Object { "${_}:$($lower[$_])`n" }) -join ''
    $signed = $names -join ';'
    $canonical = "$Method`n$CanonicalUri`n$($qa -join '&')`n$canonHeaders`n$signed`n$PayloadHash"
    $scope = "$date/$Region/$Service/aws4_request"
    $toSign = "AWS4-HMAC-SHA256`n$AmzDate`n$scope`n$(Get-FUHex (Get-FUSha256 ([Text.Encoding]::UTF8.GetBytes($canonical))))"
    $k = Get-FUHmac ([Text.Encoding]::UTF8.GetBytes("AWS4$SecretAccessKey")) $date
    $k = Get-FUHmac $k $Region
    $k = Get-FUHmac $k $Service
    $k = Get-FUHmac $k 'aws4_request'
    $sig = Get-FUHex (Get-FUHmac $k $toSign)
    return "AWS4-HMAC-SHA256 Credential=$AccessKeyId/$scope, SignedHeaders=$signed, Signature=$sig"
}

# A signed S3 request on one object. Body: the first BodyCount bytes of Body (or none).
function Invoke-FUS3 {
    param($Dest, [string]$Method, [string]$Key, [hashtable]$Query = @{}, [byte[]]$Body, [int]$BodyCount = -1,
          [hashtable]$Extra = @{}, [int[]]$AllowStatus = @())
    if ($null -eq $Body) { $Body = [byte[]]::new(0) }
    if ($BodyCount -lt 0) { $BodyCount = $Body.Length }
    $ep = [Uri]$Dest.endpoint
    $encKey = ConvertTo-FUUriEncoded $Key $true
    if ($Dest.pathStyle) {
        $authority = $ep.Authority
        $basePath = $ep.AbsolutePath.TrimEnd('/')
        $uriPath = "$basePath/$(ConvertTo-FUUriEncoded $Dest.bucket)/$encKey"
    } else {
        $authority = "$($Dest.bucket).$($ep.Authority)"
        $uriPath = "/$encKey"
    }
    $amzDate = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture)
    $payloadHash = Get-FUHex (Get-FUSha256 $Body $BodyCount)
    $headers = @{ 'host' = $authority; 'x-amz-date' = $amzDate; 'x-amz-content-sha256' = $payloadHash }
    if ($Dest.sessionToken) { $headers['x-amz-security-token'] = $Dest.sessionToken }
    foreach ($k in $Extra.Keys) { $headers[$k] = $Extra[$k] }
    $auth = Get-FUSigV4Authorization -Method $Method -CanonicalUri $uriPath -Query $Query -Headers $headers `
        -PayloadHash $payloadHash -AccessKeyId $Dest.accessKeyId -SecretAccessKey $Dest.secretAccessKey `
        -Region $Dest.region -AmzDate $amzDate
    $send = @{}
    foreach ($k in $headers.Keys) { if ($k -ne 'host') { $send[$k] = $headers[$k] } }
    $send['Authorization'] = $auth
    $qs = ($Query.Keys | Sort-Object | ForEach-Object {
            $v = [string]$Query[$_]
            if ($v -eq '') { ConvertTo-FUUriEncoded $_ } else { "$(ConvertTo-FUUriEncoded $_)=$(ConvertTo-FUUriEncoded $v)" }
        }) -join '&'
    $url = "$($ep.Scheme)://$authority$uriPath$(if ($qs) { "?$qs" })"
    return Invoke-FUHttp -Method $Method -Url $url -Headers $send -Body $Body -BodyCount $BodyCount -TimeoutSec $Dest.timeoutSec -AllowStatus $AllowStatus
}

function Get-FUMd5Base64([byte[]]$Bytes, [int]$Count) {
    $m = [Security.Cryptography.MD5]::Create()
    try { return [Convert]::ToBase64String($m.ComputeHash($Bytes, 0, $Count)) } finally { $m.Dispose() }
}

# What the bucket holds under $Key: $null for nothing, else its size and the SHA-256
# Forensicator stored with it (x-amz-meta-sha256). 'unknown' when S3 will not say: the
# credentials may not read objects (then nothing is checked before or after upload), or may
# not list the bucket and the object is missing (If-None-Match still prevents overwriting).
function Get-FUS3Object {
    # Known: the object is known to exist (just uploaded). S3 answers 403, not 404, for a
    # missing object unless the credentials may list the whole bucket, so only a 403 on an
    # object that exists shows the credentials cannot read.
    param($Dest, [string]$Key, [switch]$Known)
    if ($Dest.noRead) { return 'unknown' }
    $r = Invoke-FURetry -Tries $Dest.retries -What "Check of $Key" -Action {
        Invoke-FUS3 -Dest $Dest -Method HEAD -Key $Key -AllowStatus @(403, 404)
    }
    if ($r.Status -eq 404) { return $null }
    if ($r.Status -eq 403) {
        if (-not $Known) { return 'unknown' }
        $Dest | Add-Member -NotePropertyName noRead -NotePropertyValue $true -Force
        Write-FULog "Destination '$($Dest.name)' does not allow reading objects: files are uploaded without checking what is already there or verifying them afterwards." -Level WARN
        return 'unknown'
    }
    return [pscustomobject]@{ Size = [long]$r.Headers['Content-Length']; Sha256 = [string]$r.Headers['x-amz-meta-sha256'] }
}

# Runs an S3 write with If-None-Match: * (refused when the object exists). A store without
# conditional writes (501) gets it again without; the check before each upload still applies.
function Invoke-FUS3Write {
    param($Dest, [scriptblock]$Request)
    $cond = if ($Dest.noConditional) { @{} } else { @{ 'if-none-match' = '*' } }
    try { return & $Request $cond }
    catch {
        if ($_.Exception.Data['Status'] -eq 501 -and -not $Dest.noConditional) {
            $Dest | Add-Member -NotePropertyName noConditional -NotePropertyValue $true -Force
            Write-FULog "Destination '$($Dest.name)' does not support conditional writes: relying on the check before each upload not to replace files." -Level WARN
            return & $Request @{}
        }
        throw
    }
}

# The upload itself: one PUT when the file fits in a part, a multipart upload otherwise. Each
# request carries its body's SHA-256 (signed) and MD5, so the store rejects damaged data; the
# whole file is hashed on the way and must match the manifest before the object is created.
function Send-FUS3Body {
    param($Dest, [string]$LocalPath, [string]$Key, [string]$Sha256, [long]$Size, [hashtable]$Meta)
    $part = [long]$Dest.partSize
    # S3 allows 10,000 parts: grow the part size for very large files.
    if ([Math]::Ceiling($Size / $part) -gt 10000) { $part = [long]([Math]::Ceiling($Size / 9999 / 1MB) * 1MB) }

    if ($Size -le $part) {
        $bytes = [IO.File]::ReadAllBytes($LocalPath)
        $now = Get-FUHex (Get-FUSha256 $bytes)
        if ($now -ne $Sha256) { throw (New-FUChangedError $Key $now) }
        $h = $Meta.Clone(); $h['content-md5'] = Get-FUMd5Base64 $bytes $bytes.Length
        [void](Invoke-FUS3Write $Dest {
            param($cond)
            $hh = $h.Clone(); foreach ($c in $cond.Keys) { $hh[$c] = $cond[$c] }
            Invoke-FURetry -Tries $Dest.retries -What "Upload of $Key" -Action {
                Invoke-FUS3 -Dest $Dest -Method PUT -Key $Key -Body $bytes -Extra $hh
            }
        })
        return
    }

    $init = Invoke-FURetry -Tries $Dest.retries -What "Start of multipart upload $Key" -Action {
        Invoke-FUS3 -Dest $Dest -Method POST -Key $Key -Query @{ uploads = '' } -Extra $Meta
    }
    if ($init.Body -notmatch '<UploadId>([^<]+)</UploadId>') { throw "No UploadId in the reply to the multipart upload of $Key." }
    $uploadId = $Matches[1]
    $etags = [Collections.Generic.List[string]]::new()
    $buffer = [byte[]]::new($part)
    $whole = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($LocalPath)
    $label = Split-Path $LocalPath -Leaf
    try {
        $n = 0; $sent = [long]0
        while ($true) {
            $read = 0
            while ($read -lt $part) {
                $r = $stream.Read($buffer, $read, $part - $read)
                if ($r -le 0) { break }
                $read += $r
            }
            if ($read -eq 0) { break }
            $n++
            [void]$whole.TransformBlock($buffer, 0, $read, $null, 0)
            $md5 = Get-FUMd5Base64 $buffer $read
            $resp = Invoke-FURetry -Tries $Dest.retries -What "Part $n of $Key" -Action {
                Invoke-FUS3 -Dest $Dest -Method PUT -Key $Key -Query @{ partNumber = "$n"; uploadId = $uploadId } `
                    -Body $buffer -BodyCount $read -Extra @{ 'content-md5' = $md5 }
            }
            $etags.Add($resp.Headers['ETag'])
            $sent += $read
            $pct = [int](100 * $sent / $Size)
            Write-Progress -Activity "Uploading $label" -Status "$pct% ($([Math]::Round($sent / 1MB)) MB / $([Math]::Round($Size / 1MB)) MB)" -PercentComplete $pct
        }
        Write-Progress -Activity "Uploading $label" -Completed
        [void]$whole.TransformFinalBlock([byte[]]::new(0), 0, 0)
        $now = Get-FUHex $whole.Hash
        if ($now -ne $Sha256) { throw (New-FUChangedError $Key $now) }
        $xml = [Text.StringBuilder]::new('<CompleteMultipartUpload>')
        for ($i = 0; $i -lt $etags.Count; $i++) {
            [void]$xml.Append("<Part><PartNumber>$($i + 1)</PartNumber><ETag>$([Security.SecurityElement]::Escape($etags[$i]))</ETag></Part>")
        }
        [void]$xml.Append('</CompleteMultipartUpload>')
        $body = [Text.Encoding]::UTF8.GetBytes($xml.ToString())
        [void](Invoke-FUS3Write $Dest {
            param($cond)
            Invoke-FURetry -Tries $Dest.retries -What "Completion of $Key" -Action {
                $r = Invoke-FUS3 -Dest $Dest -Method POST -Key $Key -Query @{ uploadId = $uploadId } -Body $body -Extra $cond
                # S3 may answer 200 and still fail: the error is then in the body.
                if ($r.Body -match '<Error>') {
                    $m = if ($r.Body -match '<Message>([^<]+)</Message>') { $Matches[1] } else { $r.Body }
                    throw "Multipart upload of $Key not completed: $m"
                }
                $r
            }
        })
    } catch {
        try { [void](Invoke-FUS3 -Dest $Dest -Method DELETE -Key $Key -Query @{ uploadId = $uploadId }) } catch {}
        throw
    } finally {
        $stream.Dispose()
        $whole.Dispose()
    }
}

# Uploads a file unless the bucket already holds it. Returns 'present' (already there,
# identical), 'verified' (uploaded, and the bucket reports the right size and SHA-256) or
# 'uploaded' (credentials cannot read back). Throws when a different object has that name.
function Send-FUS3File {
    param($Dest, [string]$LocalPath, [string]$Key, [string]$Sha256)
    $size = (Get-Item -LiteralPath $LocalPath).Length
    $where = "$($Dest.name) (bucket $($Dest.bucket))"
    $have = Get-FUS3Object $Dest $Key
    if ($have -and $have -ne 'unknown') {
        if ($have.Size -eq $size -and $have.Sha256 -eq $Sha256) { return 'present' }
        throw (New-FUClashError $Key $where)
    }
    $meta = @{ 'x-amz-meta-sha256' = $Sha256 }
    if ($Dest.storageClass) { $meta['x-amz-storage-class'] = $Dest.storageClass }
    try {
        Send-FUS3Body $Dest $LocalPath $Key $Sha256 $size $meta
    } catch {
        if ($_.Exception.Data['Status'] -ne 412) { throw }
        # The object exists now: an earlier try of ours that did arrive, or someone else's.
        $have = Get-FUS3Object $Dest $Key -Known
        if ($have -eq 'unknown') {
            Write-FULog "$Key already exists on $where; these credentials cannot read it to compare, so it was left as it is and is taken as uploaded (the recipient's check against the manifest will tell)" -Level WARN
            return 'present'
        }
        if ($have -and $have.Size -eq $size -and $have.Sha256 -eq $Sha256) { return 'present' }
        throw (New-FUClashError $Key $where)
    }
    $have = Get-FUS3Object $Dest $Key -Known
    if ($have -eq 'unknown') { return 'uploaded' }
    if (-not $have -or $have.Size -ne $size -or $have.Sha256 -ne $Sha256) {
        throw (New-FUError "Verification of $Key failed: the bucket holds $(if ($have) { "$($have.Size) bytes with SHA-256 '$($have.Sha256)'" } else { 'nothing' })." $true)
    }
    return 'verified'
}

# Checked before collection (and before a resumed upload): the endpoint answers, the bucket
# exists in that account and region, the credentials are valid and unexpired, and they may
# write to this collection's folder. A multipart upload is started under $Prefix and aborted at
# once: that takes the same permission as the upload itself (s3:PutObject; R2
# CreateMultipartUpload/AbortMultipartUpload) and leaves no object behind - nothing to delete
# with credentials that cannot delete, nothing a retention lock would keep. Throws with a
# message that names the likely cause. Other destination types are not checked here.
function Test-ForensicatorUploadDestination {
    param($Dest, [string]$Prefix)
    if ($Dest.type -notin 'aws', 'cloudflare') { return }
    Initialize-FUNetwork
    $key = "$Prefix/.forensicator-preflight-$([guid]::NewGuid().ToString('N'))"
    $where = "bucket '$($Dest.bucket)' at $($Dest.endpoint)"
    try {
        $init = Invoke-FURetry -Tries $Dest.retries -What "Check of $($Dest.name)" -Action {
            Invoke-FUS3 -Dest $Dest -Method POST -Key $key -Query @{ uploads = '' }
        }
    } catch {
        throw "Destination '$($Dest.name)', ${where}: $(Get-FUPreflightReason $_.Exception $Dest $Prefix)"
    }
    if ($init.Body -notmatch '<UploadId>([^<]+)</UploadId>') {
        throw "Destination '$($Dest.name)', ${where}: the answer to a test upload had no UploadId; is the endpoint an S3 API?"
    }
    $uploadId = $Matches[1]
    try {
        [void](Invoke-FURetry -Tries $Dest.retries -What "Cleanup of the check of $($Dest.name)" -Action {
            Invoke-FUS3 -Dest $Dest -Method DELETE -Key $key -Query @{ uploadId = $uploadId } -AllowStatus @(404)
        })
    } catch {
        Write-FULog "The check of '$($Dest.name)' could not abort its empty test upload ($key): $($_.Exception.Message). It holds no data; a lifecycle rule for incomplete multipart uploads removes it." -Level WARN
    }
    Write-FULog "[*] Destination '$($Dest.name)': $where is reachable, and these credentials may write to $Prefix/" -Level SUCCESS
}

# Why a check failed, from the S3 error code: what the operator should look at.
function Get-FUPreflightReason {
    param($Exception, $Dest, [string]$Prefix)
    $msg = $Exception.Message
    $status = [int]$Exception.Data['Status']
    $code = if ($msg -match '^HTTP \d+ from [^:]+: ([A-Za-z]+)') { $Matches[1] } else { '' }
    $hint = switch -Regex ($code) {
        '^NoSuchBucket$' {
            if ($Dest.type -eq 'cloudflare') { "the bucket does not exist in this account. Check bucket, account_id and jurisdiction in config.json." }
            else { "the bucket does not exist. Check bucket in config.json." }
            break
        }
        '^(PermanentRedirect|AuthorizationHeaderMalformed|IllegalLocationConstraintException|InvalidRegion)$' {
            "the bucket is in another region than '$($Dest.region)'. Set region in config.json to the bucket's region."
            break
        }
        '^(ExpiredToken|TokenRefreshRequired)$' {
            'the temporary credentials have expired. Make new ones with New-ForensicatorUploadCredential.ps1.'
            break
        }
        '^(InvalidAccessKeyId|SignatureDoesNotMatch|InvalidToken|InvalidSecurity|Unauthorized)$' {
            'the credentials are not valid: check that all three lines from New-ForensicatorUploadCredential.ps1 were pasted whole, for this destination, in this window.'
            break
        }
        '^AccessDenied$' {
            "these credentials may not write to $Prefix/. Make them for this run: -Case must be the run's -CASE and -HostName this computer's name ($env:COMPUTERNAME), for bucket '$($Dest.bucket)'$(if ($Dest.type -eq 'aws') { ', and -SourceIp, if used, must include the address this host goes out from' })."
            break
        }
        default {
            if ($status -eq 0) { "it could not be reached. Check that this host can reach it over HTTPS (DNS, firewall, proxy)." }
            elseif ($status -eq 301 -or $status -eq 307) { "the bucket is in another region than '$($Dest.region)'. Set region in config.json to the bucket's region." }
            elseif ($status -eq 404) { "the bucket was not found. Check bucket$(if ($Dest.type -eq 'cloudflare') { ', account_id and jurisdiction' } else { ' and region' }) in config.json." }
            elseif ($status -eq 403) { "access was refused: the credentials may be for another bucket, case or host, or expired." }
            else { 'the test upload failed.' }
        }
    }
    return "$hint ($msg)"
}

##############################################################################
# Manifest, upload set, receipt
##############################################################################

function Send-FUFile {
    param($Dest, [string]$LocalPath, [string]$Key, [string]$Sha256)
    switch ($Dest.type) {
        { $_ -in 'aws', 'cloudflare' } { return Send-FUS3File $Dest $LocalPath $Key $Sha256 }
    }
}

function Get-FUDescription($Dest) {
    switch ($Dest.type) {
        { $_ -in 'aws', 'cloudflare' } { return "$($Dest.type) bucket $($Dest.bucket)" }
    }
}

function Format-FUSize([long]$Bytes) {
    if ($Bytes -ge 1GB) { return "$([Math]::Round($Bytes / 1GB, 2)) GB" }
    if ($Bytes -ge 1MB) { return "$([Math]::Round($Bytes / 1MB, 1)) MB" }
    return "$Bytes bytes"
}

# Hashes the files and writes the manifest into $OutDir, before anything is uploaded:
#   upload-manifest.json    the collection's details and each file's name, size, SHA-256, local path
#   upload-manifest.sha256  "<sha256>  <name>" per file plus the JSON: sha256sum -c / rclone check format
# The SHA-256 of upload-manifest.sha256 is the upload's receipt. Returns the JSON's path.
function New-ForensicatorUploadManifest {
    param([object[]]$Files, [string]$Prefix, [Collections.IDictionary]$Metadata, [string]$OutDir)
    $total = ($Files | ForEach-Object { (Get-Item -LiteralPath $_.Path -Force).Length } | Measure-Object -Sum).Sum
    Write-FULog "[*] Hashing $($Files.Count) file(s), $(Format-FUSize $total), for the upload manifest" -Level INFO
    $entries = foreach ($f in $Files) {
        [ordered]@{
            name       = $f.Name
            size       = (Get-Item -LiteralPath $f.Path -Force).Length
            sha256     = Get-FUFileSha256 $f.Path
            local_path = (Get-Item -LiteralPath $f.Path -Force).FullName
        }
    }
    $m = [ordered]@{ format = 'forensicator-upload-manifest/1' }
    foreach ($k in $Metadata.Keys) { $m[$k] = $Metadata[$k] }
    $m.remote_path = $Prefix
    $m.manifest_created = (Get-Date).ToUniversalTime().ToString('o')
    $m.files = @($entries)
    $utf8 = [Text.UTF8Encoding]::new($false)
    $json = Join-Path $OutDir 'upload-manifest.json'
    $sums = Join-Path $OutDir 'upload-manifest.sha256'
    [IO.File]::WriteAllText($json, (($m | ConvertTo-Json -Depth 6) -replace "`r`n", "`n") + "`n", $utf8)
    $lines = @($entries | ForEach-Object { "$($_.sha256)  $($_.name)" }) + "$(Get-FUFileSha256 $json)  upload-manifest.json"
    [IO.File]::WriteAllText($sums, ($lines -join "`n") + "`n", $utf8)
    return $json
}

function Read-ForensicatorUploadManifest([string]$Path) {
    $m = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    # PowerShell 7 turns ISO dates into DateTime (shown in the local format): keep them as written.
    foreach ($p in $m.PSObject.Properties) {
        if ($p.Value -is [datetime]) { $p.Value = $p.Value.ToUniversalTime().ToString('o') }
    }
    return $m
}

# The decryption key as a text file (in the temp folder; the caller deletes it).
function New-ForensicatorKeyFile {
    param([string]$KeyB64, $Manifest)
    $archives = @($Manifest.files | Where-Object { $_.name -notlike 'additional/*' } | ForEach-Object { "$($_.name)  SHA256 $($_.sha256)" })
    $text = @"
Forensicator decryption key
===========================

Host       : $($Manifest.hostname)
Case       : $($Manifest.case)
Operator   : $($Manifest.operator)
Collected  : $($Manifest.collection_start_time)
Archive(s) : $($archives -join "`r`n             ")

KEY: $KeyB64

To decrypt: put the .forensicator file in a folder, run
  .\Forensicator.ps1 -DECRYPT DECRYPT
give that folder when asked, and enter the key above.
"@
    $path = Join-Path ([IO.Path]::GetTempPath()) "forensicator-key-$([guid]::NewGuid().ToString('N')).txt"
    [IO.File]::WriteAllText($path, $text, [Text.UTF8Encoding]::new($false))
    return @{ Path = $path; Name = "$($Manifest.hostname)_decryption-key.txt"; Sha256 = (Get-FUFileSha256 $path) }
}

# Fingerprint of a decryption key, kept in the manifest so a resumed upload can tell whether
# key.txt still holds this archive's key. A SHA-256 of a random 32-character key reveals nothing.
function Get-ForensicatorKeyFingerprint([string]$KeyB64) {
    return Get-FUHex (Get-FUSha256 ([Text.Encoding]::UTF8.GetBytes($KeyB64)))
}

# Uploads $Files to one destination, in order. Files marked Final (the manifest) go only once
# everything before them arrived, so upload-manifest.sha256 on a destination means complete.
function Send-FUSet {
    param($Dest, [object[]]$Files, [string]$Prefix)
    $stats = @{ verified = 0; uploaded = 0; present = 0; failed = 0 }
    $send = {
        foreach ($f in $Files) {
            $key = "$Prefix/$($f.Name)"
            if ($f.Final -and $stats.failed) {
                Write-FULog "[!] $($f.Name) not uploaded to $($Dest.name): not every file arrived" -Level ERROR
                continue
            }
            $started = Get-Date
            try {
                if (-not (Test-Path -LiteralPath $f.Path)) { throw "$($f.Path) is no longer there." }
                $st = Send-FUFile $Dest $f.Path $key $f.Sha256
                $stats[$st]++
                $secs = [Math]::Round([Math]::Max(((Get-Date) - $started).TotalSeconds, 0))
                $size = Format-FUSize (Get-Item -LiteralPath $f.Path).Length
                switch ($st) {
                    'present'  { Write-FULog "[=] $($f.Name) is already on $($Dest.name), identical; not uploaded again" -Level INFO }
                    'verified' { Write-FULog "[+] Uploaded and verified $($f.Name)" -Level SUCCESS -Detail "$size in $secs s to $($Dest.name):$key" }
                    default    { Write-FULog "[+] Uploaded $($f.Name)" -Level SUCCESS -Detail "$size in $secs s to $($Dest.name):$key; content hash checked while sending" }
                }
            } catch {
                $stats.failed++
                Write-FULog "[!] Upload of $($f.Name) to $($Dest.name) failed: $($_.Exception.Message)" -Level ERROR
            }
        }
    }
    try {
        & $send
    } catch {
        $stats.failed++
        Write-FULog "[!] Upload to $($Dest.name) failed: $($_.Exception.Message)" -Level ERROR
    }
    return $stats
}

# Uploads what a manifest lists (prepared by New-ForensicatorUploadManifest, by this run or an
# earlier one): the files, then upload-manifest.json and upload-manifest.sha256 last, then the
# decryption key ($KeyEntry) to $KeyDestination or with the files. Files already on a
# destination, identical, are skipped, so running it again resumes an interrupted upload.
# Appends each destination's outcome to upload-receipt.txt next to the manifest, and prints
# the receipt hash. Returns $true when every destination has everything.
function Invoke-ForensicatorUploadSet {
    param([object[]]$Destinations, $KeyDestination, [string]$ManifestPath, $KeyEntry)
    Initialize-FUNetwork
    $m = Read-ForensicatorUploadManifest $ManifestPath
    $dir = Split-Path $ManifestPath -Parent
    $sums = Join-Path $dir 'upload-manifest.sha256'
    $receiptLog = Join-Path $dir 'upload-receipt.txt'
    $prefix = $m.remote_path
    $receipt = Get-FUFileSha256 $sums

    # The manifest must still describe the local files: same size, and the hash of
    # upload-manifest.json must be the one in upload-manifest.sha256.
    $files = [Collections.Generic.List[hashtable]]::new()
    foreach ($e in $m.files) {
        if (-not (Test-Path -LiteralPath $e.local_path)) { throw "$($e.local_path), listed in the manifest, is missing." }
        $now = (Get-Item -LiteralPath $e.local_path -Force).Length
        if ($now -ne [long]$e.size) { throw "$($e.local_path) is $now bytes; the manifest says $($e.size). It changed after the manifest was made." }
        $files.Add(@{ Path = $e.local_path; Name = $e.name; Sha256 = $e.sha256 })
    }
    $jsonHash = Get-FUFileSha256 $ManifestPath
    if ((Get-Content -LiteralPath $sums -Raw) -notmatch "(?m)^$jsonHash  upload-manifest\.json$") {
        throw "upload-manifest.json no longer matches upload-manifest.sha256: it was edited after it was made."
    }
    $files.Add(@{ Path = $ManifestPath; Name = 'upload-manifest.json'; Sha256 = $jsonHash; Final = $true })
    $files.Add(@{ Path = $sums; Name = 'upload-manifest.sha256'; Sha256 = $receipt; Final = $true })

    $allOk = $true
    $runs = @()
    foreach ($d in $Destinations) { $runs += , @($d, $files.ToArray()) }
    if ($KeyEntry) {
        if ($KeyDestination) { $runs += , @($KeyDestination, @($KeyEntry)) }
        else { foreach ($r in $runs) { $r[1] = @($r[1]) + $KeyEntry } }
    }
    foreach ($r in $runs) {
        $d = $r[0]; $list = $r[1]
        $where = Get-FUDescription $d
        $started = (Get-Date).ToUniversalTime()
        Write-FULog "[*] Uploading $($list.Count) file(s) to $($d.name) ($where) under $prefix/" -Level INFO
        $s = Send-FUSet $d $list $prefix
        $finished = (Get-Date).ToUniversalTime()
        $ok = $s.failed -eq 0
        if (-not $ok) { $allOk = $false }
        $summary = "verified $($s.verified), uploaded $($s.uploaded), already there $($s.present), failed $($s.failed)"
        if ($ok) { Write-FULog "[+] Upload to $($d.name) complete" -Level SUCCESS -Detail "$where : $prefix/ ($summary)" }
        else { Write-FULog "[!] Upload to $($d.name) incomplete ($summary); the files are still on this host" -Level ERROR }
        $line = "{0}  {1}  {2}  {3}/  {4}  started {5}  finished {6}  ({7})  manifest sha256 {8}" -f `
            $finished.ToString('o'), $d.name, $where, $prefix, $(if ($ok) { 'COMPLETE' } else { 'INCOMPLETE' }),
            $started.ToString('o'), $finished.ToString('o'), $summary, $receipt
        try { Add-Content -LiteralPath $receiptLog -Value $line -Encoding UTF8 } catch {}
    }

    if ($allOk) {
        $bar = '=' * 78
        Write-Host ''
        Write-Host -ForegroundColor Cyan $bar
        Write-Host -ForegroundColor Cyan '  UPLOAD RECEIPT'
        Write-Host -ForegroundColor Cyan "  Manifest : $prefix/upload-manifest.sha256"
        Write-Host -ForegroundColor Cyan "             (local copy: $sums)"
        Write-Host -ForegroundColor Green "  SHA-256  : $receipt"
        Write-Host -ForegroundColor Cyan '  Confirm this value with the recipient by phone or signed email: it proves'
        Write-Host -ForegroundColor Cyan '  they received exactly the files in the manifest. Keep the manifest and'
        Write-Host -ForegroundColor Cyan "  $(Split-Path $receiptLog -Leaf) with the case records."
        Write-Host -ForegroundColor Cyan $bar
        Write-Host ''
        Write-FULog "Upload receipt: SHA-256 of upload-manifest.sha256 is $receipt" -Level SUCCESS
    }
    return $allOk
}

##############################################################################
# Forensicator Core: straight into a Core installation, through its API
##############################################################################
# Two parts, each optional (send_findings, send_host_artifacts):
#   findings        investigation.zip -> POST /api/investigations/upload: an Investigation
#   host artifacts  artifacts\WindowsArtifacts -> POST /api/host-artifacts/uploads, files of
#                   32 MB and more staged first in chunks (/api/host-artifacts/uploads/staged)
# both in the case of the upload token (fut_...): the token names it, and can upload nowhere
# else. Core needs plain data, so with -ENCRYPTED this runs before the collection is encrypted.
#
# Core hashes what it receives and returns the hashes; each is compared with the hash of the
# bytes sent. A part Core accepted is recorded in core-upload-<name>.json in the output
# folder, so a resumed upload (-UPLOADONLY) does not send it twice.

$Script:FUCoreStageBytes = 32MB
# Core's middleware cuts off request bodies above 600 MB (next.config.mjs); stay well under.
$Script:FUCoreInlineMax = 400MB

function Invoke-FUCoreApi {
    param($Dest, [string]$Method, [string]$Path, $Json, [int[]]$AllowStatus = @())
    $body = $null
    if ($null -ne $Json) { $body = [Text.UTF8Encoding]::new($false).GetBytes(($Json | ConvertTo-Json -Depth 10 -Compress)) }
    $r = Invoke-FUHttp -Method $Method -Url "$($Dest.url)$Path" -Headers @{ Authorization = "Bearer $($Dest.bearer)"; Accept = 'application/json' } `
        -Body $body -ContentType 'application/json' -TimeoutSec $Dest.timeoutSec -PinSha256 $Dest.pin -AllowStatus $AllowStatus
    $data = $null
    if ($r.Body -match '^\s*[\{\[]') { $data = $r.Body | ConvertFrom-Json }
    return [pscustomobject]@{ Status = $r.Status; Data = $data }
}

# Checked when the run starts: Core answers, the upload token is valid, its case can take
# uploads, and the token is not bound to another host.
function Test-ForensicatorCore($Dest) {
    try { $session = Get-FUCoreSession $Dest }
    catch {
        $m = $_.Exception.Message
        if ($m -match 'trust relationship|SSL|certificate|authentication failed') {
            if ($Dest.pin) { $m += ' (its certificate is not the one certificate_sha256 names)' }
            else { $m += ' (a self-signed Core certificate needs "certificate_sha256" set to its SHA-256 fingerprint)' }
        }
        throw "Destination '$($Dest.name)': Core at $($Dest.url) did not accept the upload token or did not answer: $m"
    }
    $c = $session.case
    if ($c.status -eq 'closed') { throw "Destination '$($Dest.name)': the upload token's case $(Get-FUCaseLabel $c) is closed in Core; reopen it first." }
    if ($session.singleHost -and $session.boundHostname -and $session.boundHostname -ne $env:COMPUTERNAME) {
        throw "Destination '$($Dest.name)': this upload token is bound to host $($session.boundHostname); make a new one for $env:COMPUTERNAME on the case page in Core."
    }
    Write-FULog "[*] Upload token for case $(Get-FUCaseLabel $c), valid until $(([datetime]$session.expiresAt).ToLocalTime().ToString('yyyy-MM-dd HH:mm'))" -Level INFO
}

# What the upload token allows: its case, expiry and host binding.
function Get-FUCoreSession($Dest) {
    return (Invoke-FURetry { Invoke-FUCoreApi $Dest 'GET' '/api/collector/session' } $Dest.retries 'Checking the upload token').Data
}

function Get-FUCaseLabel($Case) { return "CASE-$('{0:D4}' -f [int]$Case.caseSeq) ""$($Case.title)""" }

# A multipart/form-data POST streamed from disk. Parts: @{ Name; Value } or @{ Name; Path;
# FileName; Key }. Returns the parsed answer and the SHA-256 of each file sent, by Key.
function Invoke-FUCoreMultipart {
    param($Dest, [string]$Path, [object[]]$Parts, [string]$What)
    $enc = [Text.UTF8Encoding]::new($false)
    $boundary = '----Forensicator' + [Guid]::NewGuid().ToString('N')
    $segs = [Collections.Generic.List[object]]::new()
    $length = [long]0
    foreach ($p in $Parts) {
        if ($p.Path) {
            $fn = $p.FileName -replace '["\\\r\n]', '_'
            $head = "--$boundary`r`nContent-Disposition: form-data; name=`"$($p.Name)`"; filename=`"$fn`"`r`nContent-Type: application/octet-stream`r`n`r`n"
            $size = (Get-Item -LiteralPath $p.Path -Force).Length
        } else {
            $head = "--$boundary`r`nContent-Disposition: form-data; name=`"$($p.Name)`"`r`n`r`n$($p.Value)"
            $size = 0
        }
        $hb = $enc.GetBytes($head)
        $length += $hb.Length + $size + 2
        $segs.Add(@{ Head = $hb; Path = $p.Path; Size = $size; Key = $p.Key })
    }
    $tail = $enc.GetBytes("--$boundary--`r`n")
    $length += $tail.Length
    $hashes = @{}
    $writer = {
        param($dst)
        $hashes.Clear()
        $crlf = [byte[]](13, 10)
        foreach ($s in $segs) {
            $dst.Write($s.Head, 0, $s.Head.Length)
            if ($s.Path) {
                $src = [IO.File]::Open($s.Path, 'Open', 'Read', 'ReadWrite')
                try { $hashes[$s.Key] = Copy-FUHashed $src $dst $s.Size } finally { $src.Dispose() }
            }
            $dst.Write($crlf, 0, 2)
        }
        $dst.Write($tail, 0, $tail.Length)
    }
    $r = Invoke-FURetry {
        Invoke-FUHttp -Method 'POST' -Url "$($Dest.url)$Path" -Headers @{ Authorization = "Bearer $($Dest.bearer)"; Accept = 'application/json' } `
            -ContentType "multipart/form-data; boundary=$boundary" -Writer $writer -Length $length -TimeoutSec $Dest.timeoutSec -PinSha256 $Dest.pin
    } $Dest.retries $What
    return [pscustomobject]@{ Data = ($r.Body | ConvertFrom-Json); Hashes = $hashes }
}

# One large file into Core's staging area, in the chunk size Core asks for. Returns the staged
# id and the SHA-256 of what was sent.
function Send-FUCoreStaged {
    param($Dest, [string]$LocalPath, [string]$RelPath)
    $size = (Get-Item -LiteralPath $LocalPath -Force).Length
    $init = (Invoke-FURetry { Invoke-FUCoreApi $Dest 'POST' '/api/host-artifacts/uploads/staged/init' @{ filename = $RelPath; totalBytes = $size } } $Dest.retries "Staging $RelPath").Data
    $id = $init.stagedId
    $chunk = [int]$init.chunkSize
    if ($chunk -le 0 -or $chunk -gt 256MB) { $chunk = 32MB }
    $buf = [byte[]]::new($chunk)
    $h = [Security.Cryptography.SHA256]::Create()
    $src = [IO.File]::Open($LocalPath, 'Open', 'Read', 'ReadWrite')
    try {
        $offset = [long]0
        while ($offset -lt $size) {
            [void]$src.Seek($offset, 'Begin')
            $n = 0
            while ($n -lt $chunk -and ($r = $src.Read($buf, $n, $chunk - $n)) -gt 0) { $n += $r }
            if ($n -eq 0) { throw (New-FUError "$RelPath became shorter while it was uploaded." $true) }
            $at = $offset
            $res = Invoke-FURetry {
                Invoke-FUHttp -Method 'PUT' -Url "$($Dest.url)/api/host-artifacts/uploads/staged/$id/chunk?offset=$at" `
                    -Headers @{ Authorization = "Bearer $($Dest.bearer)" } -Body $buf -BodyCount $n -ContentType 'application/octet-stream' `
                    -TimeoutSec $Dest.timeoutSec -PinSha256 $Dest.pin -AllowStatus @(409)
            } $Dest.retries "Uploading $RelPath at $(Format-FUSize $at)"
            if ($res.Status -eq 409) {
                # Core already has this chunk when an earlier try's answer was lost.
                $j = $res.Body | ConvertFrom-Json
                if ($j.error -ne 'offset_mismatch' -or [long]$j.expectedOffset -ne $at + $n) {
                    throw (New-FUError "Core refused a chunk of ${RelPath}: $($res.Body)" $true)
                }
            }
            [void]$h.TransformBlock($buf, 0, $n, $null, 0)
            $offset += $n
            $pct = [int](100 * $offset / $size)
            Write-Progress -Activity "Uploading $RelPath to Core" -Status "$pct% ($([Math]::Round($offset / 1MB)) MB / $([Math]::Round($size / 1MB)) MB)" -PercentComplete $pct
        }
        Write-Progress -Activity "Uploading $RelPath to Core" -Completed
        [void]$h.TransformFinalBlock([byte[]]::new(0), 0, 0)
        $sha = Get-FUHex $h.Hash
    } finally { $src.Dispose(); $h.Dispose() }
    [void](Invoke-FURetry { Invoke-FUCoreApi $Dest 'POST' "/api/host-artifacts/uploads/staged/$id/complete" } $Dest.retries "Finishing $RelPath")
    return @{ Id = $id; Sha256 = $sha }
}

function Get-FUCoreStatePath([string]$HostFolder, $Dest) {
    return Join-Path $HostFolder "core-upload-$(ConvertTo-FUSafeName $Dest.name).json"
}

function Read-FUCoreState([string]$HostFolder, $Dest) {
    $p = Get-FUCoreStatePath $HostFolder $Dest
    $s = $null
    if (Test-Path -LiteralPath $p) { try { $s = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json } catch {} }
    # A record of another Core installation does not count.
    if ($s -and $s.url -ne $Dest.url) { $s = $null }
    $state = [ordered]@{ format = 'forensicator-core-upload/1'; url = $Dest.url; case_id = $null; case = $null; findings = $null; host_artifacts = $null }
    if ($s) { foreach ($k in 'case_id', 'case', 'findings', 'host_artifacts') { $state[$k] = $s.$k } }
    return $state
}

function Save-FUCoreState([string]$HostFolder, $Dest, $State) {
    $json = ($State | ConvertTo-Json -Depth 6) -replace "`r`n", "`n"
    [IO.File]::WriteAllText((Get-FUCoreStatePath $HostFolder $Dest), $json, [Text.UTF8Encoding]::new($false))
}

# Hive transaction logs, SQLite -wal/-shm, the $J metadata and the collection manifest: Core
# reads these from the form itself, never from staging.
function Test-FUCoreInlineOnly([string]$RelPath) {
    return $RelPath -match '(?i)(\.log[12]|-wal|-shm)$|(^|/)usnjournal_metadata\.txt$|/CollectionManifest/'
}

# Sends what the destination asks for from a finished collection in $HostFolder. $Case:
# reference, title, hostname, operator. $Metadata: the chain-of-custody record (stored with the
# investigation). Returns $true when every part is in Core.
function Invoke-ForensicatorCoreUpload {
    param($Dest, [string]$HostFolder, [hashtable]$Case, $Metadata)
    Initialize-FUNetwork
    $where = "Core $($Dest.url)"
    $ok = $true
    $state = Read-FUCoreState $HostFolder $Dest
    try {
        # The token names the case. A resumed upload (perhaps with a new token, the first one
        # having expired) must go on in the case the earlier parts went to.
        $c = (Get-FUCoreSession $Dest).case
        $caseId = $c.id
        if ($state.case_id -and $state.case_id -ne $c.id -and ($state.findings -or $state.host_artifacts)) {
            throw "the earlier parts of this upload went to case $($state.case), but this upload token is for $(Get-FUCaseLabel $c). Make the token on $($state.case)'s page."
        }
        $state.case_id = $c.id
        $state.case = Get-FUCaseLabel $c
        Save-FUCoreState $HostFolder $Dest $state
        Write-FULog "[*] Uploading to $where, case $($state.case)" -Level INFO
    } catch {
        Write-FULog "[!] Nothing uploaded to ${where}: $($_.Exception.Message)" -Level ERROR
        return $false
    }

    # -- Findings: investigation.zip -> an Investigation --
    if ($Dest.sendFindings) {
        $tmpZip = $null
        try {
            if ($state.findings -and $state.findings.investigation_id) {
                Write-FULog "[=] The findings are already in Core: $($Dest.url)$($state.findings.url)" -Level INFO
            } else {
                $zip = Join-Path $HostFolder 'investigation.zip'
                if (-not (Test-Path -LiteralPath $zip)) {
                    $inv = Join-Path $HostFolder 'investigation'
                    if (-not (Get-ChildItem -LiteralPath $inv -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 1)) {
                        throw "no findings to send: $inv is empty or missing."
                    }
                    $tmpZip = Join-Path ([IO.Path]::GetTempPath()) "forensicator-investigation-$([Guid]::NewGuid().ToString('N')).zip"
                    Compress-Archive -Path (Join-Path $inv '*') -DestinationPath $tmpZip -CompressionLevel Optimal -ErrorAction Stop
                    $zip = $tmpZip
                }
                $zipSize = (Get-Item -LiteralPath $zip).Length
                if ($zipSize -gt 100MB) { throw "investigation.zip is $(Format-FUSize $zipSize); Core takes at most 100 MB per investigation." }
                $parts = @(
                    @{ Name = 'caseId'; Value = $caseId },
                    @{ Name = 'hostname'; Value = $Case.hostname },
                    @{ Name = 'metadata'; Value = ($Metadata | ConvertTo-Json -Depth 6 -Compress) },
                    @{ Name = 'file'; Path = $zip; FileName = "$($Case.hostname)-investigation.zip"; Key = 'zip' }
                )
                $t0 = Get-Date
                $res = Invoke-FUCoreMultipart -Dest $Dest -Path '/api/investigations/upload' -Parts $parts -What "Uploading the findings to $where"
                $i = $res.Data.investigation
                if (-not $i.id) { throw "Core did not return an investigation: $($res.Data | ConvertTo-Json -Compress -Depth 3)" }
                if ("$($i.archive_sha256)" -ne $res.Hashes['zip']) {
                    throw "Core stored the findings as investigation $($i.id), but its SHA-256 $($i.archive_sha256) is not that of what was sent ($($res.Hashes['zip'])). Check it in Core and delete it if it is damaged."
                }
                $state.findings = [ordered]@{
                    investigation_id = $i.id; url = $i.url; archive_sha256 = $i.archive_sha256
                    finding_count = $i.finding_count; uploaded = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                }
                Save-FUCoreState $HostFolder $Dest $state
                $secs = [int]((Get-Date) - $t0).TotalSeconds
                Write-FULog "[+] Findings uploaded and verified: $($i.finding_count) findings in investigation $($Dest.url)$($i.url)" -Level SUCCESS -Detail "SHA-256 $($i.archive_sha256), $(Format-FUSize $zipSize) in $secs s"
                $warn = @($res.Data.enrichment.warnings)
                if ($warn.Count -gt 0 -and $warn[0]) { Write-FULog "[!] Core's notes on the findings: $($warn -join '; ')" -Level WARN }
            }
        } catch {
            $ok = $false
            Write-FULog "[!] Findings not uploaded to ${where}: $($_.Exception.Message)" -Level ERROR
        } finally {
            if ($tmpZip) { Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue }
        }
    }

    # -- Host artifacts: artifacts\WindowsArtifacts -> a Host Artifacts upload --
    if ($Dest.sendHostArtifacts) {
        try {
            $root = Join-Path $HostFolder 'artifacts'
            $wa = Join-Path $root 'WindowsArtifacts'
            if ($state.host_artifacts -and $state.host_artifacts.upload_id) {
                Write-FULog "[=] The host artifacts are already in Core (upload $($state.host_artifacts.upload_id))" -Level INFO
            } elseif (-not (Test-Path -LiteralPath $wa)) {
                Write-FULog "[=] No raw Windows artifacts to send to Core (collected with -WINARTIFACTS)" -Level INFO
            } else {
                $rootFull = (Get-Item -LiteralPath $root -Force).FullName.TrimEnd('\', '/')
                $files = @(Get-ChildItem -LiteralPath $wa -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    $rel = $_.FullName.Substring($rootFull.Length + 1) -replace '\\', '/'
                    [pscustomobject]@{ Path = $_.FullName; Rel = $rel; Size = $_.Length; Stage = $false }
                })
                if ($files.Count -eq 0) { throw "$wa is empty." }
                # Large files go through staging; then the largest others, until the form is small.
                $canStage = { param($f) $f.Size -gt 0 -and -not (Test-FUCoreInlineOnly $f.Rel) }
                foreach ($f in $files) { if ($f.Size -ge $Script:FUCoreStageBytes -and (& $canStage $f)) { $f.Stage = $true } }
                $inline = ($files | Where-Object { -not $_.Stage } | Measure-Object Size -Sum).Sum
                foreach ($f in ($files | Where-Object { -not $_.Stage } | Sort-Object Size -Descending)) {
                    if ($inline -le $Script:FUCoreInlineMax) { break }
                    if (& $canStage $f) { $f.Stage = $true; $inline -= $f.Size }
                }
                if ($inline -gt $Script:FUCoreInlineMax) { throw "the files Core must receive in one request add up to $(Format-FUSize $inline), over the $(Format-FUSize $Script:FUCoreInlineMax) it can take." }
                $total = ($files | Measure-Object Size -Sum).Sum
                Write-FULog "[*] Sending $($files.Count) raw artifact files ($(Format-FUSize $total)) to $where" -Level INFO

                $t0 = Get-Date
                $local = @{}
                $parts = [Collections.Generic.List[object]]::new()
                $parts.Add(@{ Name = 'caseId'; Value = $caseId })
                $parts.Add(@{ Name = 'hostname'; Value = $Case.hostname })
                $parts.Add(@{ Name = 'notes'; Value = "Live Forensicator $($Metadata.collector_version) collection from $($Case.hostname), case $($Case.reference), operator $($Case.operator), collected $($Metadata.collection_start_time) to $($Metadata.collection_end_time)." })
                foreach ($f in ($files | Where-Object Stage)) {
                    $st = Send-FUCoreStaged -Dest $Dest -LocalPath $f.Path -RelPath $f.Rel
                    $local[$f.Rel] = $st.Sha256
                    $parts.Add(@{ Name = 'cfStagedId'; Value = $st.Id })
                    $parts.Add(@{ Name = 'cfStagedPath'; Value = $f.Rel })
                }
                $n = 0
                foreach ($f in ($files | Where-Object { -not $_.Stage })) {
                    $n++
                    $parts.Add(@{ Name = 'cf'; Path = $f.Path; FileName = (Split-Path $f.Path -Leaf); Key = $f.Rel })
                    $parts.Add(@{ Name = 'cfPath'; Value = $f.Rel })
                }
                $res = Invoke-FUCoreMultipart -Dest $Dest -Path '/api/host-artifacts/uploads' -Parts $parts.ToArray() -What "Uploading the host artifacts to $where"
                foreach ($k in $res.Hashes.Keys) { $local[$k] = $res.Hashes[$k] }
                $u = $res.Data.upload
                if (-not $u.id) { throw "Core did not return an upload: $($res.Data | ConvertTo-Json -Compress -Depth 3)" }

                # Core's hash of each file it kept (the others are companions or have no parser).
                $bad = @(); $integrity = @{}
                foreach ($cf in @($u.files)) {
                    if ($local.ContainsKey($cf.filename) -and $local[$cf.filename] -ne "$($cf.sha256)") { $bad += $cf.filename }
                    if ($cf.integrityStatus) { $integrity["$($cf.integrityStatus)"] = 1 + [int]$integrity["$($cf.integrityStatus)"] }
                }
                $state.host_artifacts = [ordered]@{
                    upload_id = $u.id; files_sent = $files.Count; files_parsed = @($u.files).Count
                    uploaded = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                }
                Save-FUCoreState $HostFolder $Dest $state
                if ($bad.Count -gt 0) {
                    throw "Core stored upload $($u.id), but $($bad.Count) file(s) hash differently there than what was sent: $(($bad | Select-Object -First 5) -join ', '). Check the upload in Core."
                }
                $secs = [int]((Get-Date) - $t0).TotalSeconds
                Write-FULog "[+] Host artifacts uploaded and verified: $(@($u.files).Count) files queued for parsing in Core" -Level SUCCESS -Detail "upload $($u.id), $(Format-FUSize $total) in $secs s; $($files.Count - @($u.files).Count) companion or unparsed files"
                if ($integrity['mismatch']) {
                    Write-FULog "[!] Core reports $($integrity['mismatch']) file(s) that differ from the collection manifest made when they were collected; see the upload's integrity column in Core" -Level WARN
                } elseif ($integrity['verified']) {
                    Write-FULog "[+] Core matched $($integrity['verified']) file(s) against the collection manifest" -Level SUCCESS
                }
            }
        } catch {
            $ok = $false
            Write-FULog "[!] Host artifacts not uploaded to ${where}: $($_.Exception.Message)" -Level ERROR
        }
    }
    return $ok
}
