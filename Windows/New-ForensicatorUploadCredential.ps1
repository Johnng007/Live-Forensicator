<#
.SYNOPSIS
    Makes short-lived credentials for ONE collection's upload: S3/R2 credentials limited to its
    folder, or a Forensicator Core upload token limited to its case and host.

.DESCRIPTION
    Run this on your own machine, never on the host being collected. It uses your long-lived
    credentials to make temporary ones that:
      * expire after -Minutes,
      * can only write (and read back, to verify) under the collection's own folder,
        forensicator/<case>/<HOSTNAME>/ by default, and nothing else in the bucket,
      * cannot delete anything (AWS; R2 where its API allows, see below).
    Paste the printed lines into the PowerShell window on the host before running
    Forensicator. A host that turns out to be compromised then exposes only credentials that
    can add to its own folder, for a few hours.

    aws         AWS STS AssumeRole with a session policy. Needs a role that may write to the
                bucket and that your credentials may assume (see README, "Credentials for one
                collection"). Your credentials: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
                (/ AWS_SESSION_TOKEN), or asked for.
    cloudflare  R2 temporary access credentials (Cloudflare API). Needs a Cloudflare API token
                (CLOUDFLARE_API_TOKEN, or asked for) and the Access Key ID of an R2 API token
                with Object Read & Write on the bucket (-ParentAccessKeyId); the temporary
                credentials cannot do more than that token.
    core        A Forensicator Core upload token (the same as Collector Upload Tokens > New token
                on the case page): it can only add findings and host artifacts to one case, is
                bound to -HostName from the start, and expires. Needs your Core API key
                (FORENSICATOR_CORE_API_KEY, or asked for); it stays on your machine.

.EXAMPLE
    .\New-ForensicatorUploadCredential.ps1 -Provider cloudflare -Bucket evidence -AccountId 0123abcd... `
        -ParentAccessKeyId 9f8e... -Case IR-2026-031 -HostName WS-FIN-022 -Minutes 240

.EXAMPLE
    .\New-ForensicatorUploadCredential.ps1 -Provider aws -Bucket acme-evidence -Region eu-west-1 `
        -RoleArn arn:aws:iam::123456789012:role/ForensicatorUpload -Case IR-2026-031 -HostName WS-FIN-022 `
        -SourceIp 203.0.113.0/24

.EXAMPLE
    .\New-ForensicatorUploadCredential.ps1 -Provider core -CoreUrl https://core.example.com `
        -Case IR-2026-031 -HostName WS-FIN-022 -Minutes 480
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('aws', 'cloudflare', 'core')][string]$Provider,
    # aws, cloudflare: the bucket.
    [string]$Bucket,
    # The run's -CASE, exactly as it will be typed there. For core: the title of the Core case
    # the token is for, unless -CoreCase names it.
    [Parameter(Mandatory)][string]$Case,
    # The host's computer name (Forensicator uses $env:COMPUTERNAME, upper case).
    [Parameter(Mandatory)][string]$HostName,
    [string]$Operator,
    # How long the credentials last. They must outlive the whole run: collection, analysis and
    # upload. AWS caps this at the role's maximum session duration (1 hour unless raised).
    [ValidateRange(15, 10080)][int]$Minutes = 240,
    # upload.remote_path; read from -ConfigPath when given.
    [string]$RemotePath = 'forensicator/{case}/{hostname}/{timestamp}',
    [string]$ConfigPath,
    # The destination's name in config.json, for the variable names printed.
    [string]$Destination,
    # No reading back: uploads are not checked before or verified after (see README).
    [switch]$WriteOnly,

    # aws
    [string]$RoleArn,
    [string]$Region = 'us-east-1',
    # Addresses the host uploads from (CIDR); the credentials work from nowhere else.
    [string[]]$SourceIp,
    [string]$StsEndpoint,

    # cloudflare
    [string]$AccountId,
    [string]$ParentAccessKeyId,
    [string]$Jurisdiction,
    [string]$CloudflareApi = 'https://api.cloudflare.com/client/v4',

    # core
    [string]$CoreUrl,
    # Core's case number (CASE-0012, or 12) or id; without it, the open case titled -Case.
    [string]$CoreCase,
    # Create the case (titled -Case) when Core has no open case with that title.
    [switch]$CreateCase,
    # SHA-256 fingerprint of a self-signed Core certificate.
    [string]$CertificateSha256
)

$ErrorActionPreference = 'Stop'
trap { Write-Host "No credentials made: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
. (Join-Path $PSScriptRoot 'Forensicator-Share\ForensicatorUpload.ps1')
Initialize-FUNetwork

function Read-Plain([string]$Prompt) { $v = Read-FUSecret $Prompt; if (-not $v) { throw "$Prompt was not given." }; return $v }

if ($ConfigPath) {
    $cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    $rp = Get-FUProp (Get-FUProp $cfg 'upload') 'remote_path'
    if ($rp) { $RemotePath = $rp }
}
if (-not $Destination) { $Destination = $Provider }
$HostName = $HostName.ToUpperInvariant()
if ($ConfigPath) {
    # Core's address and certificate from the destination's settings, unless given here.
    $dc = Get-FUProp (Get-FUProp (Get-FUProp $cfg 'upload') 'destinations') $Destination
    if (-not $CoreUrl) { $CoreUrl = Get-FUProp $dc 'url' }
    if (-not $CertificateSha256) { $CertificateSha256 = Get-FUProp $dc 'certificate_sha256' }
}
if ($Provider -ne 'core' -and -not $Bucket) { throw "-Bucket is required for $Provider." }

# The fixed start of remote_path: the parts Forensicator fills in from values known now.
$prefix = $null
if ($Provider -ne 'core') {
$values = @{ case = $Case; hostname = $HostName }
if ($Operator) { $values.operator = $Operator }
$parts = @()
foreach ($p in ($RemotePath -split '[\\/]+' | Where-Object { $_ -and $_ -ne '.' -and $_ -ne '..' })) {
    foreach ($k in $values.Keys) { $p = $p -replace [regex]::Escape("{$k}"), (ConvertTo-FUSafeName $values[$k]) }
    if ($p -match '\{') { break }
    $parts += ConvertTo-FUSafeName $p
}
if ($parts.Count -eq 0) {
    throw "remote_path '$RemotePath' starts with a value only known during the run, so the credentials cannot be limited to one collection. Start it with fixed parts, e.g. forensicator/{case}/{hostname}/{timestamp}."
}
$prefix = ($parts -join '/') + '/'
if ($parts -notcontains (ConvertTo-FUSafeName $HostName)) {
    Write-Warning "remote_path '$RemotePath' has no {hostname} before its first run-time value: these credentials cover $prefix, which other hosts of the case may share."
}
}

$expires = $null
if ($Provider -eq 'core') {
    if (-not $CoreUrl) { throw '-CoreUrl is required for core (or -ConfigPath with the destination''s url).' }
    $url = $CoreUrl.TrimEnd('/')
    $pin = ($CertificateSha256 -replace '[:\s]', '').ToUpperInvariant()
    $key = Get-FUEnv @('FORENSICATOR_CORE_API_KEY'); if (-not $key) { $key = Read-Plain 'Your Core API key (fk_...)' }
    $api = {
        param([string]$Method, [string]$Path, $Json)
        $b = $null
        if ($null -ne $Json) { $b = [Text.UTF8Encoding]::new($false).GetBytes(($Json | ConvertTo-Json -Compress)) }
        $r = Invoke-FUHttp -Method $Method -Url "$url$Path" -Headers @{ Authorization = "Bearer $key"; Accept = 'application/json' } `
            -Body $b -ContentType 'application/json' -TimeoutSec 120 -PinSha256 $pin
        return $r.Body | ConvertFrom-Json
    }
    $cases = @((& $api 'GET' '/api/cases').cases)
    if ($CoreCase) {
        $seq = $null
        if ($CoreCase -match '^(?i)(CASE-?)?0*(\d+)$') { $seq = [int]$Matches[2] }
        $c = $cases | Where-Object { $_.id -eq $CoreCase -or ($null -ne $seq -and [int]$_.caseSeq -eq $seq) } | Select-Object -First 1
        if (-not $c) { throw "Core has no case $CoreCase (archived cases cannot take uploads)." }
    } else {
        $c = $cases | Where-Object { $_.title -ieq $Case -and $_.status -ne 'closed' } | Select-Object -First 1
        if (-not $c) {
            if (-not $CreateCase) { throw "Core has no open case titled '$Case'. Name it with -CoreCase CASE-0012, or add -CreateCase to create it." }
            $c = (& $api 'POST' '/api/cases' @{ title = $Case; description = 'Created by New-ForensicatorUploadCredential.ps1 for a Live Forensicator collection.'; tags = @('forensicator') }).case
        }
    }
    $label = 'CASE-{0:D4} "{1}"' -f [int]$c.caseSeq, $c.title
    if ($c.status -eq 'closed') { throw "Core case $label is closed; reopen it first." }
    $hours = [int][Math]::Min(168, [Math]::Max(1, [Math]::Ceiling($Minutes / 60)))
    $t = & $api 'POST' "/api/cases/$($c.id)/upload-tokens" @{ label = "$HostName collection"; expiresInHours = $hours; singleHost = $true; hostname = $HostName }
    $out = @{ upload_token = $t.rawToken }
    $expires = [datetime]$t.token.expiresAt
    $what = "add findings and host artifacts to $label, from host $HostName only; nothing else in Core"
}
elseif ($Provider -eq 'aws') {
    if (-not $RoleArn) { throw '-RoleArn is required for aws: the role the temporary credentials are made from.' }
    $ak = Get-FUEnv @('AWS_ACCESS_KEY_ID'); if (-not $ak) { $ak = Read-Plain 'Your AWS access key ID' }
    $sk = Get-FUEnv @('AWS_SECRET_ACCESS_KEY'); if (-not $sk) { $sk = Read-Plain 'Your AWS secret access key' }
    $st = Get-FUEnv @('AWS_SESSION_TOKEN')

    $objects = "arn:aws:s3:::$Bucket/$prefix*"
    $cond = $null
    if ($SourceIp) { $cond = @{ IpAddress = @{ 'aws:SourceIp' = @($SourceIp) } } }
    $write = [ordered]@{ Effect = 'Allow'; Action = @('s3:PutObject', 's3:AbortMultipartUpload'); Resource = $objects }
    $statements = @($write)
    if (-not $WriteOnly) {
        $statements += [ordered]@{ Effect = 'Allow'; Action = @('s3:GetObject'); Resource = $objects }
    }
    if ($cond) { foreach ($s in $statements) { $s.Condition = $cond } }
    $policy = [ordered]@{ Version = '2012-10-17'; Statement = $statements } | ConvertTo-Json -Depth 8 -Compress

    $endpoint = if ($StsEndpoint) { $StsEndpoint.TrimEnd('/') } else { "https://sts.$Region.amazonaws.com" }
    $session = ConvertTo-FUSafeName "forensicator-$Case-$HostName"
    if ($session.Length -gt 64) { $session = $session.Substring(0, 64) }
    $form = [ordered]@{
        Action = 'AssumeRole'; Version = '2011-06-15'; RoleArn = $RoleArn; RoleSessionName = $session
        DurationSeconds = [string]($Minutes * 60); Policy = $policy
    }
    $body = [Text.Encoding]::UTF8.GetBytes((($form.Keys | ForEach-Object { "$_=$([Uri]::EscapeDataString($form[$_]))" }) -join '&'))
    $amzDate = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture)
    $uri = [Uri]$endpoint
    $headers = @{ 'host' = $uri.Authority; 'x-amz-date' = $amzDate; 'content-type' = 'application/x-www-form-urlencoded; charset=utf-8' }
    if ($st) { $headers['x-amz-security-token'] = $st }
    $auth = Get-FUSigV4Authorization -Method 'POST' -CanonicalUri '/' -Query @{} -Headers $headers `
        -PayloadHash (Get-FUHex (Get-FUSha256 $body)) -AccessKeyId $ak -SecretAccessKey $sk -Region $Region -AmzDate $amzDate -Service 'sts'
    $send = @{ 'x-amz-date' = $amzDate; Authorization = $auth; 'Content-Type' = $headers['content-type'] }
    if ($st) { $send['x-amz-security-token'] = $st }
    $r = Invoke-FUHttp -Method 'POST' -Url "$endpoint/" -Headers $send -Body $body -TimeoutSec 60
    $c = ([xml]$r.Body).AssumeRoleResponse.AssumeRoleResult.Credentials
    $out = @{ access_key_id = $c.AccessKeyId; secret_access_key = $c.SecretAccessKey; session_token = $c.SessionToken }
    $expires = [datetime]$c.Expiration
    $what = "s3:PutObject$(if (-not $WriteOnly) { ', s3:GetObject' }) on $Bucket/$prefix* (no delete, no listing)$(if ($SourceIp) { ", only from $($SourceIp -join ', ')" })"
}
else {
    if (-not $AccountId) { throw '-AccountId is required for cloudflare.' }
    if (-not $ParentAccessKeyId) { throw '-ParentAccessKeyId is required for cloudflare: the Access Key ID of an R2 API token with Object Read & Write on the bucket.' }
    if ($SourceIp) { Write-Warning 'R2 temporary credentials cannot be limited by address; -SourceIp is ignored. Use a WAF rule on the bucket if you need that.' }
    $cf = Get-FUEnv @('CLOUDFLARE_API_TOKEN'); if (-not $cf) { $cf = Read-Plain 'Cloudflare API token' }
    $h = @{ Authorization = "Bearer $cf"; 'Content-Type' = 'application/json' }
    if ($Jurisdiction) { $h['cf-r2-jurisdiction'] = $Jurisdiction }
    $url = "$($CloudflareApi.TrimEnd('/'))/accounts/$AccountId/r2/temp-access-credentials"
    $base = [ordered]@{ bucket = $Bucket; parentAccessKeyId = $ParentAccessKeyId; prefixes = @($prefix); ttlSeconds = $Minutes * 60 }

    # Exact actions, without delete. Cloudflare's documentation says the API may not take
    # "actions" yet; when it refuses them, fall back to object-read-write, which can delete.
    $actions = @('PutObject', 'CreateMultipartUpload', 'UploadPart', 'CompleteMultipartUpload', 'AbortMultipartUpload')
    if (-not $WriteOnly) { $actions += @('HeadObject', 'GetObject') }
    $req = [ordered]@{}; foreach ($k in $base.Keys) { $req[$k] = $base[$k] }; $req.actions = $actions
    $what = "$($actions -join ', ') under $Bucket/$prefix (no delete)"
    try {
        $r = Invoke-FUHttp -Method 'POST' -Url $url -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes(($req | ConvertTo-Json -Compress))) -TimeoutSec 60
    } catch {
        if ($_.Exception.Data['Status'] -ne 400) { throw }
        Write-Warning "Cloudflare did not take exact actions ($($_.Exception.Message)); using object-read-write, which can also delete under $prefix. Turn on bucket lock for this bucket so uploaded evidence cannot be deleted."
        $req = [ordered]@{}; foreach ($k in $base.Keys) { $req[$k] = $base[$k] }; $req.permission = 'object-read-write'
        $what = "object read, write and delete under $Bucket/$prefix (bucket lock keeps uploads from being deleted)"
        $r = Invoke-FUHttp -Method 'POST' -Url $url -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes(($req | ConvertTo-Json -Compress))) -TimeoutSec 60
    }
    $j = $r.Body | ConvertFrom-Json
    if (-not $j.success -or -not $j.result.accessKeyId) { throw "Cloudflare did not return credentials: $($r.Body)" }
    $out = @{ access_key_id = $j.result.accessKeyId; secret_access_key = $j.result.secretAccessKey; session_token = $j.result.sessionToken }
    $expires = (Get-Date).AddMinutes($Minutes)
}

$envName = ($Destination -replace '[^A-Za-z0-9]', '_').ToUpperInvariant()
Write-Host ''
Write-Host "$(if ($Provider -eq 'core') { 'Upload token' } else { 'Temporary credentials' }) for $Destination, case $Case, host $HostName" -ForegroundColor Cyan
Write-Host "  Allowed : $what"
Write-Host "  Expires : $($expires.ToLocalTime().ToString('yyyy-MM-dd HH:mm')) (local time)"
if ($prefix) { Write-Host "  Folder  : $prefix  (the run must use -CASE $Case on $HostName)" }
Write-Host ''
Write-Host 'Paste into the PowerShell window on the host, then run Forensicator in that same window:' -ForegroundColor Cyan
Write-Host ''
if ($Provider -eq 'core') {
    "`$env:FORENSICATOR_UPLOAD_${envName}_UPLOAD_TOKEN = '$($out.upload_token)'"
} else {
    "`$env:FORENSICATOR_UPLOAD_${envName}_ACCESS_KEY_ID = '$($out.access_key_id)'"
    "`$env:FORENSICATOR_UPLOAD_${envName}_SECRET_ACCESS_KEY = '$($out.secret_access_key)'"
    "`$env:FORENSICATOR_UPLOAD_${envName}_SESSION_TOKEN = '$($out.session_token)'"
}
Write-Host ''
Write-Host "Don't copy these into config.json: Forensicator refuses credentials found there." -ForegroundColor DarkGray
Write-Host "To cut them off early: $(if ($Provider -eq 'core') { 'Revoke under Collector Upload Tokens on the case page in Core' } elseif ($Provider -eq 'aws') { "IAM > Roles > $($RoleArn -replace '^.*/', '') > Revoke active sessions" } else { 'roll or delete the parent R2 API token (it also ends every credential made from it)' })." -ForegroundColor DarkGray
