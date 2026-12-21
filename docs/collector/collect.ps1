<#
.SYNOPSIS
  exposure-check Collector für Windows (Beta).

.DESCRIPTION
  Prüft TLS (Zertifikat, Protokollversionen) und HTTP (Security-Header, Cookies,
  Weiterleitungen) für Hosts einer Domain und schreibt das Ergebnis als JSON.
  Die Datei wird anschliessend in die Weboberfläche gezogen.
  Es werden nur normale Client-Verbindungen zu öffentlichen Adressen aufgebaut, wie ein Browser sie macht. Kein Port-Scan.
  Gespeichert werden nur die bewerteten Header und Cookie-Namen mit Attributen, keine Cookie-Werte.
  Läuft mit Windows PowerShell 5.1 und PowerShell 7.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\collect.ps1 -Domain example.ch -Hosts "example.ch,www.example.ch"
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Domain,
  [string]$Hosts = "",
  [string]$Out = "",
  [int]$TimeoutMs = 7000,
  [switch]$AllowPrivate
)

$ErrorActionPreference = 'Stop'
$Version = '1.1.2'
$UA = "exposure-check-collector/$Version (+https://github.com/Pere-D/exposure-check)"
$HostRe = '^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$'

# Moderne Protokolle für HTTP-Anfragen erlauben (Windows PowerShell 5.1 nutzt sonst teils nur TLS 1.0)
$sp = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
try { $sp = $sp -bor [Net.SecurityProtocolType]'Tls13' } catch { }
[Net.ServicePointManager]::SecurityProtocol = $sp

if (-not ('EcTls' -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

public class EcTlsResult {
  public string Protocol;
  public string PolicyErrors = "";
  public string[] ChainStatus = new string[0];
  public X509Certificate2 Cert;
}

public static class EcTls {
  public static RemoteCertificateValidationCallback TrustAll = delegate { return true; };

  public static EcTlsResult Probe(string host, int port, SslProtocols protocols, int timeoutMs) {
    EcTlsResult res = new EcTlsResult();
    using (TcpClient tcp = new TcpClient()) {
      IAsyncResult ar = tcp.BeginConnect(host, port, null, null);
      if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) { throw new TimeoutException("connect timeout"); }
      tcp.EndConnect(ar);
      tcp.ReceiveTimeout = timeoutMs;
      tcp.SendTimeout = timeoutMs;
      RemoteCertificateValidationCallback cb = delegate (object s, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        res.PolicyErrors = errors.ToString();
        if (cert != null) { res.Cert = new X509Certificate2(cert); }
        List<string> st = new List<string>();
        if (chain != null) { foreach (X509ChainStatus cs in chain.ChainStatus) { st.Add(cs.Status.ToString()); } }
        res.ChainStatus = st.ToArray();
        return true;
      };
      using (SslStream ssl = new SslStream(tcp.GetStream(), false, cb)) {
        ssl.ReadTimeout = timeoutMs;
        ssl.WriteTimeout = timeoutMs;
        ssl.AuthenticateAsClient(host, null, protocols, false);
        res.Protocol = ssl.SslProtocol.ToString();
      }
    }
    return res;
  }
}
"@
}

$SigNames = @{
  '1.2.840.113549.1.1.4' = 'md5'; '1.2.840.113549.1.1.5' = 'sha1'; '1.2.840.113549.1.1.11' = 'sha256'
  '1.2.840.113549.1.1.12' = 'sha384'; '1.2.840.113549.1.1.13' = 'sha512'; '1.2.840.113549.1.1.10' = 'rsassa-pss'
  '1.2.840.10045.4.1' = 'sha1'; '1.2.840.10045.4.3.2' = 'sha256'; '1.2.840.10045.4.3.3' = 'sha384'
  '1.2.840.10045.4.3.4' = 'sha512'; '1.3.101.112' = 'ed25519'
}
$ProtoNames = @{ 'Tls' = 'TLSv1'; 'Tls11' = 'TLSv1.1'; 'Tls12' = 'TLSv1.2'; 'Tls13' = 'TLSv1.3'; 'Ssl3' = 'SSLv3' }

function Get-Proto([string]$name) {
  try { return [System.Security.Authentication.SslProtocols]$name } catch { return $null }
}

function Get-CertInfo($cert) {
  if ($null -eq $cert) { return [ordered]@{} }
  $info = [ordered]@{}
  try {
    $notAfter = $cert.NotAfter.ToUniversalTime()
    $info.subject = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    $info.issuer = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $true)
    $info.not_after = $notAfter.ToString('yyyy-MM-ddTHH:mm:ss+00:00')
    $info.days_left = [int][math]::Floor(($notAfter - [datetime]::UtcNow).TotalDays)
    $sans = @()
    foreach ($ext in $cert.Extensions) {
      if ($ext.Oid.Value -eq '2.5.29.17') {
        foreach ($m in [regex]::Matches($ext.Format($false), '=\s*([A-Za-z0-9\*\.\-]+\.[A-Za-z0-9\-]+)')) { $sans += $m.Groups[1].Value }
      }
    }
    $info.sans = @($sans | Select-Object -First 50)
    $keyOid = $cert.PublicKey.Oid.Value
    $info.key_type = 'unbekannt'; $info.key_bits = $null
    if ($keyOid -eq '1.2.840.113549.1.1.1') {
      $info.key_type = 'RSA'
      try { $info.key_bits = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert).KeySize } catch { }
    } elseif ($keyOid -eq '1.2.840.10045.2.1') {
      $info.key_type = 'EC'
      try { $info.key_bits = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert).KeySize } catch { }
    }
    $sig = $SigNames[$cert.SignatureAlgorithm.Value]
    $info.sig_hash = if ($sig) { $sig } else { 'unbekannt' }
  } catch { }
  return $info
}

function Test-TlsVersion([string]$HostName, [string]$ProtoName) {
  $p = Get-Proto $ProtoName
  if ($null -eq $p) { return $null }
  $onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows
  if ($ProtoName -eq 'Tls13' -and $onWindows -and [Environment]::OSVersion.Version.Build -lt 20348) { return $null }
  try { [void][EcTls]::Probe($HostName, 443, $p, $TimeoutMs); return $true } catch { return $false }
}

function Invoke-TlsProbe([string]$HostName) {
  $res = [ordered]@{ host = $HostName; port = 443 }
  $r = $null
  foreach ($proto in @('None', 'Tls12')) {
    $p = Get-Proto $proto
    if ($null -eq $p) { continue }
    try { $r = [EcTls]::Probe($HostName, 443, $p, $TimeoutMs); break }
    catch {
      $inner = $_.Exception.InnerException
      if ($inner -is [System.TimeoutException] -or $inner -is [System.Net.Sockets.SocketException]) { return $null }
      $r = $null
    }
  }
  if ($null -eq $r) { return $null }
  $res.version = if ($ProtoNames[$r.Protocol]) { $ProtoNames[$r.Protocol] } else { $r.Protocol }
  $errs = $r.PolicyErrors
  if ($errs -eq 'None') {
    $res.verified = $true
  } else {
    $res.verified = $false
    if ($errs -match 'RemoteCertificateChainErrors') {
      if ($r.ChainStatus -contains 'NotTimeValid') { $res.verify_kind = 'expired'; $res.verify_error = 'certificate has expired' }
      else { $res.verify_kind = 'untrusted'; $res.verify_error = 'Zertifikatskette: ' + (($r.ChainStatus | Select-Object -Unique) -join ', ') }
    } elseif ($errs -match 'RemoteCertificateNameMismatch') {
      $res.verify_kind = 'hostname'; $res.verify_error = "Hostname mismatch, certificate is not valid for '$HostName'"
    } else {
      $res.verify_kind = 'untrusted'; $res.verify_error = $errs
    }
  }
  $res.cert = Get-CertInfo $r.Cert
  $res.protocols = [ordered]@{
    'TLSv1.0' = Test-TlsVersion $HostName 'Tls'
    'TLSv1.1' = Test-TlsVersion $HostName 'Tls11'
    'TLSv1.3' = Test-TlsVersion $HostName 'Tls13'
  }
  return $res
}

$HeaderAllow = @('strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options',
  'referrer-policy', 'permissions-policy', 'server', 'x-powered-by')

function Test-PublicHost([string]$h) {
  # Nur öffentliche Adressen: verhindert, dass DNS-Einträge oder Weiterleitungen den Collector ins interne Netz lenken.
  if ($AllowPrivate) { return $true }
  try { $addrs = [System.Net.Dns]::GetHostAddresses($h) } catch { return $false }
  if ($addrs.Count -eq 0) { return $false }
  foreach ($a in $addrs) {
    $b = $a.GetAddressBytes()
    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
      if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224 -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or
          ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) { return $false }
    } else {
      if ([System.Net.IPAddress]::IsLoopback($a) -or $a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or $a.IsIPv4MappedToIPv6 -or (($b[0] -band 0xFE) -eq 0xFC)) { return $false }
    }
  }
  return $true
}

function Remove-Query([string]$u) {
  if (-not $u) { return '' }
  $r = ($u -split '[?#;]', 2)[0]
  if ($r.Length -gt 300) { $r = $r.Substring(0, 300) }
  return $r
}

function Protect-Cookie([string]$c) {
  # Cookie-Werte (Session-IDs, Tokens) werden nie gespeichert, nur Name und Attribute.
  $parts = $c -split ';'
  $i = $parts[0].IndexOf('=')
  if ($i -gt 0 -and @('path', 'domain', 'expires', 'max-age', 'samesite') -notcontains $parts[0].Substring(0, $i).Trim().ToLowerInvariant()) {
    $parts[0] = $parts[0].Substring(0, $i) + '=<entfernt>'
  }
  $s = $parts -join ';'
  if ($s.Length -gt 300) { $s = $s.Substring(0, 300) }
  return $s
}

$CookieAttrs = @('path', 'domain', 'expires', 'max-age', 'secure', 'httponly', 'samesite', 'priority', 'partitioned')

function Split-SetCookie([string]$raw) {
  # .NET fügt mehrere Set-Cookie-Header mit Komma zusammen. Trennen, aber Teile, die mit einem
  # Cookie-Attribut beginnen (z. B. "Path=/"), wieder an das vorherige Cookie anhängen.
  if ([string]::IsNullOrEmpty($raw)) { return @() }
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($part in [regex]::Split($raw, ',(?=\s*[^;,=\s]+(?:=|;|$))')) {
    $p = $part.Trim()
    if (-not $p) { continue }
    $name = ($p -split '[=;]', 2)[0].Trim().ToLowerInvariant()
    if ($out.Count -gt 0 -and $CookieAttrs -contains $name) { $out[$out.Count - 1] = $out[$out.Count - 1] + ', ' + $p }
    else { $out.Add($p) }
  }
  return @($out)
}

function Invoke-HttpOnce([string]$Url, [bool]$ReadBody) {
  $req = [System.Net.HttpWebRequest]::Create($Url)
  $req.Method = 'GET'
  $req.AllowAutoRedirect = $false
  $req.Timeout = $TimeoutMs
  $req.ReadWriteTimeout = $TimeoutMs
  $req.UserAgent = $UA
  $req.Accept = '*/*'
  $req.ServerCertificateValidationCallback = [EcTls]::TrustAll
  try { $resp = $req.GetResponse() }
  catch {
    $ex = $_.Exception
    while ($null -ne $ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
    if ($null -eq $ex -or $null -eq $ex.Response) { throw }
    $resp = $ex.Response
  }
  try {
    $headers = [ordered]@{}
    $cookies = @()
    foreach ($k in $resp.Headers.AllKeys) {
      $lk = $k.ToLowerInvariant()
      if ($lk -eq 'set-cookie') { $cookies += @(Split-SetCookie $resp.Headers[$k] | Select-Object -First 40 | ForEach-Object { Protect-Cookie $_ }); continue }
      if ($HeaderAllow -contains $lk) { $headers[$lk] = $resp.Headers[$k] }
    }
    $body = ''
    if ($ReadBody) {
      $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
      $buf = New-Object char[] 65536
      $n = $reader.Read($buf, 0, $buf.Length)
      if ($n -gt 0) { $body = New-Object string($buf, 0, $n) }
      $reader.Dispose()
    }
    return [ordered]@{ url = $Url; status = [int]$resp.StatusCode; headers = $headers; cookies = $cookies; location = [string]$resp.Headers['Location']; body = $body; offsite = $false }
  } finally { $resp.Close() }
}

function Invoke-Fetch([string]$Url, [bool]$Follow = $true, [bool]$ReadBody = $false) {
  $hops = @()
  for ($i = 0; $i -le 5; $i++) {
    $hop = Invoke-HttpOnce $Url $ReadBody
    $hops += , $hop
    if ($Follow -and @(301, 302, 303, 307, 308) -contains $hop.status -and $hop.location) {
      $next = (New-Object System.Uri((New-Object System.Uri($Url)), $hop.location)).AbsoluteUri
      $nh = ([System.Uri]$next).Host.ToLowerInvariant()
      # Weiterleitungen nur innerhalb der Domain und nur zu öffentlichen Adressen folgen, sonst nur das Ziel notieren
      $nu = [System.Uri]$next
      $okScheme = (($nu.Scheme -eq 'http' -or $nu.Scheme -eq 'https') -and ($AllowPrivate -or $nu.Port -eq 80 -or $nu.Port -eq 443))
      if (-not $okScheme -or -not ($nh -eq $Domain -or $nh.EndsWith(".$Domain")) -or -not (Test-PublicHost $nh)) {
        $hops += , ([ordered]@{ url = $next; status = $hop.status; headers = [ordered]@{}; cookies = @(); location = ''; body = ''; offsite = $true })
        break
      }
      $Url = $next
      continue
    }
    break
  }
  return , $hops
}

function Invoke-HttpProbe([string]$HostName, [bool]$CheckSecurityTxt) {
  $res = [ordered]@{ host = $HostName }
  try {
    $hops = Invoke-Fetch "https://$HostName/"
    $final = $hops[-1]
    $finalHost = ([System.Uri]$final.url).Host.ToLowerInvariant()
    $allCookies = @()
    foreach ($h in $hops) { $allCookies += $h.cookies }
    $res.https = $true
    $res.status = $final.status
    $res.final_url = Remove-Query $final.url
    $res.same_site = ((-not $final.offsite) -and ($finalHost -eq $Domain -or $finalHost.EndsWith(".$Domain")))
    $res.headers = $final.headers
    $res.cookies = @($allCookies)
  } catch { $res.https = $false }
  try {
    $hop = (Invoke-Fetch "http://$HostName/" $false)[0]
    $loc = [string]$hop.location
    $res.http = [ordered]@{ status = $hop.status; location = (Remove-Query $loc); redirects_https = ((@(301, 302, 303, 307, 308) -contains $hop.status) -and $loc.ToLowerInvariant().StartsWith('https://')) }
  } catch { $res.http = $null }
  if (-not $res.https -and $null -eq $res.http) { return $null }
  if ($CheckSecurityTxt -and $res.https) {
    try {
      $hop = (Invoke-Fetch "https://$HostName/.well-known/security.txt" $true $true)[-1]
      $res.security_txt = ($hop.status -eq 200 -and $hop.body.ToLowerInvariant().Contains('contact:'))
    } catch { $res.security_txt = $false }
  }
  return $res
}

# ------------------------------------------------------------------ Ablauf
$Domain = $Domain.Trim().ToLowerInvariant().TrimEnd('.')
if ($Domain -notmatch $HostRe) { throw "Ungültige Domain: $Domain" }
$list = @()
foreach ($h in ($Hosts -split '[,; ]+')) {
  $h = $h.Trim().ToLowerInvariant().TrimEnd('.')
  if (-not $h) { continue }
  if ($h -notmatch $HostRe -or -not ($h -eq $Domain -or $h.EndsWith(".$Domain"))) { throw "Host '$h' gehört nicht zur Domain $Domain. Abbruch." }
  if ($list -notcontains $h) { $list += $h }
}
if ($list.Count -eq 0) { $list = @($Domain, "www.$Domain") }

Write-Host "exposure-check Collector $Version (PowerShell $($PSVersionTable.PSVersion)): $($list.Count) Hosts von $Domain"
$tls = [ordered]@{}
$web = [ordered]@{}
$skipped = @()
$i = 0
foreach ($h in $list) {
  $i++
  $t = $null; $w = $null
  if (-not (Test-PublicHost $h)) {
    $skipped += $h
    Write-Host ("[{0}/{1}] {2}: uebersprungen (keine oeffentliche Adresse)" -f $i, $list.Count, $h)
    continue
  }
  try { $t = Invoke-TlsProbe $h } catch { $t = $null }
  try { $w = Invoke-HttpProbe $h ($h -eq $Domain -or $h -eq "www.$Domain") } catch { $w = $null }
  if ($t) { $tls[$h] = $t }
  if ($w) { $web[$h] = $w }
  Write-Host ("[{0}/{1}] {2}: TLS {3}, HTTP {4}" -f $i, $list.Count, $h, $(if ($t) { 'ja' } else { 'nein' }), $(if ($w) { 'ja' } else { 'nein' }))
}

$InterceptRe = '^FGT?[0-9A-Z]{8,}$|fortinet|fortigate|zscaler|netskope|palo ?alto|sophos|check ?point|forcepoint|websense|blue ?coat|mcafee web gateway|skyhigh|barracuda|watchguard|sonicwall|cato networks|iboss|cisco umbrella|kaspersky|eset ssl|avast|bitdefender|untangle|smoothwall|lightspeed|securly|menlo security'
$hits = @($tls.Values | Where-Object { $_.cert.issuer -and $_.cert.issuer -match $InterceptRe })
$proxied = @($hits | ForEach-Object { $_.cert.issuer } | Select-Object -Unique)
if ($hits.Count -ge 2 -or @($hits | Where-Object { $_.verified -eq $true }).Count -gt 0) {
  Write-Host ""
  Write-Host ("WARNUNG: SSL-Inspection erkannt (Aussteller: {0})." -f ($proxied -join ', ')) -ForegroundColor Yellow
  Write-Host "Die TLS-Werte zeigen den Proxy, nicht die Server. Fuer echte Werte ausserhalb des Firmennetzes ohne VPN ausfuehren, z. B. ueber einen Handy-Hotspot." -ForegroundColor Yellow
}

# Modus der MTA-STS-Policy (enforce, testing, none), falls vorhanden
$stsMode = $null
try {
  if (Test-PublicHost "mta-sts.$Domain") {
    $sts = (Invoke-Fetch "https://mta-sts.$Domain/.well-known/mta-sts.txt" $false $true)[0]
    if ($sts.status -eq 200 -and $sts.body -match '(?im)^mode:\s*(enforce|testing|none)\s*$') { $stsMode = $Matches[1].ToLowerInvariant() }
  }
} catch { $stsMode = $null }

$data = [ordered]@{
  collector = 'exposure-check'; version = $Version; domain = $Domain
  generated = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss+00:00')
  platform = "powershell $($PSVersionTable.PSVersion) / $(if ($IsMacOS) { 'macos' } elseif ($IsLinux) { 'linux' } else { 'windows' })"; trust_store = $true
  hosts = $list; skipped = $skipped; mta_sts_mode = $stsMode; tls = $tls; web = $web
}
if (-not $Out) { $Out = Join-Path (Get-Location) "exposure-$Domain-lokal.json" }
$json = $data | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText($Out, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ""
Write-Host "Fertig. Datei jetzt in die Weboberfläche ziehen: $Out"
