<#
.SYNOPSIS
  exposure-check Collector für Windows (Beta).

.DESCRIPTION
  Prüft für Hosts einer Domain TLS (Zertifikat, Protokollversionen), HTTP (Security-Header, Cookies,
  Weiterleitungen, CORS, eingebundene Skripte, robots.txt, security.txt) und den Mail-Transport (STARTTLS)
  und schreibt das Ergebnis als JSON. Die Datei wird anschliessend in die Weboberfläche gezogen.

  Standard: nur normale Client-Verbindungen zu öffentlichen Adressen, wie ein Browser oder ein sendender
  Mailserver sie aufbaut. Kein Port-Scan, keine Testanfragen.

  -Deep (Tiefenprüfung): sucht zusätzlich offen liegende Dateien (.git, .env, Backups), Status- und
  Verwaltungsseiten, prüft TRACE und den DNS-Zonentransfer und mit -ScanIps eine feste Liste von Ports.
  Das sind aktive Testanfragen. Nur mit Erlaubnis des Betreibers ausführen.

  Gespeichert werden nur die bewerteten Header, Cookie-Namen mit Attributen und Fundstellen (Pfad und Art),
  nie Cookie-Werte und nie der Inhalt gefundener Dateien. Läuft mit Windows PowerShell 5.1 und PowerShell 7.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\collect.ps1 -Domain example.ch -Hosts "example.ch,www.example.ch" -Mx "mail.example.ch"
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Domain,
  [string]$Hosts = "",
  [string]$Out = "",
  [string]$Mx = "",
  [string]$Ns = "",
  [string]$ScanIps = "",
  [switch]$Deep,
  [int]$TimeoutMs = 7000,
  [int]$HttpsPort = 443,      # andere Ports nur für die eigenen Tests
  [int]$HttpPort = 80,
  [int]$SmtpPort = 25,
  [switch]$AllowPrivate
)

$ErrorActionPreference = 'Stop'
$Version = '1.2.1'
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

if (-not ('EcHello' -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

// Fragt eine einzelne TLS-Version mit einem eigenen ClientHello ab und liest nur die erste Antwort des Servers.
// Unabhängig davon, welche Versionen Windows oder OpenSSL auf diesem Rechner erlauben: Sonst sähe ein Server mit
// TLS 1.0 sauber aus, nur weil der eigene Rechner TLS 1.0 abgeschaltet hat.
public static class EcHello {
  static void U16(List<byte> b, int v) { b.Add((byte)(v >> 8)); b.Add((byte)(v & 255)); }
  static void Ext(List<byte> b, int type, List<byte> data) { U16(b, type); U16(b, data.Count); b.AddRange(data); }
  static List<byte> List16(int[] values) { List<byte> b = new List<byte>(); U16(b, values.Length * 2); foreach (int v in values) { U16(b, v); } return b; }

  static byte[] Build(string host, int version) {
    bool v13 = version == 0x0304;
    byte[] rnd = new byte[96];
    using (RandomNumberGenerator g = RandomNumberGenerator.Create()) { g.GetBytes(rnd); }
    List<byte> h = new List<byte>();
    U16(h, v13 ? 0x0303 : version);
    for (int i = 0; i < 32; i++) { h.Add(rnd[i]); }
    if (v13) { h.Add(32); for (int i = 32; i < 64; i++) { h.Add(rnd[i]); } } else { h.Add(0); }
    h.AddRange(List16(v13 ? new int[] { 0x1301, 0x1302, 0x1303 } : new int[] {
      0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014, 0x009C, 0x009D, 0x0033, 0x0039,
      0x002F, 0x0035, 0xC008, 0xC012, 0x0016, 0x000A, 0x0005, 0x0004, 0x00FF }));
    h.Add(1); h.Add(0);
    List<byte> ext = new List<byte>(), d = new List<byte>();
    byte[] name = Encoding.ASCII.GetBytes(host);
    U16(d, name.Length + 3); d.Add(0); U16(d, name.Length); d.AddRange(name); Ext(ext, 0, d);
    Ext(ext, 10, List16(new int[] { 0x001D, 0x0017, 0x0018, 0x0019 }));
    if (!v13) { Ext(ext, 11, new List<byte>(new byte[] { 1, 0 })); }
    if (version >= 0x0303) { Ext(ext, 13, List16(new int[] { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807 })); }
    if (v13) {
      Ext(ext, 43, new List<byte>(new byte[] { 2, 3, 4 }));
      d = new List<byte>(); U16(d, 36); U16(d, 0x001D); U16(d, 32);
      for (int i = 64; i < 96; i++) { d.Add(rnd[i]); }          // X25519: jede 32-Byte-Folge ist ein gültiger Schlüssel
      Ext(ext, 51, d);
    }
    U16(h, ext.Count); h.AddRange(ext);
    List<byte> r = new List<byte>(new byte[] { 22, 3, 1 });
    U16(r, h.Count + 4); r.Add(1); r.Add((byte)(h.Count >> 16)); U16(r, h.Count & 0xFFFF); r.AddRange(h);
    return r.ToArray();
  }

  static byte[] ReadExact(Stream s, int n) {
    byte[] b = new byte[n]; int got = 0;
    while (got < n) { int k = s.Read(b, got, n - got); if (k <= 0) return null; got += k; }
    return b;
  }

  static int ServerVersion(byte[] m) {
    if (m.Length < 39 || m[0] != 2) return 0;
    int v = (m[4] << 8) | m[5], p = 39 + m[38] + 3;
    if (p + 2 > m.Length) return v;
    int end = Math.Min(m.Length, p + 2 + ((m[p] << 8) | m[p + 1]));
    p += 2;
    while (p + 4 <= end) {
      int type = (m[p] << 8) | m[p + 1], len = (m[p + 2] << 8) | m[p + 3];
      if (type == 43 && len == 2 && p + 6 <= end) return (m[p + 4] << 8) | m[p + 5];
      p += 4 + len;
    }
    return v;
  }

  // 1 angeboten, 0 abgelehnt, -1 nicht prüfbar (keine Verbindung oder keine Antwort)
  public static int Supports(string host, int port, int version, int timeoutMs) {
    using (TcpClient tcp = new TcpClient()) {
      try {
        IAsyncResult ar = tcp.BeginConnect(host, port, null, null);
        if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return -1;
        tcp.EndConnect(ar);
      } catch (SocketException) { return -1; }
      try {
        NetworkStream ns = tcp.GetStream();
        ns.ReadTimeout = timeoutMs; ns.WriteTimeout = timeoutMs;
        byte[] q = Build(host, version);
        ns.Write(q, 0, q.Length);
        List<byte> msg = new List<byte>();
        for (int i = 0; i < 8; i++) {
          byte[] head = ReadExact(ns, 5);
          if (head == null) return 0;
          byte[] body = ReadExact(ns, (head[3] << 8) | head[4]);
          if (body == null) return 0;
          if (head[0] == 21 && body.Length == 2 && body[0] == 1 && body[1] != 0) continue;   // nur eine Warnung, z. B. unrecognized_name
          if (head[0] != 22) return 0;
          msg.AddRange(body);
          if (msg.Count >= 4 && msg.Count >= 4 + ((msg[1] << 16) | (msg[2] << 8) | msg[3])) { return ServerVersion(msg.ToArray()) == version ? 1 : 0; }
        }
        return 0;
      } catch (IOException ex) {
        SocketException se = ex.InnerException as SocketException;
        return (se != null && (se.SocketErrorCode == SocketError.TimedOut || se.SocketErrorCode == SocketError.WouldBlock)) ? -1 : 0;
      }
    }
  }
}
"@
}

if (-not ('EcNet12' -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

public class EcSmtpResult {
  public bool Ehlo;
  public bool StartTls;
  public string Protocol = "";
  public string PolicyErrors = "";
  public string TlsError = "";
  public string[] ChainStatus = new string[0];
}

public static class EcNet12 {
  static TcpClient Connect(string host, int port, int timeoutMs) {
    TcpClient tcp = new TcpClient();
    IAsyncResult ar = tcp.BeginConnect(host, port, null, null);
    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) { tcp.Close(); throw new TimeoutException("connect timeout"); }
    tcp.EndConnect(ar);
    tcp.ReceiveTimeout = timeoutMs;
    tcp.SendTimeout = timeoutMs;
    return tcp;
  }
  static string ReadLine(Stream s) {
    StringBuilder sb = new StringBuilder();
    while (sb.Length < 1024) { int b = s.ReadByte(); if (b < 0 || b == 10) break; if (b != 13) sb.Append((char)b); }
    return sb.ToString();
  }
  static int ReadReply(Stream s, List<string> lines) {
    while (true) { string l = ReadLine(s); if (l.Length == 0) break; lines.Add(l); if (l.Length < 4 || l[3] != '-') break; }
    if (lines.Count == 0) return 0;
    string last = lines[lines.Count - 1];
    int code;
    return (last.Length >= 3 && int.TryParse(last.Substring(0, 3), out code)) ? code : 0;
  }
  static void Send(Stream s, string cmd) { byte[] b = Encoding.ASCII.GetBytes(cmd + "\r\n"); s.Write(b, 0, b.Length); s.Flush(); }
  static byte[] ReadExact(Stream s, int n) {
    byte[] b = new byte[n]; int got = 0;
    try { while (got < n) { int k = s.Read(b, got, n - got); if (k <= 0) return null; got += k; } } catch { return null; }
    return b;
  }

  // Wie ein sendender Mailserver: EHLO, STARTTLS, Handshake, QUIT. Es wird keine Mail verschickt.
  public static EcSmtpResult Smtp(string host, int port, SslProtocols protocols, int timeoutMs) {
    EcSmtpResult r = new EcSmtpResult();
    using (TcpClient tcp = Connect(host, port, timeoutMs)) {
      NetworkStream ns = tcp.GetStream();
      ns.ReadTimeout = timeoutMs; ns.WriteTimeout = timeoutMs;
      List<string> lines = new List<string>();
      if (ReadReply(ns, lines) != 220) return r;
      Send(ns, "EHLO exposure-check.invalid"); lines.Clear();
      if (ReadReply(ns, lines) != 250) return r;
      r.Ehlo = true;
      foreach (string l in lines) { if (l.Length > 4 && l.Substring(4).Trim().ToUpperInvariant().StartsWith("STARTTLS")) { r.StartTls = true; } }
      if (!r.StartTls) { try { Send(ns, "QUIT"); } catch { } return r; }
      Send(ns, "STARTTLS"); lines.Clear();
      if (ReadReply(ns, lines) != 220) { r.StartTls = false; return r; }
      RemoteCertificateValidationCallback cb = delegate (object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) {
        r.PolicyErrors = e.ToString();
        List<string> st = new List<string>();
        if (ch != null) { foreach (X509ChainStatus cs in ch.ChainStatus) { st.Add(cs.Status.ToString()); } }
        r.ChainStatus = st.ToArray();
        return true;
      };
      try {
        using (SslStream ssl = new SslStream(ns, false, cb)) {
          ssl.ReadTimeout = timeoutMs; ssl.WriteTimeout = timeoutMs;
          ssl.AuthenticateAsClient(host, null, protocols, false);
          r.Protocol = ssl.SslProtocol.ToString();
          try { byte[] q = Encoding.ASCII.GetBytes("QUIT\r\n"); ssl.Write(q, 0, q.Length); } catch { }
        }
      } catch (Exception ex) { r.TlsError = ex.GetBaseException().Message; }
    }
    return r;
  }

  // Zonentransfer: -1 Fehler, 0 verweigert, sonst Anzahl gelieferter Einträge. Die Einträge selbst werden nicht gespeichert.
  public static int Axfr(string host, string domain, int port, int timeoutMs) {
    byte[] q;
    using (MemoryStream m = new MemoryStream()) {
      int id = new Random().Next(0, 65535);
      m.WriteByte((byte)(id >> 8)); m.WriteByte((byte)(id & 255));
      byte[] hdr = new byte[] { 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
      m.Write(hdr, 0, hdr.Length);
      foreach (string label in domain.Split('.')) { byte[] lb = Encoding.ASCII.GetBytes(label); m.WriteByte((byte)lb.Length); m.Write(lb, 0, lb.Length); }
      m.WriteByte(0); m.WriteByte(0); m.WriteByte(252); m.WriteByte(0); m.WriteByte(1);
      q = m.ToArray();
    }
    try {
      using (TcpClient tcp = Connect(host, port, timeoutMs)) {
        NetworkStream ns = tcp.GetStream();
        ns.ReadTimeout = timeoutMs;
        byte[] len = new byte[] { (byte)(q.Length >> 8), (byte)(q.Length & 255) };
        ns.Write(len, 0, 2); ns.Write(q, 0, q.Length);
        int records = 0; DateTime end = DateTime.UtcNow.AddSeconds(20);
        for (int i = 0; i < 400; i++) {
          byte[] lb = ReadExact(ns, 2); if (lb == null) break;
          byte[] data = ReadExact(ns, (lb[0] << 8) | lb[1]); if (data == null || data.Length < 12) break;
          int flags = (data[2] << 8) | data[3], an = (data[6] << 8) | data[7];
          if ((flags & 15) != 0 || an == 0) break;
          records += an;
          if (DateTime.UtcNow > end) break;
        }
        return records;
      }
    } catch { return -1; }
  }

  // TCP-Verbindungsaufbau zu einer festen Portliste, parallel. Ergebnis: "ip|port|banner" je offenem Port.
  public static string[] Scan(string[] ips, int[] ports, int[] bannerPorts, int timeoutMs) {
    List<string> jobs = new List<string>();
    foreach (string ip in ips) { foreach (int p in ports) { jobs.Add(ip + "|" + p); } }
    List<string> open = new List<string>();
    object gate = new object();
    ParallelOptions po = new ParallelOptions();
    po.MaxDegreeOfParallelism = 48;
    Parallel.ForEach(jobs, po, delegate (string job) {
      string[] parts = job.Split('|');
      int port = int.Parse(parts[1]);
      try {
        using (TcpClient tcp = Connect(parts[0], port, timeoutMs)) {
          string banner = "";
          if (Array.IndexOf(bannerPorts, port) >= 0) {
            NetworkStream ns = tcp.GetStream(); ns.ReadTimeout = 3000;
            byte[] b = new byte[200]; int n = 0;
            try { n = ns.Read(b, 0, b.Length); } catch { }
            if (n > 0) { banner = Encoding.GetEncoding(28591).GetString(b, 0, n); }
          }
          lock (gate) { open.Add(job + "|" + banner); }
        }
      } catch { }
    });
    return open.ToArray();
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
        foreach ($m in [regex]::Matches($ext.Format($false), 'DNS[^=:,]*[=:]\s*([A-Za-z0-9\*\.\-]+)')) { $sans += $m.Groups[1].Value }
      }
    }
    $info.sans = @($sans | Select-Object -First 50)
    $keyOid = $cert.PublicKey.Oid.Value
    $info.key_type = 'unbekannt'; $info.key_bits = $null
    if ($keyOid -eq '1.2.840.113549.1.1.1') {
      $info.key_type = 'RSA'
      try { $info.key_bits = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert).ExportParameters($false).Modulus.Length * 8 } catch { }
    } elseif ($keyOid -eq '1.2.840.10045.2.1') {
      $info.key_type = 'EC'
      try { $info.key_bits = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert).KeySize } catch { }
    }
    $sig = $SigNames[$cert.SignatureAlgorithm.Value]
    $info.sig_hash = if ($sig) { $sig } else { 'unbekannt' }
  } catch { }
  return $info
}

function Test-TlsVersion([string]$HostName, [int]$TlsVersion) {
  # $true angeboten, $false abgelehnt, $null nicht prüfbar
  switch ([EcHello]::Supports($HostName, $HttpsPort, $TlsVersion, $TimeoutMs)) { 1 { return $true } 0 { return $false } default { return $null } }
}

function Invoke-TlsProbe([string]$HostName) {
  $res = [ordered]@{ host = $HostName; port = $HttpsPort }
  $r = $null
  foreach ($proto in @('None', 'Tls12', 'Tls11', 'Tls')) {
    $p = Get-Proto $proto
    if ($null -eq $p) { continue }
    try { $r = [EcTls]::Probe($HostName, $HttpsPort, $p, $TimeoutMs); break }
    catch {
      $inner = $_.Exception.InnerException
      if ($inner -is [System.TimeoutException] -or $inner -is [System.Net.Sockets.SocketException]) { return $null }
      $r = $null
    }
  }
  $protocols = [ordered]@{
    'TLSv1.0' = Test-TlsVersion $HostName 0x0301
    'TLSv1.1' = Test-TlsVersion $HostName 0x0302
    'TLSv1.3' = Test-TlsVersion $HostName 0x0304
  }
  if ($null -eq $r) {
    # Dieser Rechner kann sich nicht verbinden, z. B. weil der Server nur TLS 1.0 spricht. Die Versionen sind trotzdem bekannt.
    $offered = @($protocols.Keys | Where-Object { $protocols[$_] -eq $true })
    if (-not $offered.Count) { return $null }
    $res.version = $offered[-1] -replace '^TLSv1\.0$', 'TLSv1'; $res.verified = $null; $res.cert = [ordered]@{}; $res.protocols = $protocols
    return $res
  }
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
  $res.protocols = $protocols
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
  $name = if ($i -ge 0) { $parts[0].Substring(0, $i) } else { $parts[0] }
  if ($CookieAttrs -notcontains $name.Trim().ToLowerInvariant()) {
    # Ohne "=" ist der ganze Text der Wert eines namenlosen Cookies
    $parts[0] = $(if ($i -ge 0) { $name } else { '' }) + '=<entfernt>'
  }
  $s = $parts -join ';'
  if ($s.Length -gt 300) { $s = $s.Substring(0, 300) }
  return $s
}

$CookieAttrs = @('path', 'domain', 'expires', 'max-age', 'secure', 'httponly', 'samesite', 'priority', 'partitioned')

function Split-SetCookie([string]$raw) {
  # Ersatzweg, wenn nur der mit Komma zusammengefügte Text vorliegt. Ein neues Cookie beginnt nach einem Komma nur,
  # wenn bis zum nächsten "=" weder Leerzeichen noch Trennzeichen stehen. Kommas in Datum und Wert bleiben so erhalten.
  if ([string]::IsNullOrEmpty($raw)) { return @() }
  return @([regex]::Split($raw, ',(?=\s*[^;,=\s]*=)') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-SetCookie($resp) {
  # .NET fügt mehrere Set-Cookie-Header mit Komma zusammen. Die einzelnen Werte sind je nach Laufzeit noch greifbar:
  # Windows PowerShell 5.1 über den Index, PowerShell 7 über die innere Antwort.
  $vals = @()
  try {
    $f = $resp.GetType().GetField('_httpResponseMessage', [Reflection.BindingFlags]'NonPublic,Instance')
    if ($f) { $vals = @($f.GetValue($resp).Headers.GetValues('Set-Cookie')) }
    else { $vals = @($resp.Headers.GetValues([int][array]::IndexOf(@($resp.Headers.AllKeys | ForEach-Object { $_.ToLowerInvariant() }), 'set-cookie'))) }
  } catch { $vals = @() }
  # Am Datum zerschnittene Werte ("expires=Fri" und "31-Dec-2100 ...") sind keine einzelnen Header
  if ($vals.Count -gt 1 -and -not @($vals | Where-Object { $_ -match '^\s*\d{1,2}[ -][A-Za-z]{3}[ -]' }).Count) { return $vals }
  return @(Split-SetCookie ([string]$resp.Headers['Set-Cookie']))
}

function Invoke-HttpOnce([string]$Url, [bool]$ReadBody, [string]$Method = 'GET', [string]$Origin = '', [int]$MaxBody = 65536, [bool]$Raw = $false) {
  $req = [System.Net.HttpWebRequest]::Create($Url)
  $req.Method = $Method
  if ($Origin) { $req.Headers['Origin'] = $Origin }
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
      if ($lk -eq 'set-cookie') { $cookies += @(Get-SetCookie $resp | Select-Object -First 40 | ForEach-Object { Protect-Cookie $_ }); continue }
      if ($HeaderAllow -contains $lk) { $headers[$lk] = $resp.Headers[$k] }
    }
    $body = ''
    if ($ReadBody) {
      $enc = if ($Raw) { [Text.Encoding]::GetEncoding(28591) } else { [Text.Encoding]::UTF8 }
      $stream = $resp.GetResponseStream()
      $ms = New-Object System.IO.MemoryStream
      $buf = New-Object byte[] 16384
      while ($ms.Length -lt $MaxBody) {
        $n = $stream.Read($buf, 0, [math]::Min($buf.Length, $MaxBody - $ms.Length))
        if ($n -le 0) { break }
        $ms.Write($buf, 0, $n)
      }
      $body = $enc.GetString($ms.ToArray())
      $ms.Dispose(); $stream.Dispose()
    }
    $acao = [string]$resp.Headers['Access-Control-Allow-Origin']
    if ($acao.Length -gt 200) { $acao = $acao.Substring(0, 200) }
    return [ordered]@{ url = $Url; status = [int]$resp.StatusCode; headers = $headers; cookies = $cookies; location = [string]$resp.Headers['Location']; body = $body; offsite = $false
      acao = $acao; acac = ([string]$resp.Headers['Access-Control-Allow-Credentials']).Trim().ToLowerInvariant() -eq 'true'
      ctype = ([string]$resp.ContentType).ToLowerInvariant(); auth = [string]$resp.Headers['WWW-Authenticate'] }
  } finally { $resp.Close() }
}

function Invoke-Fetch([string]$Url, [bool]$Follow = $true, [bool]$ReadBody = $false, [string]$Origin = '', [int]$MaxBody = 65536, [bool]$Raw = $false) {
  $hops = @()
  for ($i = 0; $i -le 5; $i++) {
    $hop = Invoke-HttpOnce $Url $ReadBody 'GET' $Origin $MaxBody $Raw
    $hops += , $hop
    if ($Follow -and @(301, 302, 303, 307, 308) -contains $hop.status -and $hop.location) {
      $next = (New-Object System.Uri((New-Object System.Uri($Url)), $hop.location)).AbsoluteUri
      $nh = ([System.Uri]$next).Host.ToLowerInvariant()
      # Weiterleitungen nur innerhalb der Domain und nur zu öffentlichen Adressen folgen, sonst nur das Ziel notieren
      $nu = [System.Uri]$next
      $okScheme = (($nu.Scheme -eq 'http' -or $nu.Scheme -eq 'https') -and ($AllowPrivate -or $nu.Port -eq 80 -or $nu.Port -eq 443))
      if (-not $okScheme -or -not ($nh -eq $Domain -or $nh.EndsWith(".$Domain")) -or -not (Test-PublicHost $nh)) {
        $hops += , ([ordered]@{ url = $next; status = $hop.status; headers = [ordered]@{}; cookies = @(); location = ''; body = ''; offsite = $true; acao = ''; acac = $false; ctype = ''; auth = '' })
        break
      }
      $Url = $next
      continue
    }
    break
  }
  return , $hops
}

# ------------------------------------------------------------------ Seiteninhalt (gleiche Muster wie collect.py)
$CorsProbe = 'https://exposure-check.invalid'
$ScriptRe = '(?i)<script\b[^>]*?\bsrc\s*=\s*["'']?([^"''\s>]+)[^>]*>'
$GeneratorRe = '(?i)<meta\b[^>]*?\bname\s*=\s*["'']generator["''][^>]*?\bcontent\s*=\s*["'']([^"''<>]{1,100})["'']|<meta\b[^>]*?\bcontent\s*=\s*["'']([^"''<>]{1,100})["''][^>]*?\bname\s*=\s*["'']generator["'']'
$MixedRe = '(?i)<(form|iframe)\b[^>]*?\b(?:action|src)\s*=\s*["'']?(http://[^"''\s>]+)'
$LibPatterns = @(
  @('jquery', '/jquery[@/-]v?(\d+(?:\.\d+){1,3})|/jquery(?:\.slim)?(?:\.min)?\.js\?ver=(\d+(?:\.\d+){1,3})'),
  @('jquery-ui', '/(?:jquery-?ui|jqueryui)[@/-]v?(\d+(?:\.\d+){1,3})|/ui/(\d+(?:\.\d+){1,3})/jquery-ui'),
  @('bootstrap', '/bootstrap[@/-]v?(\d+(?:\.\d+){1,3})|/bootstrap(?:\.bundle)?(?:\.min)?\.js\?ver=(\d+(?:\.\d+){1,3})'),
  @('lodash', '/lodash(?:\.js)?[@/-]v?(\d+(?:\.\d+){1,3})'),
  @('angularjs', '/angular(?:\.js|js)?[@/-]v?(1\.\d+(?:\.\d+)?)')
)
$RobotsRe = '(?i)backup|\bbak\b|private|intern|secret|geheim|vertraulich|confidential|config|\.git|\.env|dump|\.sql|database|phpmyadmin|staging|passw|/old|/tmp|/dev/|/test'

function Test-InDomain([string]$h) { return ($h -eq $Domain -or $h.EndsWith(".$Domain")) }

function Get-PageInfo([string]$Body) {
  $mixed = New-Object System.Collections.Generic.List[string]
  $noSri = New-Object System.Collections.Generic.List[string]
  $libs = New-Object System.Collections.Generic.List[object]
  foreach ($m in [regex]::Matches($Body, $ScriptRe)) {
    $tag = $m.Value; $src = $m.Groups[1].Value.Trim(); $low = $src.ToLowerInvariant()
    if ($low.StartsWith('http://')) { $mixed.Add('script ' + (Remove-Query $src)) }
    $ext = $null
    if ($low.StartsWith('http://') -or $low.StartsWith('https://') -or $low.StartsWith('//')) {
      try { $ext = ([System.Uri]$(if ($low.StartsWith('//')) { 'https:' + $src } else { $src })).Host.ToLowerInvariant() } catch { $ext = $null }
    }
    if ($ext -and -not (Test-InDomain $ext) -and -not $tag.ToLowerInvariant().Contains('integrity=') -and -not $noSri.Contains($ext)) { $noSri.Add($ext) }
    foreach ($lp in $LibPatterns) {
      $v = [regex]::Match($low, $lp[1])
      if ($v.Success) {
        $ver = if ($v.Groups[1].Success) { $v.Groups[1].Value } else { $v.Groups[2].Value }
        if (-not ($libs | Where-Object { $_.name -eq $lp[0] -and $_.version -eq $ver })) { $libs.Add([ordered]@{ name = $lp[0]; version = $ver }) }
      }
    }
  }
  foreach ($m in [regex]::Matches($Body, $MixedRe)) { $mixed.Add($m.Groups[1].Value.ToLowerInvariant() + ' ' + (Remove-Query $m.Groups[2].Value)) }
  $gen = [regex]::Match($Body, $GeneratorRe)
  $generator = $null
  if ($gen.Success) { $generator = $(if ($gen.Groups[1].Success) { $gen.Groups[1].Value } else { $gen.Groups[2].Value }).Trim() }
  $sorted = @($noSri | Sort-Object)
  return [ordered]@{ generator = $generator; mixed = @($mixed | Select-Object -First 5); no_sri = @($sorted | Select-Object -First 10); libs = @($libs | Select-Object -First 10) }
}

function Test-SecurityTxtExpired([string]$Body) {
  $m = [regex]::Match($Body, '(?im)^expires:\s*(\S+)')
  if (-not $m.Success) { return $false }
  $when = [datetimeoffset]::MinValue
  if ([datetimeoffset]::TryParse($m.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$when)) {
    return ($when -lt [datetimeoffset]::UtcNow)
  }
  return $false
}

function Get-BaseUrl([string]$Scheme, [string]$HostName) {
  $port = if ($Scheme -eq 'https') { $HttpsPort } else { $HttpPort }
  $std = if ($Scheme -eq 'https') { 443 } else { 80 }
  return "${Scheme}://$HostName" + $(if ($port -eq $std) { '' } else { ":$port" })
}

function Invoke-HttpProbe([string]$HostName, [bool]$CheckSecurityTxt) {
  $https = Get-BaseUrl 'https' $HostName
  $res = [ordered]@{ host = $HostName }
  try {
    # Die Anfrage nennt eine fremde Herkunft. Übernimmt der Server sie samt Anmeldedaten, ist CORS falsch eingestellt.
    $hops = Invoke-Fetch "$https/" $true $true $CorsProbe 262144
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
    if ($res.same_site) {
      if ($final.acao) { $res.cors = [ordered]@{ origin = $final.acao; credentials = [bool]$final.acac } }
      $res.page = Get-PageInfo $final.body
    }
  } catch { $res.https = $false }
  try {
    $hop = (Invoke-Fetch "$(Get-BaseUrl 'http' $HostName)/" $false)[0]
    $loc = [string]$hop.location
    $res.http = [ordered]@{ status = $hop.status; location = (Remove-Query $loc); redirects_https = ((@(301, 302, 303, 307, 308) -contains $hop.status) -and $loc.ToLowerInvariant().StartsWith('https://')) }
  } catch { $res.http = $null }
  if (-not $res.https -and $null -eq $res.http) { return $null }
  if ($CheckSecurityTxt -and $res.https) {
    try {
      $hop = (Invoke-Fetch "$https/.well-known/security.txt" $true $true)[-1]
      $res.security_txt = ($hop.status -eq 200 -and $hop.body.ToLowerInvariant().Contains('contact:'))
      if ($res.security_txt -and (Test-SecurityTxtExpired $hop.body)) { $res.security_txt_expired = $true }
    } catch { $res.security_txt = $false }
    try {
      $hop = (Invoke-Fetch "$https/robots.txt" $true $true)[-1]
      $head = $hop.body.Substring(0, [math]::Min(500, $hop.body.Length)).ToLowerInvariant()
      if ($hop.status -eq 200 -and -not $head.Contains('<html')) {
        $paths = New-Object System.Collections.Generic.List[string]
        foreach ($line in ($hop.body -split "`n")) {
          $m = [regex]::Match($line, '(?i)^\s*disallow:\s*(/\S*)')
          if ($m.Success -and $m.Groups[1].Value -match $RobotsRe) {
            $pth = Remove-Query $m.Groups[1].Value
            if ($pth.Length -gt 80) { $pth = $pth.Substring(0, 80) }
            if (-not $paths.Contains($pth)) { $paths.Add($pth) }
          }
        }
        if ($paths.Count) { $res.robots = @($paths | Select-Object -First 8) }
      }
    } catch { }
  }
  return $res
}

# ------------------------------------------------------------------ Mail-Transport
function Invoke-SmtpProbe([string]$HostName) {
  if (-not (Test-PublicHost $HostName)) { return $null }
  $r = $null
  foreach ($proto in @('None', 'Tls12')) {
    $p = Get-Proto $proto
    if ($null -eq $p) { continue }
    # Fehler vor dem Handshake (Port 25 gesperrt, keine Antwort): kein Befund
    try { $r = [EcNet12]::Smtp($HostName, $SmtpPort, $p, 8000) } catch { return $null }
    if (-not $r.TlsError) { break }
  }
  if ($null -eq $r -or -not $r.Ehlo) { return $null }
  $res = [ordered]@{ starttls = [bool]$r.StartTls }
  if ($r.StartTls -and $r.TlsError) { return $res }       # Handshake gescheitert, z. B. nur Protokolle, die Windows abgeschaltet hat
  if ($r.StartTls) {
    $res.version = if ($ProtoNames[$r.Protocol]) { $ProtoNames[$r.Protocol] } else { $r.Protocol }
    if ($r.PolicyErrors -eq 'None') { $res.verified = $true }
    else {
      $res.verified = $false
      $res.verify_error = if ($r.PolicyErrors -match 'NameMismatch') { "Zertifikat passt nicht zu $HostName" }
                          elseif ($r.ChainStatus -contains 'NotTimeValid') { 'certificate has expired' }
                          else { 'Zertifikatskette: ' + (($r.ChainStatus | Select-Object -Unique) -join ', ') }
    }
  }
  return $res
}

# ------------------------------------------------------------------ Tiefenprüfung (nur mit -Deep)
function Test-EnvBody([string]$b) {
  if ($b.Substring(0, [math]::Min(500, $b.Length)).ToLowerInvariant().Contains('<html')) { return $false }
  $keys = @([regex]::Matches($b, '(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,40})\s*=') | ForEach-Object { $_.Groups[1].Value })
  return ($keys.Count -ge 2 -and @($keys | Where-Object { $_ -cmatch 'PASS|SECRET|KEY|TOKEN|DB_|DATABASE|APP_|AWS_|SMTP|MAIL_' }).Count -gt 0)
}
function Test-SqlBody([string]$b) {
  return (-not $b.Substring(0, [math]::Min(500, $b.Length)).ToLowerInvariant().Contains('<html') -and $b -match '(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump')
}
# Ein Treffer zählt nur, wenn die Antwort das typische Merkmal der Datei trägt (Schutz vor Soft-404)
$Exposed = @(
  @('repo', '/.git/HEAD', { param($b, $r) $b -cmatch '^(ref: refs/|[0-9a-f]{40}\s*$)' }),
  @('repo', '/.git/config', { param($b, $r) $b.Contains('[core]') -and -not $b.ToLowerInvariant().Contains('<html') }),
  @('repo', '/.svn/wc.db', { param($b, $r) $b.StartsWith('SQLite format 3') }),
  @('repo', '/.hg/requires', { param($b, $r) $b -cmatch '^(revlogv1|store|fncache|dotencode)\s' }),
  @('env', '/.env', { param($b, $r) Test-EnvBody $b }),
  @('env', '/.env.production', { param($b, $r) Test-EnvBody $b }),
  @('env', '/.env.local', { param($b, $r) Test-EnvBody $b }),
  @('env', '/config.json', { param($b, $r) $r.ctype.Contains('json') -and $b -match '(?i)"(db_?pass(word)?|secret|api_?key|private_?key|client_secret)"\s*:' }),
  @('backup', '/backup.zip', { param($b, $r) $b.StartsWith("PK$([char]3)$([char]4)") }),
  @('backup', '/backup.tar.gz', { param($b, $r) $b.StartsWith("$([char]0x1f)$([char]0x8b)") }),
  @('backup', '/backup.sql', { param($b, $r) Test-SqlBody $b }),
  @('backup', '/dump.sql', { param($b, $r) Test-SqlBody $b }),
  @('backup', '/database.sql', { param($b, $r) Test-SqlBody $b }),
  @('backup', '/db.sql', { param($b, $r) Test-SqlBody $b }),
  @('backup', '/wp-config.php.bak', { param($b, $r) $b.Contains('<?php') -and $b.Contains('DB_') }),
  @('backup', '/wp-config.php~', { param($b, $r) $b.Contains('<?php') -and $b.Contains('DB_') }),
  @('backup', '/config.php.bak', { param($b, $r) $b.Contains('<?php') }),
  @('backup', '/web.config.bak', { param($b, $r) $b.Contains('<configuration') }),
  @('listing', '/.DS_Store', { param($b, $r) $b.StartsWith("$([char]0)$([char]0)$([char]0)$([char]1)Bud1") }),
  @('debug', '/server-status', { param($b, $r) $b.Contains('Apache Server Status') }),
  @('debug', '/server-info', { param($b, $r) $b.Contains('Apache Server Information') }),
  @('debug', '/phpinfo.php', { param($b, $r) $b.Contains('phpinfo()') -or ($b.Contains('PHP Version') -and $b.Contains('PHP License')) }),
  @('debug', '/info.php', { param($b, $r) $b.Contains('phpinfo()') -or ($b.Contains('PHP Version') -and $b.Contains('PHP License')) }),
  @('debug', '/actuator/env', { param($b, $r) $b.Contains('"propertySources"') -or $b.Contains('"activeProfiles"') }),
  @('debug', '/actuator/heapdump', { param($b, $r) $b.StartsWith('JAVA PROFILE') }),
  @('debug', '/elmah.axd', { param($b, $r) $b.Contains('Error Log for') }),
  @('debug', '/trace.axd', { param($b, $r) $b.Contains('Application Trace') }),
  @('debug', '/_profiler/', { param($b, $r) $b.Contains('Symfony Profiler') }),
  @('debug', '/swagger-ui.html', { param($b, $r) $b.ToLowerInvariant().Contains('swagger-ui') }),
  @('debug', '/v2/api-docs', { param($b, $r) $b.Contains('"swagger"') -and $b.Contains('"paths"') }),
  @('admin', '/wp-login.php', { param($b, $r) $b.Contains('user_login') -or $b.Contains('wp-submit') }),
  @('admin', '/administrator/', { param($b, $r) $b.Contains('com_login') -or $b.Contains('mod-login') }),
  @('admin', '/typo3/', { param($b, $r) $b.Contains('TYPO3') -and ($b.ToLowerInvariant().Contains('login') -or $b.Contains('Backend')) }),
  @('admin', '/phpmyadmin/', { param($b, $r) $b.Contains('phpMyAdmin') }),
  @('admin', '/manager/html', { param($b, $r) $r.auth.Contains('Tomcat Manager') -or $b.Contains('Tomcat Web Application Manager') }),
  @('admin', '/user/login', { param($b, $r) $b.Contains('Drupal') -and $b.Contains('user-login') }),
  @('admin', '/admin/login/', { param($b, $r) $b.Contains('Django') -and $b.Contains('csrfmiddlewaretoken') }),
  @('admin', '/jenkins/login', { param($b, $r) $b.Contains('Jenkins') -and $b.Contains('j_username') }),
  @('admin', '/login', { param($b, $r) ($b.Contains('Jenkins') -and $b.Contains('j_username')) -or ($b.Contains('Grafana') -and $b.ToLowerInvariant().Contains('grafana')) })
)
$ListingDirs = @('/', '/uploads/', '/files/', '/backup/', '/backups/', '/data/', '/images/', '/download/', '/temp/', '/tmp/')

function Invoke-ExposedProbe([string]$HostName) {
  # Gespeichert werden nur Art und Pfad eines Fundes, nie der Inhalt.
  $base = Get-BaseUrl 'https' $HostName
  try { [void](Invoke-HttpOnce "$base/" $false) } catch { $base = Get-BaseUrl 'http' $HostName }
  $found = New-Object System.Collections.Generic.List[object]
  foreach ($e in $Exposed) {
    try { $hop = Invoke-HttpOnce ($base + $e[1]) $true 'GET' '' 8192 $true } catch { continue }
    $ok = ($hop.status -eq 200) -or ($e[0] -eq 'admin' -and $hop.status -eq 401)
    if ($ok -and (& $e[2] $hop.body $hop)) { $found.Add([ordered]@{ kind = $e[0]; path = $e[1] }) }
    Start-Sleep -Milliseconds 50
  }
  foreach ($d in $ListingDirs) {
    try { $hop = Invoke-HttpOnce ($base + $d) $true 'GET' '' 16384 } catch { continue }
    if ($hop.status -eq 200 -and $hop.body -match '(?i)<title>\s*(Index of /|Directory listing for /)|\[To Parent Directory\]') { $found.Add([ordered]@{ kind = 'listing'; path = $d }) }
  }
  $trace = $false
  try { $hop = Invoke-HttpOnce "$base/" $true 'TRACE' '' 4096; $trace = ($hop.status -eq 200 -and $hop.body.Contains('TRACE / HTTP')) } catch { }
  # ToArray statt @(...): @() scheitert bei einer List[object] mit «Argument types do not match»
  return [ordered]@{ exposed = $found.ToArray(); trace = $trace }
}

$ScanPorts = @(21, 22, 23, 102, 110, 111, 135, 139, 143, 389, 445, 502, 636, 789, 873, 1433, 1521, 1723, 1883, 1911, 1962, 2049, 2082,
  2083, 2086, 2087, 2375, 2376, 2379, 2404, 2455, 3306, 3389, 4840, 4911, 5000, 5001, 5432, 5601, 5672, 5900, 5901, 5984,
  5985, 5986, 6379, 6443, 8000, 8080, 8086, 8291, 8443, 8883, 8888, 9042, 9100, 9200, 9600, 10000, 10250, 10443, 11211,
  15672, 18245, 20000, 27017, 44818)
$BannerPorts = @{ 21 = 'ftp'; 22 = 'ssh'; 110 = 'pop3'; 143 = 'imap' }

function Test-PublicIp([string]$ip) {
  $a = $null
  if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$a) -or $a.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
  if ($AllowPrivate) { return $true }
  $b = $a.GetAddressBytes()
  return -not ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224 -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or
    ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168))
}

# ------------------------------------------------------------------ Ablauf
$Domain = $Domain.Trim().ToLowerInvariant().TrimEnd('.')
if ($Domain -notmatch $HostRe -and -not ($AllowPrivate -and $Domain -eq 'localhost')) { throw "Ungültige Domain: $Domain" }
$list = @()
foreach ($h in ($Hosts -split '[,; ]+')) {
  $h = $h.Trim().ToLowerInvariant().TrimEnd('.')
  if (-not $h) { continue }
  if (($h -notmatch $HostRe -and $h -ne $Domain) -or -not ($h -eq $Domain -or $h.EndsWith(".$Domain"))) { throw "Host '$h' gehört nicht zur Domain $Domain. Abbruch." }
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

$smtp = [ordered]@{}
$mxList = @($Mx -split '[,; ]+' | ForEach-Object { $_.Trim().ToLowerInvariant().TrimEnd('.') } | Where-Object { $_ -match $HostRe -or ($AllowPrivate -and $_ -eq 'localhost') } | Select-Object -First 5)
if ($mxList.Count) {
  Write-Host ""
  Write-Host ("Mailserver pruefen (STARTTLS auf Port 25): {0}" -f ($mxList -join ', '))
  foreach ($m in $mxList) {
    $r = $null
    try { $r = Invoke-SmtpProbe $m } catch { $r = $null }
    if ($r) { $smtp[$m] = $r }
    $txt = if ($r -and $r.starttls) { 'STARTTLS ' + $(if ($r.version) { $r.version } else { 'ja' }) } elseif ($r) { 'kein STARTTLS' } else { 'nicht erreichbar (Port 25 ausgehend evtl. gesperrt)' }
    Write-Host ("  {0}: {1}" -f $m, $txt)
  }
}
$axfr = $null; $active = $null
if ($Deep) {
  Write-Host ""
  Write-Host "Tiefenpruefung: offen liegende Dateien, Verwaltungsseiten, TRACE" -ForegroundColor Yellow
  foreach ($h in @($web.Keys | Select-Object -First 15)) {
    try {
      $r = Invoke-ExposedProbe $h
      $web[$h].exposed = $r.exposed; $web[$h].trace = $r.trace
      Write-Host ("  {0}: {1} Fundstellen{2}" -f $h, @($r.exposed).Count, $(if ($r.trace) { ', TRACE aktiv' } else { '' }))
    } catch { Write-Host ("  {0}: Pruefung fehlgeschlagen ({1})" -f $h, $_.Exception.Message) -ForegroundColor Yellow }
  }
  $nsList = @($Ns -split '[,; ]+' | ForEach-Object { $_.Trim().ToLowerInvariant().TrimEnd('.') } | Where-Object { $_ -match $HostRe } | Select-Object -First 6)
  if ($nsList.Count) {
    Write-Host ("Zonentransfer (AXFR) pruefen: {0}" -f ($nsList -join ', '))
    $axfr = [ordered]@{}
    foreach ($n in $nsList) {
      if (-not (Test-PublicHost $n)) { continue }
      $c = [EcNet12]::Axfr($n, $Domain, 53, 8000)
      $axfr[$n] = [ordered]@{ allowed = ($c -gt 0); records = [math]::Max(0, $c) }
      Write-Host ("  {0}: {1}" -f $n, $(if ($c -gt 0) { "ERLAUBT, $c Eintraege" } else { 'verweigert' }))
    }
  }
  $ipList = @($ScanIps -split '[,; ]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and (Test-PublicIp $_) } | Select-Object -Unique | Select-Object -First 32)
  if ($ipList.Count) {
    Write-Host ("Ports pruefen: {0} Adressen, {1} Ports je Adresse" -f $ipList.Count, $ScanPorts.Count)
    $open = [EcNet12]::Scan([string[]]$ipList, [int[]]$ScanPorts, [int[]]@($BannerPorts.Keys), 2000)
    $hostsOpen = [ordered]@{}
    foreach ($line in ($open | Sort-Object)) {
      $parts = $line.Split('|', 3)
      $port = [int]$parts[1]
      $product = $null
      $banner = ($parts[2] -split "`n")[0] -replace '[^\x20-\x7e]', ''
      if ($banner) {
        $mm = [regex]::Match($banner, '^SSH-[\d.]+-(\S+)')
        $product = if ($mm.Success) { $mm.Groups[1].Value } else { $banner -replace '^\d{3}[- ]', '' }
        if ($product.Length -gt 60) { $product = $product.Substring(0, 60) }
        if (-not $product) { $product = $null }
      }
      if (-not $hostsOpen.Contains($parts[0])) { $hostsOpen[$parts[0]] = New-Object System.Collections.Generic.List[object] }
      $hostsOpen[$parts[0]].Add([ordered]@{ port = $port; transport = 'tcp'; service = $BannerPorts[$port]; product = $product; version = $null; source = 'connect' })
    }
    $hostsOut = [ordered]@{}
    foreach ($k in $hostsOpen.Keys) {
      $hostsOut[$k] = @($hostsOpen[$k] | Sort-Object { $_.port })
      Write-Host ("  {0}: offen {1}" -f $k, (($hostsOut[$k] | ForEach-Object { $_.port }) -join ', '))
    }
    $active = [ordered]@{ scope = $ipList; top_ports = "feste Liste ($($ScanPorts.Count) Ports)"; hosts = $hostsOut }
  }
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
  deep = [bool]$Deep; hosts = $list; skipped = $skipped; mta_sts_mode = $stsMode; tls = $tls; web = $web; smtp = $smtp
}
if ($null -ne $axfr) { $data.axfr = $axfr }
if ($null -ne $active) { $data.active = $active }
if (-not $Out) { $Out = Join-Path (Get-Location) "exposure-$Domain-lokal.json" }
$json = $data | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText($Out, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ""
Write-Host "Fertig. Datei jetzt in die Weboberfläche ziehen: $Out"
