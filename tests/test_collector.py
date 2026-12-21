"""Tests für den lokalen Collector (docs/collector/collect.py) mit lokalen Test-Servern."""
import datetime as dt
import http.server
import socket
import json
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def make_cert(key, cn="localhost", sans=("localhost",), days=30, hash_alg=None, issuer_cn=None, not_before_days=-1):
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or cn)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now + dt.timedelta(days=not_before_days))
               .not_valid_after(now + dt.timedelta(days=days)))
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return builder.sign(key, hash_alg or hashes.SHA256())


def test_parse_cert_rsa(collector):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = make_cert(key, cn="example.ch", sans=("example.ch", "www.example.ch"), days=45, issuer_cn="Test CA")
    info = collector.parse_cert(cert.public_bytes(serialization.Encoding.DER))
    assert info["subject"] == "example.ch"
    assert info["issuer"] == "Test CA"
    assert info["key_type"] == "RSA" and info["key_bits"] == 2048
    assert info["sig_hash"] == "sha256"
    assert info["sans"] == ["example.ch", "www.example.ch"]
    assert 43 <= info["days_left"] <= 45


def test_parse_cert_weak_and_ec(collector):
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    der = make_cert(weak, days=-3, not_before_days=-10).public_bytes(serialization.Encoding.DER)
    # cryptography signiert nicht mehr mit SHA-1: OID sha256WithRSA (…1.1.11) durch sha1WithRSA (…1.1.5) ersetzen
    der = der.replace(bytes.fromhex("06092a864886f70d01010b"), bytes.fromhex("06092a864886f70d010105"))
    info = collector.parse_cert(der)
    assert info["key_bits"] == 1024 and info["sig_hash"] == "sha1" and info["days_left"] < 0
    eck = ec.generate_private_key(ec.SECP384R1())
    info = collector.parse_cert(make_cert(eck, sans=()).public_bytes(serialization.Encoding.DER))
    assert info["key_type"] == "EC" and info["key_bits"] == 384 and info["sig_hash"] == "sha256" and info["sans"] == []
    assert collector.parse_cert(b"\x30\x03\x02\x01\x00") == {}


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    """HTTPS-Server mit selbstsigniertem Zertifikat und schwachen Headern."""
    d = tmp_path_factory.mktemp("tls")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = make_cert(key)
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.well-known/security.txt":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"Contact: mailto:security@localhost\n")
                return
            if self.path == "/":
                self.send_response(302)
                self.send_header("Location", "/home")
                self.send_header("Set-Cookie", "first=1; Path=/")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Server", "Apache/2.4.49")
            self.send_header("Set-Cookie", "sid=abc; Path=/; HttpOnly")
            self.send_header("Set-Cookie", "pref=x; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(d / "cert.pem", d / "key.pem")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield httpd.server_address[1]
    httpd.shutdown()


@pytest.fixture(scope="module")
def http_server():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"plain")

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()


def test_probe_tls_self_signed(collector, tls_server):
    res = collector.probe_tls("localhost", tls_server, timeout=5)
    assert res["verified"] is False
    assert res["verify_kind"] == "untrusted"
    assert res["cert"]["subject"] == "localhost"
    assert res["version"] in ("TLSv1.2", "TLSv1.3")
    assert res["protocols"]["TLSv1.0"] in (False, None)
    assert res["protocols"]["TLSv1.1"] in (False, None)
    assert res["protocols"]["TLSv1.3"] is True


def test_probe_tls_no_tls(collector, http_server):
    assert collector.probe_tls("localhost", http_server, timeout=3) is None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_probe_http(collector, tls_server, http_server):
    res = collector.probe_http("localhost", "localhost", timeout=5, check_securitytxt=True,
                               https_port=tls_server, http_port=http_server, allow_private=True)
    assert res["https"] is True
    assert res["status"] == 200
    assert res["final_url"].endswith("/home")
    assert res["same_site"] is True
    assert "Apache/2.4.49" in res["headers"]["server"]
    assert len(res["cookies"]) == 3  # Cookie aus der Weiterleitung inklusive
    assert any("Expires=Wed, 21 Oct 2026" in c for c in res["cookies"])
    assert res["cookies"][1] == "sid=<entfernt>; Path=/; HttpOnly" and not any("abc" in c for c in res["cookies"])
    assert set(res["headers"]) == {"server"}                      # nur bewertete Header werden gespeichert
    assert res["http"]["status"] == 200 and res["http"]["redirects_https"] is False
    assert res["security_txt"] is True


def test_probe_http_nothing(collector):
    assert collector.probe_http("localhost", "localhost", timeout=2, https_port=free_port(), http_port=free_port()) is None


def test_collect_end_to_end_with_evaluation(collector, tls_server, http_server, rules, monkeypatch):
    real_tls, real_http = collector.probe_tls, collector.probe_http
    monkeypatch.setattr(collector, "probe_tls", lambda h, trusted=None, ip="": real_tls(h, tls_server, timeout=5, trusted=trusted, ip=ip))
    monkeypatch.setattr(collector, "probe_http", lambda h, d, check_securitytxt=False, allow_private=False: real_http(
        h, d, timeout=5, check_securitytxt=check_securitytxt, https_port=tls_server, http_port=http_server, allow_private=True))
    assert collector.collect("localhost", ["localhost"], workers=2, log=lambda m: None)["skipped"] == ["localhost"]
    data = collector.collect("localhost", ["localhost"], workers=2, log=lambda m: None, allow_private=True)
    assert data["collector"] == "exposure-check" and "localhost" in data["tls"] and "localhost" in data["web"]

    from exposure_check.evaluate import evaluate
    result = {"meta": {"domain": "localhost", "checks": {"tls": True, "web": True}}, "hosts": [], "ips": {},
              "tls": data["tls"], "web": data["web"]}
    ids = {f["id"] for f in evaluate(result, rules)["findings"]}
    assert {"tls_cert_untrusted", "http_no_redirect", "hsts_missing", "server_version", "cookie_insecure"} <= ids
    assert "securitytxt_missing" not in ids


def test_parse_hosts_rejects_foreign(collector):
    assert collector.parse_hosts("example.ch", ["example.ch, www.example.ch;vpn.example.ch"]) == [
        "example.ch", "www.example.ch", "vpn.example.ch"]
    with pytest.raises(SystemExit):
        collector.parse_hosts("example.ch", ["evil.com"])
    with pytest.raises(SystemExit):
        collector.parse_hosts("example.ch", ["notexample.ch"])


def test_collector_cli(collector, tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(collector, "collect", lambda d, h, **kw: seen.update(kw) or {"collector": "exposure-check", "domain": d, "hosts": h})
    out = tmp_path / "x.json"
    collector.main(["--domain", "Example.ch", "--hosts", "www.example.ch", "--out", str(out), "--mx", "mx1.example.ch, mx2.example.ch",
                    "--scan-ips", "192.0.2.1"])
    import json
    assert json.loads(out.read_text())["hosts"] == ["www.example.ch"]
    assert seen["mx"] == ["mx1.example.ch", "mx2.example.ch"] and seen["deep"] is False and seen["scan"] == []     # Ports nur mit --deep
    collector.main(["--domain", "example.ch", "--out", str(out), "--deep", "--ns", "ns1.example.ch", "--scan-ips", "192.0.2.1,192.0.2.2"])
    assert seen["deep"] is True and seen["ns"] == ["ns1.example.ch"] and seen["scan"] == ["192.0.2.1", "192.0.2.2"]


def test_collector_intercept_regex(collector):
    assert collector.INTERCEPT_RE.search("FG100FTK00000000")
    assert not collector.INTERCEPT_RE.search("R11")


def test_ssrf_guards(collector, tls_server, http_server):
    """Private Adressen und Weiterleitungen aus der Domain heraus werden nicht verfolgt."""
    assert not collector.is_public_host("localhost") and not collector.is_public_host("169.254.169.254")
    assert not collector.is_public_host("10.0.0.5") and not collector.is_public_host("gibt-es-nicht.invalid")
    # Private Adresse: ohne allow_private wird gar nicht erst verbunden
    assert collector.probe_http("localhost", "localhost", timeout=5, https_port=tls_server, http_port=http_server) is None
    assert collector.resolve_public("localhost") is None and collector.resolve_public("localhost", True) in ("127.0.0.1", "::1")
    with pytest.raises(ValueError):
        collector._request("file:///etc/passwd", 2)
    with pytest.raises(OSError):
        collector._request("http://127.0.0.1:%d/" % http_server, 2)
    # Weiterleitung auf eine fremde Domain wird nie verfolgt
    hops = collector.fetch("https://localhost:%d/" % tls_server, 5, domain="example.ch", allow_private=True)
    assert hops[-1]["offsite"] is True and len(hops) == 2
    assert collector.strip_query("https://x.ch/a?token=1#f") == "https://x.ch/a"
    assert collector.redact_cookie("Path=/; HttpOnly") == "Path=/; HttpOnly"
    assert collector.redact_cookie("=geheim; Path=/") == collector.redact_cookie("geheim; Path=/") == "=<entfernt>; Path=/"      # Cookie ohne Namen


def test_checksums_are_current():
    import hashlib
    import json
    from exposure_check import WEB_DIR
    sums = json.loads((WEB_DIR / "collector" / "checksums.json").read_text())
    for name, digest in sums.items():
        assert hashlib.sha256((WEB_DIR / "collector" / name).read_bytes()).hexdigest() == digest, f"scripts/update_checksums.py ausführen ({name})"


def test_connection_is_pinned_to_checked_address(collector, http_server, monkeypatch):
    """DNS-Rebinding: Der Name wird genau einmal aufgelöst, verbunden wird mit der geprüften Adresse."""
    calls = []
    real = collector.socket.getaddrinfo

    def flaky(host, *a, **k):
        calls.append(host)
        if host == "rebind.example.ch":            # erste Antwort öffentlich, jede weitere wäre intern
            return real("93.184.216.34" if calls.count(host) == 1 else "127.0.0.1", *a, **k)
        return real(host, *a, **k)
    monkeypatch.setattr(collector.socket, "getaddrinfo", flaky)
    seen = []
    monkeypatch.setattr(collector.socket, "create_connection", lambda addr, *a, **k: seen.append(addr) or (_ for _ in ()).throw(OSError("stop")))
    with pytest.raises(OSError):
        collector._request("http://rebind.example.ch/", 2)
    assert seen == [("93.184.216.34", 80)] and calls.count("rebind.example.ch") == 1



# ------------------------------------------------------------------ Ab 1.2: Seiteninhalt, Mail-Transport, Tiefenprüfung

@pytest.fixture(scope="module")
def site_server():
    """Webserver mit offen liegenden Dateien. Alles Unbekannte beantwortet er mit 200 (Soft-404)."""
    pages = {
        "/": (200, b'<html><head><meta name="generator" content="WordPress 6.2.1"><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>'
                   b'<script src="/local.js"></script><form action="http://evil.example/x"></form></head></html>'),
        "/.git/HEAD": (200, b"ref: refs/heads/main\n"),
        "/.env": (200, b"APP_KEY=base64:geheim\nDB_PASSWORD=supergeheim\n"),
        "/backup.zip": (200, b"PK\x03\x04rest"),
        "/server-status": (200, b"<html><title>Apache Server Status for x</title></html>"),
        "/uploads/": (200, b"<html><head><title>Index of /uploads</title></head></html>"),
        "/wp-login.php": (200, b'<form><input name="log" id="user_login"></form>'),
        "/robots.txt": (200, b"User-agent: *\nDisallow: /backup/\nDisallow: /wp-admin/\nDisallow: /intern/\n"),
        "/.well-known/security.txt": (200, b"Contact: mailto:a@localhost\nExpires: 2021-01-01T00:00:00.000Z\n"),
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code, body = pages.get(self.path, (200, b"<html>Seite nicht gefunden</html>"))
            self.send_response(code)
            if self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(body)

        def do_TRACE(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"TRACE / HTTP/1.1\r\nHost: x\r\n")

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()


def test_probe_exposed_only_counts_real_signatures(collector, site_server):
    res = collector.probe_exposed("localhost", "localhost", timeout=5, allow_private=True, https_port=free_port(), http_port=site_server)
    found = {(x["kind"], x["path"]) for x in res["exposed"]}
    assert found == {("repo", "/.git/HEAD"), ("env", "/.env"), ("backup", "/backup.zip"), ("debug", "/server-status"),
                     ("listing", "/uploads/"), ("admin", "/wp-login.php")}       # Soft-404 löst nichts aus
    assert res["trace"] is True
    assert "supergeheim" not in json.dumps(res)                                    # Inhalte werden nie gespeichert


def test_page_cors_robots_securitytxt(collector, site_server):
    res = collector.probe_http("localhost", "localhost", timeout=5, check_securitytxt=False, https_port=free_port(),
                               http_port=site_server, allow_private=True)
    assert res["https"] is False                       # nur HTTP: Seiteninhalt wird nur über HTTPS bewertet
    page = collector.analyze_page(pages_root(site_server), "localhost")
    assert page["generator"] == "WordPress 6.2.1" and page["libs"] == [{"name": "jquery", "version": "1.12.4"}]
    assert page["no_sri"] == ["code.jquery.com"] and page["mixed"] == ["form http://evil.example/x"]
    assert collector.securitytxt_expired("Expires: 2021-01-01T00:00:00.000Z") is True


def pages_root(port):
    import urllib.request
    return urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=5).read().decode()


def test_probe_http_reads_cors_robots_over_https(collector, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (tmp_path / "c.pem").write_bytes(make_cert(key).public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            if self.path == "/" and self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            body = {"/robots.txt": b"Disallow: /backup/\nDisallow: /produkte/\n",
                    "/.well-known/security.txt": b"Contact: mailto:a@localhost\nExpires: 2020-01-01T00:00:00Z\n"}.get(
                self.path, b'<script src="https://cdn.example.net/x.js"></script>')
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        res = collector.probe_http("localhost", "localhost", timeout=5, check_securitytxt=True, https_port=httpd.server_address[1],
                                   http_port=free_port(), allow_private=True)
    finally:
        httpd.shutdown()
    assert res["cors"] == {"origin": "https://exposure-check.invalid", "credentials": True}
    assert res["robots"] == ["/backup/"] and res["security_txt_expired"] is True
    assert res["page"]["no_sri"] == ["cdn.example.net"]


def fake_server(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                try:
                    handler(conn)
                except OSError:
                    pass
    threading.Thread(target=loop, daemon=True).start()
    return srv


def test_probe_smtp_without_starttls(collector):
    def smtp(conn):
        f = conn.makefile("rb")
        conn.sendall(b"220 mx.localhost ESMTP\r\n")
        f.readline()
        conn.sendall(b"250-mx.localhost\r\n250-SIZE 1000\r\n250 8BITMIME\r\n")
        f.readline()
    srv = fake_server(smtp)
    try:
        assert collector.probe_smtp("localhost", timeout=5, allow_private=True, port=srv.getsockname()[1]) == {"starttls": False}
        assert collector.probe_smtp("localhost", timeout=2, allow_private=True, port=free_port()) is None     # nicht erreichbar: kein Befund
    finally:
        srv.close()


def test_axfr(collector):
    import struct

    def dns(conn):
        size = struct.unpack(">H", conn.recv(2))[0]
        q = conn.recv(size)
        answer = q[:2] + struct.pack(">HHHHH", 0x8400, 1, 3, 0, 0) + q[12:]
        conn.sendall(struct.pack(">H", len(answer)) + answer)
    srv = fake_server(dns)
    try:
        assert collector.axfr("example.ch", "localhost", timeout=5, allow_private=True, port=srv.getsockname()[1]) == {"allowed": True, "records": 3}
    finally:
        srv.close()

    def refused(conn):
        size = struct.unpack(">H", conn.recv(2))[0]
        q = conn.recv(size)
        answer = q[:2] + struct.pack(">HHHHH", 0x8405, 1, 0, 0, 0) + q[12:]
        conn.sendall(struct.pack(">H", len(answer)) + answer)
    srv = fake_server(refused)
    try:
        assert collector.axfr("example.ch", "localhost", timeout=5, allow_private=True, port=srv.getsockname()[1])["allowed"] is False
    finally:
        srv.close()
    assert collector.axfr("example.ch", "localhost", timeout=5) is None          # private Adresse ohne Erlaubnis: keine Verbindung


def test_probe_port_reads_banner(collector, monkeypatch):
    srv = fake_server(lambda conn: conn.sendall(b"SSH-2.0-OpenSSH_7.4\r\n"))
    port = srv.getsockname()[1]
    monkeypatch.setitem(collector.BANNER_PORTS, port, "ssh")
    try:
        assert collector.probe_port("127.0.0.1", port)["product"] == "OpenSSH_7.4"
        assert collector.probe_port("127.0.0.1", free_port(), timeout=1) is None
    finally:
        srv.close()
    assert collector.scan_ips(["10.0.0.1", "kein-ip", "::1"]) == {"scope": [], "top_ports": collector.scan_ips([])["top_ports"], "hosts": {}}
