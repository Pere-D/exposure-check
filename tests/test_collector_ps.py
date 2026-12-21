"""Tests für den Windows-Collector (docs/collector/collect.ps1) mit lokalen Test-Servern.

Das Skript läuft als echter Prozess: mit Windows PowerShell 5.1 (powershell) oder PowerShell 7 (pwsh).
Mit EC_POWERSHELL lässt sich das Programm wählen. Ohne PowerShell werden die Tests übersprungen.
"""
import datetime as dt
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from exposure_check import WEB_DIR
from exposure_check.evaluate import evaluate

SHELL = os.environ.get("EC_POWERSHELL") or shutil.which("powershell") or shutil.which("pwsh")
SCRIPT = WEB_DIR / "collector" / "collect.ps1"
pytestmark = pytest.mark.skipif(not SHELL, reason="PowerShell nicht installiert")

COOKIES = ["sid=GEHEIM1; path=/; expires=Fri, 31-Dec-2100 23:59:59 GMT; secure; HttpOnly; SameSite=Lax",
           "pref=GEHEIM2,mit,komma; Path=/; Secure",
           "=GEHEIM3; Path=/; HttpOnly; Secure",
           "tok=GEHEIM4==; Expires=Wed, 21 Oct 2026 07:28:00 GMT"]

FILES = {"/.git/HEAD": b"ref: refs/heads/main\n", "/.env": b"APP_KEY=GEHEIM7\nDB_PASSWORD=GEHEIM8\n", "/backup.zip": b"PK\x03\x04rest",
         "/server-status": b"<html><title>Apache Server Status for x</title></html>", "/uploads/": b"<html><title>Index of /uploads</title></html>",
         "/wp-login.php": b'<form><input name="log" id="user_login"></form>'}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        page = self.path.split("?")[0]
        if page in FILES:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(FILES[page])
            return
        self.send_response_only(302 if page == "/" else 200 if page == "/login" else 404)
        if page == "/":
            self.send_header("Location", "/login?token=GEHEIM5")
        self.send_header("Server", "Apache/2.4.72")
        self.send_header("X-Powered-By", "PHP/8.5.14")
        self.send_header("X-Internal", "GEHEIM6")
        for c in COOKIES if page == "/login" else ():
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(b'<script src="https://cdn.example.net/jquery-1.12.4.min.js"></script>')

    def do_TRACE(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"TRACE / HTTP/1.1\r\nHost: x\r\n")

    def log_message(self, *a):
        pass


def make_pem(path, key, cn="localhost", sans=("localhost", "*.example.ch"), days=61, not_before=-100):
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now + dt.timedelta(days=not_before))
            .not_valid_after(now + dt.timedelta(days=days, hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False).sign(key, hashes.SHA256()))
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                     + cert.public_bytes(serialization.Encoding.PEM))
    return path


@pytest.fixture()
def serve():
    """Startet HTTPS- oder HTTP-Server auf freien Ports und räumt sie danach ab."""
    running = []

    def start(pem=None, low=None, high=None):
        ctx = None
        if pem:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pem)
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version, ctx.maximum_version = low, high

        class Server(http.server.ThreadingHTTPServer):
            if socket.has_dualstack_ipv6():         # Windows versucht zuerst ::1 und wartet dort sonst bei jeder Anfrage
                address_family = socket.AF_INET6

            def server_bind(self):
                if self.address_family == socket.AF_INET6:
                    self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                super().server_bind()

            def finish_request(self, request, client_address):
                request.settimeout(10)
                super().finish_request(ctx.wrap_socket(request, server_side=True) if ctx else request, client_address)

            def handle_error(self, request, client_address):
                pass

        httpd = Server(("::" if Server.address_family == socket.AF_INET6 else "127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        running.append(httpd)
        return httpd.server_address[1]
    yield start
    for httpd in running:
        httpd.shutdown()
        httpd.server_close()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_script(tmp_path, *args):
    out = tmp_path / "out.json"
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    proc = subprocess.run([SHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT), "-Domain", "localhost", "-Hosts", "localhost",
                           "-AllowPrivate", "-TimeoutMs", "5000", "-Out", str(out)] + [str(a) for a in args], capture_output=True, timeout=240, env=env)
    assert proc.returncode == 0, proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    text = out.read_text(encoding="utf-8")            # UTF-8 ohne BOM
    assert "GEHEIM" not in text                         # weder Cookie-Werte noch Query-Strings oder übrige Header
    return json.loads(text)


def test_full_run_matches_python_collector(collector, serve, tmp_path, rules, monkeypatch):
    monkeypatch.setattr(collector, "resolve_public", lambda host, allow_private=False: "127.0.0.1")     # localhost ist je nach System zuerst ::1
    pem = make_pem(tmp_path / "rsa.pem", rsa.generate_private_key(public_exponent=65537, key_size=2048))
    https, plain = serve(pem, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3), serve()
    data = run_script(tmp_path, "-HttpsPort", https, "-HttpPort", plain)
    tls, web = data["tls"]["localhost"], data["web"]["localhost"]

    ref = collector.probe_tls("localhost", https, timeout=5)
    assert tls["cert"] == ref["cert"]                   # Name, SANs, Laufzeit, Schlüssel und Signatur wie im Python-Collector
    assert tls["cert"]["sans"] == ["localhost", "*.example.ch"] and tls["cert"]["key_bits"] == 2048 and tls["cert"]["days_left"] == 61
    assert tls["verified"] is False and tls["verify_kind"] == ref["verify_kind"] == "untrusted"
    assert tls["protocols"] == {"TLSv1.0": False, "TLSv1.1": False, "TLSv1.3": True}

    pref = collector.probe_http("localhost", "localhost", timeout=5, check_securitytxt=True, https_port=https, http_port=plain, allow_private=True)
    assert web["cookies"] == pref["cookies"] and len(web["cookies"]) == 4
    assert web["cookies"][1:3] == ["pref=<entfernt>; Path=/; Secure", "=<entfernt>; Path=/; HttpOnly; Secure"]
    assert web == pref

    result = {"meta": {"domain": "localhost", "checks": {"tls": True, "web": True}}, "hosts": [], "ips": {}, "tls": data["tls"], "web": data["web"]}
    found = {f["id"]: f for f in evaluate(result, rules)["findings"]}
    assert found["cookie_insecure"]["assets"][0]["evidence"] == "pref (fehlt: HttpOnly, SameSite); tok (fehlt: Secure, HttpOnly, SameSite)"
    assert "tls_no_13" not in found and "tls_10" not in found


def test_old_protocols_are_found_even_if_disabled_locally(serve, tmp_path):
    """TLS 1.0 und 1.1 sind auf neuen Systemen abgeschaltet. Der Server darf deshalb nicht sauber aussehen."""
    pem = make_pem(tmp_path / "ec.pem", ec.generate_private_key(ec.SECP256R1()))
    tls = run_script(tmp_path, "-HttpsPort", serve(pem, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2), "-HttpPort", free_port())["tls"]["localhost"]
    assert tls["protocols"] == {"TLSv1.0": True, "TLSv1.1": True, "TLSv1.3": False}
    assert tls["version"] == "TLSv1.2" and tls["cert"]["key_type"] == "EC" and tls["cert"]["key_bits"] == 256

    tls = run_script(tmp_path, "-HttpsPort", serve(pem, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1), "-HttpPort", free_port())["tls"]["localhost"]
    assert tls["protocols"] == {"TLSv1.0": True, "TLSv1.1": False, "TLSv1.3": False} and tls["version"] == "TLSv1"


def test_certificate_errors(serve, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    expired = serve(make_pem(tmp_path / "a.pem", key, days=-5), ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
    tls = run_script(tmp_path, "-HttpsPort", expired, "-HttpPort", free_port())["tls"]["localhost"]
    assert tls["verified"] is False and tls["verify_kind"] == "expired" and tls["cert"]["days_left"] == -5


def test_no_tls_and_nothing_reachable(serve, tmp_path):
    data = run_script(tmp_path, "-HttpsPort", serve(), "-HttpPort", serve())       # auf dem TLS-Port spricht der Server nur HTTP
    assert data["tls"] == {} and data["web"]["localhost"]["https"] is False and data["web"]["localhost"]["http"]["status"] == 302
    data = run_script(tmp_path, "-HttpsPort", free_port(), "-HttpPort", free_port())
    assert data["tls"] == {} and data["web"] == {} and data["hosts"] == ["localhost"]


def test_private_addresses_are_skipped(serve, tmp_path):
    proc = subprocess.run([SHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT), "-Domain", "localhost"], capture_output=True, timeout=120)
    assert proc.returncode != 0                         # ohne -AllowPrivate ist localhost keine gültige Domain


def test_deep_check_reports_files_and_trace(serve, tmp_path):
    data = run_script(tmp_path, "-HttpsPort", free_port(), "-HttpPort", serve(), "-Deep")
    web = data["web"]["localhost"]
    assert {(x["kind"], x["path"]) for x in web["exposed"]} == {("repo", "/.git/HEAD"), ("env", "/.env"), ("backup", "/backup.zip"),
                                                                ("debug", "/server-status"), ("listing", "/uploads/"), ("admin", "/wp-login.php")}
    assert web["trace"] is True and data["deep"] is True


def test_starttls(tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(make_pem(tmp_path / "mx.pem", ec.generate_private_key(ec.SECP256R1())))
    srv = socket.create_server(("127.0.0.1", 0))

    def talk():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.settimeout(10)
                lines = conn.makefile("rb")
                conn.sendall(b"220 mx.localhost ESMTP\r\n")
                lines.readline()
                conn.sendall(b"250-mx.localhost\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
                lines.readline()
                conn.sendall(b"220 go\r\n")
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(100)
            except OSError:
                pass
            finally:
                conn.close()
    threading.Thread(target=talk, daemon=True).start()
    try:
        data = run_script(tmp_path, "-HttpsPort", free_port(), "-HttpPort", free_port(), "-Mx", "localhost", "-SmtpPort", srv.getsockname()[1])
    finally:
        srv.close()
    smtp = data["smtp"]["localhost"]
    assert smtp["starttls"] is True and smtp["version"] in ("TLSv1.2", "TLSv1.3") and smtp["verified"] is False
