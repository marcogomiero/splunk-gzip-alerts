"""
Tests for bin/mailgz.py.

Usage examples:
  python3 -m pytest                  # whole suite, from the repo root
  python3 -m pytest -k domain        # only the allowedDomainList tests
  python3 -m pytest -x -vv           # stop at the first failure, verbose

Needs: pip install pytest aiosmtpd

The end to end tests run mailgz.py as a subprocess with the same stdin payload
that splunkd sends. A small HTTP server stands in for the Splunk REST API
(the [email] stanza of alert_actions.conf) and a real SMTP server on 127.0.0.1
(aiosmtpd) receives the message. There is no live Splunk in these tests.
"""

import csv
import email
import gzip
import http.server
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
from email import policy

import pytest
from aiosmtpd.controller import Controller

import mailgz

SCRIPT = os.path.join(os.path.dirname(__file__), os.pardir, "bin", "mailgz.py")
ALERT_ACTIONS_CONF = os.path.join(os.path.dirname(__file__), os.pardir, "default", "alert_actions.conf")
SYSTEM_TOKEN = "system-token"
SESSION_TOKEN = "session-token"


def test_alert_actions_conf_does_not_set_execute_cmd():
    """splunkd stops passing --execute when alert.execute.cmd is set, and mailgz.py exits with 1."""
    import configparser
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.read(ALERT_ACTIONS_CONF, encoding="utf-8")
    assert parser.has_option("mailgz", "payload_format")
    assert not parser.has_option("mailgz", "alert.execute.cmd")
    assert parser.get("mailgz", "python.required") == "3.9,3.13"


# ---------------------------------------------------------------- unit tests

@pytest.mark.parametrize("raw, expected", [
    ("a@example.com", ["a@example.com"]),
    ("a@example.com, b@example.com", ["a@example.com", "b@example.com"]),
    ("a@example.com;b@example.com", ["a@example.com", "b@example.com"]),
    ("a@example.com\nb@example.com\r\nc@example.com", ["a@example.com", "b@example.com", "c@example.com"]),
    ("Ann <a@example.com>, b@example.com", ["a@example.com", "b@example.com"]),
    ("", []),
    (None, []),
    (" , ;; ", []),
])
def test_parse_recipients(raw, expected):
    assert mailgz.parse_recipients(raw) == expected


@pytest.mark.parametrize("allowed_list, expected_allowed", [
    (None, ["a@example.com", "b@other.org"]),
    ("", ["a@example.com", "b@other.org"]),
    ("allow_all", ["a@example.com", "b@other.org"]),
    ("example.com", ["a@example.com"]),
    ("EXAMPLE.com , other.net", ["a@example.com"]),
    ("allow_all, example.com", ["a@example.com"]),
    ("deny_all", []),
    ("deny_all, example.com", []),
    ("allow_all, deny_all", []),
])
def test_apply_allowed_domains(allowed_list, expected_allowed):
    recipients = ["a@example.com", "b@other.org"]
    allowed, removed = mailgz.apply_allowed_domains(recipients, allowed_list)
    assert allowed == expected_allowed
    assert sorted(allowed + removed) == sorted(recipients)


@pytest.mark.parametrize("name, expected", [
    ("Daily report", "Daily report"),
    ("a/b\\c:d", "a_b_c_d"),
    ("../../etc/passwd", "_.._etc_passwd"),
    ("   ", "results"),
    ("", "results"),
    (None, "results"),
    ("x" * 300, "x" * 100),
])
def test_safe_filename(name, expected):
    assert mailgz.safe_filename(name) == expected


def write_results(path, header, rows):
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


def read_gz_csv(path_or_bytes):
    if isinstance(path_or_bytes, bytes):
        text = gzip.decompress(path_or_bytes).decode("utf-8")
    else:
        with gzip.open(path_or_bytes, "rt", encoding="utf-8", newline="") as handle:
            text = handle.read()
    return list(csv.reader(io.StringIO(text, newline="")))


def test_remove_fields_drops_internal_columns(tmp_path):
    src, dst = tmp_path / "in.csv.gz", tmp_path / "out.csv.gz"
    write_results(src, ["_time", "host", "_raw", "__mv_host", "message"],
                  [["1", "h1", "raw1", "", "café 中文"], ["2", "h2", "raw2", "", "line1\nline2"]])
    assert mailgz.remove_fields(str(src), str(dst)) == 2
    assert read_gz_csv(str(dst)) == [["host", "message"], ["h1", "café 中文"], ["h2", "line1\nline2"]]


def test_remove_fields_accepts_fields_over_the_default_csv_limit(tmp_path):
    src, dst = tmp_path / "in.csv.gz", tmp_path / "out.csv.gz"
    big = "x" * 500_000
    write_results(src, ["_time", "big"], [["1", big]])
    assert mailgz.remove_fields(str(src), str(dst)) == 1
    assert read_gz_csv(str(dst))[1] == [big]


def test_remove_fields_pads_short_rows(tmp_path):
    src, dst = tmp_path / "in.csv.gz", tmp_path / "out.csv.gz"
    write_results(src, ["a", "b", "c"], [["1"], ["1", "2", "3"]])
    mailgz.remove_fields(str(src), str(dst))
    assert read_gz_csv(str(dst)) == [["a", "b", "c"], ["1", "", ""], ["1", "2", "3"]]


def test_remove_fields_rejects_empty_file(tmp_path):
    src = tmp_path / "in.csv.gz"
    with gzip.open(src, "wb"):
        pass
    with pytest.raises(ValueError):
        mailgz.remove_fields(str(src), str(tmp_path / "out.csv.gz"))


def test_build_message_rejects_header_injection(tmp_path):
    attachment = tmp_path / "a.csv.gz"
    attachment.write_bytes(b"x")
    payload = {"search_name": "x\r\nBcc: evil@example.org", "configuration": {}}
    with pytest.raises(ValueError):
        mailgz.build_message(payload, "splunk@host", ["a@example.com"], str(attachment))


# ------------------------------------------------------- end to end fixtures

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Sink:
    """aiosmtpd handler that keeps every envelope it receives."""

    def __init__(self):
        self.envelopes = []

    async def handle_DATA(self, server, session, envelope):
        self.envelopes.append(envelope)
        return "250 OK"


def start_smtp(sink, **kwargs):
    port = free_port()
    controller = Controller(sink, hostname="127.0.0.1", port=port, **kwargs)
    controller.start()
    return controller, port


@pytest.fixture
def smtp():
    sink = Sink()
    controller, port = start_smtp(sink)
    yield sink, port
    controller.stop()


@pytest.fixture(scope="session")
def tls_context(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    directory = tmp_path_factory.mktemp("tls")
    key, cert = str(directory / "key.pem"), str(directory / "cert.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", cert, "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


class FakeSplunkRest:
    """Serves the [email] stanza the way /servicesNS/nobody/system/configs/conf-alert_actions/email does."""

    def __init__(self, settings, status=200):
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append((self.path, self.headers.get("Authorization")))
                body = json.dumps({"entry": [{"name": "email", "content": settings}]}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.uri = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def rest_factory():
    servers = []

    def make(settings, status=200):
        server = FakeSplunkRest(settings, status)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.stop()


class Run:
    def __init__(self, tmp_path):
        self.tmp = tmp_path / "tmp"
        self.tmp.mkdir()
        self.splunk_home = tmp_path / "splunk"
        (self.splunk_home / "var" / "log" / "splunk").mkdir(parents=True)
        self.results = tmp_path / "results.csv.gz"
        write_results(self.results, ["_time", "host", "_raw", "count"],
                      [["1700000000", "h1", "raw one", "1"], ["1700000001", "h2", "raw two", "2"]])

    def execute(self, rest, recipients="a@example.com", search_name="My report", flag="--execute", **extra):
        payload = {
            "search_name": search_name,
            "results_link": "https://splunk.example.com/app/search/@go?sid=1",
            "results_file": str(self.results),
            "server_uri": rest.uri,
            "server_host": "splunk01",
            "session_key": SESSION_TOKEN,
            "system_authtoken": SYSTEM_TOKEN,
            "configuration": {"recipients": recipients, "result_count": "2"},
        }
        payload.update(extra)
        env = dict(os.environ, TMPDIR=str(self.tmp), SPLUNK_HOME=str(self.splunk_home))
        return subprocess.run([sys.executable, "-I", SCRIPT, flag], input=json.dumps(payload).encode(),
                              capture_output=True, env=env, timeout=120)

    def leftovers(self):
        return list(self.tmp.iterdir())


@pytest.fixture
def run(tmp_path):
    return Run(tmp_path)


def parse(envelope):
    return email.message_from_bytes(envelope.content, policy=policy.default)


def attachment_of(envelope):
    parts = [p for p in parse(envelope).iter_attachments()]
    assert len(parts) == 1
    return parts[0]


# ------------------------------------------------------------ end to end

def test_sends_gzip_csv_without_internal_columns(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port, "from": "splunk"})
    result = run.execute(rest, recipients="a@example.com, b@example.com")
    assert result.returncode == 0, result.stderr.decode()

    (envelope,) = sink.envelopes
    assert envelope.mail_from == "splunk@splunk01"
    assert envelope.rcpt_tos == ["a@example.com", "b@example.com"]
    message = parse(envelope)
    assert message["Subject"] == "Splunk results for My report"
    assert message["To"] == "a@example.com, b@example.com"
    body = message.get_body(preferencelist=("plain",)).get_content()
    assert "Your search has returned 2 events." in body
    assert "https://splunk.example.com/app/search/@go?sid=1" in body

    attachment = attachment_of(envelope)
    assert attachment.get_filename() == "My report.csv.gz"
    assert attachment.get_content_type() == "application/gzip"
    assert read_gz_csv(attachment.get_content()) == [["host", "count"], ["h1", "1"], ["h2", "2"]]

    path, authorization = rest.requests[0]
    assert path.startswith("/servicesNS/nobody/system/configs/conf-alert_actions/email")
    assert authorization == "Splunk " + SYSTEM_TOKEN
    assert run.leftovers() == []


def test_falls_back_to_session_key_without_system_token(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(rest, system_authtoken="")
    assert result.returncode == 0, result.stderr.decode()
    assert rest.requests[0][1] == "Splunk " + SESSION_TOKEN


def test_sender_keeps_domain_from_email_settings(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port, "from": "alerts@corp.example"})
    assert run.execute(rest).returncode == 0
    assert sink.envelopes[0].mail_from == "alerts@corp.example"


def test_sends_more_than_fifty_thousand_rows(run, smtp, rest_factory):
    sink, smtp_port = smtp
    write_results(run.results, ["_time", "n"], [[str(i), str(i)] for i in range(60_000)])
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(rest)
    assert result.returncode == 0, result.stderr.decode()
    rows = read_gz_csv(attachment_of(sink.envelopes[0]).get_content())
    assert len(rows) == 60_001
    assert rows[0] == ["n"] and rows[-1] == ["59999"]


def test_non_ascii_search_name(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port})
    assert run.execute(rest, search_name="Rapporto città / Café").returncode == 0
    message = parse(sink.envelopes[0])
    assert message["Subject"] == "Splunk results for Rapporto città / Café"
    assert attachment_of(sink.envelopes[0]).get_filename() == "Rapporto città _ Café.csv.gz"


def test_allowed_domain_list_removes_recipients(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port, "allowedDomainList": "example.com"})
    result = run.execute(rest, recipients="a@example.com, b@evil.org")
    assert result.returncode == 0, result.stderr.decode()
    assert sink.envelopes[0].rcpt_tos == ["a@example.com"]
    assert "b@evil.org" in result.stderr.decode()


@pytest.mark.parametrize("allowed_list, recipients", [
    ("deny_all", "a@example.com"),
    ("example.com", "b@evil.org"),
])
def test_allowed_domain_list_blocks_everything(run, smtp, rest_factory, allowed_list, recipients):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port, "allowedDomainList": allowed_list})
    result = run.execute(rest, recipients=recipients)
    assert result.returncode == 2
    assert sink.envelopes == []
    assert run.leftovers() == []


def test_fails_closed_when_rest_is_denied(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port}, status=403)
    result = run.execute(rest)
    assert result.returncode == 2
    assert sink.envelopes == []
    assert "403" in result.stderr.decode()


def test_fails_without_token(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(rest, system_authtoken="", session_key="")
    assert result.returncode == 2
    assert sink.envelopes == []


def test_no_recipients(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(rest, recipients="  ")
    assert result.returncode == 2
    assert rest.requests == []
    assert sink.envelopes == []


def test_smtp_down_returns_error_and_cleans_up(run, rest_factory):
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % free_port()})
    result = run.execute(rest)
    assert result.returncode == 2
    assert "mailgz failed" in result.stderr.decode()
    assert run.leftovers() == []


def test_header_injection_in_search_name_is_rejected(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(rest, search_name="x\r\nBcc: evil@evil.org")
    assert result.returncode == 2
    assert sink.envelopes == []
    assert run.leftovers() == []


def test_unsupported_flag(run, rest_factory):
    rest = rest_factory({})
    result = run.execute(rest, flag="--other")
    assert result.returncode == 1
    assert "Unsupported execution mode" in result.stderr.decode()


def test_log_file_is_written(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port})
    assert run.execute(rest).returncode == 0
    log = (run.splunk_home / "var" / "log" / "splunk" / "mailgz.log").read_text()
    assert "Sending alert My report (2 rows) to: a@example.com" in log
    assert "system-token" not in log and "session-token" not in log


def test_starttls(run, rest_factory, tls_context):
    sink = Sink()
    controller, port = start_smtp(sink, tls_context=tls_context)
    try:
        rest = rest_factory({"mailserver": "127.0.0.1:%d" % port, "use_tls": "1"})
        result = run.execute(rest)
        assert result.returncode == 0, result.stderr.decode()
        assert len(sink.envelopes) == 1
    finally:
        controller.stop()


def test_smtps(run, rest_factory, tls_context):
    sink = Sink()
    controller, port = start_smtp(sink, ssl_context=tls_context)
    try:
        rest = rest_factory({"mailserver": "127.0.0.1:%d" % port, "use_ssl": "1"})
        result = run.execute(rest)
        assert result.returncode == 0, result.stderr.decode()
        assert len(sink.envelopes) == 1
    finally:
        controller.stop()


def test_certificate_is_checked_when_sslverifyservercert_is_set(run, rest_factory, tls_context):
    sink = Sink()
    controller, port = start_smtp(sink, tls_context=tls_context)
    try:
        rest = rest_factory({"mailserver": "127.0.0.1:%d" % port, "use_tls": "1", "sslVerifyServerCert": "1"})
        result = run.execute(rest)
        assert result.returncode == 2
        assert sink.envelopes == []
    finally:
        controller.stop()


def test_auth_username_gives_a_warning(run, smtp, rest_factory):
    sink, smtp_port = smtp
    rest = rest_factory({"mailserver": "127.0.0.1:%d" % smtp_port, "auth_username": "relay-user"})
    result = run.execute(rest)
    assert result.returncode == 0
    assert "does not support SMTP authentication" in result.stderr.decode()
