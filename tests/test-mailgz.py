"""
Tests for bin/mailgz.py.

Usage examples:
  python3 -m pytest                  # whole suite, from the repo root
  python3 -m pytest -k domain        # only the allowedDomainList tests
  python3 -m pytest -x -vv           # stop at the first failure, verbose

Needs: pip install pytest aiosmtpd

The end to end tests run mailgz.py as a subprocess with the same stdin payload
that splunkd sends. A fake $SPLUNK_HOME/bin/splunk prints the [email] stanza
the way "splunk btool alert_actions list email" does, and a real SMTP server on
127.0.0.1 (aiosmtpd) receives the message. There is no live Splunk in these tests.
"""

import csv
import email
import gzip
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
from email import policy

import pytest
from aiosmtpd.controller import Controller

import mailgz

SCRIPT = os.path.join(os.path.dirname(__file__), os.pardir, "bin", "mailgz.py")
ALERT_ACTIONS_CONF = os.path.join(os.path.dirname(__file__), os.pardir, "default", "alert_actions.conf")
SESSION_TOKEN = "session-token"


def test_alert_actions_conf_does_not_set_execute_cmd():
    """splunkd stops passing --execute when alert.execute.cmd is set, and mailgz.py exits with 1."""
    import configparser
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.read(ALERT_ACTIONS_CONF, encoding="utf-8")
    assert parser.has_option("mailgz", "payload_format")
    assert not parser.has_option("mailgz", "alert.execute.cmd")
    assert parser.get("mailgz", "python.required") == "3.9,3.13"
    assert parser.get("mailgz", "forceCsvResults") == "true"
    assert not parser.has_option("mailgz", "passSystemAuth")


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


def test_remove_fields_accepts_empty_file(tmp_path):
    src = tmp_path / "in.csv.gz"
    with gzip.open(src, "wb"):
        pass
    assert mailgz.remove_fields(str(src), str(tmp_path / "out.csv.gz")) == 0


def test_remove_fields_survives_nul_and_invalid_utf8(tmp_path):
    src = tmp_path / "in.csv.gz"
    with gzip.open(src, "wb") as f:
        f.write(b"host,count\nh\x001,\xff2\n")
    dst = tmp_path / "out.csv.gz"
    assert mailgz.remove_fields(str(src), str(dst)) == 1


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

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if address.startswith("refused@"):
            return "550 no such user"
        envelope.rcpt_tos.append(address)
        return "250 OK"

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


class Run:
    def __init__(self, tmp_path):
        self.tmp = tmp_path / "tmp"
        self.tmp.mkdir()
        self.splunk_home = tmp_path / "splunk"
        (self.splunk_home / "var" / "log" / "splunk").mkdir(parents=True)
        self.results = tmp_path / "results.csv.gz"
        self.btool_calls = tmp_path / "btool-calls.txt"
        write_results(self.results, ["_time", "host", "_raw", "count"],
                      [["1700000000", "h1", "raw one", "1"], ["1700000001", "h2", "raw two", "2"]])

    def email_settings(self, settings, exit_code=0):
        """Install a fake splunk binary that answers btool with this [email] stanza."""
        binary = self.splunk_home / "bin" / "splunk"
        binary.parent.mkdir(exist_ok=True)
        body = "[email]\n" + "".join("%s = %s\n" % item for item in settings.items())
        binary.write_text(
            "#!%s\n"
            "import sys\n"
            "open(%r, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
            "sys.stdout.write(%r)\n"
            "sys.stderr.write('fake btool error\\n' if %d else '')\n"
            "sys.exit(%d)\n" % (sys.executable, str(self.btool_calls), body, exit_code, exit_code))
        binary.chmod(0o755)

    def btool_commands(self):
        return self.btool_calls.read_text().splitlines() if self.btool_calls.exists() else []

    def execute(self, recipients="a@example.com", search_name="My report", flag="--execute", **extra):
        payload = {
            "search_name": search_name,
            "results_link": "https://splunk.example.com/app/search/@go?sid=1",
            "results_file": str(self.results),
            "server_host": "splunk01",
            "session_key": SESSION_TOKEN,
            "configuration": {"recipients": recipients, "result_count": "2"},
        }
        payload["configuration"].update(extra.pop("config", {}))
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


def test_result_count_uses_token_when_set():
    assert mailgz.result_count({"result_count": "112552"}, 50000) == "112552"


@pytest.mark.parametrize("token", ["0", "", None, "$job.resultCount$"])
def test_result_count_falls_back_to_rows(token):
    config = {} if token is None else {"result_count": token}
    assert mailgz.result_count(config, 1000) == "1000"


def test_result_count_unknown_without_rows():
    assert mailgz.result_count({}, None) == "?"


# ------------------------------------------------------------ end to end

def test_ad_hoc_zero_result_count_uses_attachment_rows(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port, "from": "splunk"})
    result = run.execute(config={"result_count": "0"})
    assert result.returncode == 0, result.stderr.decode()
    (envelope,) = sink.envelopes
    body = parse(envelope).get_body(preferencelist=("plain",)).get_content()
    assert "Your search has returned 2 events." in body


def test_sends_gzip_csv_without_internal_columns(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port, "from": "splunk"})
    result = run.execute(recipients="a@example.com, b@example.com")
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

    assert run.btool_commands() == ["btool alert_actions list email"]
    assert run.leftovers() == []


def test_sender_keeps_domain_from_email_settings(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port, "from": "alerts@corp.example"})
    assert run.execute().returncode == 0
    assert sink.envelopes[0].mail_from == "alerts@corp.example"


def test_sends_more_than_fifty_thousand_rows(run, smtp):
    sink, smtp_port = smtp
    write_results(run.results, ["_time", "n"], [[str(i), str(i)] for i in range(60_000)])
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute()
    assert result.returncode == 0, result.stderr.decode()
    rows = read_gz_csv(attachment_of(sink.envelopes[0]).get_content())
    assert len(rows) == 60_001
    assert rows[0] == ["n"] and rows[-1] == ["59999"]


def test_non_ascii_search_name(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    assert run.execute(search_name="Rapporto città / Café").returncode == 0
    message = parse(sink.envelopes[0])
    assert message["Subject"] == "Splunk results for Rapporto città / Café"
    assert attachment_of(sink.envelopes[0]).get_filename() == "Rapporto città _ Café.csv.gz"


def test_allowed_domain_list_removes_recipients(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port, "allowedDomainList": "example.com"})
    result = run.execute(recipients="a@example.com, b@evil.org")
    assert result.returncode == 0, result.stderr.decode()
    assert sink.envelopes[0].rcpt_tos == ["a@example.com"]
    assert "b@evil.org" in result.stderr.decode()


@pytest.mark.parametrize("allowed_list, recipients", [
    ("deny_all", "a@example.com"),
    ("example.com", "b@evil.org"),
])
def test_allowed_domain_list_blocks_everything(run, smtp, allowed_list, recipients):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port, "allowedDomainList": allowed_list})
    result = run.execute(recipients=recipients)
    assert result.returncode == 2
    assert sink.envelopes == []
    assert run.leftovers() == []


def test_falls_back_to_conf_files_when_btool_fails(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "wrong"}, exit_code=1)
    conf = run.splunk_home / "etc" / "system" / "local"
    conf.mkdir(parents=True)
    (conf / "alert_actions.conf").write_text("[email]\nmailserver = 127.0.0.1:%d\nfrom = a@corp.example\n" % smtp_port)
    result = run.execute()
    assert result.returncode == 0, result.stderr.decode()
    assert sink.envelopes[0].mail_from == "a@corp.example"
    assert "reading the alert_actions.conf files directly" in result.stderr.decode()


def test_conf_file_precedence(tmp_path):
    home = tmp_path
    for rel, body in {
        "etc/system/default/alert_actions.conf": "[email]\nmailserver = sysdefault\nfrom = sysdefault\nuse_tls = 0\n",
        "etc/apps/b/default/alert_actions.conf": "[email]\nfrom = b-default\nuse_tls = 1\n",
        "etc/apps/a/default/alert_actions.conf": "[default]\nfrom = a-global\n[email]\nuse_tls = 2\n",
        "etc/apps/b/local/alert_actions.conf": "[email]\nuse_ssl = b-local\n",
        "etc/system/local/alert_actions.conf": "# note\n[email]\nmailserver = syslocal\n",
    }.items():
        path = home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    settings = mailgz.read_email_settings_from_files(str(home))
    assert settings == {"mailserver": "syslocal", "from": "a-global", "use_tls": "2", "use_ssl": "b-local"}


def test_fails_when_btool_and_files_are_unusable(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "x"}, exit_code=1)
    result = run.execute()
    assert result.returncode == 2
    assert sink.envelopes == []
    assert "no [email] settings found" in result.stderr.decode()


def test_splunk_home_is_derived_from_the_script_location(tmp_path):
    bin_dir = tmp_path / "etc" / "apps" / "splunk_gzip_alerts" / "bin"
    bin_dir.mkdir(parents=True)
    (tmp_path / "etc" / "system").mkdir()
    shutil.copy(SCRIPT, bin_dir / "mailgz.py")
    env = {k: v for k, v in os.environ.items() if k != "SPLUNK_HOME"}
    code = "import sys; sys.path.insert(0, %r); import mailgz; print(mailgz.find_splunk_home())" % str(bin_dir)
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, env=env, text=True)
    assert result.stdout.strip() == str(tmp_path)


def test_srs_results_file_falls_back_to_csv_next_to_it(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    srs = run.results.with_name("results.srs.zst")
    srs.write_bytes(b"not csv")
    shutil.copy(run.results, run.results.with_name("results.csv.gz")) if run.results.name != "results.csv.gz" else None
    result = run.execute(results_file=str(srs))
    assert result.returncode == 0, result.stderr.decode()
    assert "using" in result.stderr.decode()


def test_missing_results_file_points_to_forcecsvresults(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(results_file=str(run.results.parent / "missing" / "results.srs.zst"))
    assert result.returncode == 2
    assert sink.envelopes == []
    assert "forceCsvResults" in result.stderr.decode()
    assert run.leftovers() == []


def test_btool_values_may_contain_equals_signs():
    text = "[email]\nmailserver = smtp.example.com:25\nfrom = a=b@example.com\nauth_password = $7$x=\n"
    assert mailgz.parse_btool_stanza(text) == {
        "mailserver": "smtp.example.com:25", "from": "a=b@example.com", "auth_password": "$7$x="}


def test_btool_parser_ignores_other_stanzas():
    text = "[other]\nmailserver = wrong\n[email]\nmailserver = right\n[third]\nmailserver = wrong\n"
    assert mailgz.parse_btool_stanza(text) == {"mailserver": "right"}


def test_no_recipients(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(recipients="  ")
    assert result.returncode == 2
    assert run.btool_commands() == []
    assert sink.envelopes == []


def test_smtp_down_returns_error_and_cleans_up(run):
    run.email_settings({"mailserver": "127.0.0.1:%d" % free_port()})
    result = run.execute()
    assert result.returncode == 2
    assert "mailgz failed" in result.stderr.decode()
    assert run.leftovers() == []


def test_header_injection_in_search_name_is_rejected(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(search_name="x\r\nBcc: evil@evil.org")
    assert result.returncode == 2
    assert sink.envelopes == []
    assert run.leftovers() == []


def test_unsupported_flag(run):
    run.email_settings({})
    result = run.execute(flag="--other")
    assert result.returncode == 1
    assert "Unsupported execution mode" in result.stderr.decode()


def test_log_file_is_written(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    assert run.execute().returncode == 0
    log = (run.splunk_home / "var" / "log" / "splunk" / "mailgz.log").read_text()
    assert "Sending alert My report (2 rows) to: a@example.com" in log
    assert "session-token" not in log


def test_starttls(run, tls_context):
    sink = Sink()
    controller, port = start_smtp(sink, tls_context=tls_context)
    try:
        run.email_settings({"mailserver": "127.0.0.1:%d" % port, "use_tls": "1"})
        result = run.execute()
        assert result.returncode == 0, result.stderr.decode()
        assert len(sink.envelopes) == 1
    finally:
        controller.stop()


def test_smtps(run, tls_context):
    sink = Sink()
    controller, port = start_smtp(sink, ssl_context=tls_context)
    try:
        run.email_settings({"mailserver": "127.0.0.1:%d" % port, "use_ssl": "1"})
        result = run.execute()
        assert result.returncode == 0, result.stderr.decode()
        assert len(sink.envelopes) == 1
    finally:
        controller.stop()


def test_certificate_is_checked_when_sslverifyservercert_is_set(run, tls_context):
    sink = Sink()
    controller, port = start_smtp(sink, tls_context=tls_context)
    try:
        run.email_settings({"mailserver": "127.0.0.1:%d" % port, "use_tls": "1", "sslVerifyServerCert": "1"})
        result = run.execute()
        assert result.returncode == 2
        assert sink.envelopes == []
    finally:
        controller.stop()


def test_auth_username_gives_a_warning(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port, "auth_username": "relay-user"})
    result = run.execute()
    assert result.returncode == 0
    assert "does not support SMTP authentication" in result.stderr.decode()


def test_refused_recipient_is_reported(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(recipients="a@example.com, refused@example.com")
    assert result.returncode == 3
    assert sink.envelopes[0].rcpt_tos == ["a@example.com"]
    assert "refused" in result.stderr.decode()


@pytest.mark.parametrize("recipients", [
    "Rossi, Mario <m@example.com>; Bianchi, Anna <a@example.com>",
    "a%evil.org@example.com",
    "plainword",
])
def test_invalid_recipients_stop_the_send(run, smtp, recipients):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(recipients=recipients)
    assert result.returncode == 2
    assert sink.envelopes == []
    assert "invalid recipient" in result.stderr.decode()


def test_cc_is_in_header_and_bcc_only_in_envelope(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(recipients="a@example.com", config={"cc": "b@example.com; c@example.com", "bcc": "d@example.com"})
    assert result.returncode == 0, result.stderr.decode()
    (envelope,) = sink.envelopes
    assert envelope.rcpt_tos == ["a@example.com", "b@example.com", "c@example.com", "d@example.com"]
    message = parse(envelope)
    assert message["To"] == "a@example.com"
    assert message["Cc"] == "b@example.com, c@example.com"
    assert message["Bcc"] is None
    assert "d@example.com" not in envelope.content.decode("utf-8", "replace")


def test_without_cc_and_bcc_there_is_no_cc_header(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    assert run.execute().returncode == 0
    assert parse(sink.envelopes[0])["Cc"] is None


def test_repeated_address_gets_the_mail_once(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(recipients="a@example.com", config={"cc": "A@example.com", "bcc": "a@example.com, b@example.com"})
    assert result.returncode == 0, result.stderr.decode()
    assert sink.envelopes[0].rcpt_tos == ["a@example.com", "b@example.com"]


@pytest.mark.parametrize("field", ["cc", "bcc"])
def test_allowed_domain_list_applies_to_cc_and_bcc(run, smtp, field):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port, "allowedDomainList": "example.com"})
    result = run.execute(recipients="a@example.com", config={field: "b@evil.org, c@example.com"})
    assert result.returncode == 0, result.stderr.decode()
    assert sink.envelopes[0].rcpt_tos == ["a@example.com", "c@example.com"]
    assert "b@evil.org" in result.stderr.decode()


@pytest.mark.parametrize("field", ["cc", "bcc"])
def test_invalid_cc_or_bcc_stops_the_send(run, smtp, field):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(config={field: "not-an-address"})
    assert result.returncode == 2
    assert sink.envelopes == []
    assert "invalid recipient" in result.stderr.decode()


def test_cc_alone_does_not_replace_recipients(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(recipients="", config={"cc": "b@example.com"})
    assert result.returncode == 2
    assert sink.envelopes == []


@pytest.mark.parametrize("raw, expected", [
    ("a@@b.com, c@d.com", ["a@@b.com", "c@d.com"]),
    ("a@example.com; b@example.com\nc@example.com", ["a@example.com", "b@example.com", "c@example.com"]),
    ("Mario <m@example.com>", ["m@example.com"]),
    (" , ,", []),
    (None, []),
])
def test_parse_recipients_keeps_malformed_pieces(raw, expected):
    assert mailgz.parse_recipients(raw) == expected


def test_malformed_address_is_named_and_the_others_are_not_dropped(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(recipients="marco@@example.com, ok@example.com")
    assert result.returncode == 2
    assert sink.envelopes == []
    assert "invalid recipient(s): marco@@example.com" in result.stderr.decode()
    assert "no recipients configured" not in result.stderr.decode()


def test_message_has_date_and_message_id(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    assert run.execute().returncode == 0
    message = parse(sink.envelopes[0])
    assert message["Date"] and message["Message-ID"]


def test_empty_results_still_send_a_mail(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    with gzip.open(run.results, "wb"):
        pass
    result = run.execute()
    assert result.returncode == 0, result.stderr.decode()
    assert len(sink.envelopes) == 1


def test_subject_message_and_filename_parameters(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    config = {"subject": "Failed logins,\r\n 42 users", "message": "See the attachment.",
              "filename": "failed-logins.csv.gz"}
    result = run.execute(config=config)
    assert result.returncode == 0, result.stderr.decode()
    message = parse(sink.envelopes[0])
    assert message["Subject"] == "Failed logins, 42 users"
    assert message.get_body().get_content().strip() == "See the attachment."
    assert [part.get_filename() for part in message.iter_attachments()] == ["failed-logins.csv.gz"]


@pytest.mark.parametrize("filename, expected", [
    ("report", "report.csv.gz"),
    ("report.csv", "report.csv.gz"),
    ("../etc/passwd", "_etc_passwd.csv.gz"),
    ("", "My report.csv.gz"),
])
def test_attachment_name(filename, expected):
    assert mailgz.attachment_name({"filename": filename}, "My report") == expected


def test_empty_parameters_keep_the_defaults(run, smtp):
    sink, smtp_port = smtp
    run.email_settings({"mailserver": "127.0.0.1:%d" % smtp_port})
    result = run.execute(config={"subject": "", "message": "", "filename": ""})
    assert result.returncode == 0, result.stderr.decode()
    message = parse(sink.envelopes[0])
    assert message["Subject"] == "Splunk results for My report"
    assert "returned 2 events" in message.get_body().get_content()
    assert [part.get_filename() for part in message.iter_attachments()] == ["My report.csv.gz"]
