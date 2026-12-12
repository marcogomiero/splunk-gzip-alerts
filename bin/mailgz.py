#!/usr/bin/env python3
"""
mailgz.py - Splunk custom alert action that emails the full search results as
a gzip-compressed CSV attachment.

Splunk starts this script when an alert with the "mailgz" action fires. The
payload arrives as JSON on stdin (payload_format = json in alert_actions.conf)
and the full results are in the gzip CSV file named by payload["results_file"].

What the script does:
  1. Reads mailserver, from, use_ssl, use_tls, sslVerifyServerCert and
     allowedDomainList from the [email] stanza of alert_actions.conf (the same
     settings as Settings > Server settings > Email settings), with
     "splunk btool". No token or REST call is needed.
  2. Removes the recipients that allowedDomainList does not permit.
  3. Copies the results to a gzip CSV in a private temporary directory, without
     the columns whose name starts with "_" (_time, _raw, __mv_*, ...).
  4. Sends the message through the SMTP server and deletes the temporary files,
     also when sending fails.

Exit code: 0 only when the SMTP server accepted the message. 1 for a wrong
command line, 2 for any other failure. Details go to
$SPLUNK_HOME/var/log/splunk/mailgz.log and to stderr (splunkd.log).

Not supported: SMTP authentication (auth_username is ignored with a warning),
and the per-alert action.email.allowedDomainList of savedsearches.conf.

Requires Python 3.9 or newer (Splunk Enterprise 10.x ships 3.9 and 3.13) and
only uses the standard library. SPLUNK_HOME must be set, splunkd does that.

alert_actions.conf must set forceCsvResults = true. Without it Splunk 10 can
store the results in its internal SRS format (results.srs.zst) and there is no
gzip CSV for this script to read.

Usage examples:
  # Started by splunkd, never by hand. Payload on stdin. splunkd adds --execute
  # only when alert.execute.cmd is not set in alert_actions.conf, so leave it unset:
  python3 mailgz.py --execute < payload.json

  # Run an alert action from a search, to test the app (SPL):
  #   index=_internal | head 20000 | table _time host source
  #   | sendalert mailgz param.recipients="first@example.com, second@example.com"

  # Minimal payload.json (a real one also holds sid, app, owner, result...):
  #   {
  #     "search_name": "My report",
  #     "results_link": "https://splunk.example.com/app/search/@go?sid=1",
  #     "results_file": "/opt/splunk/var/run/splunk/dispatch/1/results.csv.gz",
  #     "server_host": "splunk01",
  #     "configuration": {"recipients": "first@example.com", "result_count": "112552"}
  #   }

  # Check by hand what the script reads as email settings (as the splunk user):
  #   $SPLUNK_HOME/bin/splunk btool alert_actions list email

  # Unit and end to end tests (pip install pytest aiosmtpd), from the repo root:
  #   python3 -m pytest
"""

import csv
import gzip
import json
import logging
import logging.handlers
import os
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
from email.message import EmailMessage
from email.utils import getaddresses

LOG = logging.getLogger("mailgz")

TRUE_VALUES = ("1", "true", "t", "yes", "on")


def setup_logging():
    """Log to stderr and, when SPLUNK_HOME is set, to var/log/splunk/mailgz.log."""
    if LOG.handlers:
        return
    LOG.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(formatter)
    LOG.addHandler(stderr_handler)
    splunk_home = os.environ.get("SPLUNK_HOME")
    if splunk_home:
        path = os.path.join(splunk_home, "var", "log", "splunk", "mailgz.log")
        try:
            file_handler = logging.handlers.RotatingFileHandler(
                path, maxBytes=10 * 1024 * 1024, backupCount=3, encoding="utf-8")
        except OSError as exc:
            LOG.warning("Cannot open %s: %s", path, exc)
        else:
            file_handler.setFormatter(formatter)
            LOG.addHandler(file_handler)


def is_true(value):
    return str(value).strip().lower() in TRUE_VALUES


def safe_filename(name):
    """Make a search name usable as an attachment file name."""
    cleaned = re.sub(r"[^\w.\- ]+", "_", name or "").strip(" .")
    return cleaned[:100] or "results"


def parse_recipients(raw):
    """Split a recipients string on commas, semicolons and newlines."""
    text = re.sub(r"[;\r\n]+", ",", raw or "")
    return [address for _, address in getaddresses([text]) if address]


def apply_allowed_domains(recipients, allowed_domain_list):
    """Apply the allowedDomainList semantics of the [email] stanza.

    Returns (allowed, removed). An empty or missing list allows every domain,
    "deny_all" allows none, and "allow_all" combined with domains allows only
    those domains, as described in the alert_actions.conf spec.
    """
    tokens = {t.strip().lower() for t in (allowed_domain_list or "").split(",") if t.strip()}
    if "deny_all" in tokens:
        return [], list(recipients)
    domains = tokens - {"allow_all"}
    if not domains:
        return list(recipients), []
    allowed, removed = [], []
    for address in recipients:
        domain = address.rpartition("@")[2].lower()
        (allowed if domain in domains else removed).append(address)
    return allowed, removed


def parse_btool_stanza(text):
    """Return the key = value pairs of the [email] stanza in btool output."""
    settings = {}
    in_stanza = False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            in_stanza = line == "[email]"
        elif in_stanza and "=" in line:
            key, _, value = line.partition("=")
            settings[key.strip()] = value.strip()
    return settings


def fetch_email_settings():
    """Read the merged [email] stanza of alert_actions.conf with btool."""
    splunk_home = os.environ.get("SPLUNK_HOME")
    if not splunk_home:
        raise RuntimeError("SPLUNK_HOME is not set")
    command = [os.path.join(splunk_home, "bin", "splunk"), "btool", "alert_actions", "list", "email"]
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                            encoding="utf-8", errors="replace", timeout=120)
    if result.returncode != 0:
        raise RuntimeError("btool exited with %d: %s" % (result.returncode, result.stderr.strip()[:500]))
    settings = parse_btool_stanza(result.stdout)
    if not settings:
        raise RuntimeError("btool returned no [email] stanza")
    return settings


def remove_fields(results_in, results_out):
    """Copy a gzip CSV without the columns that start with "_". Returns the row count."""
    csv.field_size_limit(2 ** 31 - 1)
    rows = 0
    with gzip.open(results_in, "rt", encoding="utf-8", newline="") as infile, \
            gzip.open(results_out, "wt", encoding="utf-8", newline="") as outfile:
        reader = csv.reader(infile)
        header = next(reader, None)
        if header is None:
            raise ValueError("results file %s is empty" % results_in)
        keep = [i for i, name in enumerate(header) if not name.startswith("_")]
        writer = csv.writer(outfile)
        writer.writerow([header[i] for i in keep])
        for row in reader:
            writer.writerow([row[i] if i < len(row) else "" for i in keep])
            rows += 1
    return rows


def build_message(payload, sender, recipients, attachment_path):
    config = payload.get("configuration") or {}
    search_name = payload.get("search_name") or "Splunk alert"
    message = EmailMessage()
    message["Subject"] = "Splunk results for %s" % search_name
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message.set_content(
        "Your search has returned %s events.\nView custom alert results in Splunk: %s"
        % (config.get("result_count", "?"), payload.get("results_link", "")))
    with open(attachment_path, "rb") as attachment:
        message.add_attachment(
            attachment.read(), maintype="application", subtype="gzip",
            filename=safe_filename(search_name) + ".csv.gz")
    return message


def send_message(message, sender, recipients, settings):
    server = (settings.get("mailserver") or "localhost").strip()
    host, _, port = server.rpartition(":")
    if not port.isdigit():
        host, port = server, ""
    use_ssl = is_true(settings.get("use_ssl"))
    use_tls = is_true(settings.get("use_tls"))
    port = int(port) if port else (465 if use_ssl else 25)
    context = ssl.create_default_context()
    if not is_true(settings.get("sslVerifyServerCert")):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if (settings.get("auth_username") or "").strip():
        LOG.warning("auth_username is set in [email] but mailgz does not support SMTP authentication")
    if use_ssl:
        smtp = smtplib.SMTP_SSL(host, port, timeout=60, context=context)
    else:
        smtp = smtplib.SMTP(host, port, timeout=60)
    with smtp:
        if use_tls and not use_ssl:
            smtp.starttls(context=context)
        smtp.send_message(message, from_addr=sender, to_addrs=recipients)


def run(payload):
    config = payload.get("configuration") or {}
    search_name = payload.get("search_name") or "Splunk alert"
    recipients = parse_recipients(config.get("recipients"))
    if not recipients:
        raise ValueError("no recipients configured for alert %s" % search_name)

    settings = fetch_email_settings()
    recipients, removed = apply_allowed_domains(recipients, settings.get("allowedDomainList"))
    if removed:
        LOG.warning("Alert %s: recipients removed by allowedDomainList: %s",
                    search_name, ", ".join(removed))
    if not recipients:
        raise ValueError("no recipient left after applying allowedDomainList")

    sender = (settings.get("from") or "splunk").strip()
    if "@" not in sender:
        sender = "%s@%s" % (sender, payload.get("server_host") or socket.getfqdn())

    results_file = payload.get("results_file")
    if not results_file or not os.path.isfile(results_file):
        raise FileNotFoundError(
            "results file %r does not exist; check that forceCsvResults = true is set "
            "for the mailgz stanza in alert_actions.conf" % results_file)

    with tempfile.TemporaryDirectory(prefix="mailgz-") as tmpdir:
        attachment = os.path.join(tmpdir, safe_filename(search_name) + ".csv.gz")
        rows = remove_fields(results_file, attachment)
        message = build_message(payload, sender, recipients, attachment)
        LOG.info("Sending alert %s (%d rows) to: %s", search_name, rows, ", ".join(recipients))
        send_message(message, sender, recipients, settings)
    LOG.info("Alert %s sent", search_name)


def main(argv):
    if len(argv) < 2 or argv[1] != "--execute":
        print("FATAL Unsupported execution mode (expected --execute flag)", file=sys.stderr)
        return 1
    setup_logging()
    try:
        payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        run(payload)
    except Exception:
        LOG.exception("mailgz failed")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
