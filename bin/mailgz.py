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
     "splunk btool", or from the conf files if btool fails. No token or REST call
     is needed.
  2. Removes the recipients, cc and bcc addresses that allowedDomainList does
     not permit.
  3. Copies the results to a gzip CSV in a private temporary directory, without
     the columns whose name starts with "_" (_time, _raw, __mv_*, ...).
  4. Sends the message through the SMTP server and deletes the temporary files,
     also when sending fails.

Optional alert parameters: cc, bcc, subject, message and filename (without
extension). cc and bcc take the same address list as recipients. The cc addresses
appear in the Cc header. The bcc addresses are only in the SMTP envelope, so no
one sees them in the mail.
Empty means the defaults: "Splunk results for <alert name>", a text with the
result count and a link, and the alert name. Line breaks in the subject become
spaces.

Exit code: 0 when the SMTP server accepted the message for every recipient. 1 for
a wrong command line, 2 for any other failure, 3 when the server accepted the
message but refused some recipients (the others did get it). Details go to
$SPLUNK_HOME/var/log/splunk/mailgz.log and to stderr (splunkd.log).

Not supported: SMTP authentication (auth_username is ignored with a warning),
and the per-alert action.email.allowedDomainList of savedsearches.conf.

Requires Python 3.9 or newer (Splunk Enterprise 10.x ships 3.9 and 3.13) and
only uses the standard library. SPLUNK_HOME is taken from the environment, or
derived from the script location.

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
  #   | sendalert mailgz param.recipients="a@example.com" param.subject="Daily report" param.filename="daily-report"
  #   | sendalert mailgz param.recipients="a@example.com" param.cc="b@example.com" param.bcc="c@example.com"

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
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
from email.message import EmailMessage
from email.utils import formatdate, getaddresses, make_msgid

LOG = logging.getLogger("mailgz")

TRUE_VALUES = ("1", "true", "t", "yes", "on")
ADDRESS_RE = re.compile(r"[A-Za-z0-9._+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+")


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


def one_line(text):
    """Collapse all whitespace, including line breaks, so a value is safe in a header."""
    return " ".join((text or "").split())


def attachment_name(config, search_name):
    """Attachment file name: the filename parameter if set, else the search name."""
    base = re.sub(r"(\.csv)?(\.gz)?$", "", (config.get("filename") or "").strip(), flags=re.I)
    return safe_filename(base or search_name) + ".csv.gz"


def parse_recipients(raw):
    """Split an address list on commas, semicolons and newlines.

    A piece that cannot be parsed as an address is kept as written, so that the
    address check names it instead of dropping it (and the others) silently.
    """
    addresses = []
    for token in re.split(r"[,;\r\n]+", raw or ""):
        token = token.strip()
        if not token:
            continue
        parsed = [address for _, address in getaddresses([token]) if address]
        addresses.append(parsed[0] if len(parsed) == 1 else token)
    return addresses


def unique_addresses(addresses):
    """Drop repeated addresses (case-insensitive), keeping the first of each."""
    seen, result = set(), []
    for address in addresses:
        if address.lower() not in seen:
            seen.add(address.lower())
            result.append(address)
    return result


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


def find_splunk_home():
    """SPLUNK_HOME from the environment, else derived from etc/apps/<app>/bin/mailgz.py."""
    splunk_home = os.environ.get("SPLUNK_HOME")
    if splunk_home:
        return splunk_home
    here = os.path.dirname(os.path.abspath(__file__))
    candidate = os.path.normpath(os.path.join(here, os.pardir, os.pardir, os.pardir, os.pardir))
    if os.path.isdir(os.path.join(candidate, "etc", "system")):
        return candidate
    raise RuntimeError("SPLUNK_HOME is not set and cannot be derived from %s" % here)


def read_email_stanza(path):
    """Return the settings of [default] and [email] from one conf file, [email] winning."""
    default, email_stanza = {}, {}
    current = None
    with open(path, encoding="utf-8", errors="replace") as conf:
        for line in conf:
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("["):
                name = line[1:line.find("]")] if "]" in line else line[1:]
                current = default if name == "default" else email_stanza if name == "email" else None
            elif current is not None and "=" in line:
                key, _, value = line.partition("=")
                current[key.strip()] = value.strip()
    default.update(email_stanza)
    return default


def read_email_settings_from_files(splunk_home):
    """Merge alert_actions.conf like btool does in global context (fallback when btool fails).

    From lowest to highest priority: system/default, app default directories,
    app local directories, system/local. Between apps the one whose directory
    name sorts first wins.
    """
    apps_dir = os.path.join(splunk_home, "etc", "apps")
    try:
        apps = sorted(os.listdir(apps_dir), reverse=True)
    except OSError:
        apps = []
    paths = [os.path.join(splunk_home, "etc", "system", "default", "alert_actions.conf")]
    paths += [os.path.join(apps_dir, app, "default", "alert_actions.conf") for app in apps]
    paths += [os.path.join(apps_dir, app, "local", "alert_actions.conf") for app in apps]
    paths.append(os.path.join(splunk_home, "etc", "system", "local", "alert_actions.conf"))
    settings = {}
    for path in paths:
        if os.path.isfile(path):
            settings.update(read_email_stanza(path))
    return settings


def fetch_email_settings():
    """Read the merged [email] stanza of alert_actions.conf: btool first, then the conf files."""
    splunk_home = find_splunk_home()
    command = [os.path.join(splunk_home, "bin", "splunk"), "btool", "alert_actions", "list", "email"]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                encoding="utf-8", errors="replace", timeout=60)
        if result.returncode != 0:
            raise RuntimeError("btool exited with %d: %s" % (result.returncode, result.stderr.strip()[:300]))
        settings = parse_btool_stanza(result.stdout)
        if settings:
            return settings
        raise RuntimeError("btool returned no [email] stanza")
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        LOG.warning("%s; reading the alert_actions.conf files directly", exc)
    settings = read_email_settings_from_files(splunk_home)
    if not settings:
        raise RuntimeError("no [email] settings found in alert_actions.conf")
    return settings


def find_results_file(payload):
    """Path of the gzip CSV results. Falls back to results.csv.gz next to a different results_file."""
    results_file = payload.get("results_file")
    if results_file and os.path.isfile(results_file) and not results_file.endswith(".zst"):
        return results_file
    if results_file:
        sibling = os.path.join(os.path.dirname(results_file), "results.csv.gz")
        if os.path.isfile(sibling):
            LOG.warning("results_file %s is not a gzip CSV, using %s", results_file, sibling)
            return sibling
    raise FileNotFoundError(
        "no gzip CSV results found (results_file=%r); check that forceCsvResults = true is set "
        "for the mailgz stanza in alert_actions.conf" % results_file)


def remove_fields(results_in, results_out):
    """Copy a gzip CSV without the columns that start with "_". Returns the row count."""
    csv.field_size_limit(2 ** 31 - 1)
    rows = 0
    with gzip.open(results_in, "rt", encoding="utf-8", errors="replace", newline="") as infile, \
            gzip.open(results_out, "wt", encoding="utf-8", newline="") as outfile:
        reader = csv.reader(line.replace("\0", "") for line in infile)
        header = next(reader, None)
        if header is None:
            return 0
        keep = [i for i, name in enumerate(header) if not name.startswith("_")]
        writer = csv.writer(outfile)
        writer.writerow([header[i] for i in keep])
        for row in reader:
            writer.writerow([row[i] if i < len(row) else "" for i in keep])
            rows += 1
    return rows


def result_count(config, rows):
    """Result count for the default body.

    Splunk fills $job.resultCount$ only when the job is finished. In an ad hoc
    | sendalert search it is 0 or empty, so the rows of the attachment are used then.
    """
    token = str(config.get("result_count") or "").strip()
    if token.isdigit() and int(token) > 0:
        return token
    return str(rows) if rows is not None else "?"


def build_message(payload, sender, recipients, attachment_path, rows=None, cc=()):
    config = payload.get("configuration") or {}
    search_name = payload.get("search_name") or "Splunk alert"
    message = EmailMessage()
    message["Subject"] = one_line(config.get("subject")) or "Splunk results for %s" % search_name
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    if cc:
        message["Cc"] = ", ".join(cc)
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2] or None)
    body = (config.get("message") or "").strip()
    message.set_content(body or (
        "Your search has returned %s events.\nView custom alert results in Splunk: %s"
        % (result_count(config, rows), payload.get("results_link", ""))))
    with open(attachment_path, "rb") as attachment:
        message.add_attachment(
            attachment.read(), maintype="application", subtype="gzip",
            filename=attachment_name(config, search_name))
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
    try:
        if use_tls and not use_ssl:
            smtp.starttls(context=context)
        return smtp.send_message(message, from_addr=sender, to_addrs=recipients)
    finally:
        try:
            smtp.quit()
        except (smtplib.SMTPException, OSError):
            smtp.close()


def run(payload):
    config = payload.get("configuration") or {}
    search_name = payload.get("search_name") or "Splunk alert"
    to_list = parse_recipients(config.get("recipients"))
    cc_list = parse_recipients(config.get("cc"))
    bcc_list = parse_recipients(config.get("bcc"))
    if not to_list:
        raise ValueError("no recipients configured for alert %s" % search_name)
    invalid = [a for a in to_list + cc_list + bcc_list if not ADDRESS_RE.fullmatch(a)]
    if invalid:
        raise ValueError("invalid recipient(s): %s" % ", ".join(invalid))

    settings = fetch_email_settings()
    allowed_domains = settings.get("allowedDomainList")
    to_list, removed = apply_allowed_domains(to_list, allowed_domains)
    cc_list, removed_cc = apply_allowed_domains(cc_list, allowed_domains)
    bcc_list, removed_bcc = apply_allowed_domains(bcc_list, allowed_domains)
    removed += removed_cc + removed_bcc
    if removed:
        LOG.warning("Alert %s: recipients removed by allowedDomainList: %s",
                    search_name, ", ".join(removed))
    if not to_list:
        raise ValueError("no recipient left after applying allowedDomainList")
    recipients = unique_addresses(to_list + cc_list + bcc_list)

    sender = (settings.get("from") or "splunk").strip()
    if "@" not in sender:
        sender = "%s@%s" % (sender, payload.get("server_host") or socket.getfqdn())

    results_file = find_results_file(payload)

    with tempfile.TemporaryDirectory(prefix="mailgz-") as tmpdir:
        attachment = os.path.join(tmpdir, safe_filename(search_name) + ".csv.gz")
        rows = remove_fields(results_file, attachment)
        message = build_message(payload, sender, to_list, attachment, rows, cc_list)
        LOG.info("Sending alert %s (%d rows) to: %s", search_name, rows, ", ".join(recipients))
        refused = send_message(message, sender, recipients, settings)
    if refused:
        LOG.error("Alert %s: SMTP server refused: %s", search_name, refused)
        return 3
    LOG.info("Alert %s sent", search_name)


def main(argv):
    if len(argv) < 2 or argv[1] != "--execute":
        print("FATAL Unsupported execution mode (expected --execute flag)", file=sys.stderr)
        return 1
    setup_logging()
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(128 + signum))
    try:
        payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        return run(payload) or 0
    except Exception:
        LOG.exception("mailgz failed")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
