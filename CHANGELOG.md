# Changelog

## 2.2.1

- An address that cannot be parsed, such as `name@@example.com`, is now named in the
  error ("invalid recipient(s): ..."). Before, the whole list was dropped and the log
  said that no recipients were configured.
- The app is released under the MIT license. `LICENSE` is in the package.
- Removed `bin/mailgz.py.orig`, the Python 2 script of the original app.
- Added `appIcon.png` and `appIcon_2x.png`.
- `sc_admin` can write the app permissions, next to `admin` and `power`.
- The author in `app.conf` credits both the original author and the maintainer.

## 2.2.0

- New optional parameters `cc` and `bcc`, with fields in the alert dialog. They take the
  same list format as `recipients`. The cc addresses are in the `Cc` header, the bcc
  addresses are only in the SMTP envelope. `allowedDomainList` and the address check
  apply to both, and an address listed twice gets the mail once.

## 2.1.1

- The default mail body no longer says "0 events" when the search is run ad hoc with
  `| sendalert`. Splunk fills `$job.resultCount$` only after the job has finished, so in that
  case the count is taken from the rows of the attachment. Saved searches still show the
  token value, which is the total found by the search.

## 2.1.0

- New optional parameters `subject`, `message` and `filename`, with fields in the alert
  dialog. Splunk tokens such as `$name$` work in them.
- Tests run on GitHub Actions for Python 3.9 and 3.13, with an AppInspect check.

## 2.0.0

Maintained again, with a rewrite of the alert action for Splunk Enterprise 10.x.

Breaking changes

- Python 3 only (3.9 or 3.13). The Python 2 script could not run on Splunk 9 or 10.
- The sender, SMTP server and TLS settings now come from the `[email]` stanza of
  `alert_actions.conf` (Settings > Server settings > Email settings). Before, the
  sender was fixed to `splunk@mydomain.com` and the server to `localhost:25`.
- `allowedDomainList` of the `[email]` stanza is applied to the recipients.
- A failed send now makes the action exit with a non-zero code. Before, errors were
  printed and the script always exited with 0.

Fixes

- The [email] settings are read with `splunk btool`, not through REST. The REST call
  returned HTTP 401 on a Splunk 10 search head cluster.
- `forceCsvResults = true` is set, so Splunk 10 stores the results as gzip CSV and not
  in its internal SRS format (`results.srs.zst`).
- A refused recipient is no longer ignored: the action exits with 3 and logs it.
- Recipients must be plain addresses, so a pasted `Name, Surname <a@x.it>` list or
  `a%evil.org@example.com` cannot reach the SMTP server.
- Mails have Date and Message-ID headers. Zero results, NUL bytes and invalid UTF-8
  in the results no longer stop the send. A failing QUIT after the server accepted
  the message is no longer an error. SIGTERM removes the temporary files.
- If btool fails, `[email]` is read from the conf files. `SPLUNK_HOME` is derived from
  the script location when the environment lacks it.
- Several recipients now work. The old code passed the raw string to `sendmail`.
- The cleaned file is written to a private temporary directory and removed after
  sending. Before, `out.csv` was left in the current directory and concurrent alerts
  overwrote each other.
- Fields larger than 128 KB no longer stop the export.
- The attachment name is cleaned, and a search name with a line break cannot inject
  mail headers.
- The `fields` list was printed to stdout on every run. That was removed.

Packaging

- `python.version` and `python.required` are declared in `alert_actions.conf`
  (10.0 reads the first, 10.2 and later read the second). `alert.execute.cmd` is not
  set on purpose: with it, splunkd did not pass `--execute` and the script exited with 1.
- `app.conf` has `[id]`, `[package]` and a semver version. `is_configured` is gone.
- Removed `metadata/local.meta`, which held role names from the original author's
  server, and the duplicate `default/ui/alerts/mailgz.html` (Splunk reads
  `default/data/ui/alerts/`).
- Added tests (pytest, with a local SMTP server and a fake `splunk btool`),
  `build-package.sh` and a full README.

## 1.0

Original release by Raul Macian.
