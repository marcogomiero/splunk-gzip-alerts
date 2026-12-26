# splunk-gzip-alerts

[![test](https://github.com/marcogomiero/splunk-gzip-alerts/actions/workflows/test.yml/badge.svg)](https://github.com/marcogomiero/splunk-gzip-alerts/actions/workflows/test.yml)

A Splunk alert action that emails the full results of a search as a gzip-compressed CSV attachment.

The standard email action caps the attachment at `maxresults` from `alert_actions.conf` (10000 rows by default). When a search returns more, the mail says "Only the first 10000 of 112552 results are included in the attached csv", and raising the limit for every alert is not a good option. This app adds a second action, `mailgz`, that takes the whole results file of the search job, drops the internal columns, compresses it and sends it. A CSV compresses well, so a result set of several hundred thousand rows usually stays small enough for a mail server.

This is a maintained fork of [rmacian/splunk-gzip-alerts](https://github.com/rmacian/splunk-gzip-alerts), which had no changes since 2018. Version 2.0 is a rewrite of the script for Python 3 and Splunk Enterprise 10.x. See [CHANGELOG.md](CHANGELOG.md).

## Requirements

- Splunk Enterprise 10.0 or later (the app declares Python 3.9 and 3.13, the two versions Splunk 10 ships).
- An SMTP server configured in Splunk under Settings > Server settings > Email settings.
- The app must be installed on the search head, or on each search head of a cluster, because that is where alert actions run.

It is not tested on Splunk Cloud, and no live Splunk instance was used for the tests (see [Testing](#testing)).

## Install

Build the package from a checkout:

```
./build-package.sh
```

This writes `dist/splunk-gzip-alerts-<version>.tar.gz`. The tarball holds a folder named `splunk_gzip_alerts`. Splunk does not allow hyphens in an app id, which is why the folder name differs from the repository name.

Install it with Splunk Web (Apps > Manage apps > Install app from file) or from the command line:

```
$SPLUNK_HOME/bin/splunk install app dist/splunk-gzip-alerts-2.2.1.tar.gz -auth admin:changeme
```

Restart Splunk if it asks for it. The app has no UI of its own (`is_visible = 0`). It only adds the alert action.

## Configure the mail server

`mailgz` does not have its own mail settings. It reads the `[email]` stanza of `alert_actions.conf`, the same one the standard email action uses:

| Setting | Use in mailgz |
| --- | --- |
| `mailserver` | SMTP server as `host` or `host:port`. Default `localhost`, port 25 (465 with `use_ssl`). |
| `from` | Sender. A value without `@` gets `@<server host>` added. |
| `use_ssl` | Connect with SMTPS. |
| `use_tls` | Upgrade the connection with STARTTLS. |
| `sslVerifyServerCert` | Check the server certificate. Default false, as in Splunk. |
| `allowedDomainList` | Recipients outside the listed domains are removed. `deny_all` blocks everything. When empty, any domain is allowed. |

If your instance already sends mail with the standard email action, nothing else is needed.

Not supported:

- SMTP authentication. If `auth_username` is set, a warning is logged and the message is sent without logging in. Use a relay that accepts mail from the search head by address.
- The per-alert `action.email.allowedDomainList` in `savedsearches.conf`. Only the global one in `alert_actions.conf` is applied. When `allowedDomainList` is empty, anyone who can create an alert with this action can send results to any address the SMTP server accepts. Set it if that matters to you. The standard email action has the same behavior.

## Use it in an alert

In Splunk Web:

1. Run a search and choose Save As > Alert, or edit an existing alert.
2. Under Trigger Actions, click Add Actions and pick "Custom Gzipped email".
3. Enter the recipients, separated by commas, semicolons or new lines.
4. Optionally set cc, bcc, the subject, the message and the attachment name.
5. Save.

By default the message has the subject `Splunk results for <alert name>`, a short text body with the result count and a link to the results (in an ad hoc `| sendalert` search the count is the number of rows in the attachment), and an attachment named `<alert name>.csv.gz`.

The optional fields change that:

| Field | Parameter | Default |
|---|---|---|
| cc | `action.mailgz.param.cc` | none |
| bcc | `action.mailgz.param.bcc` | none |
| subject | `action.mailgz.param.subject` | `Splunk results for <alert name>` |
| message | `action.mailgz.param.message` | result count and a link to the results |
| filename | `action.mailgz.param.filename` | alert name |

The filename has no extension, `.csv.gz` is added. Splunk expands tokens in these fields, for example `$name$`, `$results.count$` or `$job.sid$`. Line breaks in the subject become spaces.

cc and bcc take the same list format as recipients. The cc addresses are in the `Cc` header. The bcc addresses are only given to the SMTP server, so no recipient sees them in the mail. `allowedDomainList` and the address check apply to all three fields, and an address given twice gets the mail once.

In `savedsearches.conf`, the same alert looks like this:

```
[Daily failed logins]
search = index=auth action=failure | stats count by user, src
dispatch.earliest_time = -24h@h
dispatch.latest_time = @h
cron_schedule = 0 6 * * *
enableSched = 1
alert_type = always
actions = mailgz
action.mailgz = 1
action.mailgz.param.recipients = secops@example.com, soc-lead@example.com
action.mailgz.param.subject = Failed logins, $results.count$ users
action.mailgz.param.filename = failed-logins
```

You can also send a result set from any search, which is handy for a first test. Replace the address with your own:

```
index=_internal | head 20000 | table host source sourcetype
| sendalert mailgz param.recipients="you@example.com" param.subject="Test" param.filename="test"
```

## What the attachment contains

- The complete results file of the job, not the first `maxresults` rows.
- Every column whose name starts with an underscore is removed: `_time`, `_raw`, `_indextime`, `__mv_*` and so on. If you need the time, add `| eval time=strftime(_time, "%F %T")` before the end of the search and the new field is kept.
- UTF-8 CSV, compressed with gzip. Open it with `gunzip`, 7-Zip or any tool that reads `.gz`; Excel needs the file to be extracted first.

Limits that remain: the search itself, and the maximum message size your mail server accepts. The script loads the compressed file into memory to build the message, so very large attachments need a matching amount of RAM on the search head.

## Logs

The script writes to `$SPLUNK_HOME/var/log/splunk/mailgz.log` (10 MB, 3 rotated files) and to stderr, which ends up in `splunkd.log`. To see recent runs and errors:

```
index=_internal source=*mailgz.log*
| table _time _raw
```

```
index=_internal sourcetype=splunkd component=sendmodalert action=mailgz
```

The action exits with a non-zero code when it fails, so Splunk can see the failure. Tokens and results are never logged.

## Notes

- Use the trigger option **Once** in the alert. With **For each result** Splunk starts the action once per result, and each run mails the whole file.
- A search with zero results still sends a mail, with an empty attachment.
- A recipient, cc or bcc address that is not a plain `name@domain.tld` address stops the send. Names such as `Rossi, Mario <m@example.com>` are not accepted, use plain addresses.
- If the SMTP server refuses some recipients, the others still get the mail and the action exits with code 3.
- In an ad hoc `| sendalert` search the Statistics preview can start the action more than once, so you may get several mails while testing. A saved search runs it once.

## How it works

1. Splunk starts `bin/mailgz.py --execute` and sends a JSON payload on stdin.
2. The script runs `$SPLUNK_HOME/bin/splunk btool alert_actions list email` to read the `[email]` stanza. If btool fails, the script merges the `alert_actions.conf` files itself with the same precedence and logs a warning. This needs no token and no REST call, so it works for every alert owner. The action sets `forceCsvResults = true`, because Splunk 10 can otherwise store results in its internal SRS format (`results.srs.zst`) and there would be no gzip CSV to read.
3. Recipients are parsed and filtered with `allowedDomainList`.
4. The results file is copied to a temporary directory without the internal columns.
5. The message is sent, and the temporary files are deleted whether or not the send worked. If reading the settings fails, nothing is sent.

## Testing

```
pip install pytest aiosmtpd
python3 -m pytest
```

The suite has unit tests and end to end tests that run the script as Splunk does: JSON on stdin, a gzip CSV as results file, a fake `splunk btool` for `[email]` and a real SMTP server on localhost, including STARTTLS and SMTPS. It runs the same way on Python 3.9 and 3.13. There is no live Splunk in these tests, so the interaction with a real `splunkd` (payload fields, btool, Python selection) was checked against the documentation only.

To check the package against Splunk's rules:

```
pip install splunk-appinspect
splunk-appinspect inspect dist/splunk-gzip-alerts-2.2.1.tar.gz --mode precert
```

## Troubleshooting

- The action is not listed under Add Actions: check that the app is enabled and that `metadata/default.meta` still exports `alert_actions/mailgz` globally.
- `mailgz failed ... btool exited with ...` in the log: the user that runs Splunk cannot run `$SPLUNK_HOME/bin/splunk btool alert_actions list email`. Try the same command by hand as that user.
- `results file ... does not exist; check that forceCsvResults = true` in the log: the results were not stored as CSV. Check that `forceCsvResults = true` is still set for `[mailgz]` and was not overridden in a `local/` file.
- `no recipient left after applying allowedDomainList`: every address was outside the allowed domains. The removed addresses are listed in the log.
- The mail is rejected by the server: `use_tls` or authentication may be required. Authentication is not supported, see above.

## Layout

```
bin/mailgz.py                 the alert action
default/alert_actions.conf    action definition, Python version, forceCsvResults
default/data/ui/alerts/       recipients, cc, bcc and other fields shown in the alert dialog
default/app.conf              app id, version
LICENSE                       MIT license
metadata/default.meta         permissions and exports
README/*.spec                 spec files for the action parameters
tests/                        pytest suite
build-package.sh              builds the installable tarball
```

## License

MIT, see `LICENSE`.

## Credits

Original app by Raul Macian. This fork is maintained by Marco Gomiero.
