[mailgz]
param.trigger_reason = <string>
 * Provided for backwards compatibility with scripted alerts
param.result_count = <string>
* Number of results returned
param.recipients = <string>
* mail recipients, separated by commas, semicolons or new lines
* Only domains allowed by allowedDomainList in the [email] stanza are used
* The mail server, sender and TLS settings come from the [email] stanza too
param.cc = <string>
* Cc addresses, same format as recipients. Optional
param.bcc = <string>
* Bcc addresses, same format as recipients. Not shown in the mail headers. Optional
param.subject = <string>
* Mail subject. Empty means "Splunk results for <alert name>"
param.message = <string>
* Mail body. Empty means the result count and a link to the results
param.filename = <string>
* Attachment name without extension, ".csv.gz" is added. Empty means the alert name
