action.mailgz.param.result_count = <string>
* Number of results returned
action.mailgz.param.recipients = <string>
* Recipients to receive the mail, separated by commas, semicolons or new lines
action.mailgz.param.cc = <string>
* Cc addresses, same format as recipients. Optional
param.bcc = <string>
* Bcc addresses, same format as recipients. Not shown in the mail headers. Optional
param.subject = <string>
* Mail subject. Splunk tokens such as $name$ and $results.count$ work. Optional
action.mailgz.param.message = <string>
* Mail body. Optional
action.mailgz.param.filename = <string>
* Attachment name without extension, ".csv.gz" is added. Optional
