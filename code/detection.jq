# Same detection as detection.xql, runnable locally with jq:
#   find LOG_DIR -name "*.json" -exec cat {} + | jq -r -f code/detection.jq
.Records[]
| select(.userIdentity.type == "AssumedRole")
| select((.userIdentity.sessionContext.sessionIssuer.arn // "") | contains("service-role"))
| select((.userAgent // "") | contains("aws-cli"))
| [.eventTime, .userIdentity.sessionContext.sessionIssuer.arn, .sourceIPAddress, .eventName, .userAgent]
| @tsv
