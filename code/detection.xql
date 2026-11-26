// Detection: an AWS service role (meant for Lambda/ECS/etc.) used with the AWS CLI.
// Palo Alto Cortex XSIAM / XQL. Dataset name depends on how the AWS integration is onboarded.
// Signal from this case: role level1 normally appears as awslambda-worker inside AWS;
// the stolen key appeared as aws-cli on a Mac from 104.102.221.250.
// Not executed against a live XSIAM tenant — a portable starting point to tune.

dataset = amazon_aws_raw
| alter identity_type = json_extract_scalar(userIdentity, "$.type")
| alter role = json_extract_scalar(userIdentity, "$.sessionContext.sessionIssuer.arn")
| filter identity_type = "AssumedRole"
| filter role contains "service-role"
| filter userAgent contains "aws-cli"
| fields _time, role, sourceIPAddress, eventName, userAgent
