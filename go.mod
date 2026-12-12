module github.com/eshu-hq/eshu-collector-aws-cloud

go 1.26.12

require (
	github.com/aws/aws-sdk-go-v2 v1.49.1
	github.com/aws/aws-sdk-go-v2/config v1.33.29
	github.com/aws/aws-sdk-go-v2/service/apigateway v1.54.0
	github.com/aws/aws-sdk-go-v2/service/apigatewayv2 v1.47.0
	github.com/aws/aws-sdk-go-v2/service/cloudfront v1.79.0
	github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs v1.93.0
	github.com/aws/aws-sdk-go-v2/service/dynamodb v1.75.0
	github.com/aws/aws-sdk-go-v2/service/ec2 v1.353.0
	github.com/aws/aws-sdk-go-v2/service/ecr v1.71.0
	github.com/aws/aws-sdk-go-v2/service/ecs v1.107.0
	github.com/aws/aws-sdk-go-v2/service/eks v1.107.0
	github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2 v1.66.0
	github.com/aws/aws-sdk-go-v2/service/eventbridge v1.56.0
	github.com/aws/aws-sdk-go-v2/service/iam v1.71.0
	github.com/aws/aws-sdk-go-v2/service/lambda v1.120.0
	github.com/aws/aws-sdk-go-v2/service/rds v1.137.0
	github.com/aws/aws-sdk-go-v2/service/route53 v1.74.0
	github.com/aws/aws-sdk-go-v2/service/s3 v1.118.0
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.52.0
	github.com/aws/aws-sdk-go-v2/service/sns v1.49.0
	github.com/aws/aws-sdk-go-v2/service/sqs v1.54.0
	github.com/aws/aws-sdk-go-v2/service/ssm v1.85.0
	github.com/aws/aws-sdk-go-v2/service/sts v1.56.0
	gopkg.in/yaml.v3 v3.0.1
)

require github.com/aws/aws-sdk-go-v2/service/kms v1.64.0

require (
	github.com/aws/aws-sdk-go-v2/service/autoscaling v1.83.0
	github.com/aws/aws-sdk-go-v2/service/cloudtrail v1.66.0
	github.com/aws/aws-sdk-go-v2/service/guardduty v1.103.0
	github.com/aws/aws-sdk-go-v2/service/opensearch v1.90.0
	github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi v1.43.0
	github.com/aws/aws-sdk-go-v2/service/wafv2 v1.90.0
)

require github.com/aws/aws-sdk-go-v2/service/securityhub v1.89.0

require github.com/aws/aws-sdk-go-v2/service/inspector2 v1.66.0

require github.com/aws/aws-sdk-go-v2/service/trustedadvisor v1.25.0

require (
	github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1.7.30 // indirect
	github.com/aws/aws-sdk-go-v2/credentials v1.21.10
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.13 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.16 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.16 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.16 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.28 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/checksum v1.11.17 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/endpoint-discovery v1.13.16 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.16 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/s3shared v1.20.16 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.15.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.40.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.45.0 // indirect
	github.com/aws/smithy-go v1.29.0
	github.com/eshu-hq/eshu-sdk/collector v0.2.0-rc.4.0.20261207174236-bea7a824514d
	github.com/eshu-hq/eshu-sdk/factschema v0.1.0-rc.23.0.20261212201914-addb31a62039
)
