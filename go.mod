module github.com/eshu-hq/eshu-collector-aws-cloud

go 1.26.12

require (
	github.com/aws/aws-sdk-go-v2 v1.51.1
	github.com/aws/aws-sdk-go-v2/config v1.34.2
	github.com/aws/aws-sdk-go-v2/service/apigateway v1.55.2
	github.com/aws/aws-sdk-go-v2/service/apigatewayv2 v1.48.2
	github.com/aws/aws-sdk-go-v2/service/cloudfront v1.81.0
	github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs v1.96.0
	github.com/aws/aws-sdk-go-v2/service/dynamodb v1.76.2
	github.com/aws/aws-sdk-go-v2/service/ec2 v1.356.1
	github.com/aws/aws-sdk-go-v2/service/ecr v1.72.2
	github.com/aws/aws-sdk-go-v2/service/ecs v1.109.1
	github.com/aws/aws-sdk-go-v2/service/eks v1.108.2
	github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2 v1.68.2
	github.com/aws/aws-sdk-go-v2/service/eventbridge v1.57.2
	github.com/aws/aws-sdk-go-v2/service/iam v1.72.2
	github.com/aws/aws-sdk-go-v2/service/lambda v1.122.1
	github.com/aws/aws-sdk-go-v2/service/rds v1.139.1
	github.com/aws/aws-sdk-go-v2/service/route53 v1.76.1
	github.com/aws/aws-sdk-go-v2/service/s3 v1.119.2
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.53.2
	github.com/aws/aws-sdk-go-v2/service/sns v1.50.2
	github.com/aws/aws-sdk-go-v2/service/sqs v1.55.2
	github.com/aws/aws-sdk-go-v2/service/ssm v1.86.2
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.2
	gopkg.in/yaml.v3 v3.0.1
)

require github.com/aws/aws-sdk-go-v2/service/kms v1.65.2

require (
	github.com/aws/aws-sdk-go-v2/service/autoscaling v1.84.2
	github.com/aws/aws-sdk-go-v2/service/cloudtrail v1.67.2
	github.com/aws/aws-sdk-go-v2/service/guardduty v1.104.3
	github.com/aws/aws-sdk-go-v2/service/opensearch v1.92.2
	github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi v1.44.2
	github.com/aws/aws-sdk-go-v2/service/wafv2 v1.91.2
)

require github.com/aws/aws-sdk-go-v2/service/securityhub v1.91.1

require github.com/aws/aws-sdk-go-v2/service/inspector2 v1.68.2

require github.com/aws/aws-sdk-go-v2/service/trustedadvisor v1.26.2

require (
	github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1.8.1 // indirect
	github.com/aws/aws-sdk-go-v2/credentials v1.22.2
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.16 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.19 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.19 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.19 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.31 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/checksum v1.11.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/endpoint-discovery v1.13.19 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.19 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/s3shared v1.21.1 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.2 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.2 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.2 // indirect
	github.com/aws/smithy-go v1.31.2
	github.com/eshu-hq/eshu-sdk/collector v0.2.0-rc.4.0.20261207174236-bea7a824514d
	github.com/eshu-hq/eshu-sdk/factschema v0.1.0-rc.30
)
