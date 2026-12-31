// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	producerFixtureAccountID = "123456789012"
	producerFixtureRegion    = "us-east-1"
)

// newProducerFixtureAWSServer serves deterministic offline AWS control-plane
// responses across STS, EC2, ECR, IAM, RDS, Route 53, S3, CloudTrail,
// GuardDuty, Inspector v2, Trusted Advisor, and Auto Scaling (denied) so
// TestProducerFixtureConformance exercises the real live AWS SDK v2 loaders
// without network access or real credentials.
func newProducerFixtureAWSServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleJSONTarget(t, w, r) {
			return
		}
		if handleRESTPath(t, w, r) {
			return
		}
		if handleS3Path(t, w, r) {
			return
		}
		if handleQueryAction(t, w, r) {
			return
		}
		t.Errorf("unexpected AWS stub request %s %s target=%q query=%q",
			r.Method, r.URL.Path, r.Header.Get("X-Amz-Target"), r.URL.RawQuery)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)
	return server
}

func writeStubBody(t *testing.T, w http.ResponseWriter, contentType string, status int, body string) {
	t.Helper()
	w.Header().Set("Content-Type", contentType)
	if status != 0 {
		w.WriteHeader(status)
	}
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("write stub response: %v", err)
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	writeStubBody(t, w, "application/x-amz-json-1.1", 0, body)
}

func writeXML(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	writeStubBody(t, w, "text/xml", 0, body)
}

func queryEnvelope(action, inner string) string {
	return fmt.Sprintf(
		`<%sResponse><%sResult>%s</%sResult><ResponseMetadata><RequestId>req-fixture</RequestId></ResponseMetadata></%sResponse>`,
		action, action, inner, action, action,
	)
}

func handleJSONTarget(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	target := r.Header.Get("X-Amz-Target")
	if target == "" {
		return false
	}
	switch {
	case strings.HasSuffix(target, ".DescribeRepositories"):
		writeJSON(t, w, `{"repositories":[{"repositoryArn":"arn:aws:ecr:us-east-1:123456789012:repository/orders","registryId":"123456789012","repositoryName":"orders","repositoryUri":"123456789012.dkr.ecr.us-east-1.amazonaws.com/orders"}]}`)
	case strings.HasSuffix(target, ".ListTagsForResource"):
		writeJSON(t, w, `{"tags":[{"Key":"team","Value":"checkout"}]}`)
	case strings.HasSuffix(target, ".DescribeImages"):
		writeJSON(t, w, `{"imageDetails":[{"registryId":"123456789012","repositoryName":"orders","imageDigest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","imageTags":["v1.0.0"]}]}`)
	case strings.HasSuffix(target, ".GetLifecyclePolicy"):
		writeJSON(t, w, `{"registryId":"123456789012","repositoryName":"orders","lifecyclePolicyText":"{\"rules\":[]}"}`)
	case strings.HasSuffix(target, ".DescribeTrails"):
		writeJSON(t, w, `{"trailList":[{"Name":"org-audit","TrailARN":"arn:aws:cloudtrail:us-east-1:123456789012:trail/org-audit","HomeRegion":"us-east-1","IsMultiRegionTrail":true,"IsOrganizationTrail":true,"S3BucketName":"audit-logs-bucket","S3KeyPrefix":"org-prefix"}]}`)
	case strings.HasSuffix(target, ".GetTrailStatus"):
		writeJSON(t, w, `{"IsLogging":true}`)
	default:
		return false
	}
	return true
}

func handleRESTPath(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone":
		writeXML(t, w, `<ListHostedZonesResponse><HostedZones><HostedZone><Id>/hostedzone/ZEXAMPLE1</Id><Name>example.test.</Name><Config><PrivateZone>false</PrivateZone></Config><ResourceRecordSetCount>1</ResourceRecordSetCount></HostedZone></HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>`)
	case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/ZEXAMPLE1/rrset":
		writeXML(t, w, `<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>api.example.test.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.10</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)
	case r.Method == http.MethodGet && r.URL.Path == "/detector":
		writeJSON(t, w, `{"detectorIds":["det-1"]}`)
	case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1":
		writeJSON(t, w, `{"status":"ENABLED","findingPublishingFrequency":"FIFTEEN_MINUTES"}`)
	case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1/publishingDestination":
		writeJSON(t, w, `{"destinations":[]}`)
	case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings":
		writeJSON(t, w, `{"findingIds":["gd-finding-1"]}`)
	case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/get":
		writeJSON(t, w, `{"findings":[{"id":"gd-finding-1","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-finding-1","accountId":"123456789012","region":"us-east-1","type":"Recon:EC2/PortProbeUnprotectedPort","title":"Unprotected port probe","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false,"count":1}}]}`)
	case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/statistics":
		writeJSON(t, w, `{"findingStatistics":{"groupedByFindingType":[]}}`)
	case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
		writeJSON(t, w, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"},"lambda":{"status":"ENABLED"}}}]}`)
	case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
		writeJSON(t, w, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"123456789012","severityCounts":{"all":1,"critical":1,"high":0,"medium":0,"low":0,"informational":0}}}]}`)
	case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
		writeJSON(t, w, `{"coveredResources":[{"accountId":"123456789012","resourceId":"i-0123456789abcdef0","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","lastScannedAt":1765378800,"scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"},"resourceMetadata":{"ec2":{"platform":"LINUX"}}}]}`)
	case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
		writeJSON(t, w, `{"findings":[{"awsAccountId":"123456789012","findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-ec2-1","type":"PACKAGE_VULNERABILITY","title":"CVE-2026-1001 - openssl","description":"fixture-only description","severity":"CRITICAL","status":"ACTIVE","inspectorScore":9.8,"fixAvailable":"YES","exploitAvailable":"YES","epss":{"score":0.94},"firstObservedAt":1765375200,"lastObservedAt":1765378800,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-1001","vulnerablePackages":[{"name":"openssl","version":"3.0.1","fixedInVersion":"3.0.2","packageManager":"OS"}]},"resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0123456789abcdef0","region":"us-east-1","details":{"awsEc2Instance":{"platform":"UBUNTU_24_04"}}}]}]}`)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/recommendations":
		writeJSON(t, w, `{"recommendationSummaries":[{"id":"rec-r53-01","arn":"arn:aws:trustedadvisor::123456789012:recommendation/rec-r53-01","checkArn":"arn:aws:trustedadvisor:::check/check-r53-alias","name":"Amazon Route 53 Alias Resource Record Sets","source":"ta_check","status":"warning","type":"standard","pillars":["fault_tolerance"],"awsServices":["route53"],"lastUpdatedAt":"2026-12-10T09:00:00Z","resourcesAggregates":{"errorCount":0,"warningCount":1,"okCount":0,"excludedCount":0}}]}`)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/recommendations/") && strings.HasSuffix(r.URL.Path, "/resources"):
		writeJSON(t, w, `{"recommendationResourceSummaries":[{"id":"res-r53-01","arn":"arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-r53-01/res-r53-01","recommendationArn":"arn:aws:trustedadvisor::123456789012:recommendation/rec-r53-01","awsResourceId":"/hostedzone/ZEXAMPLE1","regionCode":"us-east-1","status":"warning","exclusionStatus":"included","lastUpdatedAt":"2026-12-10T09:05:00Z","metadata":{"zone_name":"example.test.","record_type":"A"}}]}`)
	default:
		return false
	}
	return true
}

func handleS3Path(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	if r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.Query().Has("bucket-region") {
		writeXML(t, w, `<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets><Bucket><Name>audit-logs-bucket</Name><BucketRegion>us-east-1</BucketRegion><CreationDate>2026-01-01T00:00:00Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>`)
		return true
	}
	if r.URL.Path != "/audit-logs-bucket" {
		return false
	}
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodHead:
		w.Header().Set("X-Amz-Bucket-Region", producerFixtureRegion)
		w.WriteHeader(http.StatusOK)
	case q.Has("tagging"):
		writeXML(t, w, `<Tagging><TagSet><Tag><Key>env</Key><Value>prod</Value></Tag></TagSet></Tagging>`)
	case q.Has("encryption"):
		writeXML(t, w, `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>`)
	case q.Has("versioning"):
		writeXML(t, w, `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`)
	case q.Has("publicAccessBlock"):
		writeXML(t, w, `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`)
	case q.Has("policyStatus"):
		writeXML(t, w, `<PolicyStatus><IsPublic>false</IsPublic></PolicyStatus>`)
	case q.Has("policy"):
		writeStubBody(t, w, "application/json", 0, `{"Version":"2012-10-17","Statement":[{"Sid":"PartnerRead","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::222233334444:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::audit-logs-bucket/*"}]}`)
	case q.Has("ownershipControls"):
		writeXML(t, w, `<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`)
	case q.Has("website"):
		writeStubBody(t, w, "application/xml", http.StatusNotFound, `<Error><Code>NoSuchWebsiteConfiguration</Code><Message>none</Message></Error>`)
	case q.Has("logging"):
		writeXML(t, w, `<BucketLoggingStatus></BucketLoggingStatus>`)
	case q.Has("replication"):
		writeStubBody(t, w, "application/xml", http.StatusNotFound, `<Error><Code>ReplicationConfigurationNotFoundError</Code><Message>none</Message></Error>`)
	default:
		return false
	}
	return true
}

func handleQueryAction(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	if r.Method != http.MethodPost {
		return false
	}
	if err := r.ParseForm(); err != nil {
		return false
	}
	action := r.Form.Get("Action")
	if action == "" {
		return false
	}
	switch action {
	case "GetCallerIdentity":
		writeXML(t, w, queryEnvelope(action, `<Account>123456789012</Account><Arn>arn:aws:sts::123456789012:assumed-role/eshu-readonly/conformance</Arn><UserId>AROAEXAMPLE:conformance</UserId>`))
	case "DescribeAutoScalingGroups":
		writeStubBody(t, w, "text/xml", http.StatusForbidden, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>denied</Message></Error><RequestId>req-asg-denied</RequestId></ErrorResponse>`)
	case "ListRoles":
		writeXML(t, w, queryEnvelope(action, `<Roles><member><RoleName>app-reader</RoleName><Arn>arn:aws:iam::123456789012:role/app-reader</Arn><Path>/</Path><RoleId>AROAEXAMPLE0000000001</RoleId><CreateDate>2026-01-01T00:00:00Z</CreateDate><AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22Service%22%3A%22ec2.amazonaws.com%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D</AssumeRolePolicyDocument></member></Roles>`))
	case "GetRole":
		writeXML(t, w, queryEnvelope(action, `<Role><RoleName>app-reader</RoleName><Arn>arn:aws:iam::123456789012:role/app-reader</Arn><Path>/</Path><RoleId>AROAEXAMPLE0000000001</RoleId><CreateDate>2026-01-01T00:00:00Z</CreateDate><AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22Service%22%3A%22ec2.amazonaws.com%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D</AssumeRolePolicyDocument></Role>`))
	case "ListAttachedRolePolicies":
		writeXML(t, w, queryEnvelope(action, `<AttachedPolicies><member><PolicyName>ReadOnlyAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PolicyArn></member></AttachedPolicies>`))
	case "ListRolePolicies":
		writeXML(t, w, queryEnvelope(action, `<PolicyNames><member>inline-s3-read</member></PolicyNames>`))
	case "GetRolePolicy":
		writeXML(t, w, queryEnvelope(action, `<RoleName>app-reader</RoleName><PolicyName>inline-s3-read</PolicyName><PolicyDocument>{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::audit-logs-bucket/*"}}</PolicyDocument>`))
	case "GetPolicy":
		writeXML(t, w, queryEnvelope(action, `<Policy><PolicyName>ReadOnlyAccess</PolicyName><PolicyId>ANPAEXAMPLE0000000001</PolicyId><Arn>arn:aws:iam::aws:policy/ReadOnlyAccess</Arn><Path>/</Path><DefaultVersionId>v1</DefaultVersionId><AttachmentCount>1</AttachmentCount></Policy>`))
	case "GetPolicyVersion":
		writeXML(t, w, queryEnvelope(action, `<PolicyVersion><Document>{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}}</Document><VersionId>v1</VersionId><IsDefaultVersion>true</IsDefaultVersion><CreateDate>2026-01-01T00:00:00Z</CreateDate></PolicyVersion>`))
	case "ListUsers", "ListPolicies", "ListInstanceProfiles", "ListOpenIDConnectProviders", "ListAccountAliases":
		writeXML(t, w, queryEnvelope(action, `<IsTruncated>false</IsTruncated>`))
	case "DescribeDBInstances":
		writeXML(t, w, queryEnvelope(action, `<DBInstances><DBInstance><DBInstanceIdentifier>orders-db</DBInstanceIdentifier><DBInstanceArn>arn:aws:rds:us-east-1:123456789012:db:orders-db</DBInstanceArn><Engine>postgres</Engine><EngineVersion>16.4</EngineVersion><DBInstanceStatus>available</DBInstanceStatus><StorageEncrypted>true</StorageEncrypted><PubliclyAccessible>false</PubliclyAccessible><MultiAZ>true</MultiAZ><Endpoint><Address>orders-db.example.test</Address><Port>5432</Port></Endpoint></DBInstance></DBInstances>`))
	case "DescribeDBClusters", "DescribeDBSubnetGroups":
		writeXML(t, w, queryEnvelope(action, ``))
	case "DescribeVpcs":
		writeXML(t, w, `<DescribeVpcsResponse><requestId>ok</requestId><vpcSet><item><vpcId>vpc-0123456789abcdef0</vpcId><cidrBlock>10.0.0.0/16</cidrBlock><state>available</state></item></vpcSet></DescribeVpcsResponse>`)
	case "DescribeSecurityGroups":
		writeXML(t, w, `<DescribeSecurityGroupsResponse><requestId>ok</requestId><securityGroupInfo><item><groupId>sg-0123456789abcdef0</groupId><groupName>app-sg</groupName><vpcId>vpc-0123456789abcdef0</vpcId></item></securityGroupInfo></DescribeSecurityGroupsResponse>`)
	case "DescribeSecurityGroupRules":
		writeXML(t, w, `<DescribeSecurityGroupRulesResponse><requestId>ok</requestId><securityGroupRuleSet><item><securityGroupRuleId>sgr-0123456789abcdef0</securityGroupRuleId><groupId>sg-0123456789abcdef0</groupId><isEgress>false</isEgress><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort><cidrIpv4>10.0.0.0/8</cidrIpv4></item></securityGroupRuleSet></DescribeSecurityGroupRulesResponse>`)
	case "DescribeInstances":
		writeXML(t, w, `<DescribeInstancesResponse><requestId>ok</requestId><reservationSet><item><instancesSet><item><instanceId>i-0123456789abcdef0</instanceId><instanceType>t3.medium</instanceType><vpcId>vpc-0123456789abcdef0</vpcId><instanceState><name>running</name></instanceState><groupSet><item><groupId>sg-0123456789abcdef0</groupId><groupName>app-sg</groupName></item></groupSet><metadataOptions><httpTokens>required</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
	default:
		if strings.HasPrefix(action, "Describe") {
			writeXML(t, w, `<`+action+`Response><requestId>ok</requestId></`+action+`Response>`)
			return true
		}
		return false
	}
	return true
}
