// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsguardduty "github.com/aws/aws-sdk-go-v2/service/guardduty"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func TestGuardDutySeverityLabelScale(t *testing.T) {
	t.Parallel()

	f64 := func(v float64) *float64 { return &v }
	cases := []struct {
		score *float64
		want  string
	}{
		{f64(10.0), securityfindingv1.SeverityLabelCritical},
		{f64(9.0), securityfindingv1.SeverityLabelCritical},
		{f64(8.9), securityfindingv1.SeverityLabelHigh},
		{f64(7.0), securityfindingv1.SeverityLabelHigh},
		{f64(6.9), securityfindingv1.SeverityLabelMedium},
		{f64(4.0), securityfindingv1.SeverityLabelMedium},
		{f64(3.9), securityfindingv1.SeverityLabelLow},
		{f64(1.0), securityfindingv1.SeverityLabelLow},
		{f64(0.1), securityfindingv1.SeverityLabelLow},
		{f64(0.0), securityfindingv1.SeverityLabelInformational},
		{nil, securityfindingv1.SeverityLabelInformational},
	}
	for _, tc := range cases {
		if got := guardDutySeverityLabel(tc.score); got != tc.want {
			t.Errorf("guardDutySeverityLabel(%v) = %q, want %q", tc.score, got, tc.want)
		}
	}
}

func TestMapGuardDutyFindingResourceCorrelationAndSanitization(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	cases := []struct {
		name          string
		finding       guarddutytypes.Finding
		wantTypes     []string
		wantAnchors   []string
		wantAction    string
		wantActorIP   string
		wantPrincipal string
		wantScore     *float64
	}{
		{
			name: "ec2 instance network connection",
			finding: guarddutytypes.Finding{
				Id:          aws.String("f-ec2"),
				Type:        aws.String("Backdoor:EC2/C&CActivity.B!DNS"),
				Title:       aws.String("EC2 instance communicating with disallowed IP"),
				Description: aws.String("SECRET_DESCRIPTION_DUMP token=raw-dump-must-never-emit"),
				Severity:    aws.Float64(8.0),
				CreatedAt:   aws.String("2026-12-08T16:00:00Z"),
				UpdatedAt:   aws.String("2026-12-08T17:00:00Z"),
				Service: &guarddutytypes.Service{
					Archived:       aws.Bool(false),
					Count:          aws.Int32(4),
					EventFirstSeen: aws.String("2026-12-08T16:05:00Z"),
					EventLastSeen:  aws.String("2026-12-08T16:55:00Z"),
					Action: &guarddutytypes.Action{
						ActionType: aws.String("NETWORK_CONNECTION"),
						NetworkConnectionAction: &guarddutytypes.NetworkConnectionAction{
							ConnectionDirection: aws.String("OUTBOUND"),
							Protocol:            aws.String("TCP"),
							Blocked:             aws.Bool(true),
							RemotePortDetails:   &guarddutytypes.RemotePortDetails{Port: aws.Int32(8443)},
							RemoteIpDetails: &guarddutytypes.RemoteIpDetails{
								IpAddressV4:  aws.String("198.51.100.77"),
								Organization: &guarddutytypes.Organization{Asn: aws.String("64512")},
								Country:      &guarddutytypes.Country{CountryCode: aws.String("US")},
							},
						},
					},
				},
				Resource: &guarddutytypes.Resource{
					InstanceDetails: &guarddutytypes.InstanceDetails{InstanceId: aws.String("i-0123456789abcdef0")},
				},
			},
			wantTypes:   []string{"aws_ec2_instance"},
			wantAnchors: []string{"i-0123456789abcdef0", "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"},
			wantAction:  "NETWORK_CONNECTION",
			wantActorIP: "198.51.100.77",
			wantScore:   aws.Float64(80.0),
		},
		{
			name: "iam assumed role and s3 bucket",
			finding: guarddutytypes.Finding{
				Id:       aws.String("f-iam-s3"),
				Arn:      aws.String("arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/f-iam-s3"),
				Type:     aws.String("Exfiltration:S3/ObjectRead.Unusual"),
				Title:    aws.String("Anomalous S3 access by AssumedRole"),
				Severity: aws.Float64(7.5),
				Service: &guarddutytypes.Service{
					Archived: aws.Bool(false),
					Action: &guarddutytypes.Action{
						ActionType: aws.String("AWS_API_CALL"),
						AwsApiCallAction: &guarddutytypes.AwsApiCallAction{
							ServiceName: aws.String("s3"),
							Api:         aws.String("GetObject"),
							UserAgent:   aws.String("aws-cli/2.15.0"),
							RemoteIpDetails: &guarddutytypes.RemoteIpDetails{
								IpAddressV4: aws.String("198.51.100.12"),
							},
						},
					},
				},
				Resource: &guarddutytypes.Resource{
					AccessKeyDetails: &guarddutytypes.AccessKeyDetails{
						AccessKeyId: aws.String("ASIAEXAMPLE1234"),
						PrincipalId: aws.String("AROAEXAMPLE:app-session"),
						UserName:    aws.String("/assumed-role/app-role/app-session"),
						UserType:    aws.String("AssumedRole"),
					},
					S3BucketDetails: []guarddutytypes.S3BucketDetail{{
						Arn:  aws.String("arn:aws:s3:::sensitive-data-bucket"),
						Name: aws.String("sensitive-data-bucket"),
					}},
				},
			},
			wantTypes:     []string{"aws_iam_role", "aws_s3_bucket"},
			wantAnchors:   []string{"arn:aws:iam::123456789012:role/app-role", "arn:aws:s3:::sensitive-data-bucket", "sensitive-data-bucket", "s3://sensitive-data-bucket"},
			wantAction:    "AWS_API_CALL",
			wantActorIP:   "198.51.100.12",
			wantPrincipal: "arn:aws:iam::123456789012:role/app-role",
			wantScore:     aws.Float64(75.0),
		},
		{
			name: "eks cluster kubernetes api call drops raw parameters",
			finding: guarddutytypes.Finding{
				Id:       aws.String("f-eks"),
				Type:     aws.String("PrivilegeEscalation:Kubernetes/PrivilegedContainer"),
				Severity: aws.Float64(9.0),
				Service: &guarddutytypes.Service{
					Archived: aws.Bool(false),
					Action: &guarddutytypes.Action{
						ActionType: aws.String("KUBERNETES_API_CALL"),
						KubernetesApiCallAction: &guarddutytypes.KubernetesApiCallAction{
							Verb:       aws.String("create"),
							Parameters: aws.String(`{"secretToken":"MUST_NOT_LEAK_PARAM"}`),
							SourceIps:  []string{"198.51.100.88"},
							UserAgent:  aws.String("kubectl/v1.30.0"),
						},
					},
				},
				Resource: &guarddutytypes.Resource{
					EksClusterDetails: &guarddutytypes.EksClusterDetails{
						Name: aws.String("prod-eks"),
					},
				},
			},
			wantTypes:   []string{"aws_eks_cluster"},
			wantAnchors: []string{"arn:aws:eks:us-east-1:123456789012:cluster/prod-eks", "prod-eks"},
			wantAction:  "KUBERNETES_API_CALL",
			wantActorIP: "198.51.100.88",
			wantScore:   aws.Float64(90.0),
		},
		{
			name: "ecs cluster and task",
			finding: guarddutytypes.Finding{
				Id:       aws.String("f-ecs"),
				Type:     aws.String("Execution:Runtime/ReverseShell"),
				Severity: aws.Float64(8.0),
				Resource: &guarddutytypes.Resource{
					EcsClusterDetails: &guarddutytypes.EcsClusterDetails{
						Name: aws.String("app-cluster"),
						Arn:  aws.String("arn:aws:ecs:us-east-1:123456789012:cluster/app-cluster"),
						TaskDetails: &guarddutytypes.EcsTaskDetails{
							Arn:           aws.String("arn:aws:ecs:us-east-1:123456789012:task/app-cluster/task-1"),
							DefinitionArn: aws.String("arn:aws:ecs:us-east-1:123456789012:task-definition/web:3"),
						},
					},
				},
			},
			wantTypes:   []string{"aws_ecs_cluster", "aws_ecs_task"},
			wantAnchors: []string{"arn:aws:ecs:us-east-1:123456789012:cluster/app-cluster", "arn:aws:ecs:us-east-1:123456789012:task/app-cluster/task-1"},
			wantScore:   aws.Float64(80.0),
		},
		{
			name: "rds instance and cluster plus lambda and ebs volume",
			finding: guarddutytypes.Finding{
				Id:       aws.String("f-multi"),
				Type:     aws.String("CredentialAccess:RDS/AnomalousBehavior.FailedLogin"),
				Severity: aws.Float64(5.0),
				Service: &guarddutytypes.Service{
					Action: &guarddutytypes.Action{
						ActionType: aws.String("RDS_LOGIN_ATTEMPT"),
						RdsLoginAttemptAction: &guarddutytypes.RdsLoginAttemptAction{
							LoginAttributes: []guarddutytypes.LoginAttribute{{User: aws.String("MUST_NOT_LEAK_DB_USER")}},
							RemoteIpDetails: &guarddutytypes.RemoteIpDetails{IpAddressV4: aws.String("198.51.100.99")},
						},
					},
				},
				Resource: &guarddutytypes.Resource{
					RdsDbInstanceDetails: &guarddutytypes.RdsDbInstanceDetails{
						DbInstanceIdentifier: aws.String("orders-db-1"),
						DbClusterIdentifier:  aws.String("orders-cluster"),
						DbiResourceId:        aws.String("db-ABCDEFGHIJKLMNOP"),
					},
					LambdaDetails: &guarddutytypes.LambdaDetails{
						FunctionName: aws.String("ingest-fn"),
					},
					EbsVolumeDetails: &guarddutytypes.EbsVolumeDetails{
						ScannedVolumeDetails: []guarddutytypes.VolumeDetail{{
							VolumeArn: aws.String("arn:aws:ec2:us-east-1:123456789012:volume/vol-0abc1234"),
						}},
					},
				},
			},
			wantTypes: []string{"aws_rds_db_instance", "aws_rds_db_cluster", "aws_lambda_function", "aws_ec2_volume"},
			wantAnchors: []string{
				"arn:aws:rds:us-east-1:123456789012:db:orders-db-1",
				"arn:aws:rds:us-east-1:123456789012:cluster:orders-cluster",
				"arn:aws:lambda:us-east-1:123456789012:function:ingest-fn",
				"vol-0abc1234",
			},
			wantAction:  "RDS_LOGIN_ATTEMPT",
			wantActorIP: "198.51.100.99",
			wantScore:   aws.Float64(50.0),
		},
		{
			name: "dns request archived iam user",
			finding: guarddutytypes.Finding{
				Id:       aws.String("f-dns"),
				Type:     aws.String("Trojan:EC2/DNSDataExfiltration"),
				Severity: aws.Float64(3.5),
				Service: &guarddutytypes.Service{
					Archived: aws.Bool(true),
					Action: &guarddutytypes.Action{
						ActionType: aws.String("DNS_REQUEST"),
						DnsRequestAction: &guarddutytypes.DnsRequestAction{
							Domain:   aws.String("exfil.example.invalid"),
							Protocol: aws.String("UDP"),
							Blocked:  aws.Bool(false),
						},
					},
				},
				Resource: &guarddutytypes.Resource{
					AccessKeyDetails: &guarddutytypes.AccessKeyDetails{
						AccessKeyId: aws.String("AKIAEXAMPLE5678"),
						PrincipalId: aws.String("AIDAEXAMPLE5678"),
						UserName:    aws.String("/ci-bot"),
						UserType:    aws.String("IAMUser"),
					},
				},
			},
			wantTypes:     []string{"aws_iam_user"},
			wantAnchors:   []string{"arn:aws:iam::123456789012:user/ci-bot", "AIDAEXAMPLE5678", "AKIAEXAMPLE5678"},
			wantAction:    "DNS_REQUEST",
			wantPrincipal: "arn:aws:iam::123456789012:user/ci-bot",
			wantScore:     aws.Float64(35.0),
		},
		{
			name: "port probe root user",
			finding: guarddutytypes.Finding{
				Id:       aws.String("f-probe"),
				Type:     aws.String("Recon:EC2/Portscan"),
				Severity: aws.Float64(2.0),
				Service: &guarddutytypes.Service{
					Archived: aws.Bool(false),
					Action: &guarddutytypes.Action{
						ActionType: aws.String("PORT_PROBE"),
						PortProbeAction: &guarddutytypes.PortProbeAction{
							Blocked: aws.Bool(true),
							PortProbeDetails: []guarddutytypes.PortProbeDetail{{
								RemoteIpDetails: &guarddutytypes.RemoteIpDetails{
									IpAddressV4: aws.String("198.51.100.55"),
								},
							}},
						},
					},
				},
				Resource: &guarddutytypes.Resource{
					AccessKeyDetails: &guarddutytypes.AccessKeyDetails{
						PrincipalId: aws.String("123456789012"),
						UserType:    aws.String("Root"),
					},
				},
			},
			wantTypes:     []string{"aws_iam_principal"},
			wantAnchors:   []string{"arn:aws:iam::123456789012:root", "123456789012"},
			wantAction:    "PORT_PROBE",
			wantActorIP:   "198.51.100.55",
			wantPrincipal: "arn:aws:iam::123456789012:root",
			wantScore:     aws.Float64(20.0),
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs, ok := mapGuardDutyFinding(tc.finding, "det-1", "us-east-1", identity)
			if !ok {
				t.Fatal("mapGuardDutyFinding returned ok=false")
			}
			obs.Boundary.ScopeID = "scope-1"
			obs.Boundary.GenerationID = "gen-1"
			obs.Boundary.CollectorInstanceID = "inst-1"
			obs.Boundary.ClaimToken = "fence-1"
			obs.SourceURI = "aws://123456789012"

			fact, err := collector.NewSecurityFindingFact(obs)
			if err != nil {
				t.Fatalf("NewSecurityFindingFact() error = %v", err)
			}
			decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
				FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
			})
			if err != nil {
				t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
			}
			raw, err := json.Marshal(fact.Payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, forbidden := range []string{"SECRET_DESCRIPTION_DUMP", "MUST_NOT_LEAK_PARAM", "MUST_NOT_LEAK_DB_USER"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("payload leaked forbidden field %q: %s", forbidden, raw)
				}
			}
			if tc.wantAction != "" && (decoded.ActionType == nil || *decoded.ActionType != tc.wantAction) {
				t.Fatalf("ActionType = %v, want %q", decoded.ActionType, tc.wantAction)
			}
			if tc.wantActorIP != "" && (decoded.ActorSummary == nil || decoded.ActorSummary.RemoteIP == nil || *decoded.ActorSummary.RemoteIP != tc.wantActorIP) {
				t.Fatalf("ActorSummary = %+v, want RemoteIP=%q", decoded.ActorSummary, tc.wantActorIP)
			}
			if tc.wantPrincipal != "" && (decoded.ActorSummary == nil || decoded.ActorSummary.PrincipalARN == nil || *decoded.ActorSummary.PrincipalARN != tc.wantPrincipal) {
				t.Fatalf("PrincipalARN = %+v, want %q", decoded.ActorSummary, tc.wantPrincipal)
			}
			if tc.wantScore != nil && (decoded.SeverityScore == nil || *decoded.SeverityScore != *tc.wantScore) {
				t.Fatalf("SeverityScore = %v, want %v", decoded.SeverityScore, *tc.wantScore)
			}

			gotTypes := make(map[string]bool)
			gotAnchors := make(map[string]bool)
			for _, res := range decoded.AffectedResources {
				if res.ResourceType != nil {
					gotTypes[*res.ResourceType] = true
				}
				for _, anchor := range res.CorrelationAnchors {
					gotAnchors[anchor] = true
				}
			}
			for _, wt := range tc.wantTypes {
				if !gotTypes[wt] {
					t.Fatalf("missing resource type %q in %+v", wt, decoded.AffectedResources)
				}
			}
			for _, wa := range tc.wantAnchors {
				if !gotAnchors[wa] {
					t.Fatalf("missing correlation anchor %q in %+v", wa, decoded.AffectedResources)
				}
			}
			if decoded.ConsoleURL == nil || !strings.Contains(*decoded.ConsoleURL, "search=id%3D"+decoded.FindingID) {
				t.Fatalf("ConsoleURL = %v, want deterministic GuardDuty deep link", decoded.ConsoleURL)
			}
			wantDedupPrefix := "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/"
			if !strings.HasPrefix(decoded.DedupKey, wantDedupPrefix) {
				t.Fatalf("DedupKey = %q, want prefix %q", decoded.DedupKey, wantDedupPrefix)
			}
		})
	}
}

func TestGuardDutyLiveCollectReportAndConformanceEndToEnd(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-e2e"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-e2e":
			serveJSON(t, `{"status":"ENABLED","findingPublishingFrequency":"FIFTEEN_MINUTES"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-e2e/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-e2e/findings":
			var req awsguardduty.ListFindingsInput
			mustDecodeJSON(t, r, &req)
			serveJSON(t, `{"findingIds":["gd-e2e-1"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-e2e/findings/get":
			serveJSON(t, `{"findings":[{"id":"gd-e2e-1","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-e2e/finding/gd-e2e-1","accountId":"123456789012","region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"Unusual IAM user permissions enumeration","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false,"count":2}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-e2e/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC) },
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 10},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if len(outcome.Resources) != 1 || len(outcome.SecurityFindings) != 1 {
		t.Fatalf("resources=%d findings=%d, want 1 and 1", len(outcome.Resources), len(outcome.SecurityFindings))
	}

	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}

	var foundFinding bool
	for _, f := range res.Facts {
		if f.Kind == collector.CloudKindSecurityFinding {
			foundFinding = true
			decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
				FactKind: f.Kind, SchemaVersion: f.SchemaVersion, Payload: f.Payload,
			})
			if err != nil {
				t.Fatalf("DecodeCloudSecurityFinding(e2e) error = %v", err)
			}
			if decoded.SeverityScore == nil || *decoded.SeverityScore != 50.0 {
				t.Fatalf("e2e SeverityScore = %v, want 50.0", decoded.SeverityScore)
			}
		}
	}
	if !foundFinding {
		t.Fatal("missing cloud_security_finding fact in SDK result")
	}
}
