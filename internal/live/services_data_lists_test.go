// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// stubAWSConfig serves canned AWS responses without network access. The
// handler sees every request; unexpected operations must fail the test so a
// stub shape bug shows as a test failure, never as a silent empty page.
func stubAWSConfig(t *testing.T, handler http.Handler) aws.Config {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := server.Client()
	client.Transport = hideBodyWriterTo{base: client.Transport}
	return aws.Config{
		Region: "us-east-1", BaseEndpoint: aws.String(server.URL), HTTPClient: client, RetryMaxAttempts: 1,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
	}
}

// hideBodyWriterTo hides the request body's WriterTo from net/http. The SDK
// closes a request body as soon as response headers arrive, and smithy-go's
// closed body returns io.EOF from WriteTo as an error. net/http's request
// writer drains the body once more after the declared bytes through
// io.Copy(io.Discard, body), which prefers WriterTo, so a stub that answers
// before the writer reaches that drain made the transport close the
// connection mid-response ("use of closed network connection"). Reading
// through Read treats the closed body as an ordinary EOF.
type hideBodyWriterTo struct {
	base http.RoundTripper
}

// RoundTrip forwards a clone of req whose body exposes only Read and Close.
func (h hideBodyWriterTo) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && req.Body != http.NoBody {
		req = req.Clone(req.Context())
		req.Body = struct{ io.ReadCloser }{req.Body}
	}
	return h.base.RoundTrip(req)
}

func serveJSON(t *testing.T, body string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if _, err := w.Write([]byte(body)); err != nil {
			t.Errorf("write stub response: %v", err)
		}
	}
}

func TestListDynamoDBListsTables(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		switch {
		case strings.HasSuffix(target, "ListTables"):
			serveJSON(t, `{"TableNames": ["orders", "ghost"]}`)(w, r)
		case strings.HasSuffix(target, "DescribeTable"):
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read stub request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if strings.Contains(string(body), "ghost") {
				serveJSON(t, `{}`)(w, r)
				return
			}
			serveJSON(t, `{"Table": {"TableArn": "arn:aws:dynamodb:us-east-1:123456789012:table/orders", "TableName": "orders"}}`)(w, r)
		default:
			t.Errorf("unexpected DynamoDB target %q", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	records, err := listDynamoDB(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("record count = %d, want 1 (nil Table rows are skipped)", len(records))
	}
	if records[0].ID != "arn:aws:dynamodb:us-east-1:123456789012:table/orders" || records[0].Name != "orders" {
		t.Fatalf("table record = %#v", records[0])
	}
	if records[0].Resource == nil || records[0].Resource.ResourceType != "aws_dynamodb_table" {
		t.Fatalf("table resource = %+v, want typed home", records[0].Resource)
	}
	if !records[0].TypedOnly {
		t.Fatal("table row must set TypedOnly")
	}
	if records[0].Detail != "service=dynamodb region=us-east-1 kind=table" {
		t.Fatalf("table detail = %q", records[0].Detail)
	}
}

func TestListDynamoDBDescribeError(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		if strings.HasSuffix(target, "ListTables") {
			serveJSON(t, `{"TableNames": ["orders"]}`)(w, r)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))

	if _, err := listDynamoDB(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "dynamodb describe table") {
		t.Fatalf("err = %v, want dynamodb describe table failure", err)
	}
}

func TestListSecretsManagerListsSecrets(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.Header.Get("X-Amz-Target"), "ListSecrets") {
			t.Errorf("unexpected SecretsManager target %q", r.Header.Get("X-Amz-Target"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		serveJSON(t, `{"SecretList": [{"ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:api-key", "Name": "api-key"}]}`)(w, r)
	}))

	records, err := listSecretsManager(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("record count = %d, want 1", len(records))
	}
	if records[0].ID != "arn:aws:secretsmanager:us-east-1:123456789012:secret:api-key" || records[0].Name != "api-key" {
		t.Fatalf("secret record = %#v", records[0])
	}
	if records[0].Resource == nil || records[0].Resource.ResourceType != "aws_secretsmanager_secret" {
		t.Fatalf("secret resource = %+v, want typed home", records[0].Resource)
	}
	if !records[0].TypedOnly {
		t.Fatal("secret row must set TypedOnly")
	}
}

func TestListRDSListsInstancesClustersSubnetGroups(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		serve := func(body string) {
			w.Header().Set("Content-Type", "text/xml")
			if _, err := w.Write([]byte(body)); err != nil {
				t.Errorf("write stub response: %v", err)
			}
		}
		switch r.Form.Get("Action") {
		case "DescribeDBInstances":
			serve(`<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>orders-db</DBInstanceIdentifier><DBInstanceArn>arn:aws:rds:us-east-1:123456789012:db:orders-db</DBInstanceArn></DBInstance></DBInstances></DescribeDBInstancesResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></DescribeDBInstancesResponse>`)
		case "DescribeDBClusters":
			serve(`<DescribeDBClustersResponse><DescribeDBClustersResult><DBClusters><DBCluster><DBClusterIdentifier>orders-cluster</DBClusterIdentifier><DBClusterArn>arn:aws:rds:us-east-1:123456789012:cluster:orders-cluster</DBClusterArn></DBCluster></DBClusters></DescribeDBClustersResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></DescribeDBClustersResponse>`)
		case "DescribeDBSubnetGroups":
			serve(`<DescribeDBSubnetGroupsResponse><DescribeDBSubnetGroupsResult><DBSubnetGroups><DBSubnetGroup><DBSubnetGroupName>orders-subnets</DBSubnetGroupName><DBSubnetGroupArn>arn:aws:rds:us-east-1:123456789012:subgrp:orders-subnets</DBSubnetGroupArn></DBSubnetGroup></DBSubnetGroups></DescribeDBSubnetGroupsResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></DescribeDBSubnetGroupsResponse>`)
		default:
			t.Errorf("unexpected RDS action %q", r.Form.Get("Action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	records, err := listRDS(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 {
		t.Fatalf("record count = %d, want 3 (instance, cluster, subnet group)", len(records))
	}
	want := map[string]string{
		"arn:aws:rds:us-east-1:123456789012:db:orders-db":           "orders-db",
		"arn:aws:rds:us-east-1:123456789012:cluster:orders-cluster": "orders-cluster",
		"arn:aws:rds:us-east-1:123456789012:subgrp:orders-subnets":  "orders-subnets",
	}
	for _, record := range records {
		name, ok := want[record.ID]
		if !ok {
			t.Errorf("unexpected RDS record %#v", record)
			continue
		}
		if record.Name != name {
			t.Errorf("RDS record %q name = %q, want %q", record.ID, record.Name, name)
		}
		delete(want, record.ID)
	}
	for id := range want {
		t.Errorf("missing RDS record %q", id)
	}
}

func TestListSSMListsParameters(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, "DescribeParameters"):
			serveJSON(t, `{"Parameters": [{"Name": "/app/config"}]}`)(w, r)
		case strings.HasSuffix(target, "GetResources"):
			serveJSON(t, `{"ResourceTagMappingList": [{"ResourceARN": "arn:aws:ssm:us-east-1:123456789012:parameter/app/config", "Tags": [{"Key": "env", "Value": "wave1"}]}]}`)(w, r)
		case strings.HasSuffix(target, "ListTagsForResource"):
			t.Errorf("bulk lane must not call ListTagsForResource")
			w.WriteHeader(http.StatusBadRequest)
		default:
			t.Errorf("unexpected SSM target %q", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	records, err := listSSM(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("record count = %d, want 1", len(records))
	}
	if records[0].Name != "/app/config" || records[0].Detail != "service=ssm region=us-east-1 kind=parameter" {
		t.Fatalf("parameter record = %#v", records[0])
	}
	resource := records[0].Resource
	if resource == nil {
		t.Fatal("parameter resource = nil, want typed SSM emission")
	}
	if resource.ResourceType != "aws_ssm_parameter" || resource.ResourceID != "/app/config" || resource.SourceRecordID != "/app/config" {
		t.Fatalf("parameter resource = %+v, want ARN-less name fallback", resource)
	}
	if got := resource.Tags; len(got) != 1 || got["env"] != "wave1" {
		t.Fatalf("parameter tags = %#v, want bulk tag map", got)
	}
	if records[0].Relationship != nil {
		t.Fatalf("parameter relationship = %+v, want nil (no key)", records[0].Relationship)
	}
}
