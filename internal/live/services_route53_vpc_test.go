// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestRoute53PrivateZoneVPCAssociations(t *testing.T) {
	t.Parallel()

	getZoneCalls := 0
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone":
			serveXML(t, `<ListHostedZonesResponse><HostedZones>
<HostedZone><Id>/hostedzone/ZPRIV1</Id><Name>internal.corp.</Name><Config><PrivateZone>true</PrivateZone></Config><ResourceRecordSetCount>2</ResourceRecordSetCount></HostedZone>
<HostedZone><Id>/hostedzone/ZPUB1</Id><Name>public.corp.</Name><Config><PrivateZone>false</PrivateZone></Config><ResourceRecordSetCount>1</ResourceRecordSetCount></HostedZone>
</HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>`)(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrset"):
			serveXML(t, `<ListResourceRecordSetsResponse><ResourceRecordSets></ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/ZPRIV1":
			getZoneCalls++
			serveXML(t, `<GetHostedZoneResponse>
<HostedZone><Id>/hostedzone/ZPRIV1</Id><Name>internal.corp.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone>
<VPCs>
<VPC><VPCId>vpc-aaa</VPCId><VPCRegion>us-east-1</VPCRegion></VPC>
<VPC><VPCId>vpc-bbb</VPCId><VPCRegion>us-west-2</VPCRegion></VPC>
</VPCs></GetHostedZoneResponse>`)(w, r)
		default:
			t.Errorf("unexpected route53 request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "route53", "us-east-1", cfg, withoutIdentity(listRoute53))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if getZoneCalls != 1 {
		t.Fatalf("GetHostedZone calls = %d, want 1 (only private zone)", getZoneCalls)
	}
	zoneFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeRoute53HostedZone)
	if len(zoneFacts) != 2 {
		t.Fatalf("got %d hosted zone facts, want 2", len(zoneFacts))
	}

	decodedPriv, err := awsv1.DecodeResourceRoute53HostedZoneAttributes(decodeFactResource(t, zoneFacts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceRoute53HostedZoneAttributes(priv) = %v", err)
	}
	if !aws.ToBool(decodedPriv.PrivateZone) || len(decodedPriv.VPCAssociations) != 2 {
		t.Fatalf("private zone attrs = %+v", decodedPriv)
	}
	if decodedPriv.VPCAssociations[0].VPCID != "vpc-aaa" || decodedPriv.VPCAssociations[0].VPCRegion != "us-east-1" {
		t.Fatalf("vpc assoc[0] = %+v", decodedPriv.VPCAssociations[0])
	}
	if decodedPriv.VPCAssociations[1].VPCID != "vpc-bbb" || decodedPriv.VPCAssociations[1].VPCRegion != "us-west-2" {
		t.Fatalf("vpc assoc[1] = %+v", decodedPriv.VPCAssociations[1])
	}

	decodedPub, err := awsv1.DecodeResourceRoute53HostedZoneAttributes(decodeFactResource(t, zoneFacts[1]))
	if err != nil {
		t.Fatalf("DecodeResourceRoute53HostedZoneAttributes(pub) = %v", err)
	}
	if aws.ToBool(decodedPub.PrivateZone) || len(decodedPub.VPCAssociations) != 0 {
		t.Fatalf("public zone attrs = %+v", decodedPub)
	}
}

func TestRoute53PrivateZoneGetHostedZoneDenialDegradesCleanly(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone":
			serveXML(t, `<ListHostedZonesResponse><HostedZones><HostedZone><Id>/hostedzone/ZPRIV2</Id><Name>priv2.corp.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone></HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>`)(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrset"):
			serveXML(t, `<ListResourceRecordSetsResponse><ResourceRecordSets></ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/ZPRIV2":
			serveQueryError(t, w, http.StatusForbidden, "AccessDenied")
		default:
			t.Errorf("unexpected route53 request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "route53", "us-east-1", cfg, withoutIdentity(listRoute53))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	zoneFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeRoute53HostedZone)
	if len(zoneFacts) != 1 {
		t.Fatalf("got %d hosted zone facts, want 1", len(zoneFacts))
	}
	decodedPriv, err := awsv1.DecodeResourceRoute53HostedZoneAttributes(decodeFactResource(t, zoneFacts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceRoute53HostedZoneAttributes = %v", err)
	}
	if !aws.ToBool(decodedPriv.PrivateZone) || len(decodedPriv.VPCAssociations) != 0 {
		t.Fatalf("denied private zone attrs = %+v", decodedPriv)
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 {
		t.Fatalf("warnings = %d, want 1", len(warnings))
	}
	if warnings[0].Payload["service_kind"] != "route53" || warnings[0].Payload["warning_kind"] != awsv1.WarningKindPermissionDenied {
		t.Fatalf("warning = %+v", warnings[0].Payload)
	}
	nested := nestedAttributesFromFact(t, warnings[0])
	if nested["operation"] != "GetHostedZone" || nested["error_code"] != "AccessDenied" {
		t.Fatalf("nested warning = %+v", nested)
	}
}
