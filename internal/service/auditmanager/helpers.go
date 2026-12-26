// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package auditmanager

import (
	"strings"
)

// accountRootARN synthesizes the partition-aware account root ARN
// (arn:<partition>:iam::<account-id>:root) for an in-scope account id. This is
// the identity the config, access-analyzer, and ds scanners use to target the
// aws_account resource family, so the assessment->account edge joins the same
// node. It returns "" for an empty account id.
func accountRootARN(partition, accountID string) string {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return ""
	}
	return "arn:" + partition + ":iam::" + accountID + ":root"
}
