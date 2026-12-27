// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"io"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// finalPageCursor gates the cursor to the one document allowed to carry
// it: collector-sdk/v1alpha3 forbids a cursor on an intermediate page, and
// the host rejects one on a retryable or terminal result. Paging may also
// turn a collected result terminal (page or snapshot budget), which drops
// the cursor computed before paging.
func finalPageCursor(result sdk.Result, page *collector.ResultPage, update *scopecursor.Update) *scopecursor.Update {
	if update == nil || (page != nil && page.More) {
		return nil
	}
	if result.State == sdk.ResultRetryable || result.State == sdk.ResultTerminal {
		return nil
	}
	return update
}

// encodeOutput writes the one stdout document. Without a cursor it keeps
// the exact legacy bytes (two-space indent, trailing newline). With one, it
// serializes through scopecursor, which re-validates the wire bounds and the
// state and page rules, then indents identically, so the only difference is
// the additive top-level "cursor" object.
func encodeOutput(stdout io.Writer, result sdk.Result, page *collector.ResultPage, update *scopecursor.Update) error {
	if update == nil {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if page != nil {
			return encoder.Encode(collector.PagedResult{Result: result, Page: page})
		}
		return encoder.Encode(result)
	}
	var (
		payload []byte
		err     error
	)
	if page != nil {
		payload, err = scopecursor.MarshalPagedResult(result, page, page.More, update)
	} else {
		payload, err = scopecursor.MarshalResult(result, update)
	}
	if err != nil {
		return err
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, payload, "", "  "); err != nil {
		return err
	}
	indented.WriteByte('\n')
	_, err = stdout.Write(indented.Bytes())
	return err
}
