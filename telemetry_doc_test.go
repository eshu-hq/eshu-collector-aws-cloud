// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestTelemetryDocsMatchBuiltInstruments parses the Metrics and Spans tables
// in docs/reference/telemetry.md and asserts exact bidirectional parity with
// every OTEL metric instrument (name and counter/histogram type) and span name
// built across non-test Go files in the repository.
func TestTelemetryDocsMatchBuiltInstruments(t *testing.T) {
	t.Parallel()

	docRaw, err := os.ReadFile(filepath.Join("docs", "reference", "telemetry.md"))
	if err != nil {
		t.Fatalf("read docs/reference/telemetry.md: %v", err)
	}
	docMetrics, docSpans := parseTelemetryDocTables(t, string(docRaw))
	codeMetrics, codeSpans := scanBuiltTelemetry(t, ".")

	if len(docMetrics) == 0 || len(codeMetrics) == 0 {
		t.Fatalf("empty metric set: doc=%d code=%d", len(docMetrics), len(codeMetrics))
	}
	if len(docSpans) == 0 || len(codeSpans) == 0 {
		t.Fatalf("empty span set: doc=%d code=%d", len(docSpans), len(codeSpans))
	}
	for name := range docMetrics {
		if !strings.HasPrefix(name, MetricsPrefix) {
			t.Errorf("documented metric %q does not start with manifest prefix %q", name, MetricsPrefix)
		}
	}
	for _, mismatch := range diffTelemetryTables(docMetrics, codeMetrics, docSpans, codeSpans) {
		t.Error(mismatch)
	}
}

// TestDiffTelemetryTablesCatchesDrift proves the bidirectional doc-drift
// comparator flags missing, extra, or retyped metrics and missing or extra
// spans in either direction.
func TestDiffTelemetryTablesCatchesDrift(t *testing.T) {
	t.Parallel()

	baseMetrics := map[string]string{MetricsPrefix + "claims_total": "counter"}
	baseSpans := map[string]bool{"aws_cloud.collect": true}
	cases := []struct {
		name        string
		docMetrics  map[string]string
		codeMetrics map[string]string
		docSpans    map[string]bool
		codeSpans   map[string]bool
		wantSubstr  string
	}{
		{
			name:        "matching",
			docMetrics:  baseMetrics,
			codeMetrics: baseMetrics,
			docSpans:    baseSpans,
			codeSpans:   baseSpans,
		},
		{
			name:        "undocumented metric",
			docMetrics:  map[string]string{},
			codeMetrics: baseMetrics,
			docSpans:    baseSpans,
			codeSpans:   baseSpans,
			wantSubstr:  "missing from docs/reference/telemetry.md",
		},
		{
			name:        "stale documented metric",
			docMetrics:  map[string]string{MetricsPrefix + "stale_total": "counter"},
			codeMetrics: map[string]string{},
			docSpans:    baseSpans,
			codeSpans:   baseSpans,
			wantSubstr:  "not built in code",
		},
		{
			name:        "metric type mismatch",
			docMetrics:  map[string]string{MetricsPrefix + "claims_total": "histogram"},
			codeMetrics: baseMetrics,
			docSpans:    baseSpans,
			codeSpans:   baseSpans,
			wantSubstr:  "type mismatch",
		},
		{
			name:        "undocumented span",
			docMetrics:  baseMetrics,
			codeMetrics: baseMetrics,
			docSpans:    map[string]bool{},
			codeSpans:   baseSpans,
			wantSubstr:  "started span",
		},
		{
			name:        "stale documented span",
			docMetrics:  baseMetrics,
			codeMetrics: baseMetrics,
			docSpans:    map[string]bool{"aws_cloud.stale": true},
			codeSpans:   map[string]bool{},
			wantSubstr:  "not started in code",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			diffs := diffTelemetryTables(tc.docMetrics, tc.codeMetrics, tc.docSpans, tc.codeSpans)
			if tc.wantSubstr == "" {
				if len(diffs) != 0 {
					t.Fatalf("diffTelemetryTables() = %v, want no diffs", diffs)
				}
				return
			}
			joined := strings.Join(diffs, "\n")
			if !strings.Contains(joined, tc.wantSubstr) {
				t.Fatalf("diffTelemetryTables() = %v, want substring %q", diffs, tc.wantSubstr)
			}
		})
	}
}

func diffTelemetryTables(docMetrics, codeMetrics map[string]string, docSpans, codeSpans map[string]bool) []string {
	var diffs []string
	for name, docType := range docMetrics {
		codeType, ok := codeMetrics[name]
		if !ok {
			diffs = append(diffs, "documented metric "+name+" ("+docType+") is not built in code")
			continue
		}
		if codeType != docType {
			diffs = append(diffs, "metric "+name+" type mismatch: doc="+docType+" code="+codeType)
		}
	}
	for name, codeType := range codeMetrics {
		if _, ok := docMetrics[name]; !ok {
			diffs = append(diffs, "built metric "+name+" ("+codeType+") is missing from docs/reference/telemetry.md")
		}
	}
	for span := range docSpans {
		if !codeSpans[span] {
			diffs = append(diffs, "documented span "+span+" is not started in code")
		}
	}
	for span := range codeSpans {
		if !docSpans[span] {
			diffs = append(diffs, "started span "+span+" is missing from docs/reference/telemetry.md")
		}
	}
	return diffs
}

// parseTelemetryDocTables extracts the Metrics (name -> counter|histogram) and
// Spans (set of span names) tables from docs/reference/telemetry.md.
func parseTelemetryDocTables(t *testing.T, markdown string) (metrics map[string]string, spans map[string]bool) {
	t.Helper()
	metrics = map[string]string{}
	spans = map[string]bool{}

	metricRows := markdownSectionTableRows(t, markdown, "## Metrics")
	for _, cols := range metricRows {
		if len(cols) < 3 {
			t.Fatalf("malformed Metrics table row: %q", cols)
		}
		name := unwrapBackticks(t, cols[0])
		kind := strings.TrimSpace(cols[1])
		if kind != "counter" && kind != "histogram" {
			t.Fatalf("metric %q has unexpected type %q in docs/reference/telemetry.md", name, kind)
		}
		for _, forbidden := range []string{"`account_id`", "`arn`", "`region`"} {
			if strings.Contains(cols[2], forbidden) {
				t.Errorf("metric %q documents forbidden label %s", name, forbidden)
			}
		}
		if _, dup := metrics[name]; dup {
			t.Fatalf("duplicate metric %q in docs/reference/telemetry.md", name)
		}
		metrics[name] = kind
	}

	spanRows := markdownSectionTableRows(t, markdown, "## Spans")
	for _, cols := range spanRows {
		if len(cols) < 1 {
			t.Fatalf("malformed Spans table row: %q", cols)
		}
		name := unwrapBackticks(t, cols[0])
		if spans[name] {
			t.Fatalf("duplicate span %q in docs/reference/telemetry.md", name)
		}
		spans[name] = true
	}
	return metrics, spans
}

// markdownSectionTableRows returns the data rows (excluding header and
// separator) of the first Markdown pipe table under heading.
func markdownSectionTableRows(t *testing.T, markdown, heading string) [][]string {
	t.Helper()
	lines := strings.Split(markdown, "\n")
	inSection := false
	inTable := false
	headerSeen := false
	var rows [][]string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "## ") {
			if inSection {
				break
			}
			if line == heading {
				inSection = true
			}
			continue
		}
		if !inSection {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			if inTable {
				break
			}
			continue
		}
		inTable = true
		cells := splitMarkdownTableRow(line)
		if !headerSeen {
			headerSeen = true
			continue
		}
		if isMarkdownSeparatorRow(cells) {
			continue
		}
		rows = append(rows, cells)
	}
	if !inSection || len(rows) == 0 {
		t.Fatalf("docs/reference/telemetry.md missing table under %q", heading)
	}
	return rows
}

func splitMarkdownTableRow(line string) []string {
	trimmed := strings.Trim(strings.TrimSpace(line), "|")
	parts := strings.Split(trimmed, "|")
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = strings.TrimSpace(p)
	}
	return out
}

func isMarkdownSeparatorRow(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, cell := range cells {
		stripped := strings.Trim(cell, "-: ")
		if stripped != "" || !strings.Contains(cell, "-") {
			return false
		}
	}
	return true
}

func unwrapBackticks(t *testing.T, cell string) string {
	t.Helper()
	trimmed := strings.TrimSpace(cell)
	if len(trimmed) < 2 || trimmed[0] != '`' || trimmed[len(trimmed)-1] != '`' {
		t.Fatalf("table cell %q is not backtick-quoted", cell)
	}
	return trimmed[1 : len(trimmed)-1]
}

// scanBuiltTelemetry walks every non-test Go file under root and extracts
// every OTEL meter counter/histogram instrument name and tracer Start span
// name directly from the AST.
func scanBuiltTelemetry(t *testing.T, root string) (metrics map[string]string, spans map[string]bool) {
	t.Helper()
	metrics = map[string]string{}
	spans = map[string]bool{}

	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "testdata", "scripts":
				return filepath.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		scanGoFileTelemetry(t, path, metrics, spans)
		return nil
	})
	if err != nil {
		t.Fatalf("filepath.WalkDir(%s): %v", root, err)
	}
	return metrics, spans
}

func scanGoFileTelemetry(t *testing.T, path string, metrics map[string]string, spans map[string]bool) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	hasOTELImport := false
	for _, imp := range file.Imports {
		val, unquoteErr := strconv.Unquote(imp.Path.Value)
		if unquoteErr == nil && (val == "go.opentelemetry.io/otel" || strings.HasPrefix(val, "go.opentelemetry.io/otel/")) {
			hasOTELImport = true
			break
		}
	}
	if !hasOTELImport {
		return
	}
	bindings := collectStringBindings(file)
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "Int64Counter", "Float64Counter", "Int64UpDownCounter", "Float64UpDownCounter":
			if len(call.Args) < 1 {
				t.Errorf("%s: %s call has no name argument", path, sel.Sel.Name)
				return true
			}
			name, resolved := resolveStringExpr(call.Args[0], bindings)
			if !resolved {
				t.Errorf("%s: could not statically resolve %s metric name", path, sel.Sel.Name)
				return true
			}
			metrics[name] = "counter"
		case "Int64Histogram", "Float64Histogram":
			if len(call.Args) < 1 {
				t.Errorf("%s: %s call has no name argument", path, sel.Sel.Name)
				return true
			}
			name, resolved := resolveStringExpr(call.Args[0], bindings)
			if !resolved {
				t.Errorf("%s: could not statically resolve %s metric name", path, sel.Sel.Name)
				return true
			}
			metrics[name] = "histogram"
		case "Start":
			if len(call.Args) < 2 {
				return true
			}
			name, resolved := resolveStringExpr(call.Args[1], bindings)
			if !resolved {
				t.Errorf("%s: could not statically resolve tracer Start span name", path)
				return true
			}
			spans[name] = true
		}
		return true
	})
}

// collectStringBindings records file-level string constants and simple local
// string assignments (such as prefix := collector.MetricsPrefix) so metric and
// span expressions resolve statically without duplicating string literals.
func collectStringBindings(file *ast.File) map[string]string {
	bindings := map[string]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		switch stmt := node.(type) {
		case *ast.ValueSpec:
			for i, ident := range stmt.Names {
				if i >= len(stmt.Values) {
					continue
				}
				if val, ok := resolveStringExpr(stmt.Values[i], bindings); ok {
					bindings[ident.Name] = val
				}
			}
		case *ast.AssignStmt:
			if stmt.Tok != token.DEFINE && stmt.Tok != token.ASSIGN {
				return true
			}
			for i, lhs := range stmt.Lhs {
				if i >= len(stmt.Rhs) {
					continue
				}
				ident, ok := lhs.(*ast.Ident)
				if !ok {
					continue
				}
				if val, resolved := resolveStringExpr(stmt.Rhs[i], bindings); resolved {
					bindings[ident.Name] = val
				}
			}
		}
		return true
	})
	return bindings
}

func resolveStringExpr(expr ast.Expr, bindings map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		val, err := strconv.Unquote(e.Value)
		return val, err == nil
	case *ast.Ident:
		if e.Name == "MetricsPrefix" {
			return MetricsPrefix, true
		}
		val, ok := bindings[e.Name]
		return val, ok
	case *ast.SelectorExpr:
		if e.Sel.Name == "MetricsPrefix" {
			return MetricsPrefix, true
		}
		return "", false
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, okL := resolveStringExpr(e.X, bindings)
		right, okR := resolveStringExpr(e.Y, bindings)
		if !okL || !okR {
			return "", false
		}
		return left + right, true
	case *ast.ParenExpr:
		return resolveStringExpr(e.X, bindings)
	default:
		return "", false
	}
}
