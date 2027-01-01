package main

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunHelpAndVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no args prints usage", wantStdout: "actiontrust scan"},
		{name: "help flag", args: []string{"--help"}, wantStdout: "Usage:"},
		{name: "short help", args: []string{"-h"}, wantStdout: "Usage:"},
		{name: "version", args: []string{"version"}, wantStdout: "actiontrust 0.0.0-dev"},
		{name: "version flag", args: []string{"--version"}, wantStdout: "actiontrust 0.0.0-dev"},
		{name: "unknown command", args: []string{"nope"}, wantCode: exitUsage, wantStderr: `unknown command "nope"`},
		{name: "scan help", args: []string{"scan", "--help"}, wantCode: exitOK, wantStderr: "Usage of scan:"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Fatalf("exit code = %d, want %d", code, tt.wantCode)
			}
			if tt.wantStdout != "" && !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Fatalf("stdout %q does not contain %q", stdout.String(), tt.wantStdout)
			}
			if tt.wantStderr != "" && !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Fatalf("stderr %q does not contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestScanRejectsPlanAndAWS(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"scan",
		"--plan", "plan.json",
		"--aws",
		"--github-dir", "github",
	}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("code = %d stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "scan accepts --plan or --aws, not both") {
		t.Fatalf("stderr = %s", stderr.String())
	}
}

func TestScanFixtures(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..", "testdata", "fixtures")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"scan",
		"--plan", filepath.Join(root, "terraform", "plan-json", "vulnerable-legacy-wildcard.json"),
		"--github-dir", filepath.Join(root, "scenarios", "weak-environment-admin-role", "github"),
		"--format", "sarif",
	}, &stdout, &stderr)
	if code != exitFinding {
		t.Fatalf("code = %d stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"version": "2.1.0"`) {
		t.Fatalf("sarif = %s", stdout.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestRunWriteFailure(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	if code := run(nil, failWriter{}, &stderr); code != exitUsage {
		t.Fatalf("exit code = %d", code)
	}
	if code := run([]string{"version"}, failWriter{}, &stderr); code != exitUsage {
		t.Fatalf("exit code = %d", code)
	}
}

func TestRunUsageErrorWriteFailure(t *testing.T) {
	t.Parallel()

	if code := run([]string{"nope"}, io.Discard, failWriter{}); code != exitUsage {
		t.Fatalf("exit code = %d", code)
	}
}
