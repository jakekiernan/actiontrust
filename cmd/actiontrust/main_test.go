package main

import (
	"bytes"
	"errors"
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
		{
			name:       "no args prints usage",
			wantStdout: "Milestone 0 is a design and skeleton release",
		},
		{
			name:       "help flag",
			args:       []string{"--help"},
			wantStdout: "Usage:",
		},
		{
			name:       "short help",
			args:       []string{"-h"},
			wantStdout: "Usage:",
		},
		{
			name:       "version",
			args:       []string{"version"},
			wantStdout: "actiontrust 0.0.0-milestone0",
		},
		{
			name:       "version flag",
			args:       []string{"--version"},
			wantStdout: "actiontrust 0.0.0-milestone0",
		},
		{
			name:       "unknown command",
			args:       []string{"scan"},
			wantCode:   exitUsage,
			wantStderr: `unknown command "scan"`,
		},
		{
			name:       "extra arguments",
			args:       []string{"version", "extra"},
			wantCode:   exitUsage,
			wantStderr: "expected at most one argument",
		},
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
			if tt.wantCode == exitOK && stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", stderr.String())
			}
		})
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestRunWriteFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "usage", args: nil},
		{name: "version", args: []string{"version"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer
			code := run(tt.args, failWriter{}, &stderr)
			if code != exitUsage {
				t.Fatalf("exit code = %d, want %d", code, exitUsage)
			}
			if !strings.Contains(stderr.String(), "write failed") {
				t.Fatalf("stderr %q does not mention write failure", stderr.String())
			}
		})
	}
}

func TestRunUsageErrorWriteFailure(t *testing.T) {
	t.Parallel()

	code := run([]string{"scan"}, ioDiscard{}, failWriter{})
	if code != exitUsage {
		t.Fatalf("exit code = %d, want %d", code, exitUsage)
	}
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) {
	return len(p), nil
}
