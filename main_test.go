package main

import (
	"strings"
	"testing"
)

func TestServeRequiresMCPToken(t *testing.T) {
	t.Setenv("KB_MCP_TOKEN", "")
	err := serve()
	if err == nil || !strings.Contains(err.Error(), "KB_MCP_TOKEN") {
		t.Fatalf("serve() without KB_MCP_TOKEN = %v, want error mentioning KB_MCP_TOKEN", err)
	}
}

func TestHealthcheckTarget(t *testing.T) {
	t.Setenv("KB_HEALTH_URL", "")
	t.Setenv("KB_LISTEN_ADDR", "")
	if got := healthcheckTarget(); got != "http://127.0.0.1:9025/healthz" {
		t.Errorf("default target = %q", got)
	}

	t.Setenv("KB_LISTEN_ADDR", ":19025")
	if got := healthcheckTarget(); got != "http://127.0.0.1:19025/healthz" {
		t.Errorf("target from listen addr = %q", got)
	}

	t.Setenv("KB_LISTEN_ADDR", "127.0.0.1:19999")
	if got := healthcheckTarget(); got != "http://127.0.0.1:19999/healthz" {
		t.Errorf("target from host:port listen addr = %q", got)
	}

	t.Setenv("KB_HEALTH_URL", "http://127.0.0.1:18080/custom")
	if got := healthcheckTarget(); got != "http://127.0.0.1:18080/custom" {
		t.Errorf("explicit KB_HEALTH_URL = %q", got)
	}

	t.Setenv("KB_HEALTH_URL", "")
	t.Setenv("KB_LISTEN_ADDR", "not-a-host-port")
	if got := healthcheckTarget(); got != "http://127.0.0.1:9025/healthz" {
		t.Errorf("unparseable listen addr should fall back to 9025, got %q", got)
	}
}

func TestRunRejectsBadCommand(t *testing.T) {
	if err := run(nil); err == nil {
		t.Error("run(nil) should return a usage error")
	}
	if err := run([]string{"nope"}); err == nil {
		t.Error("run with unknown command should fail")
	}
}
