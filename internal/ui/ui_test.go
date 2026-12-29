package ui

import "testing"

func TestReservedPathsAndStub(t *testing.T) {
	t.Parallel()

	for _, p := range []string{"/v1", "/v1/ingest/123", "/v1/events", "/healthz", "/readyz", "/metrics"} {
		if !IsReservedPath(p) {
			t.Fatalf("IsReservedPath(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"/", "/events", "/v2/other", "/healthz-ui"} {
		if IsReservedPath(p) {
			t.Fatalf("IsReservedPath(%q) = true, want false", p)
		}
	}
	if Enabled() || Handler() != nil {
		t.Fatal("default build without embed_ui must disable embedded UI")
	}
}
