package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSanitizeHostname(t *testing.T) {
	if got := sanitizeHostname("  My_Host.Name!! "); got != "my-host-name" {
		t.Fatalf("unexpected hostname: %q", got)
	}
	if got := sanitizeHostname(""); got != "hostmcp" {
		t.Fatalf("expected default hostmcp, got %q", got)
	}
	long := strings.Repeat("a", 100)
	if got := sanitizeHostname(long); len(got) != 63 {
		t.Fatalf("expected 63-char clamp, got %d", len(got))
	}
}

func TestNormalizeTargetURL(t *testing.T) {
	u, err := normalizeTargetURL(":8787")
	if err != nil || u.String() != "http://127.0.0.1:8787" {
		t.Fatalf("unexpected url: %v %v", u, err)
	}
	if _, err := normalizeTargetURL("ftp://example.com"); err == nil {
		t.Fatal("expected unsupported scheme error")
	}
}

func TestSanitizeDiagText(t *testing.T) {
	raw := "failed with tskey-auth-123456 Bearer secret_tok token=abc123"
	got := sanitizeDiagText(raw)
	for _, leak := range []string{"tskey-auth-123456", "secret_tok", "abc123"} {
		if strings.Contains(got, leak) {
			t.Fatalf("leaked %q in %q", leak, got)
		}
	}
}

func TestEventEmitterDedupAuthURL(t *testing.T) {
	var buf bytes.Buffer
	em := newEventEmitter(&buf)
	em.emitAuthURL("https://login.tailscale.com/a/123")
	em.emitAuthURL("https://login.tailscale.com/a/123")
	em.emitReady("https://node.ts.net")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 deduped lines, got %d: %q", len(lines), buf.String())
	}
	var ev eventPayload
	if err := json.Unmarshal([]byte(lines[1]), &ev); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if ev.Event != "ready" || ev.URL != "https://node.ts.net" || !ev.Funnel {
		t.Fatalf("unexpected ready event: %+v", ev)
	}
}

func TestProvisionCertWithRetry(t *testing.T) {
	t.Run("retries until success", func(t *testing.T) {
		var buf bytes.Buffer
		em := newEventEmitter(&buf)
		attempts := 0
		err := provisionCertWithRetry(
			context.Background(),
			"node.ts.net",
			func(_ context.Context, _ string) error {
				attempts++
				if attempts < 2 {
					return errors.New("temporary dns timeout")
				}
				return nil
			},
			em,
			nil,
			certRetryOptions{maxAttempts: 3, perAttemptTimeout: time.Second, backoffs: []time.Duration{time.Millisecond}},
		)
		if err != nil || attempts != 2 {
			t.Fatalf("expected success on attempt 2, got err=%v attempts=%d", err, attempts)
		}
		if !strings.Contains(buf.String(), `"event":"cert_ready"`) {
			t.Fatalf("missing cert_ready event: %s", buf.String())
		}
	})

	t.Run("aborts on non-retryable error", func(t *testing.T) {
		var buf bytes.Buffer
		em := newEventEmitter(&buf)
		attempts := 0
		err := provisionCertWithRetry(
			context.Background(),
			"node.ts.net",
			func(_ context.Context, _ string) error {
				attempts++
				return errors.New("rate limit exceeded 429")
			},
			em,
			nil,
			certRetryOptions{maxAttempts: 4, perAttemptTimeout: time.Second, backoffs: []time.Duration{time.Millisecond}},
		)
		if err == nil || attempts != 1 {
			t.Fatalf("expected immediate abort, got err=%v attempts=%d", err, attempts)
		}
		if !strings.Contains(buf.String(), `"event":"cert_error"`) {
			t.Fatalf("missing cert_error event: %s", buf.String())
		}
	})
}
