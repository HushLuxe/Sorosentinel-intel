package api

import (
	"fmt"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/wording"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func keyFor(t *testing.T, remote string, trusted []netip.Prefix, xff ...string) string {
	t.Helper()
	r := httptest.NewRequest("GET", "/v1/snapshots/latest", nil)
	r.RemoteAddr = remote
	for _, h := range xff {
		r.Header.Add("X-Forwarded-For", h)
	}
	return clientKey(r, trusted)
}

func TestClientKeyTrustsForwardedForOnlyFromProxies(t *testing.T) {
	lb, err := ParseTrustedProxies("10.0.0.0/8, 35.191.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, remote string
		trusted      []netip.Prefix
		xff          []string
		want         string
	}{
		{"direct client, no proxies configured", "198.51.100.7:4000", nil, nil, "198.51.100.7"},
		{"spoofed header without a trusted peer is ignored", "198.51.100.7:4000", lb, []string{"203.0.113.9"}, "198.51.100.7"},
		{"behind the load balancer", "10.1.2.3:4000", lb, []string{"203.0.113.9"}, "203.0.113.9"},
		{"client-sent prefix entries are not believed", "10.1.2.3:4000", lb, []string{"1.2.3.4, 203.0.113.9"}, "203.0.113.9"},
		{"chained trusted proxies are skipped", "10.1.2.3:4000", lb, []string{"203.0.113.9, 35.191.4.4"}, "203.0.113.9"},
		{"header split across lines", "10.1.2.3:4000", lb, []string{"203.0.113.9", "35.191.4.4"}, "203.0.113.9"},
		{"malformed hop stops at the last good address", "10.1.2.3:4000", lb, []string{"203.0.113.9, not-an-ip"}, "10.1.2.3"},
		{"trusted peer with no header", "10.1.2.3:4000", lb, nil, "10.1.2.3"},
		{"IPv6 clients share their /64", "[2001:db8:1:2:aaaa::1]:4000", nil, nil, "2001:db8:1:2::/64"},
		{"IPv4-mapped IPv6 is IPv4", "[::ffff:198.51.100.7]:4000", nil, nil, "198.51.100.7"},
	}
	for _, c := range cases {
		if got := keyFor(t, c.remote, c.trusted, c.xff...); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if keyFor(t, "[2001:db8:1:2::1]:1", nil) != keyFor(t, "[2001:db8:1:2:ffff:ffff:ffff:ffff]:1", nil) {
		t.Error("addresses in one /64 must share a bucket")
	}
}

func TestParseTrustedProxiesRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/33", "not-a-cidr", "10.0.0.1/8/8"} {
		if _, err := ParseTrustedProxies(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
	got, err := ParseTrustedProxies(" 10.0.0.1 , 2001:db8::/32,")
	if err != nil || len(got) != 2 || got[0].Bits() != 32 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestLimiterCapsClientCount(t *testing.T) {
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	rl := newIPRateLimiter(10, 30, func() time.Time { return now })
	rl.maxClients = 3
	for _, k := range []string{"a", "b", "c"} {
		if !rl.allow(k) {
			t.Fatalf("%s should be admitted", k)
		}
	}
	if rl.allow("d") {
		t.Fatal("a new client beyond the cap must be refused while every bucket is active")
	}
	if !rl.allow("a") {
		t.Fatal("an existing client keeps its bucket at the cap")
	}
	now = now.Add(idleBucketTTL + time.Second)
	if !rl.allow("d") {
		t.Fatal("idle buckets are dropped to make room")
	}
}

func TestLimiterChargesBatchesMore(t *testing.T) {
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	rl := newIPRateLimiter(1, 30, func() time.Time { return now })
	if !rl.allowN("x", 10) || !rl.allowN("x", 10) || !rl.allowN("x", 10) {
		t.Fatal("three 10-token batches fit a 30-token burst")
	}
	if rl.allowN("x", 10) {
		t.Fatal("a fourth batch must wait for refill")
	}
	if !rl.allowN("y", 100) {
		t.Fatal("a cost above the burst is capped at the burst, not impossible")
	}
}

func TestRateLimiterSpoofingAndMemoryBounds(t *testing.T) {
	now := testNow
	f := writeSnapshots(t, entity.Public, 1)
	reg, err := wording.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	rnd, err := wording.NewRenderer(reg, testRenderConfig)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Store: f.st, Renderer: rnd, SnapshotDir: f.dir, Now: func() time.Time { return now }, RateLimit: 2, BurstLimit: 3})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	request := func(i int) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", entityPath("account", gKey(1), "public"), nil)
		req.RemoteAddr = fmt.Sprintf("198.51.100.7:%d", 4000+i)
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for i := range 3 {
		if rec := request(i); rec.Code != 200 {
			t.Fatalf("burst %d: %d", i, rec.Code)
		}
	}
	for i := 3; i < 8; i++ {
		rec := request(i)
		if rec.Code != 429 || rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("spoofed request %d: %d %v", i, rec.Code, rec.Header())
		}
	}
	if len(s.limiter.clients) != 1 {
		t.Fatalf("spoofed headers created %d buckets", len(s.limiter.clients))
	}
	now = now.Add(499 * time.Millisecond)
	if rec := request(8); rec.Code != 429 {
		t.Fatalf("refilled early: %d", rec.Code)
	}
	now = now.Add(time.Millisecond)
	if rec := request(9); rec.Code != 200 {
		t.Fatalf("one token did not refill: %d", rec.Code)
	}
	if rec := request(10); rec.Code != 429 {
		t.Fatalf("refilled more than one token: %d", rec.Code)
	}
	rl := newIPRateLimiter(2, 3, func() time.Time { return now })
	rl.maxClients = 3
	for _, k := range []string{"a", "b", "c"} {
		if !rl.allow(k) {
			t.Fatal("bucket refused before cap")
		}
	}
	for i := range 1000 {
		if rl.allow(fmt.Sprint("new-", i)) {
			t.Fatal("cap exceeded")
		}
		if len(rl.clients) > 3 {
			t.Fatal("unbounded bucket growth")
		}
	}
	now = now.Add(idleBucketTTL + time.Nanosecond)
	if !rl.allow("replacement") || len(rl.clients) != 1 {
		t.Fatalf("idle cleanup: %d buckets", len(rl.clients))
	}
	if _, ok := rl.clients["a"]; ok {
		t.Fatal("stale bucket survived cleanup")
	}
}
