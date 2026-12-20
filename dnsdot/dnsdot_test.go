package dnsdot

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// reset clears the package state a test may leave behind: the cache, the
// installed upstreams, the cool-down and the query hook.
func reset(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		mu.Lock()
		servers = nil
		enabled = false
		cache = map[string]cacheEntry{}
		downUntil = time.Time{}
		mu.Unlock()
		queryFunc = query
	})
	mu.Lock()
	servers = nil
	enabled = false
	cache = map[string]cacheEntry{}
	downUntil = time.Time{}
	mu.Unlock()
	queryFunc = query
}

func setServers(list ...Server) {
	mu.Lock()
	servers = list
	enabled = len(list) > 0
	mu.Unlock()
}

func v4(s string) net.IP { return net.ParseIP(s).To4() }

// A dead upstream must not hold the lookup for its whole timeout: the faster
// one answers and its address is returned (opx-144).
func TestLookupTakesTheFirstAnswer(t *testing.T) {
	reset(t)
	setServers(Server{Addr: "slow:853"}, Server{Addr: "fast:853"})
	queryFunc = func(ctx context.Context, s Server, host string) ([]net.IP, error) {
		if s.Addr == "slow:853" {
			time.Sleep(500 * time.Millisecond)
			return []net.IP{v4("10.0.0.2")}, nil
		}
		return []net.IP{v4("10.0.0.1")}, nil
	}

	start := time.Now()
	ip, err := LookupIPv4(context.Background(), "example.com")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if !ip.Equal(v4("10.0.0.1")) {
		t.Fatalf("got %s, want the fast upstream's 10.0.0.1", ip)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("lookup waited %v for the slow upstream", elapsed)
	}
}

// A round where every upstream failed switches DoT off for downFor, so the
// following lookups return at once and the tunnel falls back to the platform
// resolver without paying a timeout per hostname.
func TestLookupCoolsDownAfterAFailedRound(t *testing.T) {
	reset(t)
	setServers(Server{Addr: "a:853"}, Server{Addr: "b:853"})
	var calls atomic.Int64
	queryFunc = func(ctx context.Context, s Server, host string) ([]net.IP, error) {
		calls.Add(1)
		return nil, errors.New("no route")
	}

	if _, err := LookupIPv4(context.Background(), "one.example"); err == nil {
		t.Fatal("first lookup should fail")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("first round asked %d upstreams, want 2", got)
	}

	calls.Store(0)
	start := time.Now()
	_, err := LookupIPv4(context.Background(), "two.example")
	if err == nil {
		t.Fatal("second lookup should fail during the cool-down")
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("cool-down still asked %d upstreams, want 0", got)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("cool-down lookup took %v, want it immediate", elapsed)
	}
}

// Once the cool-down expires, DoT is tried again and works.
func TestLookupResumesAfterCoolDown(t *testing.T) {
	reset(t)
	setServers(Server{Addr: "a:853"})
	mu.Lock()
	downUntil = time.Now().Add(-time.Second)
	mu.Unlock()
	queryFunc = func(ctx context.Context, s Server, host string) ([]net.IP, error) {
		return []net.IP{v4("10.0.0.9")}, nil
	}

	ip, err := LookupIPv4(context.Background(), "after.example")
	if err != nil {
		t.Fatalf("lookup after cool-down: %v", err)
	}
	if !ip.Equal(v4("10.0.0.9")) {
		t.Fatalf("got %s, want 10.0.0.9", ip)
	}
}

// A cached answer is returned without asking anyone again.
func TestLookupServesFromCache(t *testing.T) {
	reset(t)
	setServers(Server{Addr: "a:853"})
	queryFunc = func(ctx context.Context, s Server, host string) ([]net.IP, error) {
		return []net.IP{v4("10.0.0.7")}, nil
	}
	if _, err := LookupIPv4(context.Background(), "cached.example"); err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	queryFunc = func(ctx context.Context, s Server, host string) ([]net.IP, error) {
		t.Fatal("cache miss: the upstream was asked again")
		return nil, nil
	}
	ip, err := LookupIPv4(context.Background(), "cached.example")
	if err != nil || !ip.Equal(v4("10.0.0.7")) {
		t.Fatalf("cached lookup: ip=%v err=%v", ip, err)
	}
}

// Literal addresses never leave the process.
func TestLookupLiteralAddress(t *testing.T) {
	reset(t)
	setServers(Server{Addr: "a:853"})
	queryFunc = func(ctx context.Context, s Server, host string) ([]net.IP, error) {
		t.Fatal("literal address was sent to an upstream")
		return nil, nil
	}
	ip, err := LookupIPv4(context.Background(), "1.2.3.4")
	if err != nil || !ip.Equal(v4("1.2.3.4")) {
		t.Fatalf("literal lookup: ip=%v err=%v", ip, err)
	}
	if _, err := LookupIPv4(context.Background(), "2001:db8::1"); err == nil {
		t.Fatal("IPv6 literal should be refused")
	}
}

// Without upstreams the resolver is off and says so.
func TestLookupWithoutUpstreams(t *testing.T) {
	reset(t)
	if _, err := LookupIPv4(context.Background(), "example.com"); err == nil {
		t.Fatal("lookup without upstreams should fail")
	}
}

// A round that produces nothing gives up at graceFor instead of waiting for the
// last upstream's dial timeout.
func TestLookupGivesUpAfterGrace(t *testing.T) {
	reset(t)
	setServers(Server{Addr: "a:853"}, Server{Addr: "b:853"})
	queryFunc = func(ctx context.Context, s Server, host string) ([]net.IP, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return []net.IP{v4("10.0.0.5")}, nil
		}
	}
	start := time.Now()
	_, err := LookupIPv4(context.Background(), "slow.example")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a silent round should fail")
	}
	if elapsed > graceFor+500*time.Millisecond {
		t.Fatalf("round took %v, want about %v", elapsed, graceFor)
	}
}
