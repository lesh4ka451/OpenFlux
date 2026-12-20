// Package dnsdot resolves hostnames over DNS-over-TLS on its own, bypassing
// the platform resolver.
//
// It exists because Go on Android forces the cgo resolver: net.DefaultResolver
// and its Dial are never consulted there, so an app cannot redirect lookups
// that way. The phone's resolver answers the names on the Russian registry with
// NXDOMAIN, which the client then reports as "no such host" - the tunnel is
// blamed for a DNS filter it never sees. Resolving over DoT reaches an upstream
// that answers honestly, and the same connection then opens.
package dnsdot

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Server is one DNS-over-TLS upstream: an "addr:port" and the name its
// certificate must carry.
type Server struct {
	Addr string
	SNI  string
}

var (
	mu      sync.RWMutex
	servers []Server
	enabled bool
	cache   = map[string]cacheEntry{}
	// downUntil holds the moment the cool-down expires: DoT is left alone
	// until then after a round in which every upstream failed (see downFor).
	downUntil time.Time
)

type cacheEntry struct {
	ips []net.IP
	exp time.Time
}

const (
	cacheTTL = 5 * time.Minute
	// dialTimout bounds one TLS dial to one upstream. Upstreams are asked in
	// parallel now, so this is the cost of a round where every one is dead,
	// not the cost of each upstream in turn.
	dialTimout = 3 * time.Second
	readTo     = 5 * time.Second
	// downFor is how long DoT stays switched off after a round where every
	// upstream failed. On the phone AdGuard intercepts TLS to the public
	// resolvers, so every lookup used to pay ~4 s for 1.1.1.1 before falling
	// back to the platform resolver; the phone then felt broken for the first
	// minutes after a start, until the platform's own DNS cache warmed up
	// (opx-144, 12.12.2026). Two minutes is short enough to pick DoT up again
	// when the network changes, long enough to cover the cold lookups.
	downFor = 2 * time.Minute
	// graceFor bounds a whole round. A live upstream answers in well under a
	// second, so a round that has produced nothing by then is a broken one:
	// no point holding the caller for the dial timeout of the last entry.
	graceFor = 1200 * time.Millisecond
)

// Set installs the upstreams and switches the resolver on. An empty list
// switches it off again.
func Set(list []Server) {
	mu.Lock()
	defer mu.Unlock()
	servers = append(servers[:0], list...)
	enabled = len(servers) > 0
}

// Enabled reports whether lookups go over DoT.
func Enabled() bool {
	mu.RLock()
	defer mu.RUnlock()
	return enabled
}

// Parse parses "addr[:port]@sni" entries separated by ';'. A missing port is
// 853, a missing SNI is the host.
func Parse(spec string) []Server {
	var out []Server
	for _, part := range splitSpec(spec) {
		if part == "" {
			continue
		}
		addr, sni := part, ""
		if i := lastAt(part); i >= 0 {
			addr, sni = trim(part[:i]), trim(part[i+1:])
		}
		if !hasColon(addr) {
			addr += ":853"
		}
		if sni == "" {
			if host, _, err := net.SplitHostPort(addr); err == nil {
				sni = host
			} else {
				sni = addr
			}
		}
		out = append(out, Server{Addr: addr, SNI: sni})
	}
	return out
}

// LookupIPv4 resolves host to an A record. Literal addresses are returned as
// they are, without a query.
//
// Every upstream is asked at once and the first answer wins, so one dead entry
// in the list cannot cost its whole timeout: on this phone 1.1.1.1:853 times
// out after four seconds while the others fail (or answer) at once, and the
// serial loop turned that into four seconds per new hostname. When a round
// fails completely, DoT is left alone for downFor and the caller falls back to
// the platform resolver at once.
func LookupIPv4(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, fmt.Errorf("%s: IPv6 not supported", host)
	}

	mu.RLock()
	if e, ok := cache[host]; ok && time.Now().Before(e.exp) && len(e.ips) > 0 {
		ip := e.ips[0]
		mu.RUnlock()
		return ip, nil
	}
	list := append([]Server(nil), servers...)
	left := time.Until(downUntil)
	mu.RUnlock()

	if len(list) == 0 {
		return nil, errors.New("dnsdot: no upstream")
	}
	if left > 0 {
		return nil, fmt.Errorf("dnsdot: upstreams failed %.0fs ago, off for another %.0fs",
			downFor.Seconds()-left.Seconds(), left.Seconds())
	}

	ips, err := queryFirst(ctx, list, host)
	if err != nil {
		mu.Lock()
		downUntil = time.Now().Add(downFor)
		mu.Unlock()
		return nil, fmt.Errorf("dnsdot: %w", err)
	}
	mu.Lock()
	cache[host] = cacheEntry{ips: ips, exp: time.Now().Add(cacheTTL)}
	downUntil = time.Time{}
	mu.Unlock()
	return ips[0], nil
}

// queryFunc asks one upstream for the A records of host; a test replaces it.
var queryFunc = query

// queryFirst asks every upstream at once and returns the first answer with an
// address. The rest are cancelled: their dials abort, and their late results
// are dropped into a buffered channel nobody reads, so nothing leaks. A round
// that has produced nothing within graceFor is given up as broken.
func queryFirst(ctx context.Context, list []Server, host string) ([]net.IP, error) {
	type answer struct {
		ips []net.IP
		err error
	}
	ch := make(chan answer, len(list))
	qctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, s := range list {
		s := s
		go func() {
			ips, err := queryFunc(qctx, s, host)
			ch <- answer{ips: ips, err: err}
		}()
	}
	grace := time.NewTimer(graceFor)
	defer grace.Stop()
	var lastErr error
	for i := 0; i < len(list); i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-grace.C:
			if lastErr == nil {
				lastErr = fmt.Errorf("no answer within %s", graceFor)
			}
			return nil, lastErr
		case a := <-ch:
			if a.err == nil && len(a.ips) > 0 {
				cancel()
				return a.ips, nil
			}
			if a.err != nil {
				lastErr = a.err
			} else {
				lastErr = fmt.Errorf("%s: no address in the answer", host)
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%s: no answer", host)
	}
	return nil, lastErr
}

// query asks one upstream for the A records of host over a fresh TLS stream.
func query(ctx context.Context, s Server, host string) ([]net.IP, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               uint16(time.Now().UnixNano()),
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimout},
		Config:    &tls.Config{ServerName: s.SNI, MinVersion: tls.VersionTLS12},
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimout)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", s.Addr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.Addr, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(readTo))
	framed := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(framed, uint16(len(packed)))
	copy(framed[2:], packed)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}

	var resp dnsmessage.Message
	if err := resp.Unpack(body); err != nil {
		return nil, err
	}
	if resp.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("%s: %s", host, resp.RCode)
	}
	var ips []net.IP
	for _, a := range resp.Answers {
		if rec, ok := a.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, net.IPv4(rec.A[0], rec.A[1], rec.A[2], rec.A[3]).To4())
		}
	}
	return ips, nil
}

// ---- small string helpers (no extra imports elsewhere) ----

func splitSpec(v string) []string {
	var out []string
	cur := 0
	for i := 0; i < len(v); i++ {
		if v[i] == ';' {
			out = append(out, trim(v[cur:i]))
			cur = i + 1
		}
	}
	return append(out, trim(v[cur:]))
}

func lastAt(v string) int {
	for i := len(v) - 1; i >= 0; i-- {
		if v[i] == '@' {
			return i
		}
	}
	return -1
}

func hasColon(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] == ':' {
			return true
		}
	}
	return false
}

func trim(v string) string {
	for len(v) > 0 && (v[0] == ' ' || v[0] == '\t' || v[0] == '\n' || v[0] == '\r') {
		v = v[1:]
	}
	for len(v) > 0 {
		c := v[len(v)-1]
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			break
		}
		v = v[:len(v)-1]
	}
	return v
}
