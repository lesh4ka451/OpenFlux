//go:build android

package main

// On Android the phone's own resolver is not a reliable first hop: it answers
// some names (youtube.com and its video hosts among them) with NXDOMAIN, and
// the tunnel then reports "no such host". tunnel.resolveIPv4 retries over
// DNS-over-TLS when the system resolver fails; the upstreams are installed
// here for the CLI build (the iOS/gomobile bridge has its own copy).

import (
	"github.com/p1neappleXpress/OpenFlux/dnsdot"
	"github.com/p1neappleXpress/OpenFlux/utils"
)

func init() {
	servers := dnsdot.Parse(
		"dns.geohide.ru:853@dns.geohide.ru;" +
			"8.8.8.8:853@dns.google;" +
			"1.1.1.1:853@cloudflare-dns.com;" +
			"77.88.8.8:853@common.dot.dns.yandex.net",
	)
	dnsdot.Set(servers)
	utils.Infof("[DNS] DNS-over-TLS: %v", servers)
}
