package main

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

// waitTXT waits until the domain's own DNS servers (Cloudflare's) answer every value,
// which is where Let's Encrypt looks. Asking them directly skips the PC's cache.
func waitTXT(ctx context.Context, domain, record string, want []string) error {
	var nss []*net.NS
	var err error
	for d := domain; strings.Contains(d, "."); d = d[strings.Index(d, ".")+1:] { // a subdomain's are its zone's
		if nss, err = net.DefaultResolver.LookupNS(ctx, d); err == nil && len(nss) > 0 {
			break
		}
	}
	if len(nss) == 0 {
		return fmt.Errorf("couldn't find %s's DNS servers: %v", domain, err)
	}
	deadline := time.Now().Add(5 * time.Minute)
	for tick := 0; ; tick++ {
		ok := true
		for _, ns := range nss {
			host := strings.TrimSuffix(ns.Host, ".")
			r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, net.JoinHostPort(host, "53"))
			}}
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			got, _ := r.LookupTXT(c, record)
			cancel()
			for _, w := range want {
				if !slices.Contains(got, w) {
					ok = false
				}
			}
		}
		if ok {
			say("Found on all %d of them.", len(nss))
			time.Sleep(5 * time.Second)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s didn't show the record within 5 minutes: check the TXT record's name and content", domain)
		}
		if tick%6 == 5 {
			say("Still waiting for the DNS servers… (%d s)", (tick+1)*5)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}
