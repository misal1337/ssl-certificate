package main

import (
	"context"
	"fmt"
	"net"
	"slices"
	"time"
)

// waitTXT waits until the domain's own DNS servers answer every value, which is where the authority
// looks. Asking them directly skips the PC's cache.
func waitTXT(ctx context.Context, domain, record string, want []string) error {
	nss, err := nameservers(ctx, domain)
	if err != nil {
		return err
	}
	const wait = 10 * time.Minute // some providers take minutes to publish
	deadline := time.Now().Add(wait)
	for tick := 0; ; tick++ {
		ok := true
		for _, host := range nss {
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
			return fmt.Errorf("%s didn't show the record within %d minutes: check the TXT record's name and content", domain, int(wait.Minutes()))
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
