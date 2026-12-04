//go:build live

package main

import (
	"context"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// go test -tags live -run Directories -v: each authority's ACME directory answers, and says whether it
// wants an external account binding. Read-only; nothing is registered.
func TestDirectories(t *testing.T) {
	for _, a := range authorities {
		for _, u := range []string{a.dir, a.stagingDir} {
			if u == "" {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			d, err := (&acme.Client{DirectoryURL: u}).Discover(ctx)
			cancel()
			if err != nil {
				t.Errorf("%s %s: %v", a.name, u, err)
				continue
			}
			t.Logf("%s %s: EAB required %v, terms %s", a.name, u, d.ExternalAccountRequired, d.Terms)
			if d.ExternalAccountRequired != (a.eab != eabNone) {
				t.Errorf("%s: the app's EAB setting doesn't match the directory", a.name)
			}
		}
	}
}
