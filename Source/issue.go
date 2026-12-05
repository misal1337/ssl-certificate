package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// issue gets a certificate for *.domain and domain, proving the domain with a TXT record that dns adds
// and removes, and saves it in the folder.
func issue(domain string, dns dnsAPI) error {
	names := []string{"*." + domain, domain}
	ca := current()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // by hand, the user takes a while
	defer cancel()

	say("Signing in to %s…", ca.name)
	client, err := account(ctx, ca)
	if err != nil {
		return err
	}
	say("Ordering a certificate for %s and %s…", names[0], names[1])
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return fmt.Errorf("order: %w", err)
	}
	type pending struct {
		authz, value string
		chal         *acme.Challenge
	}
	var todo []pending
	for _, u := range order.AuthzURLs {
		a, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return fmt.Errorf("authorization: %w", err)
		}
		if a.Status == acme.StatusValid {
			continue // proven recently: the authority doesn't ask again
		}
		var chal *acme.Challenge
		for _, c := range a.Challenges {
			if c.Type == "dns-01" {
				chal = c
			}
		}
		if chal == nil {
			return errors.New(ca.name + " offered no DNS check")
		}
		v, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return err
		}
		todo = append(todo, pending{u, v, chal})
	}

	record := "_acme-challenge." + domain
	if len(todo) > 0 {
		say("Adding the TXT record %s in %s…", record, dns.name())
		if err := dns.clear(ctx, record); err != nil {
			return err
		}
		defer func() {
			c, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			if _, hand := dns.(handAPI); hand {
				say("You can delete the TXT record %s again now.", record)
			} else if err := dns.clear(c, record); err != nil {
				say("Couldn't remove the TXT record (%v): delete %s in %s.", err, record, dns.name())
			} else {
				say("TXT record removed again.")
			}
		}()
		var values []string
		for _, p := range todo {
			if err := dns.add(ctx, record, p.value); err != nil {
				return err
			}
			values = append(values, p.value)
		}
		if h, ok := dns.(handAPI); ok {
			if err := h.ready(record, values); err != nil {
				return err
			}
		}
		say("Waiting for it to show on %s's DNS servers…", domain)
		if err := waitTXT(ctx, domain, record, values); err != nil {
			return err
		}
		say("%s is checking it…", ca.name)
		for _, p := range todo {
			if _, err := client.Accept(ctx, p.chal); err != nil {
				return fmt.Errorf("check: %w", err)
			}
		}
		for _, p := range todo {
			if _, err := client.WaitAuthorization(ctx, p.authz); err != nil {
				return fmt.Errorf("%s didn't accept the record: %w", ca.name, err)
			}
		}
	}

	say("Making the key and getting the certificate…")
	key, err := rsa.GenerateKey(rand.Reader, 2048) // RSA: every QNAP firmware and Windows takes it
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
	}, key)
	if err != nil {
		return err
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return fmt.Errorf("order: %w", err)
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	if err := save(domain, key, chain); err != nil {
		return fmt.Errorf("saving: %w", err)
	}
	say("Saved in \"%s\": %s.crt, %s.key, intermediate.crt, fullchain.crt. Valid until %s.", current().folder, domain, domain, dateText(leaf.NotAfter))
	return nil
}

// account signs in to the authority with this PC's ACME account key for it, or makes the account: a
// new key, bound to the authority's own account first where it needs that (ZeroSSL, Google). The key
// is kept only once the account exists.
func account(ctx context.Context, a authority) (*acme.Client, error) {
	dirURL := a.dir
	if staging {
		dirURL = a.stagingDir
	}
	path := accountPath(a)
	if b, err := os.ReadFile(path); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			if key, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return &acme.Client{Key: key, DirectoryURL: dirURL, UserAgent: "ssl-certificate/" + version}, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	var key crypto.Signer = k
	client := &acme.Client{Key: key, DirectoryURL: dirURL, UserAgent: "ssl-certificate/" + version}
	eab, email, err := binding(a)
	if err != nil {
		return nil, err
	}
	acct := &acme.Account{ExternalAccountBinding: eab}
	if email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	say("Making the %s ACME account…", a.name)
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		if a.eab == eabPasted && strings.Contains(strings.ToLower(err.Error()), "external account binding") {
			return nil, errors.New("Google didn't accept this key. A key works only once (a try that failed can use it up) and expires 7 days after it is made. " +
				"Make a new one in Cloud Shell with: gcloud publicca external-account-keys create, then click Get SSL Certificate again.\n\nkeyId sent: " + eab.KID)
		}
		return nil, fmt.Errorf("%s account: %w", a.name, err)
	}
	der, _ := x509.MarshalECPrivateKey(k)
	os.MkdirAll(dataDir(), 0o700)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	if email != "" {
		setMu.Lock()
		prefs.Emails[a.id] = email
		setMu.Unlock()
		saveSettings()
	}
	return client, nil
}

// saveDir is where a new certificate from the authority goes: its folder next to the exe.
func saveDir(a authority) string { return filepath.Join(certDir(), a.folder) }

// save writes the certificate's files into the authority's folder, first moving the ones there into its
// Previous certificate folder (replacing what was there).
func save(domain string, key *rsa.PrivateKey, chain [][]byte) error {
	dir := saveDir(current())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	certPEM := func(ders [][]byte) []byte {
		var b []byte
		for _, d := range ders {
			b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
		}
		return b
	}
	files := []struct {
		name string
		data []byte
	}{
		{domain + ".crt", certPEM(chain[:1])},
		{domain + ".key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})},
		{"intermediate.crt", certPEM(chain[1:])},
		{"fullchain.crt", certPEM(chain)},
	}
	prev := filepath.Join(dir, previousDir)
	moved := false
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		if !fileExists(p) {
			continue
		}
		if !moved {
			if err := os.MkdirAll(prev, 0o755); err != nil {
				return err
			}
			moved = true
		}
		if err := os.Rename(p, filepath.Join(prev, f.name)); err != nil {
			os.Remove(filepath.Join(prev, f.name))
			if err := os.Rename(p, filepath.Join(prev, f.name)); err != nil {
				return err
			}
		}
	}
	if moved {
		say("The previous files are in the \"%s\" folder.", filepath.Join(current().folder, previousDir))
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// dataDir holds the account keys and the token: %APPDATA%\SSL Certificate. They stay with this
// Windows account; the folder that goes to other PCs only has certificates.
func dataDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, appName)
}
