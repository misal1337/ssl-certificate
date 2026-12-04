package main

import (
	"crypto"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// The certificates next to the exe. Any .crt, .cer or .pem there counts, whatever its name and whether
// it is PEM text or DER binary, as long as it covers the domain; its key is the .key or .pem whose
// public key matches (the one with the certificate's own name is tried first). So a certificate the
// user puts there themselves is found and checked like one the app got.

// found is the folder's certificate for a domain.
type found struct {
	set      certSet // set.key is nil when no key file matches
	certFile string
	keyFile  string
}

var errNoCert = errors.New("no certificate for the domain in the folder")

var certDirForTest string // tests point the folder elsewhere

// covers says whether a certificate is for the domain or a name in it.
func covers(c *x509.Certificate, domain string) bool {
	names := append([]string{c.Subject.CommonName}, c.DNSNames...)
	for _, n := range names {
		n = strings.ToLower(n)
		if n == domain || n == "*."+domain || strings.HasSuffix(n, "."+domain) {
			return true
		}
	}
	return false
}

// findCert looks through the folder for the best certificate for the domain: one with its key first,
// then the one valid longest. With no key for any of them, the best is returned with errNoKey.
func findCert(domain string) (*found, error) {
	keys := map[string]crypto.Signer{}
	var certFiles, keyFiles []string
	// The folder and the folders in it (a user may keep certificates in one), but not the replaced
	// certificates or the test ones.
	dirs := []string{certDir()}
	if entries, err := os.ReadDir(certDir()); err == nil {
		for _, e := range entries {
			if e.IsDir() && e.Name() != previousDir && e.Name() != testDir && e.Name() != "Source" {
				dirs = append(dirs, filepath.Join(certDir(), e.Name()))
			}
		}
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(dir, e.Name())
			switch strings.ToLower(filepath.Ext(e.Name())) {
			case ".crt", ".cer":
				certFiles = append(certFiles, p)
			case ".pem":
				certFiles = append(certFiles, p)
				keyFiles = append(keyFiles, p)
			case ".key":
				keyFiles = append(keyFiles, p)
			}
		}
	}
	keyOf := func(p string) crypto.Signer {
		if k, ok := keys[p]; ok {
			return k
		}
		var k crypto.Signer
		if b, err := os.ReadFile(p); err == nil {
			k, _ = parseKey(b)
		}
		keys[p] = k
		return k
	}
	type pub interface{ Equal(crypto.PublicKey) bool }

	var best *found
	better := func(f *found) bool {
		switch {
		case best == nil:
			return true
		case (f.set.key != nil) != (best.set.key != nil):
			return f.set.key != nil
		case !f.set.leaf.NotAfter.Equal(best.set.leaf.NotAfter):
			return f.set.leaf.NotAfter.After(best.set.leaf.NotAfter)
		}
		// The same certificate in several files: the app's own first, then any <domain>.crt, then
		// anything but fullchain.crt.
		rank := func(p string) int {
			switch {
			case p == filepath.Join(certDir(), domain+".crt"):
				return 3
			case filepath.Base(p) == domain+".crt":
				return 2
			case filepath.Base(p) != "fullchain.crt":
				return 1
			}
			return 0
		}
		return rank(f.certFile) > rank(best.certFile)
	}
	for _, cf := range certFiles {
		b, err := os.ReadFile(cf)
		if err != nil {
			continue
		}
		certs, err := parseCerts(b)
		if err != nil {
			continue
		}
		for i, c := range certs {
			if c.IsCA || !covers(c, domain) {
				continue
			}
			var rest []*x509.Certificate
			for j, o := range certs {
				if j != i && !selfSigned(o) {
					rest = append(rest, o)
				}
			}
			f := &found{set: certSet{leaf: c, cas: rest}, certFile: cf}
			same := strings.TrimSuffix(cf, filepath.Ext(cf)) + ".key"
			for _, kf := range append([]string{same}, keyFiles...) {
				k := keyOf(kf)
				if p, ok := c.PublicKey.(pub); ok && k != nil && p.Equal(k.Public()) {
					f.set.key, f.keyFile = k, kf
					break
				}
			}
			if better(f) {
				best = f
			}
		}
	}
	if best == nil {
		return nil, errNoCert
	}
	if len(best.set.cas) == 0 { // the app keeps the chain beside the certificate
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(best.certFile), "intermediate.crt")); err == nil {
			if cas, err := parseCerts(b); err == nil {
				best.set.cas = cas
			}
		}
	}
	if best.set.key == nil {
		return best, errNoKey
	}
	return best, nil
}

// shownName is where a found certificate is, as the status says it: "" for the app's own file,
// otherwise its path in the folder, as "my.cer" or "Certificates\example.com.crt".
func shownName(f *found, domain string) string {
	rel, err := filepath.Rel(certDir(), f.certFile)
	if err != nil || rel == domain+".crt" || rel == "fullchain.crt" {
		return ""
	}
	return rel
}

// folderCert is the folder's certificate for the domain (nil when there is none) and whether its key is
// there too.
func folderCert(domain string) (*x509.Certificate, bool) {
	f, err := findCert(domain)
	if f == nil {
		return nil, false
	}
	return f.set.leaf, err == nil
}
