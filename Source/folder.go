package main

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The certificates next to the exe, and in the folders in it two levels down: the app saves each
// authority's certificates in a folder of its own ("Google SSL"), with a Previous certificate folder in
// that. Any .crt, .cer or .pem counts, whatever its name and whether it is PEM text or DER binary; its
// key is the .key or .pem whose public key matches (the one with the certificate's own name is tried
// first). So a certificate the user puts there themselves is found and checked like one the app got.

// found is a certificate in the folders.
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

// certDirs are the folder and the folders in it, two levels down, but not the test certificates (in test
// mode they are the folder itself), the source code or hidden folders.
func certDirs() []string {
	dirs := []string{certDir()}
	level := dirs
	for depth := 0; depth < 2; depth++ {
		var next []string
		for _, dir := range level {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				n := e.Name()
				if e.IsDir() && n != testDir && n != "Source" && !strings.HasPrefix(n, ".") {
					next = append(next, filepath.Join(dir, n))
				}
			}
		}
		dirs = append(dirs, next...)
		level = next
	}
	return dirs
}

// scanCerts reads every certificate in the folders that isn't a CA's, each with its key when one of the
// key files matches it, and its chain from the same file or the intermediate.crt beside it.
func scanCerts() []*found {
	var certFiles, keyFiles []string
	for _, dir := range certDirs() {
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
	keys := map[string]crypto.Signer{}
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

	var out []*found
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
			if c.IsCA {
				continue
			}
			var rest []*x509.Certificate
			for j, o := range certs {
				if j != i && !selfSigned(o) {
					rest = append(rest, o)
				}
			}
			if len(rest) == 0 { // the app keeps the chain beside the certificate
				if b, err := os.ReadFile(filepath.Join(filepath.Dir(cf), "intermediate.crt")); err == nil {
					if cas, err := parseCerts(b); err == nil {
						rest = cas
					}
				}
			}
			f := &found{set: certSet{leaf: c, cas: rest}, certFile: cf}
			same := strings.TrimSuffix(cf, filepath.Ext(cf)) + ".key"
			// The key beside it first, then the ones in its own folder, then any.
			kfs := []string{same}
			for _, kf := range keyFiles {
				if filepath.Dir(kf) == filepath.Dir(cf) {
					kfs = append(kfs, kf)
				}
			}
			for _, kf := range append(kfs, keyFiles...) {
				k := keyOf(kf)
				if p, ok := c.PublicKey.(pub); ok && k != nil && p.Equal(k.Public()) {
					f.set.key, f.keyFile = k, kf
					break
				}
			}
			out = append(out, f)
		}
	}
	return out
}

// mainName is the name a certificate is for, without "*.": example.com.
func mainName(c *x509.Certificate) string {
	n := c.Subject.CommonName
	if len(c.DNSNames) > 0 {
		n = c.DNSNames[0]
	}
	return strings.TrimPrefix(strings.ToLower(n), "*.")
}

// fileRank orders files holding the same certificate: the app's own <domain>.crt first, then anything
// but fullchain.crt; a replaced one (in a Previous certificate folder) last.
func fileRank(p, domain string) int {
	r := 0
	switch {
	case filepath.Base(p) == domain+".crt":
		r = 2
	case filepath.Base(p) != "fullchain.crt":
		r = 1
	}
	if filepath.Base(filepath.Dir(p)) == previousDir {
		r -= 10
	}
	return r
}

// better says whether f beats best as the certificate for domain: one with its key first, then the one
// valid longest, then the better file.
func better(f, best *found, domain string) bool {
	switch {
	case best == nil:
		return true
	case (f.set.key != nil) != (best.set.key != nil):
		return f.set.key != nil
	case !f.set.leaf.NotAfter.Equal(best.set.leaf.NotAfter):
		return f.set.leaf.NotAfter.After(best.set.leaf.NotAfter)
	}
	return fileRank(f.certFile, domain) > fileRank(best.certFile, domain)
}

// findCert looks through the folders for the best certificate for the domain, but not the replaced ones in a
// Previous certificate folder (only the list of all of them has those). With no key for any of them, the
// best is returned with errNoKey.
func findCert(domain string) (*found, error) {
	var best *found
	for _, f := range scanCerts() {
		if filepath.Base(filepath.Dir(f.certFile)) != previousDir && covers(f.set.leaf, domain) && better(f, best, domain) {
			best = f
		}
	}
	if best == nil {
		return nil, errNoCert
	}
	if best.set.key == nil {
		return best, errNoKey
	}
	return best, nil
}

// listCerts is every certificate in the folders that has its key, once each (the same certificate in
// fullchain.crt and <domain>.crt is one), valid longest first.
func listCerts() []*found {
	byCert := map[[32]byte]*found{}
	for _, f := range scanCerts() {
		if f.set.key == nil {
			continue
		}
		h := sha256.Sum256(f.set.leaf.Raw)
		if o := byCert[h]; o == nil || fileRank(f.certFile, mainName(f.set.leaf)) > fileRank(o.certFile, mainName(o.set.leaf)) {
			byCert[h] = f
		}
	}
	list := make([]*found, 0, len(byCert))
	for _, f := range byCert {
		list = append(list, f)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i].set.leaf, list[j].set.leaf
		if !a.NotAfter.Equal(b.NotAfter) {
			return a.NotAfter.After(b.NotAfter)
		}
		return list[i].certFile < list[j].certFile
	})
	return list
}

// whereIs is the folder a certificate is in, as the window says it: "this folder", or its path in the
// folder, as "Google SSL" or "Google SSL\Previous certificate".
func whereIs(f *found) string {
	rel, err := filepath.Rel(certDir(), filepath.Dir(f.certFile))
	if err != nil || rel == "." {
		return "this folder"
	}
	return rel
}

// shownName is where a found certificate is, as the status says it: "" for a file the app saved (its
// issuer is said instead), otherwise its path in the folder, as "my.cer" or "Certificates\example.com.crt".
func shownName(f *found, domain string) string {
	rel, err := filepath.Rel(certDir(), f.certFile)
	if err != nil {
		return ""
	}
	dir, base := filepath.Dir(rel), filepath.Base(rel)
	if (base == domain+".crt" || base == "fullchain.crt") && (dir == "." || isAuthorityFolder(dir)) {
		return ""
	}
	return rel
}

func isAuthorityFolder(name string) bool {
	for _, a := range authorities {
		if a.folder == name {
			return true
		}
	}
	return false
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
