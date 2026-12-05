package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// certFor makes a certificate for names, valid until notAfter, signed by a throwaway CA.
func certFor(t *testing.T, key *rsa.PrivateKey, notAfter time.Time, names ...string) *x509.Certificate {
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	l := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, l, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// TestFolderFindsUsersFiles: certificates the user drops in the folder are found whatever their names
// and encoding, with their keys, and the best one wins.
func TestFolderFindsUsersFiles(t *testing.T) {
	certDirForTest = t.TempDir()
	defer func() { certDirForTest = "" }()
	put := func(name string, b []byte) { os.WriteFile(filepath.Join(certDirForTest, name), b, 0o600) }
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	k3, _ := rsa.GenerateKey(rand.Reader, 2048)

	if _, err := findCert("example.com"); !errors.Is(err, errNoCert) {
		t.Fatalf("empty folder: %v", err)
	}

	// The app's own files, valid 30 days.
	own := certFor(t, k1, time.Now().Add(30*24*time.Hour), "*.example.com", "example.com")
	put("example.com.crt", pemOf("CERTIFICATE", own.Raw))
	put("example.com.key", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k1)))
	f, err := findCert("example.com")
	if err != nil || f.set.leaf.SerialNumber.Cmp(own.SerialNumber) != 0 && !f.set.leaf.NotAfter.Equal(own.NotAfter) {
		t.Fatalf("app's own files: %v", err)
	}

	// The user's: a DER .cer with a differently named PKCS#8 key, valid 80 days: it wins.
	users := certFor(t, k2, time.Now().Add(80*24*time.Hour), "*.example.com")
	put("my wildcard.cer", users.Raw)
	p8, _ := x509.MarshalPKCS8PrivateKey(k2)
	put("private.key", pemOf("PRIVATE KEY", p8))
	if f, err = findCert("example.com"); err != nil || !f.set.leaf.NotAfter.Equal(users.NotAfter) || filepath.Base(f.certFile) != "my wildcard.cer" {
		t.Fatalf("user's .cer: err %v, picked %v", err, f)
	}

	// A longer one whose key isn't there doesn't beat one that can be installed.
	put("nokey.crt", pemOf("CERTIFICATE", certFor(t, k3, time.Now().Add(300*24*time.Hour), "example.com").Raw))
	if f, _ = findCert("example.com"); filepath.Base(f.certFile) != "my wildcard.cer" {
		t.Fatalf("picked %s over the one with a key", f.certFile)
	}

	// Another domain's certificate is ignored; alone, a keyless one is reported as such.
	k4, _ := rsa.GenerateKey(rand.Reader, 2048) // its key file isn't in the folder
	put("other.crt", pemOf("CERTIFICATE", certFor(t, k4, time.Now().Add(400*24*time.Hour), "other.org").Raw))
	if f, err = findCert("other.org"); !errors.Is(err, errNoKey) || f == nil {
		t.Fatalf("other.org: %v", err)
	}
	if f, _ = findCert("example.com"); filepath.Base(f.certFile) != "my wildcard.cer" {
		t.Fatalf("other.org's certificate was taken for example.com: %s", f.certFile)
	}

	// A subfolder counts (shown with its path); the replaced certificates in "Previous certificate" don't.
	k5, _ := rsa.GenerateKey(rand.Reader, 2048)
	sub := filepath.Join(certDirForTest, "SSL Certificate")
	os.Mkdir(sub, 0o755)
	inSub := certFor(t, k5, time.Now().Add(90*24*time.Hour), "*.sub.test", "sub.test")
	os.WriteFile(filepath.Join(sub, "sub.test.crt"), pemOf("CERTIFICATE", inSub.Raw), 0o600)
	os.WriteFile(filepath.Join(sub, "sub.test.key"), pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k5)), 0o600)
	if f, err = findCert("sub.test"); err != nil || shownName(f, "sub.test") != filepath.Join("SSL Certificate", "sub.test.crt") {
		t.Fatalf("subfolder: %v %v", err, f)
	}
	prev := filepath.Join(certDirForTest, previousDir)
	os.Mkdir(prev, 0o755)
	old := certFor(t, k5, time.Now().Add(900*24*time.Hour), "prev.test")
	os.WriteFile(filepath.Join(prev, "prev.test.crt"), pemOf("CERTIFICATE", old.Raw), 0o600)
	if f, _ = findCert("prev.test"); f != nil {
		t.Fatal("a replaced certificate in Previous certificate was used")
	}

	// Two levels down: an authority's folder, and the Previous certificate folder in it. The replaced one
	// is only in the list for Remote Desktop, after the current one.
	gts := filepath.Join(certDirForTest, "Google SSL")
	os.MkdirAll(filepath.Join(gts, previousDir), 0o755)
	k6, _ := rsa.GenerateKey(rand.Reader, 2048)
	cur := certFor(t, k6, time.Now().Add(80*24*time.Hour), "*.deep.test", "deep.test")
	os.WriteFile(filepath.Join(gts, "deep.test.crt"), pemOf("CERTIFICATE", cur.Raw), 0o600)
	os.WriteFile(filepath.Join(gts, "fullchain.crt"), pemOf("CERTIFICATE", cur.Raw), 0o600)
	os.WriteFile(filepath.Join(gts, "deep.test.key"), pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k6)), 0o600)
	k7, _ := rsa.GenerateKey(rand.Reader, 2048)
	older := certFor(t, k7, time.Now().Add(20*24*time.Hour), "*.deep.test", "deep.test")
	os.WriteFile(filepath.Join(gts, previousDir, "deep.test.crt"), pemOf("CERTIFICATE", older.Raw), 0o600)
	os.WriteFile(filepath.Join(gts, previousDir, "deep.test.key"), pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k7)), 0o600)
	if f, err = findCert("deep.test"); err != nil || f.certFile != filepath.Join(gts, "deep.test.crt") || shownName(f, "deep.test") != "" {
		t.Fatalf("authority folder: %v %v", err, f)
	}
	var deep []string
	for _, f := range listCerts() {
		if mainName(f.set.leaf) == "deep.test" {
			deep = append(deep, whereIs(f)+"|"+filepath.Base(f.certFile))
		}
	}
	if want := []string{"Google SSL|deep.test.crt", filepath.Join("Google SSL", previousDir) + "|deep.test.crt"}; strings.Join(deep, ",") != strings.Join(want, ",") {
		t.Fatalf("list: %v, want %v", deep, want)
	}

	// One .pem with certificate and key together.
	both := certFor(t, k3, time.Now().Add(60*24*time.Hour), "lab.test")
	p3, _ := x509.MarshalPKCS8PrivateKey(k3)
	put("lab.pem", append(pemOf("CERTIFICATE", both.Raw), pemOf("PRIVATE KEY", p3)...))
	if f, err = findCert("lab.test"); err != nil || filepath.Base(f.keyFile) != "lab.pem" {
		t.Fatalf("combined .pem: %v %v", err, f)
	}
}
