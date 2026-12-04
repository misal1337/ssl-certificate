package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// chain makes a throwaway CA and a certificate for *.example.com signed by it, with the given key.
func chain(t *testing.T, key crypto.Signer) (leaf, ca *x509.Certificate) {
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	lT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "*.example.com"},
		DNSNames: []string{"*.example.com", "example.com"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	lDER, err := x509.CreateCertificate(rand.Reader, lT, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ = x509.ParseCertificate(lDER)
	return leaf, ca
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// TestFormatsBecomeWindowsPFX: every way a certificate and key can come in ends up as a .pfx that
// Windows opens with its key (certutil's own check, the one Import-PfxCertificate relies on).
func TestFormatsBecomeWindowsPFX(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, b, 0o600)
		return p
	}
	type tc struct {
		name           string
		cert, key      string // files
		pfx, pfxPass   string
		wantChainCount int
	}
	var cases []tc
	for _, k := range []struct {
		n   string
		key crypto.Signer
	}{{"rsa", rsaKey}, {"ec", ecKey}} {
		leaf, ca := chain(t, k.key)
		p8, _ := x509.MarshalPKCS8PrivateKey(k.key)
		var native []byte
		var nativeType string
		if r, ok := k.key.(*rsa.PrivateKey); ok {
			native, nativeType = x509.MarshalPKCS1PrivateKey(r), "RSA PRIVATE KEY"
		} else {
			native, _ = x509.MarshalECPrivateKey(k.key.(*ecdsa.PrivateKey))
			nativeType = "EC PRIVATE KEY"
		}
		full := append(pemOf("CERTIFICATE", leaf.Raw), pemOf("CERTIFICATE", ca.Raw)...)
		cases = append(cases,
			tc{name: k.n + " pem crt + native key", cert: write(k.n+"1.crt", pemOf("CERTIFICATE", leaf.Raw)), key: write(k.n+"1.key", pemOf(nativeType, native))},
			tc{name: k.n + " pem fullchain + pkcs8 key", cert: write(k.n+"2.crt", full), key: write(k.n+"2.key", pemOf("PRIVATE KEY", p8)), wantChainCount: 0},
			tc{name: k.n + " der cer + der key", cert: write(k.n+"3.cer", leaf.Raw), key: write(k.n+"3.key", p8)},
			tc{name: k.n + " one pem with key", cert: write(k.n+"4.pem", append(full, pemOf("PRIVATE KEY", p8)...))},
		)
		other, _ := pkcs12.Modern2023.Encode(k.key, leaf, []*x509.Certificate{ca}, "pfx pass")
		cases = append(cases, tc{name: k.n + " pfx", pfx: write(k.n+"5.pfx", other), pfxPass: "pfx pass"})
	}
	for _, c := range cases {
		var set certSet
		var err error
		if c.pfx != "" {
			set, err = loadPFX(c.pfx, c.pfxPass)
		} else {
			set, err = loadSet(c.cert, c.key)
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if set.leaf.Subject.CommonName != "*.example.com" {
			t.Errorf("%s: picked %q as the certificate", c.name, set.leaf.Subject.CommonName)
		}
		pfx, err := toPFX(set, "One-time 1")
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		p := write("out.pfx", pfx)
		out, err := exec.Command("certutil", "-p", "One-time 1", "-dump", p).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Encryption test passed") && !strings.Contains(string(out), "Signature test passed") {
			t.Errorf("%s: Windows can't use the .pfx: %v\n%s", c.name, err, out)
		}
	}

	// A key that isn't the certificate's is refused before anything is installed.
	leaf, _ := chain(t, rsaKey)
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	cf := write("m.crt", pemOf("CERTIFICATE", leaf.Raw))
	kf := write("m.key", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(otherKey)))
	if _, err := loadSet(cf, kf); err == nil {
		t.Error("a key that doesn't belong to the certificate was accepted")
	}
	// A .pfx with the wrong password says so.
	pf, _ := pkcs12.Modern2023.Encode(rsaKey, leaf, nil, "right")
	if _, err := loadPFX(write("w.pfx", pf), "wrong"); err == nil || err.Error() != "wrong password" {
		t.Errorf("wrong .pfx password: %v", err)
	}
}

// TestInstallScriptParses: the elevated PowerShell script has no syntax errors.
func TestInstallScriptParses(t *testing.T) {
	p := filepath.Join(t.TempDir(), "install.ps1")
	os.WriteFile(p, []byte(installPS1), 0o600)
	check := `$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('` + p + `',[ref]$null,[ref]$e); if ($e) { $e | % { $_.Message }; exit 1 }`
	if out, err := exec.Command("powershell.exe", "-NoProfile", "-Command", check).CombinedOutput(); err != nil {
		t.Fatalf("install script: %v\n%s", err, out)
	}
}
