package main

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"software.sslmate.com/src/go-pkcs12"

	"ssl-certificate/internal/winmenu"
)

// Certificate files from anywhere: .cer/.crt/.pem (PEM text or DER binary) with a .key (RSA or EC;
// PKCS#1, SEC 1 or PKCS#8), or a .pfx/.p12. Whatever comes in is turned into the one thing Windows
// installs for Remote Desktop: a .pfx with the key, made in memory when it is installed.

// certSet is a certificate, its key and the certificates between it and the root.
type certSet struct {
	leaf *x509.Certificate
	cas  []*x509.Certificate
	key  crypto.Signer
}

var errNoKey = errors.New("no private key in it")

// parseKey reads a private key from PEM or DER.
func parseKey(data []byte) (crypto.Signer, error) {
	var ders [][]byte
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["Proc-Type"] != "" {
			return nil, errors.New("the key is password-protected; export it without a password, or use a .pfx")
		}
		if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			ders = append(ders, b.Bytes)
		}
	}
	if len(ders) == 0 && !strings.Contains(string(data), "-----BEGIN") {
		ders = [][]byte{data} // DER
	}
	for _, d := range ders {
		if k, err := x509.ParsePKCS8PrivateKey(d); err == nil {
			if s, ok := k.(crypto.Signer); ok {
				return s, nil
			}
		}
		if k, err := x509.ParsePKCS1PrivateKey(d); err == nil {
			return k, nil
		}
		if k, err := x509.ParseECPrivateKey(d); err == nil {
			return k, nil
		}
	}
	return nil, errNoKey
}

// parseCerts reads certificates from PEM or DER.
func parseCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	pemSeen := false
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		pemSeen = true
		if b.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
	}
	if !pemSeen {
		cs, err := x509.ParseCertificates(data) // DER, one or more
		if err != nil {
			return nil, errors.New("it isn't a certificate file")
		}
		out = cs
	}
	if len(out) == 0 {
		return nil, errors.New("there is no certificate in it")
	}
	return out, nil
}

// match puts the certificate whose public key is the key's first; the rest are its chain.
func match(certs []*x509.Certificate, key crypto.Signer) (certSet, error) {
	type eq interface{ Equal(crypto.PublicKey) bool }
	pub, ok := key.Public().(eq)
	if !ok {
		return certSet{}, errors.New("unsupported key type")
	}
	for i, c := range certs {
		if pub.Equal(c.PublicKey) {
			var cas []*x509.Certificate
			for j, o := range certs {
				if j != i && !selfSigned(o) { // roots are already in Windows
					cas = append(cas, o)
				}
			}
			return certSet{leaf: c, cas: cas, key: key}, nil
		}
	}
	return certSet{}, errors.New("the key doesn't belong to the certificate")
}

func selfSigned(c *x509.Certificate) bool {
	return c.CheckSignatureFrom(c) == nil && string(c.RawIssuer) == string(c.RawSubject)
}

// loadSet reads a certificate (and its key file, "" when the certificate file holds the key too).
func loadSet(certFile, keyFile string) (certSet, error) {
	cd, err := os.ReadFile(certFile)
	if err != nil {
		return certSet{}, err
	}
	certs, err := parseCerts(cd)
	if err != nil {
		return certSet{}, fmt.Errorf("%s: %w", filepath.Base(certFile), err)
	}
	kd := cd
	if keyFile != "" {
		if kd, err = os.ReadFile(keyFile); err != nil {
			return certSet{}, err
		}
	}
	key, err := parseKey(kd)
	if err != nil {
		name := certFile
		if keyFile != "" {
			name = keyFile
		}
		return certSet{}, fmt.Errorf("%s: %w", filepath.Base(name), err)
	}
	return match(certs, key)
}

// loadPFX reads a .pfx/.p12.
func loadPFX(file, password string) (certSet, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return certSet{}, err
	}
	k, leaf, cas, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		if errors.Is(err, pkcs12.ErrIncorrectPassword) {
			return certSet{}, errors.New("wrong password")
		}
		return certSet{}, err
	}
	key, ok := k.(crypto.Signer)
	if !ok {
		return certSet{}, errors.New("unsupported key type")
	}
	return match(append([]*x509.Certificate{leaf}, cas...), key)
}

// toPFX is the set as Windows installs it. 3DES with SHA-1 (LegacyDES) is what every Windows version
// reads, older servers included; the file only lives for the moment it is imported, with a one-time
// password, so its encryption needn't be strong.
func toPFX(s certSet, password string) ([]byte, error) {
	return pkcs12.LegacyDES.Encode(s.key, s.leaf, nil, password)
}

// bundle writes the set as one PEM file (chain, then key) for the elevated copy, in the user's temp
// folder, which only the user and administrators can read. The caller deletes it.
func bundle(s certSet) (string, error) {
	f, err := os.CreateTemp("", "ssl-certificate-*.pem")
	if err != nil {
		return "", err
	}
	defer f.Close()
	for _, c := range append([]*x509.Certificate{s.leaf}, s.cas...) {
		pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	der, err := x509.MarshalPKCS8PrivateKey(s.key)
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return f.Name(), nil
}

// installFromFiles is "Choose files…": pick, read, check, confirm, install.
func installFromFiles() bool {
	certFile, ok := openFile("Choose the certificate", "Certificates (*.cer, *.crt, *.pem, *.pfx, *.p12)\x00*.cer;*.crt;*.pem;*.pfx;*.p12\x00All files\x00*.*\x00")
	if !ok {
		return false
	}
	var set certSet
	var err error
	switch strings.ToLower(filepath.Ext(certFile)) {
	case ".pfx", ".p12":
		for {
			i, pw := winmenu.Ask(winmenu.Question{Title: "Password for " + filepath.Base(certFile),
				Text: "The .pfx is protected by the password it was saved with.", Input: "Password", Secret: true,
				Buttons: []string{"Continue", "Cancel"}})
			if i != 0 {
				return false
			}
			if set, err = loadPFX(certFile, pw); err == nil || err.Error() != "wrong password" {
				break
			}
		}
	default:
		set, err = loadSet(certFile, "") // a .pem may hold the key too
		if errors.Is(err, errNoKey) {
			keyFile, ok := openFile("Choose its private key", "Private keys (*.key, *.pem)\x00*.key;*.pem\x00All files\x00*.*\x00")
			if !ok {
				return false
			}
			set, err = loadSet(certFile, keyFile)
		}
	}
	if err != nil {
		winmenu.Ask(winmenu.Question{Title: "Can't use these files", Text: err.Error(), Buttons: []string{"OK"}})
		return false
	}
	names := strings.Join(set.leaf.DNSNames, ", ")
	if names == "" {
		names = set.leaf.Subject.CommonName
	}
	text := fmt.Sprintf("For: %s\nFrom: %s\nValid until: %s", names, issuer(set.leaf), dateText(set.leaf.NotAfter))
	switch {
	case time.Now().After(set.leaf.NotAfter):
		text += "\n\nThis certificate has expired: Remote Desktop clients will warn about it."
	case selfSigned(set.leaf):
		text += "\n\nIt is self-signed: Remote Desktop clients will warn about it unless they trust it."
	}
	if i, _ := winmenu.Ask(winmenu.Question{Title: "Install this certificate for Remote Desktop?", Text: text,
		Buttons: []string{"Install", "Cancel"}}); i != 0 {
		return false
	}
	path, err := bundle(set)
	if err != nil {
		say("Failed: %v", err)
		return false
	}
	defer os.Remove(path)
	winmenu.ClearLog()
	return runElevatedInstall([]string{"-install-rd", "-", "-bundle", path})
}

// openFile shows Windows' Open dialog. filter is pairs of description and pattern, NUL-separated.
func openFile(title, filter string) (string, bool) {
	runtime.LockOSThread() // the dialog's COM wants one thread, in a single-threaded apartment
	defer runtime.UnlockOSThread()
	windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED)
	defer windows.CoUninitialize()

	buf := make([]uint16, 4096)
	t, _ := windows.UTF16PtrFromString(title)
	f := windows.StringToUTF16(filter)
	dir, _ := windows.UTF16PtrFromString(appDir())
	ofn := openFileName{owner: winmenu.WindowHandle(), filter: &f[0], file: &buf[0], maxFile: uint32(len(buf)),
		initialDir: dir, title: t, flags: ofnExplorer | ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir | ofnHideReadOnly}
	ofn.size = uint32(unsafe.Sizeof(ofn))
	if r, _, _ := pGetOpenFileName.Call(uintptr(unsafe.Pointer(&ofn))); r == 0 {
		return "", false
	}
	return windows.UTF16ToString(buf), true
}

var pGetOpenFileName = windows.NewLazySystemDLL("comdlg32.dll").NewProc("GetOpenFileNameW")

const (
	ofnHideReadOnly  = 0x00000004
	ofnNoChangeDir   = 0x00000008
	ofnPathMustExist = 0x00000800
	ofnFileMustExist = 0x00001000
	ofnExplorer      = 0x00080000
)

// openFileName is OPENFILENAMEW.
type openFileName struct {
	size          uint32
	owner         uintptr
	instance      uintptr
	filter        *uint16
	customFilter  *uint16
	maxCustFilter uint32
	filterIndex   uint32
	file          *uint16
	maxFile       uint32
	fileTitle     *uint16
	maxFileTitle  uint32
	initialDir    *uint16
	title         *uint16
	flags         uint32
	fileOffset    uint16
	fileExtension uint16
	defExt        *uint16
	custData      uintptr
	hook          uintptr
	templateName  *uint16
	reserved      uintptr
	reserved2     uint32
	flagsEx       uint32
}
