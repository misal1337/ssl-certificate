package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"ssl-certificate/internal/winmenu"
)

// The free certificate authorities that give wildcard certificates over ACME. Let's Encrypt needs
// nothing; ZeroSSL and Google Trust Services tie the ACME account to an account of theirs with an
// External Account Binding (EAB) the first time. After that the ACME account key alone is enough.

type eabKind int

const (
	eabNone   eabKind = iota
	eabEmail          // ZeroSSL: its API makes the binding from an e-mail address
	eabPasted         // Google: a key ID and HMAC key made in a Google Cloud project
)

type authority struct {
	id, name   string
	dir        string // production ACME directory
	stagingDir string // "" when the app has no test service for it
	eab        eabKind
	weekly     bool // Let's Encrypt's 5 new certificates a week for the same names
	accountBtn string
	folder     string // its certificates' folder, next to the exe
}

var authorities = []authority{
	{id: "letsencrypt", name: "Let's Encrypt", dir: acme.LetsEncryptURL, stagingDir: stagingURL, weekly: true, folder: "Let's Encrypt SSL"},
	{id: "zerossl", name: "ZeroSSL", dir: "https://acme.zerossl.com/v2/DV90", eab: eabEmail, accountBtn: "ZeroSSL account", folder: "Zero SSL"},
	{id: "google", name: "Google Trust Services", dir: "https://dv.acme-v02.api.pki.goog/directory", eab: eabPasted, accountBtn: "Google key", folder: "Google SSL"},
}

func authorityByID(id string) authority {
	for _, a := range authorities {
		if a.id == id {
			return a
		}
	}
	return authorities[0]
}

// settings is %APPDATA%\SSL Certificate\settings.json.
type settings struct {
	Authority string            `json:"authority"`
	Emails    map[string]string `json:"emails,omitempty"` // the e-mail each account was made with
}

var (
	setMu sync.Mutex
	prefs settings
)

func loadSettings() {
	setMu.Lock()
	defer setMu.Unlock()
	if b, err := os.ReadFile(filepath.Join(dataDir(), "settings.json")); err == nil {
		json.Unmarshal(b, &prefs)
	}
	if prefs.Emails == nil {
		prefs.Emails = map[string]string{}
	}
}

func saveSettings() {
	setMu.Lock()
	defer setMu.Unlock()
	os.MkdirAll(dataDir(), 0o700)
	b, _ := json.MarshalIndent(prefs, "", "  ")
	os.WriteFile(filepath.Join(dataDir(), "settings.json"), b, 0o600)
}

// current is the authority picked in the window. Test mode only has Let's Encrypt's.
func current() authority {
	if staging {
		return authorities[0]
	}
	setMu.Lock()
	defer setMu.Unlock()
	return authorityByID(prefs.Authority)
}

func setCurrent(id string) {
	setMu.Lock()
	prefs.Authority = id
	setMu.Unlock()
	saveSettings()
}

// accountPath is where an authority's ACME account key is kept, once the account exists.
func accountPath(a authority) string {
	name := "account-" + a.id
	if staging {
		name += "-staging"
	}
	return filepath.Join(dataDir(), name+".pem")
}

func hasAccount(a authority) bool { return fileExists(accountPath(a)) }

// binding asks for what an authority needs to bind a new ACME account. nil, nil: not needed.
func binding(a authority) (*acme.ExternalAccountBinding, string, error) {
	switch a.eab {
	case eabEmail:
		return zerosslBinding()
	case eabPasted:
		return googleBinding()
	}
	return nil, "", nil
}

var errCancelled = errors.New("cancelled")

// zerosslBinding asks for an e-mail address and has ZeroSSL's API make the binding for it: a free
// ZeroSSL account under that address.
func zerosslBinding() (*acme.ExternalAccountBinding, string, error) {
	problem := ""
	for {
		text := "ZeroSSL ties certificates to a free ZeroSSL account. The app makes one for you with an e-mail address; " +
			"ZeroSSL may send it notices. It is asked only once."
		if problem != "" {
			text = problem + "\n\n" + text
		}
		i, email := winmenu.Ask(winmenu.Question{Title: "ZeroSSL account", Text: text,
			Input: "E-mail address", Hint: "you@example.com", Buttons: []string{"Continue", "Cancel"}})
		if i != 0 {
			return nil, "", errCancelled
		}
		if !isEmail(email) {
			problem = "That isn't an e-mail address."
			continue
		}
		say("Making the ZeroSSL account…")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://api.zerossl.com/acme/eab-credentials-email",
			strings.NewReader(url.Values{"email": {email}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			return nil, "", fmt.Errorf("ZeroSSL: %w", err)
		}
		var r struct {
			Success bool   `json:"success"`
			KID     string `json:"eab_kid"`
			HMAC    string `json:"eab_hmac_key"`
			Error   struct {
				Type string `json:"type"`
			} `json:"error"`
		}
		json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		cancel()
		if !r.Success || r.KID == "" {
			problem = "ZeroSSL didn't make the account (" + strings.ReplaceAll(r.Error.Type, "_", " ") + ")."
			continue
		}
		key, err := decodeHMAC(r.HMAC)
		if err != nil {
			return nil, "", err
		}
		return &acme.ExternalAccountBinding{KID: r.KID, Key: key}, email, nil
	}
}

// googleBinding asks for the EAB key made in a Google Cloud project.
func googleBinding() (*acme.ExternalAccountBinding, string, error) {
	const how = googleSteps
	problem := ""
	for {
		text := how
		if problem != "" {
			text = problem + "\n\n" + how
		}
		i, pasted := winmenu.Ask(winmenu.Question{Title: "Google key: keyId", Text: text,
			Input: "keyId", Hint: "Paste keyId (or all that gcloud showed)", Buttons: []string{"Next", "Cancel"}})
		if i != 0 {
			return nil, "", errCancelled
		}
		kid, mac := parseGoogleKey(pasted)
		if mac == "" { // only keyId was pasted
			var typed string
			i, typed = winmenu.Ask(winmenu.Question{Title: "Google key: b64MacKey", Text: how,
				Input: "b64MacKey", Hint: "Paste b64MacKey", Secret: true, Buttons: []string{"Continue", "Cancel"}})
			if i != 0 {
				return nil, "", errCancelled
			}
			if _, m := parseGoogleKey(typed); m != "" {
				mac = m
			} else {
				mac = strings.Trim(strings.TrimSpace(typed), `"'[]`)
			}
		}
		key, err := decodeHMAC(mac)
		if !keyIDChars(kid) || err != nil {
			problem = "keyId or b64MacKey is missing or wrong; paste both again (only the values, or everything gcloud showed)."
			continue
		}
		// Google's accounts need a contact ("Accounts must have at least one contact"): an e-mail
		// address, which Google may send notices to. Any address already given to ZeroSSL is offered.
		setMu.Lock()
		email := prefs.Emails["zerossl"]
		setMu.Unlock()
		note := "Google Trust Services needs an e-mail address for the account; Google may send notices to it. It is asked only once."
		for {
			i, email = winmenu.Ask(winmenu.Question{Title: "Google key: e-mail", Text: note,
				Input: "E-mail address", Hint: "you@example.com", Value: email, Buttons: []string{"Continue", "Cancel"}})
			if i != 0 {
				return nil, "", errCancelled
			}
			if isEmail(email) {
				break
			}
			note = "That isn't an e-mail address.\n\nGoogle Trust Services needs an e-mail address for the account."
		}
		return &acme.ExternalAccountBinding{KID: kid, Key: key}, email, nil
	}
}

// isEmail is a light check that s looks like an e-mail address; the authority checks it properly.
func isEmail(s string) bool {
	at := strings.LastIndex(s, "@")
	return at > 0 && strings.Contains(s[at:], ".") && !strings.ContainsAny(s, " \t,;")
}

// parseGoogleKey reads what was pasted for Google's key: the keyId alone, or gcloud's output (or part of
// it) with its keyId: and b64MacKey: labels, in any order, on one line or several, quoted or not.
func parseGoogleKey(s string) (kid, mac string) {
	f := strings.Fields(strings.NewReplacer(`"`, " ", "'", " ", ",", " ", "{", " ", "}", " ", "[", " ", "]", " ").Replace(s))
	for i := len(f) - 1; i > 0; i-- { // `"keyId": x` leaves the colon on its own: put it back on the name
		if strings.HasPrefix(f[i], ":") {
			f[i-1] += f[i]
			f = append(f[:i], f[i+1:]...)
		}
	}
	labelled := false
	for i := 0; i < len(f); i++ {
		name, val, ok := strings.Cut(f[i], ":")
		if !ok {
			continue
		}
		if val == "" && i+1 < len(f) {
			i++
			val = f[i]
		}
		switch strings.ToLower(name) {
		case "keyid", "key_id":
			kid, labelled = val, true
		case "b64mackey", "b64_mac_key", "hmackey":
			mac, labelled = val, true
		}
	}
	if !labelled && len(f) > 0 {
		kid = f[0]
	}
	return kid, mac
}

// keyIDChars: a keyId is letters, digits, - and _ only, so anything else came along with the paste.
func keyIDChars(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return s != ""
}

// decodeHMAC reads an EAB HMAC key: base64url, with or without padding.
func decodeHMAC(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) > 0 {
		return b, nil
	}
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("not a base64 key")
	}
	return b, nil
}

// accountSettings is the footer's account button for ZeroSSL or Google: what the account is, and a
// way to forget it so the next certificate makes a new one.
func accountSettings() {
	a := current()
	if a.eab == eabNone {
		return
	}
	if !hasAccount(a) {
		winmenu.Ask(winmenu.Question{Title: a.accountBtn,
			Text:    "There is no " + a.name + " account on this PC yet. Get SSL Certificate asks for what it needs the first time.",
			Buttons: []string{"OK"}})
		return
	}
	text := "This PC has a " + a.name + " account"
	setMu.Lock()
	email := prefs.Emails[a.id]
	setMu.Unlock()
	if email != "" {
		text += ", made with " + email
	}
	text += ". Forgetting it means the next certificate asks for a new one."
	i, _ := winmenu.Ask(winmenu.Question{Title: a.accountBtn, Text: text, Buttons: []string{"Forget account", "Close"}})
	if i == 0 {
		os.Remove(accountPath(a))
		setMu.Lock()
		delete(prefs.Emails, a.id)
		setMu.Unlock()
		saveSettings()
		say("The %s account is forgotten on this PC.", a.name)
	}
}
