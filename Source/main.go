// SSL Certificate gets free certificates (Let's Encrypt, ZeroSSL or Google Trust Services) for *.domain and domain, for any domain whose DNS
// is on Cloudflare, and keeps them next to the exe: .crt and .key files for a QNAP or any server, and
// installed on Windows PCs for Remote Desktop. Copy the folder to another PC to install the same
// certificate there without asking the authority again.
package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"ssl-certificate/internal/winmenu"
)

var version = "dev"

const (
	appName     = "SSL Certificate"
	stagingURL  = "https://acme-staging-v02.api.letsencrypt.org/directory"
	previousDir = "Previous certificate"
	testDir     = "Test certificate"
)

var (
	staging bool
	working atomic.Bool
)

func main() {
	flag.BoolVar(&staging, "staging", false, "use Let's Encrypt's test service; files go to the Test certificate folder")
	elevated := flag.String("install-rd", "", "internal: install DOMAIN's certificate for Remote Desktop (run elevated)")
	result := flag.String("result", "", "internal: where -install-rd writes what it did")
	bundleFile := flag.String("bundle", "", "internal: with -install-rd -, the picked certificate and key as one PEM file")
	updated := flag.Bool("updated", false, "internal: started by an update; removes the previous exe")
	flag.Parse()

	if *elevated != "" {
		os.Exit(installElevated(*elevated, *bundleFile, *result))
	}
	if *updated {
		go afterUpdate()
	}

	done := make(chan struct{})
	sub := "Free wildcard certificates for domains on Cloudflare DNS"
	if staging {
		sub = "TEST MODE: Let's Encrypt staging, not trusted by browsers"
	}
	loadSettings()
	migrateData()
	winmenu.Start()
	pickers := authorityMenu()
	winmenu.ShowCertApp(winmenu.CertApp{
		Title:         appName,
		Subtitle:      sub,
		Domain:        defaultDomain(),
		Authority:     current().name,
		Get:           func() { job(func() { getCert(true) }) },
		Install:       func() { job(func() { installRD(true) }) },
		Token:         func() { job(tokenSettings) },
		Account:       func() { job(accountSettings) },
		DomainInfo:    func() { job(func() { showInfo(cloudflareInfo) }) },
		Folder:        testFolderName(),
		OpenFolder:    openFolder,
		Update:        func() { job(doUpdate) },
		AuthorityInfo: func() { job(func() { showInfo(authorityInfo[current().id]) }) },
		DomainChanged: func(string) { refresh() },
		Closed:        func() { close(done) },
	})
	showAuthority(pickers)
	refresh()
	if *updated {
		say("Updated to version %s.", version)
	}
	go func() { // one quiet check, a few seconds after the start
		time.Sleep(5 * time.Second)
		checkUpdate(true)
	}()
	<-done
}

// authorityMenu fills the drop-down's menu: one row per authority, the picked one ticked.
func authorityMenu() []*winmenu.Item {
	var items []*winmenu.Item
	for _, a := range authorities {
		it := winmenu.AddMenuItemCheckbox(a.name, "", false)
		if staging && a.stagingDir == "" {
			it.Disable()
		}
		items = append(items, it)
	}
	for i, it := range items {
		go func() {
			for range it.ClickedCh {
				if working.Load() {
					continue
				}
				setCurrent(authorities[i].id)
				showAuthority(items)
			}
		}()
	}
	return items
}

// showAuthority makes the window fit the picked authority: its name, its tick, its account button.
func showAuthority(items []*winmenu.Item) {
	a := current()
	for i, it := range items {
		if authorities[i].id == a.id {
			it.Check()
		} else {
			it.Uncheck()
		}
	}
	winmenu.SetAuthority(a.name, staging)
	winmenu.SetAccountButton(a.accountBtn)
}

// migrateData brings the Cloudflare token over from the app's earlier names.
func migrateData() {
	if fileExists(tokenPath()) {
		return
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		return
	}
	for _, old := range []string{"Let's Encrypt Certificate", "Wildcard Certificate"} {
		if b, err := os.ReadFile(filepath.Join(cfg, old, "cloudflare-token.bin")); err == nil {
			os.MkdirAll(dataDir(), 0o700)
			os.WriteFile(tokenPath(), b, 0o600)
			return
		}
	}
}

// job runs one thing at a time, with the window's buttons greyed meanwhile.
func job(f func()) {
	if !working.CompareAndSwap(false, true) {
		return
	}
	winmenu.SetBusy(true)
	defer func() {
		working.Store(false)
		winmenu.SetBusy(false)
		refresh()
	}()
	f()
}

func say(format string, a ...any) { winmenu.Log(fmt.Sprintf(format, a...)) }

// appDir is the folder the exe is in: the certificates live there.
func appDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

// certDir is where the certificates are: next to the exe, or its Test certificate folder in test mode.
func certDir() string {
	if certDirForTest != "" {
		return certDirForTest
	}
	if staging {
		return filepath.Join(appDir(), testDir)
	}
	return appDir()
}

// defaultDomain is the domain of the newest certificate in the folder.
func defaultDomain() string {
	m, _ := filepath.Glob(filepath.Join(certDir(), "*.crt"))
	sub, _ := filepath.Glob(filepath.Join(certDir(), "*", "*.crt")) // a folder in it, as findCert
	for _, p := range sub {
		if d := filepath.Base(filepath.Dir(p)); d != previousDir && d != testDir {
			m = append(m, p)
		}
	}
	sort.Slice(m, func(i, j int) bool {
		a, _ := os.Stat(m[i])
		b, _ := os.Stat(m[j])
		return a != nil && b != nil && a.ModTime().After(b.ModTime())
	})
	for _, p := range m {
		n := strings.TrimSuffix(filepath.Base(p), ".crt")
		if n != "intermediate" && n != "fullchain" && strings.Contains(n, ".") {
			return n
		}
	}
	return ""
}

func domainOK(d string) bool {
	if len(d) < 4 || len(d) > 253 || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
	}
	return true
}

// loadCert is the folder's usable certificate for the domain (see findCert): an error when there is
// none, or when its key isn't there.
func loadCert(domain string) (*x509.Certificate, error) {
	f, err := findCert(domain)
	if f == nil {
		return nil, err
	}
	return f.set.leaf, err
}

// fresh is a certificate with more than a third of its life left, as Let's Encrypt suggests renewing at
// two thirds: about 30 days of a 90-day certificate.
func fresh(c *x509.Certificate) bool {
	return time.Until(c.NotAfter) > c.NotAfter.Sub(c.NotBefore)/3
}

func daysLeft(c *x509.Certificate) int { return int(time.Until(c.NotAfter).Hours() / 24) }

// weeklyNote is Let's Encrypt's limit, said before getting a certificate that isn't needed yet.
func weeklyNote() string {
	if current().weekly {
		return "Let's Encrypt allows 5 new certificates a week for the same names. "
	}
	return ""
}

// issuer is who issued a certificate, as "Let's Encrypt" or "ZeroSSL".
func issuer(c *x509.Certificate) string {
	if len(c.Issuer.Organization) > 0 {
		return c.Issuer.Organization[0]
	}
	return c.Issuer.CommonName
}

func dateText(t time.Time) string { return t.Local().Format("2 Jan 2006") }

// refresh shows the folder's certificate for the domain in the box.
func refresh() {
	d := strings.TrimSpace(winmenu.Domain())
	if !domainOK(d) {
		winmenu.SetCertStatus("—", winmenu.ToneMuted)
		return
	}
	f, err := findCert(d)
	if f == nil {
		winmenu.SetCertStatus("None yet for "+d, winmenu.ToneMuted)
		return
	}
	c := f.set.leaf
	who := issuer(c)
	if name := shownName(f, d); name != "" {
		who = name // a file the user put there: say where
	}
	switch {
	case errors.Is(err, errNoKey):
		winmenu.SetCertStatus(filepath.Base(f.certFile)+": its private key (.key) isn't in the folder", winmenu.ToneBad)
	case time.Now().After(c.NotAfter):
		winmenu.SetCertStatus(who+" · expired on "+dateText(c.NotAfter), winmenu.ToneBad)
	case !fresh(c):
		winmenu.SetCertStatus(fmt.Sprintf("%s · until %s · %d days: renew", who, dateText(c.NotAfter), daysLeft(c)), winmenu.ToneWarn)
	default:
		winmenu.SetCertStatus(fmt.Sprintf("%s · until %s · %d days", who, dateText(c.NotAfter), daysLeft(c)), winmenu.ToneGood)
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// domainOrAsk is the domain in the box, or "" after telling the user what is wrong with it.
func domainOrAsk() string {
	d := strings.TrimSpace(winmenu.Domain())
	if !domainOK(d) {
		winmenu.Ask(winmenu.Question{Title: "Which domain?", Text: "Type the domain in the Domain box first, as example.com. Its DNS has to be on Cloudflare.", Buttons: []string{"OK"}})
		return ""
	}
	return d
}

// getCert is the first button. offerInstall: a certificate that is still good is offered for Remote
// Desktop instead, which spares Let's Encrypt's weekly limit.
func getCert(offerInstall bool) bool {
	d := domainOrAsk()
	if d == "" {
		return false
	}
	if c, err := loadCert(d); err == nil {
		move := "A new one replaces it; the current files move to the \"" + previousDir + "\" folder."
		switch {
		case fresh(c) && offerInstall:
			i, _ := winmenu.Ask(winmenu.Question{
				Title: "A certificate is already here",
				Text: fmt.Sprintf("The certificate for *.%s in this folder is valid until %s, %d more days. It can go on as many PCs as you like as it is.\n\n"+
					"%s%s", d, dateText(c.NotAfter), daysLeft(c), weeklyNote(), move),
				Buttons: []string{"Install it for Remote Desktop", "Replace it", "Cancel"},
			})
			switch i {
			case 0:
				return installRD(false)
			case 1:
			default:
				return false
			}
		case fresh(c):
			i, _ := winmenu.Ask(winmenu.Question{
				Title:   "Replace the certificate?",
				Text:    fmt.Sprintf("The certificate here is still valid until %s, %d more days. %s", dateText(c.NotAfter), daysLeft(c), move),
				Buttons: []string{"Replace it", "Cancel"},
			})
			if i != 0 {
				return false
			}
		default:
			ends := "ends on"
			if time.Now().After(c.NotAfter) {
				ends = "expired on"
			}
			i, _ := winmenu.Ask(winmenu.Question{
				Title:   "Replace the certificate?",
				Text:    fmt.Sprintf("The certificate here %s %s. %s", ends, dateText(c.NotAfter), move),
				Buttons: []string{"Replace it", "Cancel"},
			})
			if i != 0 {
				return false
			}
		}
	}
	winmenu.ClearLog()
	cf := cloudflareFor(d)
	if cf == nil {
		return false
	}
	if err := issue(d, cf); err != nil {
		say("Failed: %v", err)
		winmenu.Ask(winmenu.Question{Title: "No certificate", Text: err.Error(), Buttons: []string{"OK"}})
		return false
	}
	return true
}

// installRD is the second button: a certificate goes on this PC for Remote Desktop, either the one in
// this folder or files picked elsewhere (.cer/.crt with .key, or .pfx). offerGet: it is the button
// itself, so ask which; with no certificate here, or an old one, offer to get a new one first.
func installRD(offerGet bool) bool {
	d := strings.TrimSpace(winmenu.Domain())
	if offerGet {
		other := "Or pick certificate files from somewhere else: a .cer or .crt with its .key, or a .pfx. They are converted to what Windows uses for Remote Desktop."
		var q winmenu.Question
		c, err := loadCert(d)
		switch {
		case !domainOK(d):
			q = winmenu.Question{Title: "Which certificate?", Text: "Type a domain above to use this folder's certificate for it.\n\n" + other,
				Buttons: []string{"Choose files…", "Cancel"}}
		case err != nil:
			q = winmenu.Question{Title: "Which certificate?", Text: fmt.Sprintf("There is no certificate for *.%s in this folder yet.\n\n%s", d, other),
				Buttons: []string{"Get one from " + current().name, "Choose files…", "Cancel"}}
		default:
			q = winmenu.Question{Title: "Which certificate?", Text: fmt.Sprintf("This folder has the certificate for *.%s from %s, valid until %s.\n\n%s",
				d, issuer(c), dateText(c.NotAfter), other),
				Buttons: []string{"This folder's certificate", "Choose files…", "Cancel"}}
		}
		i, _ := winmenu.Ask(q)
		switch {
		case i < 0 || i == len(q.Buttons)-1:
			return false
		case q.Buttons[i] == "Choose files…":
			return installFromFiles()
		case strings.HasPrefix(q.Buttons[i], "Get one"):
			if !getCert(false) {
				return false
			}
		}
	}
	if d = domainOrAsk(); d == "" {
		return false
	}
	c, err := loadCert(d)
	switch {
	case err != nil:
		if !offerGet {
			return false
		}
		i, _ := winmenu.Ask(winmenu.Question{
			Title:   "No certificate here yet",
			Text:    fmt.Sprintf("There is no certificate for *.%s in this folder. Get one from "+current().name+" first? It is saved here, so this folder can then go to your other PCs.", d),
			Buttons: []string{"Get certificate", "Cancel"},
		})
		if i != 0 || !getCert(false) {
			return false
		}
	case time.Now().After(c.NotAfter):
		if !offerGet {
			return false
		}
		i, _ := winmenu.Ask(winmenu.Question{
			Title:   "The certificate has expired",
			Text:    fmt.Sprintf("The certificate here expired on %s. Get a new one first? The old files move to the \"%s\" folder.", dateText(c.NotAfter), previousDir),
			Buttons: []string{"Get a new one", "Cancel"},
		})
		if i != 0 || !getCert(false) {
			return false
		}
	case !fresh(c) && offerGet:
		i, _ := winmenu.Ask(winmenu.Question{
			Title:   "The certificate ends soon",
			Text:    fmt.Sprintf("The certificate here ends on %s, in %d days. Get a new one first, or install this one as it is?", dateText(c.NotAfter), daysLeft(c)),
			Buttons: []string{"Get a new one first", "Install it anyway", "Cancel"},
		})
		switch i {
		case 0:
			if !getCert(false) {
				return false
			}
		case 1:
		default:
			return false
		}
	}
	winmenu.ClearLog()
	return runElevatedInstall([]string{"-install-rd", d})
}

// tokenSettings is the footer button: replace or forget the saved Cloudflare token.
func tokenSettings() {
	have := false
	if t, err := loadToken(); err == nil && t != "" {
		have = true
	}
	text := "No token is saved."
	buttons := []string{"Save", "Cancel"}
	if have {
		text = "A token is saved, encrypted for your Windows account on this PC. Paste a new one to replace it."
		buttons = []string{"Save", "Forget saved token", "Cancel"}
	}
	i, tok := winmenu.Ask(winmenu.Question{
		Title: "Cloudflare API token", Text: text + "\n\n" + tokenHelp,
		Input: "API token", Hint: "Paste the token", Secret: true, Buttons: buttons,
	})
	switch {
	case i == 0 && tok != "":
		if d := strings.TrimSpace(winmenu.Domain()); domainOK(d) {
			if _, err := newCloudflare(tok, d); err != nil {
				winmenu.Ask(winmenu.Question{Title: "The token didn't work", Text: err.Error(), Buttons: []string{"OK"}})
				return
			}
		}
		if err := saveToken(tok); err != nil {
			say("Couldn't save the token: %v", err)
			return
		}
		say("Cloudflare token saved.")
	case have && i == 1:
		os.Remove(tokenPath())
		say("The saved Cloudflare token is deleted.")
	}
}

const tokenHelp = "Make one in Cloudflare: My Profile → API Tokens → Create Token → \"Edit zone DNS\" template, " +
	"Zone Resources: Include → Specific zone (or All zones). It lets the app add and remove the TXT record " +
	"that the certificate authority checks."

// cloudflareFor connects with the saved token, or asks for one.
func cloudflareFor(domain string) *cloudflare {
	tok, _ := loadToken()
	if tok != "" {
		cf, err := newCloudflare(tok, domain)
		if err == nil {
			return cf
		}
		say("The saved Cloudflare token: %v", err)
		return askToken(domain, "The saved token didn't work: "+err.Error())
	}
	return askToken(domain, "")
}

func askToken(domain, problem string) *cloudflare {
	for {
		text := current().name + " checks a TXT record in " + domain + "'s DNS. With a Cloudflare API token the app adds it and removes it again by itself.\n\n" + tokenHelp
		if problem != "" {
			text = problem + "\n\n" + text
		}
		i, tok := winmenu.Ask(winmenu.Question{
			Title: "Cloudflare API token", Text: text,
			Input: "API token", Hint: "Paste the token", Secret: true, Buttons: []string{"Continue", "Cancel"},
		})
		if i != 0 {
			return nil
		}
		if tok == "" {
			problem = "Paste the token first."
			continue
		}
		cf, err := newCloudflare(tok, domain)
		if err != nil {
			problem = err.Error()
			continue
		}
		if err := saveToken(tok); err != nil {
			say("Couldn't save the token for next time: %v", err)
		} else {
			say("Cloudflare token works; saved for next time.")
		}
		return cf
	}
}
