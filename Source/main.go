// SSL Certificate gets free certificates (Let's Encrypt, ZeroSSL or Google Trust Services) for *.domain and domain, proving the
// domain with a TXT record that it adds through the DNS provider's API (providers.go) or the user adds by hand, and keeps them next to the exe: .crt and .key files for a QNAP or any server, and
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
	sub := "Free wildcard certificates, for any domain whose DNS you manage"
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
		Token:         func() { job(dnsSettings) },
		Account:       func() { job(accountSettings) },
		DomainInfo:    func() { job(domainInfo) },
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
	var m []string
	for _, dir := range certDirs() { // as findCert, but not the replaced certificates
		if filepath.Base(dir) != previousDir {
			p, _ := filepath.Glob(filepath.Join(dir, "*.crt"))
			m = append(m, p...)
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

// useFirstDays: a certificate with more days left than this (a month and a half) should be used before
// getting another one.
const useFirstDays = 45

// limitsNote is how many free certificates the authorities give, said before getting one that isn't
// needed yet.
const limitsNote = "The free authorities limit new certificates:\n" +
	"• Let's Encrypt: 5 a week for the same names (then one more every 34 hours), and 50 a week per domain.\n" +
	"• ZeroSSL: no published limit on 90-day certificates, but it asks for fair use.\n" +
	"• Google Trust Services: hourly limits per Google Cloud project, and each new account needs a new key."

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
		winmenu.Ask(winmenu.Question{Title: "Which domain?", Text: "Type the domain in the Domain box first, as example.com.", Buttons: []string{"OK"}})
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
	if f, err := findCert(d); err == nil {
		c := f.set.leaf
		target := current().folder
		move := fmt.Sprintf("A new one is saved in the \"%s\" folder; this one stays in %s.", target, whereIs(f))
		if filepath.Dir(f.certFile) == saveDir(current()) {
			move = fmt.Sprintf("A new one replaces it; the current files move to \"%s\".", filepath.Join(target, previousDir))
		}
		switch {
		case daysLeft(c) > useFirstDays:
			buttons := []string{"Get a new one anyway", "Cancel"}
			if offerInstall {
				buttons = append([]string{"Use it for RDP"}, buttons...)
			}
			i, _ := winmenu.Ask(winmenu.Question{
				Title: "Use the certificate you have first",
				Text: fmt.Sprintf("There is already a certificate for *.%s from %s (in %s), valid until %s: %d more days. "+
					"With more than a month and a half left, use it first. It can go on as many PCs and servers as you like.\n\n%s\n\n%s",
					d, issuer(c), whereIs(f), dateText(c.NotAfter), daysLeft(c), limitsNote, move),
				Buttons: buttons,
			})
			if offerInstall {
				i--
			}
			switch i {
			case -1:
				return installRD(false)
			case 0:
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
	dns := dnsFor(d)
	if dns == nil {
		return false
	}
	if err := issue(d, dns); err != nil {
		if errors.Is(err, errCancelled) {
			say("Cancelled.")
			return false
		}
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
		if list := listCerts(); len(list) > 0 {
			return pickAndInstall(list, d)
		}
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

// pickAndInstall is Install for Remote Desktop when the folders have certificates: a drop-down of them
// (the domain's own picked at first), or files from elsewhere.
func pickAndInstall(list []*found, domain string) bool {
	choices := make([]string, len(list))
	pick := 0
	best, _ := findCert(domain)
	for i, f := range list {
		c := f.set.leaf
		state := fmt.Sprintf("until %s", dateText(c.NotAfter))
		if time.Now().After(c.NotAfter) {
			state = "expired " + dateText(c.NotAfter)
		}
		choices[i] = fmt.Sprintf("%s · %s · %s", mainName(c), whereIs(f), state)
		if best != nil && f.set.leaf.Equal(best.set.leaf) {
			pick = i
		}
	}
	i, k := winmenu.AskChoice(winmenu.Question{Title: "Which certificate?",
		Text: "The certificates next to this app and in the folders in it (two levels down), valid longest first. " +
			"Pick the one Remote Desktop on this PC should present.\n\n" +
			"Or choose certificate files from somewhere else: a .cer or .crt with its .key, or a .pfx.",
		Label: "Certificate", Choices: choices, Choice: pick,
		Buttons: []string{"Install", "Choose files…", "Cancel"}})
	switch i {
	case 0:
		return installFound(list[k])
	case 1:
		return installFromFiles()
	}
	return false
}

// installFound installs a certificate from the folders for Remote Desktop, after a word about one that
// has expired or ends soon.
func installFound(f *found) bool {
	c := f.set.leaf
	switch {
	case time.Now().After(c.NotAfter):
		if i, _ := winmenu.Ask(winmenu.Question{Title: "The certificate has expired",
			Text: fmt.Sprintf("The certificate for *.%s in %s expired on %s: Remote Desktop clients will warn about it. "+
				"Get a new one with Get SSL Certificate instead?", mainName(c), whereIs(f), dateText(c.NotAfter)),
			Buttons: []string{"Install it anyway", "Cancel"}}); i != 0 {
			return false
		}
	case !fresh(c):
		if i, _ := winmenu.Ask(winmenu.Question{Title: "The certificate ends soon",
			Text: fmt.Sprintf("The certificate for *.%s in %s ends on %s, in %d days. Install it as it is?",
				mainName(c), whereIs(f), dateText(c.NotAfter), daysLeft(c)),
			Buttons: []string{"Install it", "Cancel"}}); i != 0 {
			return false
		}
	}
	path, err := bundle(f.set)
	if err != nil {
		say("Failed: %v", err)
		return false
	}
	defer os.Remove(path)
	winmenu.ClearLog()
	return runElevatedInstall([]string{"-install-rd", "-", "-bundle", path})
}
