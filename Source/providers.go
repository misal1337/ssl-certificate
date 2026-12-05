package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ssl-certificate/internal/winmenu"
)

// Wildcard certificates need a TXT record (_acme-challenge.domain) in the domain's DNS. The app sees
// from the domain's nameservers which DNS provider has it. For the providers below it adds and removes
// the record itself with an API key given once; anywhere else it shows the record and the user adds it
// by hand.

// dnsAPI adds and removes the TXT record at one provider, in one zone.
type dnsAPI interface {
	name() string
	add(ctx context.Context, record, value string) error
	clear(ctx context.Context, record string) error // every TXT record with this name
}

// handAPI is the by-hand one: it says what to add once every value is known.
type handAPI interface {
	ready(record string, values []string) error
}

type credField struct {
	key, label, hint string
	secret           bool
}

type dnsProvider struct {
	id, name string
	ns       []string // nameserver host endings that mean this provider
	fields   []credField
	help     string // how to make the key, shown when asking for it
	site     string // where the key is made
	connect  func(cred map[string]string, domain string) (dnsAPI, error)
}

var providers = []dnsProvider{
	{id: "cloudflare", name: "Cloudflare", ns: []string{".ns.cloudflare.com"},
		fields: []credField{{"token", "API token", "Paste the token", true}},
		help: "Make one in Cloudflare: My Profile → API Tokens → Create Token → \"Edit zone DNS\" template, " +
			"Zone Resources: Include → Specific zone (or All zones).",
		site:    "https://dash.cloudflare.com/profile/api-tokens",
		connect: func(c map[string]string, d string) (dnsAPI, error) { return newCloudflare(c["token"], d) }},
	{id: "digitalocean", name: "DigitalOcean", ns: []string{".digitalocean.com"},
		fields: []credField{{"token", "API token", "Paste the token", true}},
		help: "Make one in DigitalOcean: API → Tokens → Generate New Token, with Full Access, or Custom Scopes " +
			"with domain: read, create and delete.",
		site:    "https://cloud.digitalocean.com/account/api/tokens",
		connect: func(c map[string]string, d string) (dnsAPI, error) { return newDigitalOcean(c["token"], d) }},
	{id: "hetzner", name: "Hetzner", ns: []string{".ns.hetzner.com", ".ns.hetzner.de"},
		fields: []credField{{"token", "API token", "Paste the token", true}},
		help: "Make one in Hetzner Console: open the project that has the DNS zone → Security → API tokens → " +
			"Generate API token, Read & Write. Zones still on the old dns.hetzner.com have to be moved to the Console first.",
		site:    "https://console.hetzner.com/",
		connect: func(c map[string]string, d string) (dnsAPI, error) { return newHetzner(c["token"], d) }},
	{id: "godaddy", name: "GoDaddy", ns: []string{".domaincontrol.com"},
		fields: []credField{{"key", "API key", "Paste the key", false}, {"secret", "API secret", "Paste the secret", true}},
		help: "Make a Production key at developer.godaddy.com → API Keys → Create New API Key. GoDaddy only lets " +
			"accounts with 10 or more domains use its DNS API; otherwise add the record by hand.",
		site:    "https://developer.godaddy.com/keys",
		connect: func(c map[string]string, d string) (dnsAPI, error) { return newGoDaddy(c["key"], c["secret"], d) }},
	{id: "porkbun", name: "Porkbun", ns: []string{".porkbun.com"},
		fields: []credField{{"key", "API key", "pk1_…", false}, {"secret", "Secret API key", "sk1_…", true}},
		help: "Make a key at porkbun.com → Account → API Access → Create API Key, and switch on API Access for " +
			"the domain (Domain Management → the domain → Details).",
		site:    "https://porkbun.com/account/api",
		connect: func(c map[string]string, d string) (dnsAPI, error) { return newPorkbun(c["key"], c["secret"], d) }},
	{id: "route53", name: "Amazon Route 53", ns: []string{".awsdns-"},
		fields: []credField{{"key", "Access key ID", "AKIA…", false}, {"secret", "Secret access key", "Paste the secret", true}},
		help: "Make an IAM user with an access key whose policy allows route53:ListHostedZonesByName, " +
			"route53:ListResourceRecordSets and route53:ChangeResourceRecordSets (AmazonRoute53FullAccess has them).",
		site:    "https://console.aws.amazon.com/iam/home#/users",
		connect: func(c map[string]string, d string) (dnsAPI, error) { return newRoute53(c["key"], c["secret"], d) }},
}

func providerNames() string {
	var n []string
	for _, p := range providers {
		n = append(n, p.name)
	}
	return strings.Join(n[:len(n)-1], ", ") + " and " + n[len(n)-1]
}

// nameservers are the domain's DNS servers: its own, or its zone's (lab.example.com's are
// example.com's).
func nameservers(ctx context.Context, domain string) ([]string, error) {
	var err error
	for d := domain; strings.Contains(d, "."); d = d[strings.Index(d, ".")+1:] {
		var nss []*net.NS
		if nss, err = net.DefaultResolver.LookupNS(ctx, d); err == nil && len(nss) > 0 {
			var hosts []string
			for _, ns := range nss {
				hosts = append(hosts, strings.ToLower(strings.TrimSuffix(ns.Host, ".")))
			}
			return hosts, nil
		}
	}
	if err == nil {
		err = errors.New("no NS records")
	}
	return nil, fmt.Errorf("couldn't find %s's DNS servers: %v", domain, err)
}

// providerFor is the provider whose nameservers these are, or nil.
func providerFor(hosts []string) *dnsProvider {
	for i, p := range providers {
		for _, h := range hosts {
			for _, end := range p.ns {
				if strings.Contains("."+h, end) {
					return &providers[i]
				}
			}
		}
	}
	return nil
}

// detect finds the domain's provider: (nil, hosts, nil) when it isn't one the app knows.
func detect(domain string) (*dnsProvider, []string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	hosts, err := nameservers(ctx, domain)
	if err != nil {
		return nil, nil, err
	}
	return providerFor(hosts), hosts, nil
}

// The keys are kept encrypted with DPAPI, one file a provider. Cloudflare's keeps the name it had.
func credPath(p *dnsProvider) string {
	if p.id == "cloudflare" {
		return tokenPath()
	}
	return filepath.Join(dataDir(), "dns-"+p.id+".bin")
}

func loadCred(p *dnsProvider) map[string]string {
	b, err := os.ReadFile(credPath(p))
	if err != nil {
		return nil
	}
	plain, err := protect(b, false)
	if err != nil || len(plain) == 0 {
		return nil
	}
	if p.id == "cloudflare" { // the token as it is
		return map[string]string{"token": strings.TrimSpace(string(plain))}
	}
	var m map[string]string
	if json.Unmarshal(plain, &m) != nil {
		return nil
	}
	return m
}

func saveCred(p *dnsProvider, c map[string]string) error {
	plain, _ := json.Marshal(c)
	if p.id == "cloudflare" {
		plain = []byte(c["token"])
	}
	b, err := protect(plain, true)
	if err != nil {
		return err
	}
	os.MkdirAll(dataDir(), 0o700)
	return os.WriteFile(credPath(p), b, 0o600)
}

func hasCred(p *dnsProvider) bool { return fileExists(credPath(p)) }

var errByHand = errors.New("by hand")

// askCred asks for the provider's key, one box at a time. errByHand: the user would rather add the
// record by hand; errCancelled: cancelled.
func askCred(p *dnsProvider, intro, problem string) (map[string]string, error) {
	c := map[string]string{}
	for i, f := range p.fields {
		text := intro + p.help
		if problem != "" {
			text = problem + "\n\n" + text
		}
		buttons := []string{"Continue", "Open " + p.name, "Add it by hand", "Cancel"}
		if i < len(p.fields)-1 {
			buttons[0] = "Next"
		}
		for {
			b, v := winmenu.Ask(winmenu.Question{Title: p.name + ": " + f.label, Text: text,
				Input: f.label, Hint: f.hint, Secret: f.secret, Buttons: buttons})
			switch b {
			case 0:
			case 1:
				openURL(p.site)
				continue
			case 2:
				return nil, errByHand
			default:
				return nil, errCancelled
			}
			if v = strings.TrimSpace(v); v == "" {
				text = "Paste the " + f.label + " first.\n\n" + intro + p.help
				continue
			}
			c[f.key] = v
			break
		}
		problem = ""
	}
	return c, nil
}

// dnsFor is what adds the domain's TXT record: the provider's API with the saved key (asking for one
// when there is none or it doesn't work), or the user by hand. nil: cancelled.
func dnsFor(domain string) dnsAPI {
	say("Looking up %s's DNS servers…", domain)
	p, hosts, err := detect(domain)
	if err != nil {
		say("%v", err)
		winmenu.Ask(winmenu.Question{Title: "No DNS servers found", Text: err.Error() +
			"\n\nCheck the domain's spelling, and that it is registered with nameservers set.", Buttons: []string{"OK"}})
		return nil
	}
	if p == nil {
		say("Its DNS is at %s.", hosts[0])
		i, _ := winmenu.Ask(winmenu.Question{Title: "Add the TXT record by hand",
			Text: fmt.Sprintf("%s's DNS is at %s. The app can add the record itself only on %s.\n\n"+
				"It can show you the TXT record to add in your DNS provider's site, and then wait until it is there.",
				domain, hosts[0], providerNames()),
			Buttons: []string{"Continue", "Cancel"}})
		if i != 0 {
			return nil
		}
		return &byHand{at: hosts[0]}
	}
	say("Its DNS is on %s.", p.name)
	intro := current().name + " checks a TXT record in " + domain + "'s DNS. With an API key the app adds it on " +
		p.name + " and removes it again by itself. The key is kept encrypted for your Windows account.\n\n"
	problem := ""
	if c := loadCred(p); c != nil {
		api, err := p.connect(c, domain)
		if err == nil {
			return api
		}
		say("The saved %s key: %v", p.name, err)
		problem = "The saved key didn't work: " + err.Error()
	}
	for {
		c, err := askCred(p, intro, problem)
		switch {
		case errors.Is(err, errByHand):
			return &byHand{at: p.name}
		case err != nil:
			return nil
		}
		api, err := p.connect(c, domain)
		if err != nil {
			problem = err.Error()
			continue
		}
		if err := saveCred(p, c); err != nil {
			say("Couldn't save the %s key for next time: %v", p.name, err)
		} else {
			say("The %s key works; saved for next time.", p.name)
		}
		return api
	}
}

// dnsSettings is the footer's DNS provider button: which provider the domain's DNS is on, and its
// saved key to replace or forget.
func dnsSettings() {
	d := strings.TrimSpace(winmenu.Domain())
	var saved []*dnsProvider
	for i := range providers {
		if hasCred(&providers[i]) {
			saved = append(saved, &providers[i])
		}
	}
	savedText := "No API keys are saved."
	if len(saved) > 0 {
		var n []string
		for _, p := range saved {
			n = append(n, p.name)
		}
		savedText = "Saved API keys, encrypted for your Windows account: " + strings.Join(n, ", ") + "."
	}
	forgetAll := func() {
		for _, p := range saved {
			os.Remove(credPath(p))
		}
		say("The saved DNS API keys are deleted.")
	}
	if !domainOK(d) {
		text := "Type a domain above to see which DNS provider it is on.\n\n" + savedText
		if len(saved) == 0 {
			winmenu.Ask(winmenu.Question{Title: "DNS provider", Text: text, Buttons: []string{"OK"}})
		} else if i, _ := winmenu.Ask(winmenu.Question{Title: "DNS provider", Text: text, Buttons: []string{"Forget all keys", "Close"}}); i == 0 {
			forgetAll()
		}
		return
	}
	p, hosts, err := detect(d)
	switch {
	case err != nil:
		winmenu.Ask(winmenu.Question{Title: "DNS provider", Text: err.Error() + "\n\n" + savedText, Buttons: []string{"OK"}})
		return
	case p == nil:
		text := fmt.Sprintf("%s's DNS is at %s. The app can add the TXT record itself only on %s; for this domain "+
			"Get SSL Certificate shows the record for you to add by hand.\n\n%s", d, hosts[0], providerNames(), savedText)
		if len(saved) == 0 {
			winmenu.Ask(winmenu.Question{Title: "DNS provider", Text: text, Buttons: []string{"OK"}})
		} else if i, _ := winmenu.Ask(winmenu.Question{Title: "DNS provider", Text: text, Buttons: []string{"Forget all keys", "Close"}}); i == 0 {
			forgetAll()
		}
		return
	}
	have := hasCred(p)
	text := fmt.Sprintf("%s's DNS is on %s. ", d, p.name)
	buttons := []string{"Save a key", "Open " + p.name, "Close"}
	if have {
		text += "Its API key is saved, encrypted for your Windows account."
		buttons = []string{"Replace key", "Forget key", "Open " + p.name, "Close"}
	} else {
		text += "No API key for it is saved yet; Get SSL Certificate asks for one."
	}
	for {
		i, _ := winmenu.Ask(winmenu.Question{Title: "DNS provider: " + p.name, Text: text + "\n\n" + p.help, Buttons: buttons})
		switch {
		case i < 0 || i == len(buttons)-1:
			return
		case buttons[i] == "Open "+p.name:
			openURL(p.site)
			continue
		case buttons[i] == "Forget key":
			os.Remove(credPath(p))
			say("The saved %s key is deleted.", p.name)
			return
		}
		break
	}
	problem := ""
	for {
		c, err := askCred(p, "", problem)
		if err != nil {
			return
		}
		if _, err := p.connect(c, d); err != nil {
			problem = "The key didn't work: " + err.Error()
			continue
		}
		if err := saveCred(p, c); err != nil {
			say("Couldn't save the key: %v", err)
			return
		}
		say("%s key saved.", p.name)
		return
	}
}

// domainInfo is the (i) beside the domain.
func domainInfo() {
	text := "Wildcard certificates are only issued after the authority finds a TXT record (_acme-challenge.your-domain) " +
		"in the domain's DNS. The app sees from the domain's nameservers where its DNS is.\n\n" +
		"On " + providerNames() + " the app adds the record and removes it again by itself, with an API key you give it " +
		"once (the DNS provider button). Anywhere else (your registrar's DNS, for example) it shows the record, you add it " +
		"in that site, and the app waits until it is there.\n\nCost: free. Keys stay encrypted for your Windows account on this PC."
	d := strings.TrimSpace(winmenu.Domain())
	if domainOK(d) {
		if p, hosts, err := detect(d); err == nil && p != nil {
			text += "\n\n" + d + "'s DNS is on " + p.name + ": the app needs an API key for it. " + p.help
			if b, _ := winmenu.Ask(winmenu.Question{Title: "The domain's DNS", Text: text, Buttons: []string{"Open " + p.name, "OK"}}); b == 0 {
				openURL(p.site)
			}
			return
		} else if err == nil {
			text += "\n\n" + d + "'s DNS is at " + hosts[0] + ": the record is added by hand."
		}
	}
	winmenu.Ask(winmenu.Question{Title: "The domain's DNS", Text: text, Buttons: []string{"OK"}})
}

// byHand is the user, adding the record in their DNS provider's site.
type byHand struct {
	at     string // the provider or nameserver, to say where
	values []string
}

func (h *byHand) name() string { return "your DNS (" + h.at + ")" }

func (h *byHand) add(_ context.Context, _, value string) error {
	h.values = append(h.values, value)
	return nil
}

func (h *byHand) clear(context.Context, string) error { return nil }

func (h *byHand) ready(record string, values []string) error {
	next := 0
	copied := ""
	for {
		var b strings.Builder
		fmt.Fprintf(&b, "At %s, add a TXT record:\n\nName: %s\n   (sites that add the domain themselves want %s)\n",
			h.at, record, strings.TrimSuffix(record, "."+zoneGuess(record)))
		for i, v := range values {
			label := "Value"
			if len(values) > 1 {
				label = fmt.Sprintf("Value %d", i+1)
			}
			fmt.Fprintf(&b, "%s: %s\n", label, v)
		}
		if len(values) > 1 {
			b.WriteString("\nBoth values: two TXT records with the same name (or one record with two values).")
		}
		b.WriteString("\nTTL: the lowest the site allows. Then click Done; the app waits until the DNS servers show it.")
		if copied != "" {
			b.WriteString("\n\n" + copied + " copied.")
		}
		i, _ := winmenu.Ask(winmenu.Question{Title: "Add the TXT record", Text: b.String(),
			Buttons: []string{"Done", "Copy name", "Copy value", "Cancel"}})
		switch i {
		case 0:
			return nil
		case 1:
			winmenu.SetClipboard(record)
			copied = "The name is"
		case 2:
			winmenu.SetClipboard(values[next])
			copied = "The value is"
			if len(values) > 1 {
				copied = fmt.Sprintf("Value %d is", next+1)
			}
			next = (next + 1) % len(values)
		default:
			return errCancelled
		}
	}
}

// zoneGuess is the record's registered domain, roughly: its last two labels (three for names like
// example.co.uk). Only for the hint about short names.
func zoneGuess(record string) string {
	l := strings.Split(record, ".")
	n := 2
	if len(l) >= 3 && len(l[len(l)-2]) <= 3 && len(l[len(l)-1]) == 2 {
		n = 3
	}
	if len(l) <= n {
		return record
	}
	return strings.Join(l[len(l)-n:], ".")
}
