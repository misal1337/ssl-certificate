package main

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"

	"ssl-certificate/internal/winmenu"
)

// The (i) buttons: what Cloudflare and each authority need, what it costs, and a button to their site.

type info struct {
	title, text, site, url string
}

var cloudflareInfo = info{
	title: "What Cloudflare is for",
	text: "Wildcard certificates are only issued after the authority finds a TXT record (_acme-challenge.your-domain) " +
		"in the domain's DNS. The app adds it through Cloudflare and removes it again, so the domain's DNS has to be on Cloudflare.\n\n" +
		"You need:\n" +
		"• The domain on Cloudflare (the free plan is enough): at your registrar its nameservers point to Cloudflare.\n" +
		"• An API token that may edit its DNS. In Cloudflare: My Profile → API Tokens → Create Token → \"Edit zone DNS\" → " +
		"Use template. Under Zone Resources pick Include → Specific zone → your domain (or All zones), then Continue to summary → " +
		"Create Token. Copy the token (Cloudflare shows it only once) and paste it with the Cloudflare token button.\n\n" +
		"Cost: free. The token stays encrypted for your Windows account on this PC.",
	site: "Open Cloudflare", url: "https://dash.cloudflare.com/profile/api-tokens",
}

var authorityInfo = map[string]info{
	"letsencrypt": {
		title: "Let's Encrypt",
		text: "A free, non-profit certificate authority, trusted by every browser and by Windows.\n\n" +
			"You need: nothing. The app makes the account by itself, without an e-mail address.\n\n" +
			"Certificates last 90 days; renew after about 60 (the status turns yellow).\n\n" +
			"Limit: 5 new certificates a week for the same names. Get one, then copy this folder to your other PCs and use " +
			"Install for Remote Desktop there, rather than getting a new one on each PC.\n\n" +
			"To try the app without using that limit, start it with -staging: test certificates, not trusted by browsers.",
		site: "Open letsencrypt.org", url: "https://letsencrypt.org/",
	},
	"zerossl": {
		title: "ZeroSSL",
		text: "A certificate authority (part of Sectigo) with free 90-day certificates, trusted by every browser and by Windows, " +
			"and no weekly limit.\n\n" +
			"You need: an e-mail address. The first time you click Get SSL Certificate, the app asks for it and makes a free " +
			"ZeroSSL account with it; there is nothing else to sign up for. ZeroSSL may send notices to that address.\n\n" +
			"The ZeroSSL account button shows the account on this PC, or forgets it so the next certificate makes a new one.\n\n" +
			"Cost: free.",
		site: "Open zerossl.com", url: "https://zerossl.com/",
	},
	"google": {
		title: "Google Trust Services",
		text: "Google's certificate authority: free 90-day certificates, trusted by every browser and by Windows.\n\n" +
			googleSteps + "\n\n" +
			"A key works once. After that this PC keeps the account (see the Google key button), and needs no new key.\n\n" +
			"Cost: the certificates are free. Google may ask for a billing account when you make a Google Cloud project.",
		site: "Open Google Cloud", url: "https://console.cloud.google.com/apis/library/publicca.googleapis.com",
	},
}

// googleSteps is how to make the key Google Trust Services asks for.
const googleSteps = "You need a one-time key from a Google Cloud project:\n" +
	"1. Sign in at console.cloud.google.com with a Google account and make a project (or pick one).\n" +
	"2. Find \"Public Certificate Authority API\" and click Enable.\n" +
	"3. Open Cloud Shell (the >_ button at the top right) and run:\n" +
	"      gcloud publicca external-account-keys create\n" +
	"4. It shows keyId and b64MacKey. Click Get SSL Certificate here and paste them when asked."

func showInfo(i info) {
	if b, _ := winmenu.Ask(winmenu.Question{Title: i.title, Text: i.text, Buttons: []string{i.site, "OK"}}); b == 0 {
		openURL(i.url)
	}
}

var pAllowSetForeground = windows.NewLazySystemDLL("user32.dll").NewProc("AllowSetForegroundWindow")

// letOthersToFront lets the program the app starts next come in front of it: Windows only lets the
// window the user is using hand that over.
func letOthersToFront() { pAllowSetForeground.Call(uintptr(^uint32(0))) } // ASFW_ANY

// openFolder shows the certificates' folder in Explorer, with the domain's certificate selected when
// there is one (in a folder already open, Explorer moves to it rather than opening another window).
func openFolder() {
	os.MkdirAll(certDir(), 0o755)
	letOthersToFront()
	line := `explorer.exe "` + certDir() + `"`
	if f, _ := findCert(winmenu.Domain()); f != nil {
		line = `explorer.exe /select,"` + f.certFile + `"`
	}
	cmd := exec.Command("explorer.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: line}
	cmd.Start()
}

// testFolderName names the certificates' folder in the window when it isn't the exe's own: test mode.
func testFolderName() string {
	if staging {
		return testDir
	}
	return ""
}

func openURL(u string) {
	letOthersToFront()
	verb, _ := windows.UTF16PtrFromString("open")
	p, _ := windows.UTF16PtrFromString(u)
	windows.ShellExecute(0, verb, p, nil, nil, windows.SW_SHOWNORMAL)
}
