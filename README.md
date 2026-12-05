# SSL Certificate v1.8

Free SSL certificates for any domain whose DNS you manage (added automatically on Cloudflare, DigitalOcean,
Hetzner, GoDaddy, Porkbun and Amazon Route 53, by hand anywhere else), from **Let's Encrypt**, **ZeroSSL** or
**Google Trust Services**, saved as `.crt`/`.key` files for a NAS or any server, and installed on Windows PCs
for **Remote Desktop** with one click. Each certificate is a **wildcard**: it covers `*.example.com` (every
name in the domain, such as `home.example.com`) and `example.com` itself.

<img src="docs/screenshot.png" width="400" alt="SSL Certificate: Domain and Authority boxes, the certificate next to the app, Get SSL Certificate and Install for Remote Desktop">
<img src="docs/screenshot-info.png" width="400" alt="The Google Trust Services (i) page, with the gcloud command selected to copy">

## Download

Get `SSL.Certificate.exe` from [Releases](https://github.com/misal1337/ssl-certificate/releases/latest), the
only official download. It's one portable exe, code-signed. Put it in a folder of its own: the certificates
are saved next to it.

## The window

- **Domain**: the domain to get or install a certificate for, typed as `example.com` or `*.example.com`
  (the same certificate either way: it covers both).
- **Authority**: who issues it (a drop-down). The choice is remembered.
- **Certificate next to this app**: the certificate for that domain in the exe's folder, or in a folder
  inside it, up to two levels down (the folder button opens Explorer with it selected), who issued it and
  how long it is valid. Green while good, yellow when it is time to renew (less than a third of its life
  left: about 30 days of a 90-day certificate), red once expired.
- **Your own certificate files** can go in that folder too, or in a folder inside it: any `.crt`, `.cer` or
  `.pem`, PEM text or DER binary, with its key as a `.key` or `.pem`. The app picks the certificate that
  covers the domain, has its key there and is valid longest (not a replaced one in a
  **Previous certificate** folder).
- **Get SSL Certificate** gets a new certificate and saves it in the authority's folder next to the exe,
  **Let's Encrypt SSL**, **Zero SSL** or **Google SSL**: `example.com.crt`, `example.com.key`,
  `intermediate.crt`, `fullchain.crt`. If the domain already has a certificate with more than a month and a
  half left, it says so first, with the authorities' limits, and offers to install that one for Remote
  Desktop instead. A new one replaces the files in that authority's folder; the old ones move to the
  **Previous certificate** folder inside it.
- **Install for Remote Desktop** lists every certificate (with its key) next to the exe and in the folders
  in it, two levels down, in a drop-down, valid longest first, with the domain's own picked; or
  **Choose files…** from anywhere: a `.cer`/`.crt`/`.pem` with its `.key` (RSA or EC, not
  password-protected), a `.pem` holding both, or a `.pfx`/`.p12` with its password. The app checks that the
  key belongs to the certificate, then, with one UAC prompt, imports it for the computer with its
  intermediate certificates, lets Remote Desktop's service read its key, makes Remote Desktop present it,
  and removes the copy from the previous renewal.
- The **(i)** buttons say what the domain's DNS provider and the picked authority need, with a button that
  opens the right website.
- **DNS provider** shows which provider the domain's DNS is on, and saves, replaces or forgets its API key.
  **ZeroSSL account** / **Google key** (shown
  for those authorities) shows or forgets that authority's account on this PC.
- **Updates:** the download button at the top right. A few seconds after it starts, the app asks GitHub once
  whether there's a newer release. If there is, the button gets a dot; click it and the app downloads the new
  exe, checks it against the SHA-256 GitHub publishes for it, swaps it in and restarts. Clicking the button
  with no dot checks again.

To put the same certificate on all your PCs, copy the folder (exe and certificate files) to each one and
click **Install for Remote Desktop** there. The authority isn't asked again.

**QNAP**: Control Panel → Security → SSL Certificate & Private Key → Replace Certificate → Import
Certificate: Certificate = `example.com.crt`, Private Key = `example.com.key`, Intermediate Certificate =
`intermediate.crt`.

The `.key` file is the certificate's private key, unencrypted: keep the folder private.

## The authorities

| | First time | Limits |
|---|---|---|
| Let's Encrypt | nothing | 5 new certificates a week for the same names (then one every 34 hours), 50 a week per domain |
| ZeroSSL | an e-mail address: the app makes a free ZeroSSL account with it | none published for 90-day certificates (fair use) |
| Google Trust Services | a one-time key from a Google Cloud project (free), see below, and an e-mail address | hourly limits per Google Cloud project |

All three check the same TXT record and give 90-day certificates.

**Google key**: at console.cloud.google.com make or pick a project and enable the *Public Certificate
Authority API*. Open Cloud Shell (the `>_` button at the top) and run
`gcloud publicca external-account-keys create`. It shows `keyId` and `b64MacKey`: paste all of it into the app's first box when it asks (or the two values one
at a time), then give an e-mail address (Google needs one for the account). A key works once, for one account; the app keeps the account afterwards.

## DNS providers

Wildcards need a TXT record (`_acme-challenge.example.com`). The app looks up the domain's nameservers to see
where its DNS is. On these providers it adds the record through the provider's API and removes it again:

| Provider | Key | Where |
|---|---|---|
| Cloudflare | API token | My Profile → API Tokens → Create Token → *Edit zone DNS* template → Zone Resources: Include → Specific zone (or All zones) |
| DigitalOcean | API token | API → Tokens → Generate New Token (Full Access, or domain read/create/delete) |
| Hetzner | API token | Hetzner Console → the zone's project → Security → API tokens, Read & Write (zones on the old dns.hetzner.com must be moved to the Console first) |
| GoDaddy | API key + secret | developer.godaddy.com → API Keys, Production. GoDaddy only allows its DNS API for accounts with 10+ domains |
| Porkbun | API key + secret key | Account → API Access, and switch on API Access for the domain |
| Amazon Route 53 | access key ID + secret | an IAM user allowed `route53:ListHostedZonesByName`, `ListResourceRecordSets` and `ChangeResourceRecordSets` |

The app asks for the key the first time and keeps it encrypted for your Windows account (DPAPI), with the
authorities' account keys and the settings, in `%APPDATA%\SSL Certificate`. Those stay on the PC that gets
certificates; the folder that goes to other PCs only has certificates.

**Anywhere else** (or if you'd rather not give a key, *Add it by hand*): the app shows the TXT record's name
and value(s) with Copy buttons, you add it in your DNS provider's site, click **Done**, and the app waits (up
to 10 minutes) until the domain's nameservers show it. Afterwards you can delete the record again.

## Test mode

`SSL.Certificate.exe -staging` uses Let's Encrypt's test service: no weekly limit, but browsers don't trust
its certificates. They are saved in a **Test certificate** subfolder. The other authorities are greyed out
in test mode.

## Build

`Source\build.ps1` (Go 1.27+) builds into `release\unsigned`; `-Sign` signs it into
`release\signed\<version>`. `go run ./tools/icon` redraws `icon.png`. `go test` checks that every
certificate and key format turns into a `.pfx` Windows opens with its key (certutil); `go test -tags live
-run Directories -v` checks that the three authorities answer. Windows 10/11 x64.

Uses golang.org/x/crypto/acme and software.sslmate.com/src/go-pkcs12. The window
(`Source\internal\winmenu`) is built on [net-merge](https://github.com/net-merge/net-merge)'s menu code,
MIT-licensed; its licence is in that folder.

## Licence

[MIT](LICENSE).
