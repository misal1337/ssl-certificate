package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// AWS's own Signature Version 4 example (get-vanilla from the SigV4 test suite).
func TestSignV4(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	when, _ := time.Parse("20060102T150405Z", "20150830T123600Z")
	signV4(req, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", when)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, " +
		"Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestProviderFor(t *testing.T) {
	cases := map[string]string{
		"ada.ns.cloudflare.com":            "cloudflare",
		"ns1.digitalocean.com":             "digitalocean",
		"hydrogen.ns.hetzner.com":          "hetzner",
		"helium.ns.hetzner.de":             "hetzner",
		"ns51.domaincontrol.com":           "godaddy",
		"curitiba.ns.porkbun.com":          "porkbun",
		"ns-1234.awsdns-12.org":            "route53",
		"dns1.registrar-servers.com":       "",
		"ns.notcloudflare.com.example.net": "",
	}
	for host, want := range cases {
		got := ""
		if p := providerFor([]string{host}); p != nil {
			got = p.id
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", host, got, want)
		}
	}
}

// fakeAPI records the requests and answers with handler's reply.
type fakeAPI struct {
	mu   sync.Mutex
	reqs []string
}

func (f *fakeAPI) serve(t *testing.T, h func(method, path, body string) (int, string)) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p := r.URL.Path
		if r.URL.RawQuery != "" {
			p += "?" + r.URL.RawQuery
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, r.Method+" "+p+" "+string(b))
		f.mu.Unlock()
		code, out := h(r.Method, r.URL.Path, string(b))
		w.WriteHeader(code)
		io.WriteString(w, out)
	}))
}

func (f *fakeAPI) has(t *testing.T, parts ...string) {
	t.Helper()
	for _, r := range f.reqs {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(r, p)
		}
		if ok {
			return
		}
	}
	t.Errorf("no request with %q in:\n%s", parts, strings.Join(f.reqs, "\n"))
}

const rec = "_acme-challenge.lab.example.com"

func TestDigitalOcean(t *testing.T) {
	var f fakeAPI
	s := f.serve(t, func(m, p, _ string) (int, string) {
		switch {
		case m == "GET" && p == "/domains/lab.example.com":
			return 404, `{"id":"not_found","message":"The resource you were accessing could not be found."}`
		case m == "GET" && p == "/domains/example.com":
			return 200, `{"domain":{"name":"example.com"}}`
		case m == "GET" && p == "/domains/example.com/records":
			return 200, `{"domain_records":[{"id":7,"name":"_acme-challenge.lab"},{"id":8,"name":"other"}]}`
		case m == "GET":
			return 404, `{"id":"not_found","message":"not found"}`
		}
		return 200, `{}`
	})
	defer s.Close()
	digitalOceanURL = s.URL + "/"
	d, err := newDigitalOcean("tok", "lab.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := d.add(ctx, rec, "v1"); err != nil {
		t.Fatal(err)
	}
	if err := d.clear(ctx, rec); err != nil {
		t.Fatal(err)
	}
	f.has(t, "POST /domains/example.com/records", `"name":"_acme-challenge.lab"`, `"data":"v1"`, `"type":"TXT"`)
	f.has(t, "DELETE /domains/example.com/records/7")
	for _, r := range f.reqs {
		if strings.Contains(r, "records/8") {
			t.Error("deleted another record")
		}
	}
	_, err = newDigitalOcean("tok", "other.org")
	if err == nil {
		t.Error("found a zone that isn't there")
	}
}

func TestHetzner(t *testing.T) {
	var f fakeAPI
	s := f.serve(t, func(m, p, _ string) (int, string) {
		switch {
		case m == "GET" && p == "/zones/lab.example.com":
			return 404, `{"error":{"code":"not_found","message":"zone not found"}}`
		case m == "DELETE":
			return 404, `{"error":{"code":"not_found","message":"rrset not found"}}`
		}
		return 200, `{}`
	})
	defer s.Close()
	hetznerURL = s.URL + "/"
	h, err := newHetzner("tok", "lab.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := h.clear(ctx, rec); err != nil {
		t.Fatal("a missing rrset should be fine:", err)
	}
	if err := h.add(ctx, rec, "v1"); err != nil {
		t.Fatal(err)
	}
	f.has(t, "POST /zones/example.com/rrsets/_acme-challenge.lab/TXT/actions/add_records", `"value":"\"v1\""`)
	f.has(t, "DELETE /zones/example.com/rrsets/_acme-challenge.lab/TXT")
}

func TestGoDaddy(t *testing.T) {
	var f fakeAPI
	s := f.serve(t, func(m, p, _ string) (int, string) {
		if m == "GET" && strings.HasPrefix(p, "/domains/lab.example.com/") {
			return 404, `{"code":"UNKNOWN_DOMAIN","message":"The given domain is not registered"}`
		}
		return 200, `[]`
	})
	defer s.Close()
	godaddyURL = s.URL + "/"
	g, err := newGoDaddy("k", "s", "lab.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	g.add(ctx, rec, "v1")
	g.clear(ctx, rec)
	f.has(t, "PATCH /domains/example.com/records", `"name":"_acme-challenge.lab"`, `"data":"v1"`)
	f.has(t, "DELETE /domains/example.com/records/TXT/_acme-challenge.lab")
}

func TestPorkbun(t *testing.T) {
	var f fakeAPI
	s := f.serve(t, func(m, p, body string) (int, string) {
		var b map[string]any
		json.Unmarshal([]byte(body), &b)
		if b["apikey"] != "k" || b["secretapikey"] != "s" {
			return 400, `{"status":"ERROR","message":"Invalid API key."}`
		}
		switch {
		case strings.HasPrefix(p, "/dns/retrieveByNameType/lab.example.com/"):
			return 400, `{"status":"ERROR","message":"Invalid domain."}`
		case strings.HasPrefix(p, "/dns/retrieveByNameType/example.com/TXT/"):
			return 200, `{"status":"SUCCESS","records":[{"id":"1"}]}`
		}
		return 200, `{"status":"SUCCESS","records":[]}`
	})
	defer s.Close()
	porkbunURL = s.URL + "/"
	if _, err := newPorkbun("bad", "s", "lab.example.com"); err == nil {
		t.Error("a wrong key worked")
	}
	p, err := newPorkbun("k", "s", "lab.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := p.add(ctx, rec, "v1"); err != nil {
		t.Fatal(err)
	}
	if err := p.clear(ctx, rec); err != nil {
		t.Fatal(err)
	}
	f.has(t, "POST /dns/create/example.com", `"name":"_acme-challenge.lab"`, `"content":"v1"`, `"type":"TXT"`)
	f.has(t, "POST /dns/deleteByNameType/example.com/TXT/_acme-challenge.lab")
}

func TestRoute53(t *testing.T) {
	var f fakeAPI
	s := f.serve(t, func(m, p, _ string) (int, string) {
		switch {
		case p == "/hostedzonesbyname":
			return 200, `<?xml version="1.0"?><ListHostedZonesByNameResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><HostedZones>` +
				`<HostedZone><Id>/hostedzone/Z123</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>`
		case m == "GET" && p == "/hostedzone/Z123/rrset":
			return 200, `<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.lab.example.com.</Name>` +
				`<Type>TXT</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>"old"</Value></ResourceRecord></ResourceRecords>` +
				`</ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>`
		}
		return 200, `<ChangeResourceRecordSetsResponse/>`
	})
	defer s.Close()
	route53URL = s.URL + "/"
	r, err := newRoute53("AKID", "secret", "lab.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if r.zoneID != "Z123" {
		t.Fatalf("zone %q", r.zoneID)
	}
	ctx := context.Background()
	if err := r.clear(ctx, rec); err != nil {
		t.Fatal(err)
	}
	r.add(ctx, rec, "v1")
	r.add(ctx, rec, "v2")
	f.has(t, "POST /hostedzone/Z123/rrset", "<Action>DELETE</Action>", "<Value>&#34;old&#34;</Value>")
	f.has(t, "<Action>UPSERT</Action>", "<Name>_acme-challenge.lab.example.com.</Name>", "<ResourceRecord><Value>&#34;v1&#34;</Value></ResourceRecord><ResourceRecord><Value>&#34;v2&#34;</Value></ResourceRecord>")
}
