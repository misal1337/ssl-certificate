package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The DNS providers' APIs besides Cloudflare's (cloudflare.go). Each finds the zone the domain is in
// (the domain itself or its nearest parent), then adds TXT records and removes them by name. The base
// URLs are variables for the tests.

var (
	digitalOceanURL = "https://api.digitalocean.com/v2/"
	hetznerURL      = "https://api.hetzner.cloud/v1/"
	godaddyURL      = "https://api.godaddy.com/v1/"
	porkbunURL      = "https://api.porkbun.com/api/json/v3/"
	route53URL      = "https://route53.amazonaws.com/2013-04-01/"
)

var apiClient = &http.Client{Timeout: 30 * time.Second}

// parents is the domain and each parent that may be a zone: lab.example.com, example.com.
func parents(domain string) []string {
	var p []string
	for d := domain; strings.Count(d, ".") >= 1; d = d[strings.Index(d, ".")+1:] {
		p = append(p, d)
	}
	return p
}

// relative is the record's name inside the zone: "_acme-challenge" or "_acme-challenge.lab".
func relative(record, zone string) string { return strings.TrimSuffix(record, "."+zone) }

// apiError is an HTTP answer that wasn't a success, with the provider's own words when it gave any.
type apiError struct {
	who    string
	status int
	msg    string
}

func (e *apiError) Error() string {
	if e.status == http.StatusUnauthorized || e.status == http.StatusForbidden {
		return fmt.Sprintf("%s refused the key (%d): %s", e.who, e.status, e.msg)
	}
	return fmt.Sprintf("%s answered %d: %s", e.who, e.status, e.msg)
}

func isNotFound(err error) bool {
	var e *apiError
	return errors.As(err, &e) && e.status == http.StatusNotFound
}

// doJSON sends a request (body as JSON when not nil) and decodes a 2xx answer into out.
func doJSON(ctx context.Context, who, method, u string, hdr map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := apiClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", who, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return &apiError{who, resp.StatusCode, errorText(data, resp.Status)}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// errorText finds the message in the providers' error bodies.
func errorText(data []byte, status string) string {
	var e struct {
		Message string `json:"message"`
		Error   any    `json:"error"`
		Fields  []struct {
			Message string `json:"message"`
		} `json:"fields"`
	}
	if json.Unmarshal(data, &e) == nil {
		var parts []string
		if e.Message != "" {
			parts = append(parts, e.Message)
		}
		switch v := e.Error.(type) {
		case string:
			parts = append(parts, v)
		case map[string]any:
			if m, ok := v["message"].(string); ok {
				parts = append(parts, m)
			}
		}
		for _, f := range e.Fields {
			parts = append(parts, f.Message)
		}
		if len(parts) > 0 {
			return strings.Join(parts, "; ")
		}
	}
	if s := strings.TrimSpace(string(data)); s != "" && len(s) < 200 && !strings.HasPrefix(s, "<") {
		return s
	}
	return status
}

func ctx30() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}

// ---- DigitalOcean (API v2) ----

type digitalOcean struct{ token, zone string }

func newDigitalOcean(token, domain string) (*digitalOcean, error) {
	ctx, cancel := ctx30()
	defer cancel()
	do := &digitalOcean{token: strings.TrimSpace(token)}
	for _, d := range parents(domain) {
		err := do.call(ctx, "GET", "domains/"+d, nil, nil)
		if err == nil {
			do.zone = d
			return do, nil
		}
		if !isNotFound(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("the token can't see a DigitalOcean domain for %s. Is it added under Networking → Domains?", domain)
}

func (do *digitalOcean) name() string { return "DigitalOcean" }

func (do *digitalOcean) call(ctx context.Context, method, path string, body, out any) error {
	return doJSON(ctx, "DigitalOcean", method, digitalOceanURL+path, map[string]string{"Authorization": "Bearer " + do.token}, body, out)
}

func (do *digitalOcean) add(ctx context.Context, record, value string) error {
	return do.call(ctx, "POST", "domains/"+do.zone+"/records",
		map[string]any{"type": "TXT", "name": relative(record, do.zone), "data": value, "ttl": 60}, nil)
}

func (do *digitalOcean) clear(ctx context.Context, record string) error {
	if !strings.HasPrefix(record, "_acme-challenge.") {
		return errors.New("refusing to clear " + record)
	}
	var r struct {
		Records []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"domain_records"`
	}
	if err := do.call(ctx, "GET", "domains/"+do.zone+"/records?type=TXT&per_page=200&name="+url.QueryEscape(record), nil, &r); err != nil {
		return err
	}
	for _, rec := range r.Records {
		if rec.Name != relative(record, do.zone) && rec.Name != record {
			continue
		}
		if err := do.call(ctx, "DELETE", fmt.Sprintf("domains/%s/records/%d", do.zone, rec.ID), nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// ---- Hetzner (Hetzner Cloud API, DNS zones) ----

type hetzner struct{ token, zone string }

func newHetzner(token, domain string) (*hetzner, error) {
	ctx, cancel := ctx30()
	defer cancel()
	h := &hetzner{token: strings.TrimSpace(token)}
	for _, d := range parents(domain) {
		err := h.call(ctx, "GET", "zones/"+d, nil)
		if err == nil {
			h.zone = d
			return h, nil
		}
		if !isNotFound(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("the token's project has no Hetzner DNS zone for %s. Is the token from the project that has the zone, and is the zone in Hetzner Console (not the old dns.hetzner.com)?", domain)
}

func (h *hetzner) name() string { return "Hetzner" }

func (h *hetzner) call(ctx context.Context, method, path string, body any) error {
	return doJSON(ctx, "Hetzner", method, hetznerURL+path, map[string]string{"Authorization": "Bearer " + h.token}, body, nil)
}

func (h *hetzner) rrset(record string) string {
	return "zones/" + h.zone + "/rrsets/" + url.PathEscape(relative(record, h.zone)) + "/TXT"
}

func (h *hetzner) add(ctx context.Context, record, value string) error {
	return h.call(ctx, "POST", h.rrset(record)+"/actions/add_records",
		map[string]any{"ttl": 60, "records": []map[string]string{{"value": `"` + value + `"`}}})
}

func (h *hetzner) clear(ctx context.Context, record string) error {
	if !strings.HasPrefix(record, "_acme-challenge.") {
		return errors.New("refusing to clear " + record)
	}
	if err := h.call(ctx, "DELETE", h.rrset(record), nil); err != nil && !isNotFound(err) {
		return err
	}
	return nil
}

// ---- GoDaddy (Domains API v1) ----

type godaddy struct{ auth, zone string }

func newGoDaddy(key, secret, domain string) (*godaddy, error) {
	ctx, cancel := ctx30()
	defer cancel()
	g := &godaddy{auth: "sso-key " + strings.TrimSpace(key) + ":" + strings.TrimSpace(secret)}
	for _, d := range parents(domain) {
		err := g.call(ctx, "GET", "domains/"+d+"/records/NS/@", nil, nil)
		if err == nil {
			g.zone = d
			return g, nil
		}
		if !isNotFound(err) && !isUnprocessable(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("the key's GoDaddy account has no domain %s", domain)
}

func isUnprocessable(err error) bool {
	var e *apiError
	return errors.As(err, &e) && (e.status == http.StatusUnprocessableEntity || e.status == http.StatusBadRequest)
}

func (g *godaddy) name() string { return "GoDaddy" }

func (g *godaddy) call(ctx context.Context, method, path string, body, out any) error {
	return doJSON(ctx, "GoDaddy", method, godaddyURL+path, map[string]string{"Authorization": g.auth}, body, out)
}

func (g *godaddy) add(ctx context.Context, record, value string) error {
	return g.call(ctx, "PATCH", "domains/"+g.zone+"/records",
		[]map[string]any{{"type": "TXT", "name": relative(record, g.zone), "data": value, "ttl": 600}}, nil)
}

func (g *godaddy) clear(ctx context.Context, record string) error {
	if !strings.HasPrefix(record, "_acme-challenge.") {
		return errors.New("refusing to clear " + record)
	}
	err := g.call(ctx, "DELETE", "domains/"+g.zone+"/records/TXT/"+url.PathEscape(relative(record, g.zone)), nil, nil)
	if err != nil && !isNotFound(err) {
		return err
	}
	return nil
}

// ---- Porkbun (API v3) ----

type porkbun struct{ key, secret, zone string }

func newPorkbun(key, secret, domain string) (*porkbun, error) {
	ctx, cancel := ctx30()
	defer cancel()
	p := &porkbun{key: strings.TrimSpace(key), secret: strings.TrimSpace(secret)}
	if err := p.call(ctx, "ping", nil); err != nil {
		return nil, err
	}
	var last error
	for _, d := range parents(domain) {
		if last = p.call(ctx, "dns/retrieveByNameType/"+d+"/NS", nil); last == nil {
			p.zone = d
			return p, nil
		}
	}
	return nil, fmt.Errorf("Porkbun didn't give %s's DNS (%v). Is API Access switched on for the domain?", domain, last)
}

func (p *porkbun) name() string { return "Porkbun" }

// call: Porkbun takes every call as a POST with the keys, and says SUCCESS or ERROR in the body.
func (p *porkbun) call(ctx context.Context, path string, fields map[string]any) error {
	_, err := p.records(ctx, path, fields)
	return err
}

// records is call's answer's records, for the retrieve calls.
func (p *porkbun) records(ctx context.Context, path string, fields map[string]any) (int, error) {
	body := map[string]any{"apikey": p.key, "secretapikey": p.secret}
	for k, v := range fields {
		body[k] = v
	}
	var r struct {
		Status  string            `json:"status"`
		Message string            `json:"message"`
		Records []json.RawMessage `json:"records"`
	}
	err := doJSON(ctx, "Porkbun", "POST", porkbunURL+path, nil, body, &r)
	if err != nil {
		return 0, err
	}
	if r.Status != "SUCCESS" {
		return 0, fmt.Errorf("Porkbun: %s", r.Message)
	}
	return len(r.Records), nil
}

func (p *porkbun) add(ctx context.Context, record, value string) error {
	return p.call(ctx, "dns/create/"+p.zone, map[string]any{"name": relative(record, p.zone), "type": "TXT", "content": value, "ttl": 600})
}

func (p *porkbun) clear(ctx context.Context, record string) error {
	if !strings.HasPrefix(record, "_acme-challenge.") {
		return errors.New("refusing to clear " + record)
	}
	sub := url.PathEscape(relative(record, p.zone))
	n, err := p.records(ctx, "dns/retrieveByNameType/"+p.zone+"/TXT/"+sub, nil)
	if err != nil || n == 0 {
		return err
	}
	return p.call(ctx, "dns/deleteByNameType/"+p.zone+"/TXT/"+sub, nil)
}

// ---- Amazon Route 53 (API 2013-04-01, signed with AWS Signature Version 4) ----

type route53 struct {
	key, secret, zoneID, zone string
	values                    []string // what add has put in so far: Route 53 keeps a name's TXT values as one set
}

type r53Zones struct {
	Zones []struct {
		ID   string `xml:"Id"`
		Name string `xml:"Name"`
	} `xml:"HostedZones>HostedZone"`
}

type r53Sets struct {
	Sets []struct {
		Name    string   `xml:"Name"`
		Type    string   `xml:"Type"`
		TTL     int      `xml:"TTL"`
		Records []string `xml:"ResourceRecords>ResourceRecord>Value"`
	} `xml:"ResourceRecordSets>ResourceRecordSet"`
}

func newRoute53(key, secret, domain string) (*route53, error) {
	ctx, cancel := ctx30()
	defer cancel()
	r := &route53{key: strings.TrimSpace(key), secret: strings.TrimSpace(secret)}
	for _, d := range parents(domain) {
		var z r53Zones
		if err := r.call(ctx, "GET", "hostedzonesbyname", url.Values{"dnsname": {d}, "maxitems": {"1"}}, nil, &z); err != nil {
			return nil, err
		}
		for _, hz := range z.Zones {
			if strings.EqualFold(strings.TrimSuffix(hz.Name, "."), d) {
				r.zoneID, r.zone = strings.TrimPrefix(hz.ID, "/hostedzone/"), d
				return r, nil
			}
		}
	}
	return nil, fmt.Errorf("the key's AWS account has no Route 53 hosted zone for %s", domain)
}

func (r *route53) name() string { return "Route 53" }

type r53Change struct {
	XMLName xml.Name   `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
	Action  string     `xml:"ChangeBatch>Changes>Change>Action"`
	Name    string     `xml:"ChangeBatch>Changes>Change>ResourceRecordSet>Name"`
	Type    string     `xml:"ChangeBatch>Changes>Change>ResourceRecordSet>Type"`
	TTL     int        `xml:"ChangeBatch>Changes>Change>ResourceRecordSet>TTL"`
	Values  []r53Value `xml:"ChangeBatch>Changes>Change>ResourceRecordSet>ResourceRecords>ResourceRecord"`
}

type r53Value struct {
	Value string `xml:"Value"`
}

func (r *route53) change(ctx context.Context, action, record string, ttl int, values []string) error {
	c := r53Change{Action: action, Name: record + ".", Type: "TXT", TTL: ttl}
	for _, v := range values {
		c.Values = append(c.Values, r53Value{v})
	}
	body, _ := xml.Marshal(c)
	return r.call(ctx, "POST", "hostedzone/"+r.zoneID+"/rrset", nil, append([]byte(xml.Header), body...), nil)
}

func (r *route53) add(ctx context.Context, record, value string) error {
	vals := append(slices.Clone(r.values), `"`+value+`"`)
	if err := r.change(ctx, "UPSERT", record, 60, vals); err != nil {
		return err
	}
	r.values = vals
	return nil
}

func (r *route53) clear(ctx context.Context, record string) error {
	if !strings.HasPrefix(record, "_acme-challenge.") {
		return errors.New("refusing to clear " + record)
	}
	r.values = nil
	var s r53Sets
	q := url.Values{"name": {record + "."}, "type": {"TXT"}, "maxitems": {"1"}}
	if err := r.call(ctx, "GET", "hostedzone/"+r.zoneID+"/rrset", q, nil, &s); err != nil {
		return err
	}
	for _, set := range s.Sets {
		if set.Type == "TXT" && strings.EqualFold(strings.TrimSuffix(set.Name, "."), record) {
			return r.change(ctx, "DELETE", record, set.TTL, set.Records) // a delete names the set exactly
		}
	}
	return nil
}

func (r *route53) call(ctx context.Context, method, path string, q url.Values, body []byte, out any) error {
	u, err := url.Parse(route53URL + path)
	if err != nil {
		return err
	}
	u.RawQuery = q.Encode() // sorted by key, as the signature wants
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "text/xml")
	}
	signV4(req, body, r.key, r.secret, "us-east-1", "route53", time.Now().UTC())
	resp, err := apiClient.Do(req)
	if err != nil {
		return fmt.Errorf("Route 53: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `xml:"Error>Message"`
		}
		msg := resp.Status
		if xml.Unmarshal(data, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		return &apiError{"Route 53", resp.StatusCode, msg}
	}
	if out != nil {
		return xml.Unmarshal(data, out)
	}
	return nil
}

// signV4 signs a request the way AWS asks (Signature Version 4).
func signV4(req *http.Request, body []byte, key, secret, region, service string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	req.Header.Set("X-Amz-Date", amzDate)

	names := []string{"host", "x-amz-date"}
	if req.Header.Get("Content-Type") != "" {
		names = append([]string{"content-type"}, names...)
	}
	var canonHdr strings.Builder
	for _, n := range names {
		v := req.Header.Get(n)
		if n == "host" {
			v = req.URL.Host
		}
		canonHdr.WriteString(n + ":" + strings.TrimSpace(v) + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canon := strings.Join([]string{req.Method, path, strings.ReplaceAll(req.URL.RawQuery, "+", "%20"), canonHdr.String(), signed, payload}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	ch := sha256.Sum256([]byte(canon))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(ch[:])
	mac := func(k []byte, s string) []byte {
		h := hmac.New(sha256.New, k)
		h.Write([]byte(s))
		return h.Sum(nil)
	}
	k := mac(mac(mac(mac([]byte("AWS4"+secret), day), region), service), "aws4_request")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+key+"/"+scope+", SignedHeaders="+signed+
		", Signature="+hex.EncodeToString(mac(k, toSign)))
}
