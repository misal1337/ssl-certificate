package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// cloudflare adds and removes TXT records in one zone through Cloudflare's API (v4), with a token
// that may only edit that zone's DNS.
type cloudflare struct {
	token, zone string
	http        *http.Client
}

type cfResponse struct {
	Success bool                       `json:"success"`
	Errors  []struct{ Message string } `json:"errors"`
	Result  json.RawMessage            `json:"result"`
}

// newCloudflare checks the token and finds the zone the domain is in: the domain itself, or the
// nearest parent that is a zone in the account (lab.example.com is in example.com).
func newCloudflare(token, domain string) (*cloudflare, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cf := &cloudflare{token: strings.TrimSpace(token), http: &http.Client{Timeout: 30 * time.Second}}
	for d := domain; strings.Contains(d, "."); d = d[strings.Index(d, ".")+1:] {
		var zones []struct{ ID, Name string }
		if err := cf.call(ctx, "GET", "zones?name="+url.QueryEscape(d), nil, &zones); err != nil {
			return nil, err
		}
		if len(zones) > 0 {
			cf.zone = zones[0].ID
			return cf, nil
		}
	}
	return nil, fmt.Errorf("the token can't see a Cloudflare zone for %s. Is the domain's DNS on Cloudflare, and does the token have Zone → DNS → Edit for it?", domain)
}

func (cf *cloudflare) name() string { return "Cloudflare" }

// add puts one TXT record in.
func (cf *cloudflare) add(ctx context.Context, name, value string) error {
	body := map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 120,
		"comment": "Certificate check by " + appName + ", removed when done"}
	return cf.call(ctx, "POST", "zones/"+cf.zone+"/dns_records", body, nil)
}

// clear removes every TXT record with this name: the ones just added, and any left by a run that
// stopped half-way. Only _acme-challenge names are ever passed here.
func (cf *cloudflare) clear(ctx context.Context, name string) error {
	if !strings.HasPrefix(name, "_acme-challenge.") {
		return errors.New("refusing to clear " + name)
	}
	var recs []struct{ ID string }
	if err := cf.call(ctx, "GET", "zones/"+cf.zone+"/dns_records?type=TXT&name="+url.QueryEscape(name), nil, &recs); err != nil {
		return err
	}
	for _, r := range recs {
		if err := cf.call(ctx, "DELETE", "zones/"+cf.zone+"/dns_records/"+r.ID, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

func (cf *cloudflare) call(ctx context.Context, method, path string, body any, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://api.cloudflare.com/client/v4/"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cf.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cf.http.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare: %w", err)
	}
	defer resp.Body.Close()
	var r cfResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return fmt.Errorf("Cloudflare answered %s", resp.Status)
	}
	if !r.Success {
		var msgs []string
		for _, e := range r.Errors {
			msgs = append(msgs, e.Message)
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("Cloudflare refused the token: %s", strings.Join(msgs, "; "))
		}
		return fmt.Errorf("Cloudflare: %s", strings.Join(msgs, "; "))
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}
