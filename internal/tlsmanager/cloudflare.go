package tlsmanager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const cloudflareAPI = "https://api.cloudflare.com/client/v4"

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelBody) Close() error {
	defer c.cancel()
	return c.ReadCloser.Close()
}

type cloudflare struct {
	client      *http.Client
	zone, token string
}

type cfRecord struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

func (p *cloudflare) present(ctx context.Context, name, value string) (cleanupTXT, error) {
	zone, err := p.zoneID(ctx, name)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSuffix(name, ".")
	path := "/zones/" + zone + "/dns_records"
	record := cfRecord{Name: name, Type: "TXT", Content: strconv.Quote(value), TTL: 60}
	var created cfRecord
	remove := func(ctx context.Context) error {
		id := created.ID
		if !validIdentifier(id) {
			// The create may have reached Cloudflare even if its response was lost.
			query := url.Values{"name": {name}, "type": {"TXT"}, "content": {record.Content}}
			var records []cfRecord
			if err := p.request(ctx, http.MethodGet, path+"?"+query.Encode(), nil, &records); err != nil {
				return err
			}
			for _, rr := range records {
				if strings.EqualFold(rr.Name, name) && rr.Type == "TXT" &&
					(rr.Content == record.Content || rr.Content == value) && validIdentifier(rr.ID) {
					id = rr.ID
					break
				}
			}
			if id == created.ID {
				return nil
			}
		}
		return p.request(ctx, http.MethodDelete, path+"/"+id, nil, nil)
	}
	if err := p.request(ctx, http.MethodPost, path, record, &created); err != nil {
		return remove, err
	}
	if !validIdentifier(created.ID) {
		return remove, errors.New("Cloudflare returned an invalid TXT record ID")
	}
	return remove, nil
}

func (p *cloudflare) zoneID(ctx context.Context, name string) (string, error) {
	if p.zone != "" {
		return p.zone, nil
	}
	// Walk suffixes through the Cloudflare API. No local SOA lookup is needed.
	for candidate := strings.TrimSuffix(name, "."); strings.Contains(candidate, "."); {
		var zones []struct{ ID, Name string }
		query := url.Values{"name": {candidate}, "status": {"active"}}
		if err := p.request(ctx, http.MethodGet, "/zones?"+query.Encode(), nil, &zones); err != nil {
			return "", err
		}
		for _, zone := range zones {
			if strings.EqualFold(zone.Name, candidate) && validIdentifier(zone.ID) {
				return zone.ID, nil
			}
		}
		_, candidate, _ = strings.Cut(candidate, ".")
	}
	return "", errors.New("no matching Cloudflare DNS zone")
}

func (p *cloudflare) request(ctx context.Context, method, path string, body, result any) error {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, cloudflareAPI+path, bytes.NewReader(payload))
	if err != nil {
		return errors.New("create Cloudflare API request")
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := providerHTTP(ctx, p.client, req, "Cloudflare")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if method == http.MethodDelete && resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Cloudflare API returned HTTP %d", resp.StatusCode)
	}
	var response struct {
		Success bool
		Result  json.RawMessage
	}
	b, err := readLimited(resp.Body, 1<<20)
	if err != nil || json.Unmarshal(b, &response) != nil || !response.Success {
		return errors.New("Cloudflare API returned an unsuccessful response")
	}
	if result != nil && json.Unmarshal(response.Result, result) != nil {
		return errors.New("invalid Cloudflare API result")
	}
	return nil
}
