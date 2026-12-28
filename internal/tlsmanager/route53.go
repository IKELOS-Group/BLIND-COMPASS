package tlsmanager

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const route53Version = "2013-04-01"

type route53 struct {
	client               *http.Client
	endpoint, region     string
	accessKey, secretKey string
}

func newRoute53(client *http.Client, values map[string]string) (*route53, error) {
	zone := strings.TrimPrefix(strings.TrimPrefix(values["AWS_HOSTED_ZONE_ID"], "/"), "hostedzone/")
	key, region := values["AWS_ACCESS_KEY_ID"], values["AWS_REGION"]
	if region == "" {
		region = "us-east-1"
	}
	if !validIdentifier(zone) || !validIdentifier(key) || !validIdentifier(region) {
		return nil, errors.New("invalid Route 53 hosted zone ID, access key ID or region")
	}
	host := "route53.amazonaws.com"
	if strings.HasPrefix(region, "cn-") {
		host += ".cn"
	}
	return &route53{
		client: client, endpoint: "https://" + host + "/" + route53Version + "/hostedzone/" + zone + "/rrset",
		region: region, accessKey: key, secretKey: values["AWS_SECRET_ACCESS_KEY"],
	}, nil
}

type route53Set struct {
	Name          string
	Type          string
	Identifier    string `xml:"SetIdentifier,omitempty"`
	TTL           uint32
	Values        []string `xml:"ResourceRecords>ResourceRecord>Value"`
	HealthCheckID string   `xml:"HealthCheckId,omitempty"`
}

type route53Change struct {
	Action string
	Set    route53Set `xml:"ResourceRecordSet"`
}

func (p *route53) present(ctx context.Context, name, value string) (cleanupTXT, error) {
	value = strconv.Quote(value)
	before, err := p.recordSet(ctx, name)
	if err != nil {
		return nil, err
	}
	if slices.Contains(before.Values, value) {
		return nil, nil
	}
	after := before
	after.Values = append(slices.Clone(before.Values), value)
	remove := func(ctx context.Context) error {
		current, err := p.recordSet(ctx, name)
		if err != nil {
			return err
		}
		i := slices.Index(current.Values, value)
		if i < 0 {
			return nil
		}
		updated := current
		updated.Values = slices.Delete(slices.Clone(current.Values), i, i+1)
		return p.replace(ctx, current, updated)
	}
	return remove, p.replace(ctx, before, after)
}

func (p *route53) recordSet(ctx context.Context, name string) (route53Set, error) {
	query := url.Values{"name": {name}, "type": {"TXT"}, "maxitems": {"1"}}
	var response struct {
		Sets []route53Set `xml:"ResourceRecordSets>ResourceRecordSet"`
	}
	if err := p.request(ctx, http.MethodGet, "?"+query.Encode(), nil, &response); err != nil {
		return route53Set{}, err
	}
	for _, set := range response.Sets {
		if strings.EqualFold(set.Name, name) && set.Type == "TXT" {
			if set.Identifier != "" || len(set.Values) == 0 {
				return route53Set{}, errors.New("Route 53 ACME challenge requires a simple TXT record set")
			}
			return set, nil
		}
	}
	return route53Set{Name: name, Type: "TXT", TTL: 60}, nil
}

func (p *route53) replace(ctx context.Context, before, after route53Set) error {
	// An exact DELETE guards against overwriting a TXT value changed after our read.
	var changes []route53Change
	if len(before.Values) != 0 {
		changes = append(changes, route53Change{Action: "DELETE", Set: before})
	}
	if len(after.Values) != 0 {
		changes = append(changes, route53Change{Action: "CREATE", Set: after})
	}
	body, err := xml.Marshal(struct {
		XMLName xml.Name        `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
		Changes []route53Change `xml:"ChangeBatch>Changes>Change"`
	}{Changes: changes})
	if err != nil {
		return err
	}
	return p.request(ctx, http.MethodPost, "", body, nil)
}

func (p *route53) request(ctx context.Context, method, suffix string, payload []byte, result any) error {
	req, err := http.NewRequestWithContext(ctx, method, p.endpoint+suffix, bytes.NewReader(payload))
	if err != nil {
		return errors.New("create Route 53 API request")
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/xml")
	}
	p.sign(req, payload, time.Now().UTC())
	resp, err := providerHTTP(ctx, p.client, req, "Route 53")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Route 53 API returned HTTP %d", resp.StatusCode)
	}
	if result != nil {
		b, err := readLimited(resp.Body, 1<<20)
		if err != nil || xml.Unmarshal(b, result) != nil {
			return errors.New("invalid Route 53 API result")
		}
	}
	return nil
}

func (p *route53) sign(req *http.Request, payload []byte, now time.Time) {
	date, stamp := now.Format("20060102"), now.Format("20060102T150405Z")
	payloadHash := hexSHA256(payload)
	headers := "host:" + req.URL.Host + "\nx-amz-content-sha256:" + payloadHash + "\nx-amz-date:" + stamp + "\n"
	signed := "host;x-amz-content-sha256;x-amz-date"
	if contentType := req.Header.Get("Content-Type"); contentType != "" {
		headers = "content-type:" + contentType + "\n" + headers
		signed = "content-type;" + signed
	}
	canonical := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery, headers, signed, payloadHash}, "\n")
	scope := date + "/" + p.region + "/route53/aws4_request"
	const algorithm = "AWS4-HMAC-SHA256"
	toSign := strings.Join([]string{algorithm, stamp, scope, hexSHA256([]byte(canonical))}, "\n")
	key := hmacSHA256([]byte("AWS4"+p.secretKey), date)
	key = hmacSHA256(key, p.region)
	key = hmacSHA256(key, "route53")
	key = hmacSHA256(key, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(key, toSign))

	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("Authorization", algorithm+" Credential="+p.accessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, s string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(s))
	return mac.Sum(nil)
}
