package oidc

import (
	"crypto/x509"
	"net/http"
	"testing"

	"blind-compass/internal/oidc/oidctest"
)

func TestConfiguredRootsAreExclusive(t *testing.T) {
	p := oidctest.New(t)
	r := p.Realm(false)
	client, err := newClient(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	want := x509.NewCertPool()
	want.AppendCertsFromPEM([]byte(r.CAPEM))
	if actual := client.http.Transport.(*http.Transport).TLSClientConfig.RootCAs; actual == nil || !actual.Equal(want) {
		t.Fatal("transport trusts roots outside ca_pem")
	}
	r.CAPEM = ""
	client, err = newClient(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if actual := client.http.Transport.(*http.Transport).TLSClientConfig.RootCAs; actual != nil {
		t.Fatal("realm without ca_pem cannot use system roots")
	}
}
