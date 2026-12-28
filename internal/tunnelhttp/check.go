package tunnelhttp

import (
	"errors"
	"net/http"
)

// CheckClient rejects clients that can fall back to the host's HTTP transport.
func CheckClient(client *http.Client) error {
	if client == nil || client.Transport == nil || client.Transport == http.DefaultTransport {
		return errors.New("a tunnel HTTP client with an explicit transport is required")
	}
	return nil
}
