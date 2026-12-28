package dohdot

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"blind-compass/internal/model"

	"github.com/miekg/dns"
)

const (
	dnsMediaType = "application/dns-message"
	dnsQueryPath = "/dns-query"
)

func (s *Server) serveDoH(name string, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != dnsQueryPath {
		http.NotFound(w, r)
		return
	}
	select {
	case s.queries <- struct{}{}:
		defer func() { <-s.queries }()
	default:
		http.Error(w, "DNS query limit reached", http.StatusServiceUnavailable)
		return
	}
	wire, status := readDoHQuery(w, r)
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	q, err := unpackQuery(wire)
	if err != nil {
		http.Error(w, "invalid DNS message", http.StatusBadRequest)
		return
	}
	pad := responsePadding(q)
	ctx, cancel := context.WithTimeout(r.Context(), s.opts.QueryTimeout)
	defer cancel()
	reply, _ := s.opts.Handler.Handle(ctx, model.QueryRequest{
		Msg: q, Listener: name, Client: clientIP(r.RemoteAddr), Transport: string(model.ProtoDoH),
	})
	if reply == nil {
		http.Error(w, "DNS query forbidden", http.StatusForbidden)
		return
	}
	wire, err = packResponse(reply, pad)
	if err != nil {
		http.Error(w, "invalid DNS response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", dnsMediaType)
	w.Header().Set("Cache-Control", cacheControl(reply))
	_, _ = w.Write(wire)
}

func readDoHQuery(w http.ResponseWriter, r *http.Request) ([]byte, int) {
	switch r.Method {
	case http.MethodGet:
		encoding := base64.RawURLEncoding.Strict()
		if len(r.URL.RawQuery) > 3*encoding.EncodedLen(dns.MaxMsgSize)+len("dns=") {
			return nil, http.StatusRequestEntityTooLarge
		}
		params, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(params["dns"]) != 1 {
			return nil, http.StatusBadRequest
		}
		encoded := params["dns"][0]
		if len(encoded) > encoding.EncodedLen(dns.MaxMsgSize) {
			return nil, http.StatusRequestEntityTooLarge
		}
		wire, err := encoding.DecodeString(encoded)
		if err != nil || strings.ContainsAny(encoded, "\r\n") {
			return nil, http.StatusBadRequest
		}
		return wire, 0
	case http.MethodPost:
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != dnsMediaType {
			return nil, http.StatusUnsupportedMediaType
		}
		if r.ContentLength > dns.MaxMsgSize {
			return nil, http.StatusRequestEntityTooLarge
		}
		body := http.MaxBytesReader(w, r.Body, dns.MaxMsgSize)
		defer body.Close()
		wire, err := io.ReadAll(body)
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, http.StatusRequestEntityTooLarge
		}
		if err != nil {
			return nil, http.StatusBadRequest
		}
		return wire, 0
	default:
		w.Header().Set("Allow", "GET, POST")
		return nil, http.StatusMethodNotAllowed
	}
}

func cacheControl(reply *dns.Msg) string {
	if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return "no-store"
	}
	var ttl uint32
	found := false
	addTTL := func(value uint32) {
		if !found || value < ttl {
			ttl, found = value, true
		}
	}
	for _, rr := range reply.Answer {
		addTTL(rr.Header().Ttl)
	}
	if !found || reply.Rcode == dns.RcodeNameError {
		for _, rr := range reply.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				addTTL(min(soa.Hdr.Ttl, soa.Minttl))
			}
		}
	}
	// The pipeline can return different data for different client views.
	return fmt.Sprintf("private, max-age=%d", ttl)
}
