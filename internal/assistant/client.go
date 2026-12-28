package assistant

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"blind-compass/internal/model"
)

// Fixed-vocabulary last_error values exposed by GET /api/v1/assistant/status.
const (
	StatusErrUnreachable   = "unreachable"
	StatusErrRefusedKey    = "refused the key"
	StatusErrTimedOut      = "timed out"
	StatusErrBadResponse   = "bad response"
	StatusErrHostNotInZone = "name not in a local zone"
)

var (
	errHostNotInLocalZone = errors.New("host not in local zone")
	errNonLoopbackHTTP    = errors.New("http refused for non-loopback address")
)

type requestCancelKey struct{}

// bindRequestCancel ties a transport dial/handshake context (which net/http
// detaches via context.WithoutCancel) back to the originating request context
// so abandoned dials and TLS handshakes are torn down immediately on cancel or timeout.
func bindRequestCancel(dialCtx context.Context) (context.Context, context.CancelFunc) {
	reqCtx, ok := dialCtx.Value(requestCancelKey{}).(context.Context)
	if !ok || reqCtx == nil {
		return dialCtx, func() {}
	}
	ctx, cancel := context.WithCancel(dialCtx)
	stop := context.AfterFunc(reqCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

type clientError struct {
	status  string
	message string
}

func (e *clientError) Error() string { return e.message }

type chatRequest struct {
	Model       string           `json:"model"`
	Messages    []chatMessage    `json:"messages"`
	Tools       []toolDefinition `json:"tools,omitempty"`
	ToolChoice  string           `json:"tool_choice,omitempty"`
	Temperature *float64         `json:"temperature,omitempty"`
	MaxTokens   int              `json:"max_tokens,omitempty"`
	Stream      bool             `json:"stream"`
}

type chatMessage struct {
	Role       string     `json:"role"`
	Content    *string    `json:"content"`
	ToolCalls  []toolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	Name       string     `json:"name,omitempty"`
}

type toolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function toolFunction `json:"function"`
}

type toolFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type chatResponse struct {
	Choices []struct {
		Message      chatMessage `json:"message"`
		FinishReason string      `json:"finish_reason"`
	} `json:"choices"`
}

type modelClient struct {
	endpoint         string
	model            string
	apiKey           string
	maxAnswerTokens  int
	maxResponseBytes int64
	http             *http.Client
	transport        *http.Transport
}

func newModelClient(
	cfg model.AssistantConfig,
	vault model.SecretVault,
	resolveLocal LocalResolver,
	dialTimeout time.Duration,
	tlsHandshakeTimeout time.Duration,
	responseHeaderTimeout time.Duration,
	maxResponseBytes int64,
) (*modelClient, error) {
	if !model.ValidAssistantURL(cfg.URL) {
		return nil, errors.New("invalid Assistant URL")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, errors.New("invalid Assistant URL")
	}
	endpoint := *u
	endpoint.Path = strings.TrimRight(u.Path, "/") + "/chat/completions"

	urlHost := u.Hostname()
	urlPort := u.Port()
	if urlPort == "" {
		if u.Scheme == "https" {
			urlPort = "443"
		} else {
			urlPort = "80"
		}
	}
	isHTTP := u.Scheme == "http"

	var staticAddr *netip.Addr
	dialPort := urlPort
	if cfg.Address != "" {
		addr, port, hasPort, ok := model.ParseAssistantAddress(cfg.Address)
		if !ok {
			return nil, errors.New("invalid Assistant address")
		}
		if isHTTP && !addr.IsLoopback() {
			return nil, errNonLoopbackHTTP
		}
		staticAddr = &addr
		if hasPort {
			dialPort = strconv.Itoa(int(port))
		}
	} else if addr, err := netip.ParseAddr(urlHost); err == nil {
		a := addr.Unmap()
		if isHTTP && !a.IsLoopback() {
			return nil, errNonLoopbackHTTP
		}
		staticAddr = &a
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: urlHost,
	}
	if cfg.CAPEM != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, errors.New("invalid Assistant CA certificate")
		}
		tlsCfg.RootCAs = roots
	}

	var apiKey string
	if cfg.APIKey != "" {
		if cfg.APIKey.IsSealed() {
			if vault == nil {
				return nil, errors.New("cannot open Assistant API key without vault")
			}
			plain, err := vault.Open(cfg.APIKey, model.AADAssistantAPIKey)
			if err != nil {
				clear(plain)
				return nil, errors.New("cannot open Assistant API key")
			}
			apiKey = string(plain)
			clear(plain)
		} else if cfg.APIKey.IsPlaintext() {
			apiKey = string(cfg.APIKey)
		} else {
			return nil, errors.New("Assistant API key is redacted")
		}
	}

	dialer := &net.Dialer{Timeout: dialTimeout}
	dialRaw := func(ctx context.Context, network string) (net.Conn, error) {
		var addrs []netip.Addr
		if staticAddr != nil {
			addrs = []netip.Addr{*staticAddr}
		} else {
			if resolveLocal != nil {
				addrs = resolveLocal(urlHost)
			}
			if len(addrs) == 0 {
				return nil, errHostNotInLocalZone
			}
		}
		var lastErr error
		for _, ip := range addrs {
			ip = ip.Unmap()
			if isHTTP && !ip.IsLoopback() {
				return nil, errNonLoopbackHTTP
			}
			target := net.JoinHostPort(ip.String(), dialPort)
			conn, err := dialer.DialContext(ctx, network, target)
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, lastErr
	}

	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			ctx, cancel := bindRequestCancel(dialCtx)
			defer cancel()
			return dialRaw(ctx, network)
		},
		DialTLSContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			ctx, cancel := bindRequestCancel(dialCtx)
			defer cancel()
			rawConn, err := dialRaw(ctx, network)
			if err != nil {
				return nil, err
			}
			hsCtx, hsCancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
			defer hsCancel()
			tlsConn := tls.Client(rawConn, tlsCfg.Clone())
			if err := tlsConn.HandshakeContext(hsCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		IdleConnTimeout:       60 * time.Second,
		MaxConnsPerHost:       4,
		MaxIdleConns:          4,
	}

	return &modelClient{
		endpoint:         endpoint.String(),
		model:            cfg.Model,
		apiKey:           apiKey,
		maxAnswerTokens:  cfg.MaxAnswerTokens,
		maxResponseBytes: maxResponseBytes,
		transport:        transport,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *modelClient) close() {
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func (c *modelClient) complete(ctx context.Context, payload chatRequest) (chatMessage, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return chatMessage{}, &clientError{status: StatusErrBadResponse, message: "cannot encode model request"}
	}
	reqCtx := context.WithValue(ctx, requestCancelKey{}, ctx)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return chatMessage{}, &clientError{status: StatusErrUnreachable, message: "cannot create model request"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return chatMessage{}, classifyTransportError(ctx, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return chatMessage{}, &clientError{status: StatusErrBadResponse, message: "model server returned a redirect"}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return chatMessage{}, &clientError{status: StatusErrRefusedKey, message: "model server refused the key"}
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return chatMessage{}, &clientError{status: StatusErrBadResponse, message: "model server returned a bad response"}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return chatMessage{}, context.Canceled
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return chatMessage{}, &clientError{status: StatusErrTimedOut, message: "request timed out"}
		}
		return chatMessage{}, &clientError{status: StatusErrBadResponse, message: "model server returned a bad response"}
	}
	if int64(len(data)) > c.maxResponseBytes {
		return chatMessage{}, &clientError{status: StatusErrBadResponse, message: "model server response exceeded size limit"}
	}

	var parsed chatResponse
	if err := json.Unmarshal(data, &parsed); err != nil || len(parsed.Choices) == 0 {
		return chatMessage{}, &clientError{status: StatusErrBadResponse, message: "model server returned a bad response"}
	}
	return parsed.Choices[0].Message, nil
}

// classifyTransportError maps transport failures strictly to fixed-vocabulary
// errors so keys, URLs, or upstream text can never appear in errors or logs.
func classifyTransportError(ctx context.Context, err error) error {
	if errors.Is(err, errHostNotInLocalZone) {
		return &clientError{
			status:  StatusErrHostNotInZone,
			message: "model host is not in a local zone; set address or add the name to a local zone",
		}
	}
	if errors.Is(err, errNonLoopbackHTTP) {
		return &clientError{
			status:  StatusErrUnreachable,
			message: "HTTP is only allowed for loopback addresses",
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return &clientError{status: StatusErrTimedOut, message: "request timed out"}
	}
	var (
		unknownAuth x509.UnknownAuthorityError
		hostErr     x509.HostnameError
		certInv     x509.CertificateInvalidError
		verifyErr   *tls.CertificateVerificationError
	)
	if errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certInv) || errors.As(err, &verifyErr) {
		return &clientError{status: StatusErrUnreachable, message: "model server TLS verification failed"}
	}
	return &clientError{status: StatusErrUnreachable, message: "model server is unreachable"}
}
