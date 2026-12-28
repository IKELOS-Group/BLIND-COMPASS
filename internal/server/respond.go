package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"blind-compass/internal/model"
)

const maxBody = 4 << 20

type fieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

type errorBody struct {
	Error  string       `json:"error"`
	Fields []fieldError `json:"fields,omitempty"`
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func ok(w http.ResponseWriter, v any) { reply(w, http.StatusOK, v) }

func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, errorBody{Error: msg})
}

// list keeps empty JSON arrays from becoming null.
func list[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func readBody(w http.ResponseWriter, r *http.Request, types ...string) ([]byte, bool) {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if !slices.Contains(types, ct) {
		fail(w, http.StatusUnsupportedMediaType, "Content-Type must be "+types[0])
		return nil, false
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			fail(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			fail(w, http.StatusBadRequest, "cannot read request body")
		}
		return nil, false
	}
	return data, true
}

// strict decodes exactly one JSON value and rejects unknown fields.
func strict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if string(bytes.TrimSpace(data)) == "null" {
		return errors.New("body must not be null")
	}
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("body must contain one JSON value")
	}
	return nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	data, ok := readBody(w, r, "application/json", "application/merge-patch+json")
	if !ok {
		return false
	}
	if err := strict(data, v); err != nil {
		fail(w, http.StatusBadRequest, "invalid request: "+scrub(err.Error()))
		return false
	}
	return true
}

var (
	quoted  = regexp.MustCompile("`[^`]*`")
	keyLike = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}|-----BEGIN[\s\S]*`)
)

// scrub removes anything from a parser error that could be an echoed secret.
func scrub(msg string) string {
	return keyLike.ReplaceAllString(quoted.ReplaceAllString(msg, "value"), "[removed]")
}

// storeError maps ConfigStore errors. Joined errors are validation problems
// ("path: message"); anything else is internal and is not shown to the client.
func (s *Server) storeError(w http.ResponseWriter, err error) {
	if errors.Is(err, model.ErrAuthAdmission) {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	if errors.Is(err, model.ErrRevisionConflict) {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	joined, isValidation := err.(interface{ Unwrap() []error })
	if !isValidation {
		s.log.Error("config store", "error", err)
		fail(w, http.StatusInternalServerError, "configuration store error")
		return
	}
	body := errorBody{Error: "validation failed"}
	for _, e := range joined.Unwrap() {
		path, msg, _ := strings.Cut(e.Error(), ": ")
		body.Fields = append(body.Fields, fieldError{Path: path, Message: msg})
	}
	reply(w, http.StatusUnprocessableEntity, body)
}

func etag(rev int64) string { return `"` + strconv.FormatInt(rev, 10) + `"` }

// ifMatch returns 0 when the header is absent and -1 when it is malformed.
func ifMatch(r *http.Request) int64 {
	h := r.Header.Get("If-Match")
	if h == "" {
		return 0
	}
	n, err := strconv.ParseInt(strings.Trim(h, `"`), 10, 64)
	if err != nil || n <= 0 {
		return -1
	}
	return n
}

// extend lifts the write deadline for slow operations.
func extend(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}
