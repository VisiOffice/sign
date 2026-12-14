// Package drive copies immutable finished PDFs to their sender's VisiOffice Drive.
package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/config"
)

// Client speaks the Drive apps/files API. It never follows redirects with a document.
type Client struct {
	cfg  config.Drive
	http *http.Client
}

func NewClient(cfg config.Drive, h *http.Client) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if h == nil {
		h = http.DefaultClient
	}
	timeout := h.Timeout
	if timeout == 0 {
		timeout = time.Minute
	}
	return &Client{cfg: cfg, http: &http.Client{
		Transport: h.Transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// File is the metadata for a locked copy.
type File struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Locked    bool      `json:"locked"`
	CreatedAt time.Time `json:"created_at,omitzero"`
}

// apiError contains only local codes, safe for job logs and the status API.
type apiError struct {
	code  string
	retry bool
}

func (e apiError) Error() string { return e.code }

var (
	errNetwork  = apiError{"network_error", true}
	errResponse = apiError{"invalid_response", false}
)

func (c *Client) request(ctx context.Context, method, suffix, sub string, q url.Values, data []byte, sha string) (*http.Response, error) {
	if sub == "" {
		return nil, errors.New("missing_subject")
	}
	q.Set("sub", sub)
	endpoint := strings.TrimRight(c.cfg.URL, "/") + "/api/apps/files" + suffix + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("invalid_request")
	}
	req.SetBasicAuth(c.cfg.ClientID.Reveal(), c.cfg.ClientSecret.Reveal())
	if method == http.MethodPut {
		req.Header.Set("Content-Type", "application/pdf")
		req.Header.Set("X-Content-SHA256", sha)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errNetwork
	}
	if resp.StatusCode == http.StatusOK || (method == http.MethodPut && resp.StatusCode == http.StatusCreated) {
		return resp, nil
	}
	defer resp.Body.Close()
	// Drive answers {"error":{"code":...}}. Only codes from this list are kept, so a remote
	// message never reaches our database or logs; anything else is recorded by status.
	code := "http_" + strconv.Itoa(resp.StatusCode)
	var body struct{ Error struct{ Code string } }
	if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&body) == nil && knownCodes[body.Error.Code] {
		code = body.Error.Code
	}
	return nil, apiError{code, resp.StatusCode >= 500 && resp.StatusCode < 600}
}

// knownCodes are the Drive service API error codes VisiSign understands. A 404 without
// no_account (for example the API switched off) stays http_404: a configuration problem,
// not a missing account.
var knownCodes = map[string]bool{
	"no_account": true, "exists": true, "path_conflict": true, "too_large": true,
	"hash_mismatch": true, "rejected": true, "quota_exceeded": true, "invalid_path": true,
	"invalid_sha256": true, "unauthorized": true, "forbidden": true, "not_found": true,
	"unavailable": true, "storage_unavailable": true, "internal": true,
}

// Put creates a locked file, or returns the existing locked copy of the same bytes.
func (c *Client) Put(ctx context.Context, sub, path, sha string, data []byte) (File, error) {
	resp, err := c.request(ctx, http.MethodPut, "", sub, url.Values{"path": {path}}, data, sha)
	if err != nil {
		return File{}, err
	}
	file, err := readFile(resp)
	if err == nil && (file.Path != path || file.SHA256 != sha || file.Size != int64(len(data))) {
		return File{}, errResponse
	}
	return file, err
}

func readFile(resp *http.Response) (File, error) {
	defer resp.Body.Close()
	const maxMetadata = 64 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadata+1))
	if err != nil {
		return File{}, errNetwork
	}
	f := File{Size: -1}
	if len(b) > maxMetadata || json.Unmarshal(b, &f) != nil || f.ID == "" || f.Path == "" || !f.Locked || f.Size < 0 || len(f.SHA256) != 64 {
		return File{}, errResponse
	}
	if _, err := hex.DecodeString(f.SHA256); err != nil {
		return File{}, errResponse
	}
	return f, nil
}

func (c *Client) lookup(ctx context.Context, sub, id, suffix string) (*http.Response, error) {
	if id == "" || id == "." || id == ".." {
		return nil, errors.New("invalid_file_id")
	}
	return c.request(ctx, http.MethodGet, "/"+url.PathEscape(id)+suffix, sub, url.Values{}, nil, "")
}

// Meta reads metadata for the given subject's file.
func (c *Client) Meta(ctx context.Context, sub, id string) (File, error) {
	resp, err := c.lookup(ctx, sub, id, "/meta")
	if err != nil {
		return File{}, err
	}
	f, err := readFile(resp)
	if err == nil && (f.ID != id || f.CreatedAt.IsZero()) {
		return File{}, errResponse
	}
	return f, err
}

// Get reads the bytes and verifies Drive's X-Content-SHA256 before returning them.
func (c *Client) Get(ctx context.Context, sub, id string) ([]byte, error) {
	resp, err := c.lookup(ctx, sub, id, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, errNetwork
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != resp.Header.Get("X-Content-SHA256") {
		return nil, apiError{"hash_mismatch", false}
	}
	return b, nil
}
