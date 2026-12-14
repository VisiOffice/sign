// Package config loads settings from visisign.toml and VISISIGN_* environment variables.
//
// Order: built-in defaults, then the TOML file (if any), then the environment. Every key can be
// set as an environment variable named VISISIGN_ + the key in upper case with dots as
// underscores, e.g. storage.backend → VISISIGN_STORAGE_BACKEND. Lists are comma separated.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"
)

// EnvPrefix starts every environment variable that sets a key.
const EnvPrefix = "VISISIGN_"

// DefaultPath is the config file read when no path is given.
const DefaultPath = "visisign.toml"

// Secret is a string that is never printed or logged. Use Reveal to get the value.
type Secret string

const redacted = "[redacted]"

// Reveal returns the secret value. Call it only where the value is used, never to log it.
func (s Secret) Reveal() string { return string(s) }

// String hides the value.
func (s Secret) String() string {
	if s == "" {
		return ""
	}
	return redacted
}

// GoString hides the value from %#v.
func (s Secret) GoString() string { return strconv.Quote(s.String()) }

// LogValue hides the value from log/slog.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.String()) }

// MarshalText hides the value from encoders (JSON, TOML).
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Config is every setting. Field tags name the TOML key; the env name is derived from it.
type Config struct {
	BaseURL     string `toml:"base_url"`
	Addr        string `toml:"addr"`
	DatabaseURL string `toml:"database_url"`
	// LogLevel is debug, info, warn or error.
	LogLevel string `toml:"log_level"`

	Server   Server   `toml:"server"`
	Storage  Storage  `toml:"storage"`
	Drive    Drive    `toml:"drive"`
	Auth     Auth     `toml:"auth"`
	Mail     Mail     `toml:"mail"`
	Session  Session  `toml:"session"`
	Seal     Seal     `toml:"seal"`
	LTV      LTV      `toml:"ltv"`
	Jobs     Jobs     `toml:"jobs"`
	Webhooks Webhooks `toml:"webhooks"`
}

// Server configures the HTTP server.
type Server struct {
	// TrustedProxies lists the reverse proxies (CIDRs or single IPs) whose X-Forwarded-For
	// header is believed. Empty: the client IP is the connection's address.
	TrustedProxies []string `toml:"trusted_proxies"`
}

// Storage selects and configures the file storage backend.
type Storage struct {
	// Backend is disk, s3 or drive.
	Backend string `toml:"backend"`
	// Path is the directory for the disk backend.
	Path string `toml:"path"`

	// S3-compatible settings.
	Endpoint        string `toml:"endpoint"`
	Bucket          string `toml:"bucket"`
	Region          string `toml:"region"`
	AccessKeyID     Secret `toml:"access_key_id"`
	SecretAccessKey Secret `toml:"secret_access_key"`
	// PathStyle uses https://endpoint/bucket/key addressing (MinIO and most self-hosted S3).
	PathStyle bool `toml:"path_style"`
	// Lock selects the required S3 protection. Required for S3, omitted for disk.
	Lock string `toml:"lock"`
	// LockMode is governance or compliance for finished files in object-lock mode.
	LockMode string `toml:"lock_mode"`
	// LockRetention is how long Object Lock retention lasts.
	LockRetention time.Duration `toml:"lock_retention"`
}

// Drive configures locked copies of completed documents in the sender's Drive.
type Drive struct {
	Enabled      bool   `toml:"enabled"`
	URL          string `toml:"url"`
	ClientID     Secret `toml:"client_id"`
	ClientSecret Secret `toml:"client_secret"`
	Folder       string `toml:"folder"`
}

// Validate checks the destination and credentials used for Drive requests.
func (d Drive) Validate() error {
	u, err := url.Parse(d.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(d.URL, "#") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && isLocalhost(u.Hostname()))) {
		return errors.New("drive.url must be an https base URL (http only for localhost)")
	}
	if strings.TrimSpace(d.ClientID.Reveal()) == "" || strings.Contains(d.ClientID.Reveal(), ":") || d.ClientSecret == "" {
		return errors.New("drive.client_id and drive.client_secret must be valid HTTP Basic credentials")
	}
	// Drive only accepts app files inside VisiSign/ (subfolders allowed).
	if (d.Folder != "VisiSign" && !strings.HasPrefix(d.Folder, "VisiSign/")) || !fs.ValidPath(d.Folder) ||
		strings.Contains(d.Folder, `\`) || strings.IndexFunc(d.Folder, unicode.IsControl) >= 0 {
		return errors.New("drive.folder must be VisiSign or a folder inside it (Drive only accepts app files there), without control characters or dot segments")
	}
	return nil
}

// Auth configures sign-in.
type Auth struct {
	Builtin bool `toml:"builtin"`
	OIDC    OIDC `toml:"oidc"`
}

// OIDC configures an external OpenID Connect provider. It is on when Issuer is set.
type OIDC struct {
	Issuer         string   `toml:"issuer"`
	ClientID       string   `toml:"client_id"`
	ClientSecret   Secret   `toml:"client_secret"`
	AllowedDomains []string `toml:"allowed_domains"`
	// NewUsers says who may sign in with an OIDC identity VisiSign has not seen before:
	// "invite" (default) admits only someone with a pending invite to the same verified email;
	// "open" admits anyone the provider (and AllowedDomains) accepts, in a new organisation.
	NewUsers string `toml:"new_users"`
	// Name is shown on the sign-in button; default is the issuer's host.
	Name string `toml:"name"`
}

// Enabled reports whether an OIDC provider is configured.
func (o OIDC) Enabled() bool { return o.Issuer != "" }

// Mail configures outgoing mail. It is on when SMTPHost is set.
type Mail struct {
	From         string `toml:"from"`
	SMTPHost     string `toml:"smtp_host"`
	SMTPPort     int    `toml:"smtp_port"`
	SMTPUser     string `toml:"smtp_user"`
	SMTPPassword Secret `toml:"smtp_password"`
}

// Keep the SMTP username usable by the mail transport while hiding the credential ID in logs.
type printableMail Mail

func (m Mail) forLog() printableMail {
	m.SMTPUser = Secret(m.SMTPUser).String()
	return printableMail(m)
}

func (m Mail) String() string       { return fmt.Sprint(m.forLog()) }
func (m Mail) GoString() string     { return fmt.Sprintf("%#v", m.forLog()) }
func (m Mail) LogValue() slog.Value { return slog.AnyValue(m.forLog()) }

// Session sets signed-in session limits.
type Session struct {
	Idle     time.Duration `toml:"idle"`
	Absolute time.Duration `toml:"absolute"`
}

// Seal configures the optional PAdES seal. It is on when Cert is set.
type Seal struct {
	Cert   string `toml:"cert"`
	Key    string `toml:"key"`
	TSAURL string `toml:"tsa_url"`
	Level  string `toml:"level"`
}

// LTV configures renewal of archive timestamps on completed documents.
type LTV struct {
	Enabled       bool          `toml:"enabled"`
	RenewalWindow time.Duration `toml:"renewal_window"`
	ImprintHash   string        `toml:"imprint_hash"`
}

// Webhooks configures how long to keep completed delivery history.
type Webhooks struct {
	Retention time.Duration `toml:"retention"`
}

// Jobs configures the background job queue.
type Jobs struct {
	// Workers is the number of concurrent workers on Postgres. SQLite always uses one.
	Workers int `toml:"workers"`
}

// Default returns the built-in defaults. They run a local instance with no config file:
// SQLite and files under ./data.
func Default() Config {
	return Config{
		BaseURL:     "http://localhost:8080",
		Addr:        ":8080",
		DatabaseURL: "sqlite://data/visisign.db",
		LogLevel:    "info",
		Storage: Storage{
			Backend:       "disk",
			Path:          "data/files",
			LockMode:      "governance",
			LockRetention: 10 * 365 * 24 * time.Hour,
		},
		Drive:    Drive{Folder: "VisiSign"},
		Auth:     Auth{Builtin: true, OIDC: OIDC{NewUsers: "invite"}},
		Mail:     Mail{SMTPPort: 587},
		Session:  Session{Idle: 7 * 24 * time.Hour, Absolute: 30 * 24 * time.Hour},
		LTV:      LTV{RenewalWindow: 365 * 24 * time.Hour, ImprintHash: "sha256"},
		Seal:     Seal{Level: "B-T"},
		Jobs:     Jobs{Workers: 4},
		Webhooks: Webhooks{Retention: 30 * 24 * time.Hour},
	}
}

// Load reads defaults, then the TOML file at path, then the environment (environ is in
// os.Environ form). A missing file is fine unless required is true. Unknown TOML keys are an
// error; unknown VISISIGN_* variables are returned as warnings. Load does not call Validate.
func Load(path string, required bool, environ []string) (*Config, []string, error) {
	cfg := Default()
	if path == "" {
		path = DefaultPath
	}
	md, err := toml.DecodeFile(path, &cfg)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !required:
		cfg = Default()
	case err != nil:
		return nil, nil, fmt.Errorf("reading %s: %w", path, err)
	default:
		if extra := md.Undecoded(); len(extra) > 0 {
			keys := make([]string, len(extra))
			for i, k := range extra {
				keys[i] = k.String()
			}
			return nil, nil, fmt.Errorf("reading %s: unknown keys: %s", path, strings.Join(keys, ", "))
		}
	}
	warnings, err := applyEnv(&cfg, environ)
	if err != nil {
		return nil, nil, err
	}
	return &cfg, warnings, nil
}

// envNotKeys are VISISIGN_* variables that are not config keys.
var envNotKeys = []string{"VISISIGN_CONFIG", "VISISIGN_TEST_"}

func applyEnv(cfg *Config, environ []string) ([]string, error) {
	fields := map[string]field{}
	collect(reflect.ValueOf(cfg).Elem(), "", fields)

	var warnings []string
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, EnvPrefix) {
			continue
		}
		f, known := fields[name]
		if !known {
			if !slices.ContainsFunc(envNotKeys, func(p string) bool { return strings.HasPrefix(name, p) }) {
				warnings = append(warnings, fmt.Sprintf("unknown environment variable %s ignored", name))
			}
			continue
		}
		if err := setFromString(f.v, value); err != nil {
			// Never echo the value: it may be a secret.
			return nil, fmt.Errorf("environment variable %s (%s): %w", name, f.key, err)
		}
	}
	return warnings, nil
}

type field struct {
	key string
	v   reflect.Value
}

// collect maps env names to settable leaf fields.
func collect(v reflect.Value, prefix string, out map[string]field) {
	t := v.Type()
	for i := range t.NumField() {
		sf := t.Field(i)
		tag := sf.Tag.Get("toml")
		if tag == "" || tag == "-" {
			continue
		}
		key := tag
		if prefix != "" {
			key = prefix + "." + tag
		}
		fv := v.Field(i)
		if fv.Kind() == reflect.Struct {
			collect(fv, key, out)
			continue
		}
		out[EnvName(key)] = field{key: key, v: fv}
	}
}

// EnvName returns the environment variable for a key, e.g. storage.backend → VISISIGN_STORAGE_BACKEND.
func EnvName(key string) string {
	return EnvPrefix + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

var durationType = reflect.TypeFor[time.Duration]()

func setFromString(v reflect.Value, s string) error {
	if v.Type() == durationType {
		d, err := time.ParseDuration(strings.TrimSpace(s))
		if err != nil {
			return errors.New(`not a duration (e.g. "90m", "24h")`)
		}
		v.SetInt(int64(d))
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Bool:
		b, err := strconv.ParseBool(strings.TrimSpace(s))
		if err != nil {
			return errors.New("not a boolean (true or false)")
		}
		v.SetBool(b)
	case reflect.Int:
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return errors.New("not an integer")
		}
		v.SetInt(int64(n))
	case reflect.Slice:
		var items []string
		for p := range strings.SplitSeq(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				items = append(items, p)
			}
		}
		v.Set(reflect.ValueOf(items))
	default:
		return fmt.Errorf("unsupported type %s", v.Type())
	}
	return nil
}

// Validate checks the settings and returns every problem found, joined.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if u, err := url.Parse(c.BaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		bad("base_url must be an absolute http(s) URL with no path, e.g. https://sign.example.com")
	}
	if c.Addr == "" {
		bad("addr must be set, e.g. :8080")
	}
	switch {
	case strings.HasPrefix(c.DatabaseURL, "sqlite://"):
		if strings.TrimPrefix(c.DatabaseURL, "sqlite://") == "" {
			bad("database_url: sqlite:// needs a file path, e.g. sqlite:///data/visisign.db")
		}
	case strings.HasPrefix(c.DatabaseURL, "postgres://"), strings.HasPrefix(c.DatabaseURL, "postgresql://"):
	default:
		bad("database_url must start with sqlite:// or postgres://")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		bad("log_level must be debug, info, warn or error")
	}

	s := c.Storage
	if s.Backend != "s3" && s.Lock != "" {
		bad("storage.lock applies only to the s3 backend")
	}
	switch s.Backend {
	case "disk":
		if s.Path == "" {
			bad("storage.path must be set for the disk backend")
		}
	case "s3":
		if s.Bucket == "" {
			bad("storage.bucket must be set for the s3 backend")
		}
		if s.Endpoint == "" && s.Region == "" {
			bad("storage.endpoint or storage.region must be set for the s3 backend")
		}
		if s.Endpoint != "" {
			if u, err := url.Parse(s.Endpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				bad("storage.endpoint must be an http(s) URL, e.g. https://s3.example.com")
			}
		}
		if s.AccessKeyID == "" || s.SecretAccessKey == "" {
			bad("storage.access_key_id and storage.secret_access_key must be set for the s3 backend")
		}
		switch s.Lock {
		case "none", "bucket-rules":
		case "object-lock":
			if s.LockMode != "governance" && s.LockMode != "compliance" {
				bad("storage.lock_mode must be governance or compliance")
			}
			if s.LockRetention < 24*time.Hour {
				bad("storage.lock_retention must be at least 24h")
			}
		default:
			bad("storage.lock must be object-lock, bucket-rules or none for the s3 backend")
		}
	case "drive":
	default:
		bad("storage.backend must be disk, s3 or drive")
	}

	if c.Drive.Enabled {
		if err := c.Drive.Validate(); err != nil {
			errs = append(errs, err)
		}
		if !c.Auth.OIDC.Enabled() {
			bad("auth.oidc.issuer must be set when drive.enabled is true")
		}
	}
	o := c.Auth.OIDC
	if o.Enabled() {
		if u, err := url.Parse(o.Issuer); err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLocalhost(u.Hostname()))) {
			bad("auth.oidc.issuer must be an https URL (http only for localhost)")
		}
		if o.ClientID == "" {
			bad("auth.oidc.client_id must be set when auth.oidc.issuer is set")
		}
		if o.ClientSecret == "" {
			bad("auth.oidc.client_secret must be set when auth.oidc.issuer is set")
		}
		switch o.NewUsers {
		case "invite", "open":
		default:
			bad("auth.oidc.new_users must be invite or open")
		}
	} else if o.ClientID != "" || o.ClientSecret != "" || len(o.AllowedDomains) > 0 {
		bad("auth.oidc.issuer must be set when other auth.oidc keys are set")
	}
	if !c.Auth.Builtin && !o.Enabled() {
		bad("no sign-in method: set auth.builtin = true or configure auth.oidc")
	}

	m := c.Mail
	if m.SMTPHost != "" && m.From == "" {
		bad("mail.from must be set when mail.smtp_host is set")
	}
	if m.SMTPPort < 1 || m.SMTPPort > 65535 {
		bad("mail.smtp_port must be between 1 and 65535")
	}
	if (m.SMTPUser == "") != (m.SMTPPassword == "") {
		bad("mail.smtp_user and mail.smtp_password must be set together")
	}

	if c.Session.Idle <= 0 {
		bad("session.idle must be a positive duration, e.g. 1h")
	}
	if c.Session.Absolute < c.Session.Idle {
		bad("session.absolute must be at least session.idle")
	}

	if c.Seal.Cert != "" || c.Seal.Key != "" {
		if c.Seal.Cert == "" || c.Seal.Key == "" {
			bad("seal.cert and seal.key must be set together")
		}
		switch c.Seal.Level {
		case "B-B":
		case "B-T", "B-LT", "B-LTA":
			if c.Seal.TSAURL == "" {
				bad("seal.tsa_url must be set for seal.level %s", c.Seal.Level)
			}
		default:
			bad("seal.level must be B-B, B-T, B-LT or B-LTA")
		}
	}

	for _, p := range c.Server.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			if _, err := netip.ParseAddr(p); err != nil {
				bad("server.trusted_proxies: %q is not a CIDR or IP address", p)
			}
		}
	}

	if c.LTV.RenewalWindow <= 0 {
		bad("ltv.renewal_window must be positive")
	}
	switch c.LTV.ImprintHash {
	case "sha256", "sha384", "sha512":
	default:
		bad("ltv.imprint_hash must be sha256, sha384 or sha512")
	}

	if c.Webhooks.Retention <= 0 {
		bad("webhooks.retention must be positive")
	}
	if c.Jobs.Workers < 1 {
		bad("jobs.workers must be at least 1")
	}
	return errors.Join(errs...)
}

func isLocalhost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// LogValue lists every setting with secrets hidden, for log/slog.
func (c Config) LogValue() slog.Value {
	var attrs []slog.Attr
	for _, kv := range c.redactedPairs() {
		attrs = append(attrs, slog.String(kv[0], kv[1]))
	}
	return slog.GroupValue(attrs...)
}

// String lists every setting with secrets hidden.
func (c Config) String() string {
	var b strings.Builder
	for i, kv := range c.redactedPairs() {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%q", kv[0], kv[1])
	}
	return b.String()
}

// GoString hides secrets from %#v.
func (c Config) GoString() string { return "config.Config{" + c.String() + "}" }

func (c Config) redactedPairs() [][2]string {
	c.Mail = Mail(c.Mail.forLog())
	fields := map[string]field{}
	collect(reflect.ValueOf(&c).Elem(), "", fields)
	var out [][2]string
	for _, f := range fields {
		var s string
		switch x := f.v.Interface().(type) {
		case Secret:
			s = x.String()
		case time.Duration:
			s = x.String()
		case []string:
			s = strings.Join(x, ",")
		default:
			s = fmt.Sprint(x)
		}
		switch f.key {
		case "database_url", "storage.endpoint", "drive.url", "auth.oidc.issuer", "seal.tsa_url", "base_url":
			s = RedactURL(s)
		}
		out = append(out, [2]string{f.key, s})
	}
	slices.SortFunc(out, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	return out
}

// RedactURL omits userinfo, query data and fragments that may carry credentials.
func RedactURL(s string) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || !strings.Contains(s, "://") {
		return redacted
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String()
}
