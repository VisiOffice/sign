package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "visisign.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsValid(t *testing.T) {
	cfg, warn, err := Load(filepath.Join(t.TempDir(), "missing.toml"), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) != 0 {
		t.Fatalf("warnings: %v", warn)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	if cfg.Storage.Backend != "disk" || cfg.Session.Idle != 7*24*time.Hour || cfg.Session.Absolute != 30*24*time.Hour || cfg.Auth.OIDC.NewUsers != "invite" {
		t.Fatalf("unexpected defaults: %v", cfg)
	}
}

func TestMissingRequiredFile(t *testing.T) {
	if _, _, err := Load(filepath.Join(t.TempDir(), "missing.toml"), true, nil); err == nil {
		t.Fatal("want error for missing required file")
	}
}

func TestExampleFileLoadsAndValidates(t *testing.T) {
	cfg, _, err := Load("../../visisign.example.toml", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestFileThenEnv(t *testing.T) {
	p := writeFile(t, `
addr = ":9000"
database_url = "postgres://u:pw@db/visisign"
[storage]
backend = "s3"
bucket = "files"
region = "us-east-1"
access_key_id = "AKIAFILE"
secret_access_key = "file-secret"
[auth.oidc]
issuer = "https://accounts.example.com"
client_id = "abc"
client_secret = "s3cret"
allowed_domains = ["example.com"]
[session]
idle = "30m"
absolute = "12h"
`)
	env := []string{
		"VISISIGN_ADDR=:9100",
		"VISISIGN_STORAGE_BUCKET=other",
		"VISISIGN_STORAGE_LOCK=bucket-rules",
		"VISISIGN_AUTH_OIDC_ALLOWED_DOMAINS=a.com, b.com",
		"VISISIGN_SESSION_IDLE=45m",
		"VISISIGN_AUTH_BUILTIN=false",
		"VISISIGN_MAIL_SMTP_PORT=2525",
		"VISISIGN_STORAGE_PATH_STYLE=true",
		"VISISIGN_TEST_POSTGRES_URL=ignored",
		"VISISIGN_STORAGE_BUKET=typo",
		"OTHER=1",
	}
	cfg, warn, err := Load(p, true, env)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"addr", cfg.Addr, ":9100"},
		{"bucket", cfg.Storage.Bucket, "other"},
		{"lock", cfg.Storage.Lock, "bucket-rules"},
		{"region", cfg.Storage.Region, "us-east-1"},
		{"domains", strings.Join(cfg.Auth.OIDC.AllowedDomains, "|"), "a.com|b.com"},
		{"idle", cfg.Session.Idle, 45 * time.Minute},
		{"absolute", cfg.Session.Absolute, 12 * time.Hour},
		{"builtin", cfg.Auth.Builtin, false},
		{"smtp_port", cfg.Mail.SMTPPort, 2525},
		{"path_style", cfg.Storage.PathStyle, true},
		{"client_secret", cfg.Auth.OIDC.ClientSecret.Reveal(), "s3cret"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "VISISIGN_STORAGE_BUKET") {
		t.Errorf("warnings = %v, want one about VISISIGN_STORAGE_BUKET", warn)
	}
}

func TestUnknownTOMLKey(t *testing.T) {
	p := writeFile(t, "[storage]\nbukket = \"x\"\n")
	_, _, err := Load(p, true, nil)
	if err == nil || !strings.Contains(err.Error(), "storage.bukket") {
		t.Fatalf("err = %v, want unknown key storage.bukket", err)
	}
}

func TestBadEnvValueDoesNotEchoValue(t *testing.T) {
	_, _, err := Load("", false, []string{"VISISIGN_SESSION_IDLE=hunter2"})
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error echoes value: %v", err)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"s3 without bucket", func(c *Config) {
			c.Storage = Storage{Backend: "s3", Region: "x", AccessKeyID: "a", SecretAccessKey: "b", LockMode: "governance", LockRetention: 48 * time.Hour}
		}, "storage.bucket"},
		{"s3 without keys", func(c *Config) {
			c.Storage = Storage{Backend: "s3", Bucket: "b", Region: "x", LockMode: "governance", LockRetention: 48 * time.Hour}
		}, "access_key_id"},
		{"unknown backend", func(c *Config) { c.Storage.Backend = "ftp" }, "storage.backend"},
		{"disk without path", func(c *Config) { c.Storage.Path = "" }, "storage.path"},
		{"bad database url", func(c *Config) { c.DatabaseURL = "mysql://x" }, "database_url"},
		{"relative base url", func(c *Config) { c.BaseURL = "sign.example.com" }, "base_url"},
		{"oidc without secret", func(c *Config) {
			c.Auth.OIDC = OIDC{Issuer: "https://id.example.com", ClientID: "x"}
		}, "client_secret"},
		{"oidc http issuer", func(c *Config) {
			c.Auth.OIDC = OIDC{Issuer: "http://id.example.com", ClientID: "x", ClientSecret: "y"}
		}, "auth.oidc.issuer"},
		{"oidc new_users", func(c *Config) {
			c.Auth.OIDC = OIDC{Issuer: "https://id.example.com", ClientID: "x", ClientSecret: "y", NewUsers: "everyone"}
		}, "auth.oidc.new_users"},
		{"no sign-in", func(c *Config) { c.Auth.Builtin = false }, "no sign-in"},
		{"absolute < idle", func(c *Config) { c.Session.Absolute = time.Minute }, "session.absolute"},
		{"seal without key", func(c *Config) { c.Seal.Cert = "/c.pem" }, "seal.key"},
		{"seal B-T without tsa", func(c *Config) { c.Seal = Seal{Cert: "c", Key: "k", Level: "B-T"} }, "seal.tsa_url"},
		{"smtp without from", func(c *Config) { c.Mail.SMTPHost = "smtp.example.com" }, "mail.from"},
		{"zero workers", func(c *Config) { c.Jobs.Workers = 0 }, "jobs.workers"},
		{"log level", func(c *Config) { c.LogLevel = "loud" }, "log_level"},
		{"trusted proxy", func(c *Config) { c.Server.TrustedProxies = []string{"10.0.0.0/8", "proxy.local"} }, "server.trusted_proxies"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			tt.mutate(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() = %v, want mention of %q", err, tt.want)
			}
		})
	}
}

func TestStorageLock(t *testing.T) {
	c := Default()
	c.Storage.Backend = "s3"
	c.Storage.Bucket, c.Storage.Region = "files", "auto"
	c.Storage.AccessKeyID, c.Storage.SecretAccessKey = "a", "b"
	for _, mode := range []string{"", "auto", "none", "object-lock", "bucket-rules"} {
		c.Storage.Lock = mode
		err := c.Validate()
		switch mode {
		case "", "auto":
			if err == nil || !strings.Contains(err.Error(), "storage.lock") {
				t.Errorf("accepted missing or unknown storage.lock %q: %v", mode, err)
			}
		default:
			if err != nil {
				t.Errorf("%q: %v", mode, err)
			}
		}
	}
	c.Storage.Backend = "disk"
	if err := c.Validate(); err == nil {
		t.Error("disk accepted an S3 lock requirement")
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	c := Default()
	c.DatabaseURL = "postgres://dbuser123:dbpass123@db/visisign?sslmode=disable"
	c.Seal.TSAURL = "https://tsa.example/timestamp?token=tsaToken123"
	c.Storage.AccessKeyID = "AKIAKEYID123"
	c.Storage.SecretAccessKey = "s3secret123"
	c.Auth.OIDC.ClientSecret = "oidcsecret123"
	c.Mail.SMTPUser = "SEScredential123"
	c.Mail.SMTPPassword = "smtppass123"
	secrets := []string{"dbuser123", "dbpass123", "tsaToken123", "AKIAKEYID123", "s3secret123", "oidcsecret123", "smtppass123", "SEScredential123"}

	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("config", "config", c, "mail", c.Mail)
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("config", "config", c, "storage", c.Storage, "mail", c.Mail)

	outputs := []string{
		c.String(),
		fmt.Sprintf("%v %+v %#v %s", c, c, c, c),
		fmt.Sprintf("%v %+v %#v", c.Storage, c.Auth, c.Mail),
		fmt.Sprintf("%x %q", c.Mail.SMTPPassword, c.Mail.SMTPPassword),
		logBuf.String(),
	}
	for _, out := range outputs {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("secret %q leaked in %q", s, out)
			}
		}
	}
	if !strings.Contains(c.String(), `mail.smtp_user="[redacted]"`) || c.Mail.SMTPUser != "SEScredential123" {
		t.Fatal("expected the credential ID to be redacted only in the log representation")
	}
	if !strings.Contains(c.String(), `storage.backend="disk"`) {
		t.Errorf("String() missing non-secret values: %s", c.String())
	}
}

func TestRedactURL(t *testing.T) {
	tests := map[string]string{
		"postgres://u:pw@h/db":            "postgres://h/db",
		"postgres://h/db?password=pw&x=1": "postgres://h/db",
		"sqlite://data/visisign.db":       "sqlite://data/visisign.db",
		"host=h password=pw dbname=d":     "[redacted]",
	}
	for in, want := range tests {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDriveConfiguration(t *testing.T) {
	d := Default().Drive
	if d.Enabled || d.Folder != "VisiSign" {
		t.Fatalf("unexpected Drive defaults: %v", d)
	}
	p := writeFile(t, `
[drive]
enabled = true
url = "https://drive.example"
client_id = "drive-app-id"
folder = "VisiSign/Teams"
[auth.oidc]
issuer = "https://accounts.example"
client_id = "sign"
client_secret = "oidc"
`)
	cfg, warn, err := Load(p, true, []string{"VISISIGN_DRIVE_CLIENT_SECRET=drive-app-secret"})
	if err != nil || len(warn) != 0 {
		t.Fatalf("Load: warnings %v, error %v", warn, err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Drive.ClientSecret.Reveal() != "drive-app-secret" || cfg.Drive.Folder != "VisiSign/Teams" {
		t.Fatal("Drive settings were not loaded")
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("settings", "config", cfg, "drive", cfg.Drive)
	for _, output := range []string{log.String(), cfg.String(), fmt.Sprintf("%#v", cfg.Drive)} {
		if strings.Contains(output, "drive-app-secret") || strings.Contains(output, "drive-app-id") {
			t.Fatal("Drive credentials leaked")
		}
	}
	for _, u := range []string{"http://localhost:1234", "http://127.0.0.1:1234", "http://[::1]"} {
		d := cfg.Drive
		d.URL = u
		if err := d.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Drive.URL = "" },
		func(c *Config) { c.Drive.URL = "http://drive.example" },
		func(c *Config) { c.Drive.URL = "https://drive.example/#" },
		func(c *Config) { c.Drive.URL = "https://name:password@drive.example" },
		func(c *Config) { c.Drive.ClientID = "" },
		func(c *Config) { c.Drive.ClientSecret = "" },
		func(c *Config) { c.Drive.Folder = "" },
		func(c *Config) { c.Drive.Folder = "../another" },
		func(c *Config) { c.Drive.Folder = "Elsewhere" },
		func(c *Config) { c.Drive.Folder = "VisiSignature" },
		func(c *Config) { c.Auth.OIDC = OIDC{} },
	} {
		c := *cfg
		change(&c)
		if c.Validate() == nil {
			t.Fatal("invalid Drive settings accepted")
		}
	}
}

func TestLTVPolicy(t *testing.T) {
	cfg := Default()
	if cfg.LTV.Enabled || cfg.LTV.RenewalWindow != 365*24*time.Hour || cfg.LTV.ImprintHash != "sha256" {
		t.Fatal(cfg.LTV)
	}
	file := writeFile(t, "[ltv]\nenabled=true\nrenewal_window='720h'\nimprint_hash='sha384'\n")
	got, _, err := Load(file, true, []string{"VISISIGN_LTV_IMPRINT_HASH=sha512"})
	if err != nil || !got.LTV.Enabled || got.LTV.RenewalWindow != 720*time.Hour || got.LTV.ImprintHash != "sha512" {
		t.Fatalf("%v: %v", got, err)
	}
	got.LTV.RenewalWindow = 0
	got.LTV.ImprintHash = "sha1"
	err = got.Validate()
	if err == nil || !strings.Contains(err.Error(), "ltv.renewal_window") || !strings.Contains(err.Error(), "ltv.imprint_hash") {
		t.Fatal(err)
	}
}
