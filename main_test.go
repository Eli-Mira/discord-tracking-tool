package main

import (
	"strings"
	"testing"
)

func TestNormalizeEmail(t *testing.T) {
	k, v := normalize(KEmail, "  User@Example.COM ")
	if k != KEmail || v != "user@example.com" {
		t.Fatalf("got %q:%q", k, v)
	}
	if k, v := normalize(KEmail, "not-an-email"); v != "" {
		t.Fatalf("invalid email should be rejected, got %q:%q", k, v)
	}
}

func TestNormalizeDiscord(t *testing.T) {
	k, v := normalize(KDiscord, "803511102246789120")
	if k != KDiscord || v != "803511102246789120" {
		t.Fatalf("got %q:%q", k, v)
	}
	if k, v := normalize(KDiscord, "notanid"); v != "" {
		t.Fatalf("invalid discord id should be rejected, got %q:%q", k, v)
	}
}

func TestNormalizeUser(t *testing.T) {
	k, v := normalize(KUser, "EliLain")
	if k != KUser || v != "elilain" {
		t.Fatalf("got %q:%q", k, v)
	}
	if k, v := normalize(KUser, "a"); v != "" {
		t.Fatalf("too-short username should be rejected, got %q:%q", k, v)
	}
}

func TestNormalizeDomain(t *testing.T) {
	k, v := normalize(KDomain, "WWW.Example.COM")
	if k != KDomain || v != "example.com" {
		t.Fatalf("got %q:%q", k, v)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		in   string
		kind Kind
		val  string
	}{
		{"803511102246789120", KDiscord, "803511102246789120"},
		{"user@example.com", KEmail, "user@example.com"},
		{"+1 555-123-4567", KPhone, "+1555-123-4567"},
		{"https://example.com", KDomain, "example.com"},
		{"example.com", KUser, "example.com"},
		{"elilain", KUser, "elilain"},
	}
	for _, c := range cases {
		n, err := classify(c.in)
		if err != nil {
			t.Errorf("classify(%q): unexpected error %v", c.in, err)
			continue
		}
		if n.Kind != c.kind || n.Value != c.val {
			t.Errorf("classify(%q) = %q:%q, want %q:%q", c.in, n.Kind, n.Value, c.kind, c.val)
		}
	}
	if _, err := classify(""); err == nil {
		t.Fatal("empty input should error")
	}
	if _, err := classify("!!!bad input!!!"); err == nil {
		t.Fatal("garbage input should error")
	}
}

func TestDomainOf(t *testing.T) {
	if domainOf("https://www.example.com/path") != "example.com" {
		t.Fatal("failed to strip scheme/www/path")
	}
	if domainOf("not a domain") != "" {
		t.Fatal("garbage should return empty")
	}
}

func TestTruncate(t *testing.T) {
	if truncate("hello", 10) != "hello" {
		t.Fatal("short string should be unchanged")
	}
	if truncate("hello world", 8) != "hello..." {
		t.Fatalf("got %q", truncate("hello world", 8))
	}
}

func TestStatusMatch(t *testing.T) {
	if !statusMatch(200, []int{200}) {
		t.Fatal("200 should match [200]")
	}
	if statusMatch(404, []int{200}) {
		t.Fatal("404 should not match [200]")
	}
	if !statusMatch(200, []int{200, 301, 302}) {
		t.Fatal("200 should match [200,301,302]")
	}
}

func TestBodyMatch(t *testing.T) {
	if !bodyMatch([]byte("Welcome, elilain"), "elilain") {
		t.Fatal("body should match pattern")
	}
	if bodyMatch([]byte("Welcome, elilain"), "notfound") {
		t.Fatal("body should not match absent pattern")
	}
	if bodyMatch([]byte("hello"), "[invalid") {
		t.Fatal("invalid regex should not match")
	}
}

func TestContainsKind(t *testing.T) {
	if !containsKind([]Kind{KDiscord, KUser}, KUser) {
		t.Fatal("should contain")
	}
	if containsKind([]Kind{KDiscord}, KUser) {
		t.Fatal("should not contain")
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig("")
	if err != nil {
		t.Fatalf("loadConfig('') failed: %v", err)
	}
	if cfg.Workers != 24 || cfg.Depth != 3 || cfg.Format != "json" || cfg.MaxNodes != 5000 {
		t.Fatalf("bad defaults: %+v", cfg)
	}
	if strings.TrimSpace(cfg.MaxDuration) != "0" {
		t.Fatalf("max_duration default should be '0', got %q", cfg.MaxDuration)
	}
}
