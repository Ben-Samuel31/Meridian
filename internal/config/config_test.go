package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	for _, key := range []string{"PORT", "RETENTION_DAYS", "SESSION_HOURS", "CORS_ORIGIN", "DASHBOARD_URL", "JWT_SECRET", "MFA_ENCRYPTION_KEY"} {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.Port != "8080" || cfg.RetentionDays != 90 || cfg.SessionHours != 24 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.CORSOrigins != DefaultCORSOrigins {
		t.Fatalf("CORS default = %q", cfg.CORSOrigins)
	}
	if cfg.MFAEncryptionKey != cfg.JWTSecret {
		t.Fatal("MFA key should fall back to the JWT secret")
	}
}

func TestLoadParsesAndClampsNumbers(t *testing.T) {
	t.Setenv("RETENTION_DAYS", "0")
	t.Setenv("SESSION_HOURS", "not-a-number")
	t.Setenv("DASHBOARD_URL", "https://meridian.example/")
	cfg := Load()
	if cfg.RetentionDays != 1 {
		t.Fatalf("RetentionDays = %d, want clamp to 1", cfg.RetentionDays)
	}
	if cfg.SessionHours != 24 {
		t.Fatalf("SessionHours = %d, want fallback 24", cfg.SessionHours)
	}
	if cfg.DashboardURL != "https://meridian.example" {
		t.Fatalf("DashboardURL = %q, want trailing slash trimmed", cfg.DashboardURL)
	}
}
