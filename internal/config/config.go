// Package config loads Meridian's runtime configuration from the environment.
package config

import (
	"os"
	"strconv"
	"strings"
)

// DefaultCORSOrigins lists the dashboard addresses allowed to call the API when
// CORS_ORIGIN is unset. meridian.localhost is the primary local address;
// localhost stays allowed for compatibility.
const DefaultCORSOrigins = "http://meridian.localhost:5173,http://localhost:5173"

// Config is the complete set of settings the API server reads at startup.
type Config struct {
	Port, DatabaseURL, MongoURL, MongoDatabase, JWTSecret, WebhookSecret                                         string
	AdminEmail, AdminPassword                                                                                    string
	SMTPHost, SMTPPort, SMTPUsername, SMTPPassword, SMTPFrom                                                     string
	AlertWebhookEncryptionKey                                                                                    string
	SessionHours                                                                                                 int
	DashboardURL                                                                                                 string
	MFAEncryptionKey                                                                                             string
	OIDCAuthURL, OIDCTokenURL, OIDCUserInfoURL, OIDCClientID, OIDCClientSecret, OIDCRedirectURL, OIDCDefaultRole string
	OIDCAutoProvision                                                                                            bool
	RetentionDays                                                                                                int
	// CORSOrigins is the comma-separated browser origin allowlist (CORS_ORIGIN).
	CORSOrigins string
}

// Getenv returns the environment variable key, or fallback when it is unset or empty.
func Getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// positiveInt parses key as an integer, using fallback when it is unset or
// invalid, and never returns less than 1.
func positiveInt(key string, fallback int) int {
	value, err := strconv.Atoi(Getenv(key, strconv.Itoa(fallback)))
	if err != nil {
		value = fallback
	}
	return max(1, value)
}

// Load reads the configuration from the environment, applying local-development defaults.
func Load() Config {
	return Config{
		Port:                      Getenv("PORT", "8080"),
		DatabaseURL:               Getenv("DATABASE_URL", "postgres://meridian:meridian@postgres:5432/meridian?sslmode=disable"),
		MongoURL:                  Getenv("MONGO_URL", "mongodb://mongo:27017"),
		MongoDatabase:             Getenv("MONGO_DATABASE", "meridian"),
		JWTSecret:                 Getenv("JWT_SECRET", "change-me-in-production"),
		WebhookSecret:             Getenv("WEBHOOK_SECRET", "change-me-webhook"),
		AdminEmail:                Getenv("ADMIN_EMAIL", "admin@meridian.local"),
		AdminPassword:             Getenv("ADMIN_PASSWORD", "meridian-demo"),
		SMTPHost:                  Getenv("SMTP_HOST", ""),
		SMTPPort:                  Getenv("SMTP_PORT", "587"),
		SMTPUsername:              Getenv("SMTP_USERNAME", ""),
		SMTPPassword:              Getenv("SMTP_PASSWORD", ""),
		SMTPFrom:                  Getenv("SMTP_FROM", ""),
		AlertWebhookEncryptionKey: os.Getenv("ALERT_WEBHOOK_ENCRYPTION_KEY"),
		MFAEncryptionKey:          Getenv("MFA_ENCRYPTION_KEY", Getenv("JWT_SECRET", "change-me-in-production")),
		DashboardURL:              strings.TrimRight(Getenv("DASHBOARD_URL", "http://meridian.localhost:5173"), "/"),
		OIDCAuthURL:               Getenv("OIDC_AUTH_URL", ""),
		OIDCTokenURL:              Getenv("OIDC_TOKEN_URL", ""),
		OIDCUserInfoURL:           Getenv("OIDC_USERINFO_URL", ""),
		OIDCClientID:              Getenv("OIDC_CLIENT_ID", ""),
		OIDCClientSecret:          Getenv("OIDC_CLIENT_SECRET", ""),
		OIDCRedirectURL:           Getenv("OIDC_REDIRECT_URL", ""),
		OIDCDefaultRole:           Getenv("OIDC_DEFAULT_ROLE", "viewer"),
		OIDCAutoProvision:         strings.EqualFold(Getenv("OIDC_AUTO_PROVISION", "false"), "true"),
		RetentionDays:             positiveInt("RETENTION_DAYS", 90),
		SessionHours:              positiveInt("SESSION_HOURS", 24),
		CORSOrigins:               Getenv("CORS_ORIGIN", DefaultCORSOrigins),
	}
}
