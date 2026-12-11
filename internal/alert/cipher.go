// Package alert delivers incident notifications to Slack/Teams-style webhooks
// and SMTP email, with retries and a per-attempt delivery history.
package alert

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"strings"
)

const encryptedPrefix = "enc:v1:"

// WebhookCipher encrypts alert webhook URLs at rest. Webhook URLs often embed
// an unrevocable delivery token, so they are stored encrypted with
// AES-256-GCM and are never returned by the management API.
type WebhookCipher struct{ key string }

// NewWebhookCipher uses ALERT_WEBHOOK_ENCRYPTION_KEY. An empty key makes
// Encrypt fail rather than store a webhook in plain text.
func NewWebhookCipher(key string) WebhookCipher { return WebhookCipher{key: key} }

func (w WebhookCipher) aead() (cipher.AEAD, error) {
	if strings.TrimSpace(w.key) == "" {
		return nil, errors.New("ALERT_WEBHOOK_ENCRYPTION_KEY is not configured")
	}
	sum := sha256.Sum256([]byte(w.key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt seals a webhook URL.
func (w WebhookCipher) Encrypt(value string) (string, error) {
	gcm, err := w.aead()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return encryptedPrefix + base64.RawStdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(value), nil)), nil
}

// Decrypt opens a sealed webhook URL. Legacy plain-text values are returned
// unchanged so old rules stay deliverable (they are re-encrypted at startup).
func (w WebhookCipher) Decrypt(value string) (string, error) {
	if !strings.HasPrefix(value, encryptedPrefix) {
		return value, nil
	}
	payload, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(value, encryptedPrefix))
	if err != nil {
		return "", errors.New("invalid encrypted alert webhook")
	}
	gcm, err := w.aead()
	if err != nil {
		return "", err
	}
	if len(payload) < gcm.NonceSize() {
		return "", errors.New("invalid encrypted alert webhook")
	}
	plain, err := gcm.Open(nil, payload[:gcm.NonceSize()], payload[gcm.NonceSize():], nil)
	if err != nil {
		return "", errors.New("could not decrypt alert webhook")
	}
	return string(plain), nil
}

// IsEncrypted reports whether a stored value is already sealed.
func IsEncrypted(value string) bool { return strings.HasPrefix(value, encryptedPrefix) }

// Hint returns a safe label for a webhook: its host name only.
func Hint(webhook string) string {
	if parsed, err := url.Parse(webhook); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return "configured"
}
