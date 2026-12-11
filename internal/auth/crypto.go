// Package auth holds Meridian's authentication primitives and flows:
// hashed bearer tokens, signed session JWTs that are checked against a
// revocable session row, TOTP multi-factor authentication with encrypted
// secrets and hashed recovery codes, and the OIDC authorization-code flow.
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Prefixes identify each kind of secret Meridian issues.
const (
	APITokenPrefix   = "meridian_"
	AgentKeyPrefix   = "meridian_agent_"
	ResetTokenPrefix = "meridian_reset_"
)

// HashToken returns the hex SHA-256 of a secret. Only this hash is stored, so
// a database leak does not reveal usable API tokens, agent keys, reset tokens
// or recovery codes.
func HashToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// NewToken returns prefix followed by 32 random bytes (base64url), and its hash.
func NewToken(prefix string) (plain, hash string, err error) {
	bytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, bytes); err != nil {
		return "", "", err
	}
	plain = prefix + base64.RawURLEncoding.EncodeToString(bytes)
	return plain, HashToken(plain), nil
}

var noPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random 160-bit base32 TOTP secret.
func NewTOTPSecret() (string, error) {
	bytes := make([]byte, 20)
	if _, err := io.ReadFull(rand.Reader, bytes); err != nil {
		return "", err
	}
	return noPadding.EncodeToString(bytes), nil
}

// NewRecoveryCode returns a random 10-character MFA recovery code.
func NewRecoveryCode() (string, error) {
	bytes := make([]byte, 6)
	if _, err := io.ReadFull(rand.Reader, bytes); err != nil {
		return "", err
	}
	return strings.ToUpper(noPadding.EncodeToString(bytes)), nil
}

// TOTPCode computes the RFC 6238 six-digit code (SHA-1, 30-second step) for
// secret at the given time. ok is false when the secret is not valid base32.
func TOTPCode(secret string, at time.Time) (code string, ok bool) {
	key, err := noPadding.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return "", false
	}
	counter := uint64(at.Unix() / 30)
	message := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		message[i] = byte(counter)
		counter >>= 8
	}
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(message)
	sum := mac.Sum(nil)
	offset := int(sum[len(sum)-1] & 0x0f)
	value := int(sum[offset]&0x7f)<<24 | int(sum[offset+1])<<16 | int(sum[offset+2])<<8 | int(sum[offset+3])
	return fmt.Sprintf("%06d", value%1000000), true
}

// ValidTOTP accepts the code for the current 30-second step or one step
// either side, compared in constant time.
func ValidTOTP(secret, code string) bool {
	code = strings.TrimSpace(code)
	for _, delta := range []int{-30, 0, 30} {
		want, ok := TOTPCode(secret, time.Now().Add(time.Duration(delta)*time.Second))
		if ok && hmac.Equal([]byte(want), []byte(code)) {
			return true
		}
	}
	return false
}

// EncryptMFASecret seals a TOTP secret with AES-256-GCM under SHA-256(key).
func EncryptMFASecret(key, value string) (string, error) {
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return "mfa:v1:" + base64.RawStdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(value), nil)), nil
}

// DecryptMFASecret opens a value produced by EncryptMFASecret.
func DecryptMFASecret(key, value string) (string, error) {
	if !strings.HasPrefix(value, "mfa:v1:") {
		return "", errors.New("invalid MFA secret")
	}
	encoded, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(value, "mfa:v1:"))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(encoded) < gcm.NonceSize() {
		return "", errors.New("invalid MFA secret")
	}
	plain, err := gcm.Open(nil, encoded[:gcm.NonceSize()], encoded[gcm.NonceSize():], nil)
	return string(plain), err
}
