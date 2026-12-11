package auth

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Signer issues and verifies HS256 JWTs for sessions and MFA challenges.
type Signer struct{ secret []byte }

// NewSigner returns a signer using the JWT_SECRET value.
func NewSigner(secret string) Signer { return Signer{secret: []byte(secret)} }

// SessionToken signs a session JWT. The token alone is not enough to
// authenticate: the session row it names must also be active.
func (s Signer) SessionToken(email string, userID, sessionID uuid.UUID, role string, expiresAt time.Time) string {
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": email, "uid": userID.String(), "sid": sessionID.String(), "role": role, "exp": expiresAt.Unix()})
	signed, _ := t.SignedString(s.secret)
	return signed
}

// SessionClaims are the identifiers carried by a valid session JWT. UserID
// and SessionID are the raw claim strings, as the API reports them back.
type SessionClaims struct {
	UserID, SessionID     string
	UserUUID, SessionUUID uuid.UUID
}

// ParseSession verifies a session JWT's signature, expiry and claim types.
func (s Signer) ParseSession(raw string) (SessionClaims, error) {
	token, err := jwt.Parse(raw, s.key, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if err != nil || !token.Valid {
		return SessionClaims{}, ErrUnauthorized
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	_, emailOK := claims["sub"].(string)
	_, roleOK := claims["role"].(string)
	id, idOK := claims["uid"].(string)
	sessionID, sessionOK := claims["sid"].(string)
	if !ok || !emailOK || !roleOK || !idOK || !sessionOK {
		return SessionClaims{}, ErrUnauthorized
	}
	userUUID, userErr := uuid.Parse(id)
	sessionUUID, sessionErr := uuid.Parse(sessionID)
	if userErr != nil || sessionErr != nil {
		return SessionClaims{}, ErrUnauthorized
	}
	return SessionClaims{UserID: id, SessionID: sessionID, UserUUID: userUUID, SessionUUID: sessionUUID}, nil
}

// MFAChallenge signs the five-minute token a user exchanges, with a TOTP or
// recovery code, for a session.
func (s Signer) MFAChallenge(userID uuid.UUID) string {
	challenge := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"typ": "mfa", "uid": userID.String(), "exp": time.Now().Add(5 * time.Minute).Unix()})
	signed, _ := challenge.SignedString(s.secret)
	return signed
}

var errInvalidChallenge = errors.New("invalid MFA challenge")

// ParseMFAChallenge verifies an MFA challenge and returns its user.
func (s Signer) ParseMFAChallenge(token string) (uuid.UUID, error) {
	parsed, err := jwt.Parse(token, s.key, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if err != nil || !parsed.Valid {
		return uuid.Nil, errInvalidChallenge
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok || claims["typ"] != "mfa" {
		return uuid.Nil, errInvalidChallenge
	}
	id, ok := claims["uid"].(string)
	if !ok {
		return uuid.Nil, errInvalidChallenge
	}
	return uuid.Parse(id)
}

func (s Signer) key(*jwt.Token) (any, error) { return s.secret, nil }
