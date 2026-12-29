package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Errors returned by Service.Authenticate. The API turns each into a 401 with
// its own message.
var (
	ErrUnauthorized    = errors.New("unauthorized")
	ErrInvalidAPIToken = errors.New("invalid, expired, or revoked API token")
	ErrSessionRevoked  = errors.New("session expired or revoked")
	ErrInvalidAgentKey = errors.New("invalid agent key")
	ErrRevokedAgentKey = errors.New("invalid or revoked agent key")
)

// RoleIntegration is the role given to requests that use a scoped API token.
const RoleIntegration = "integration"

// APIToken is an active, unexpired, unrevoked integration token.
type APIToken struct {
	ID       uuid.UUID
	Name     string
	TargetID *uuid.UUID
	Scopes   []string
}

// Store is the persistence Service needs.
type Store interface {
	// ActiveAPIToken finds an unrevoked, unexpired token by its hash.
	ActiveAPIToken(ctx context.Context, hash string) (APIToken, error)
	TouchAPIToken(ctx context.Context, id uuid.UUID)
	// ActiveSessionUser returns the current email and role of the user that
	// owns an unrevoked, unexpired session.
	ActiveSessionUser(ctx context.Context, sessionID, userID uuid.UUID) (email, role string, err error)
	TouchSession(ctx context.Context, sessionID uuid.UUID)
	CreateSession(ctx context.Context, userID uuid.UUID, expiresAt time.Time) (uuid.UUID, error)
	// ActiveAgentID finds an unrevoked private agent by its key hash. It
	// returns ErrRevokedAgentKey when there is none; any other error means the
	// lookup itself failed.
	ActiveAgentID(ctx context.Context, keyHash string) (uuid.UUID, error)
	// EnabledMFASecret returns the encrypted TOTP secret of a user with MFA on.
	EnabledMFASecret(ctx context.Context, userID uuid.UUID) (string, error)
	// UseRecoveryCode marks an unused recovery code as used; it errors if none matched.
	UseRecoveryCode(ctx context.Context, userID uuid.UUID, codeHash string) error
}

// Actor is the authenticated caller of a request.
type Actor struct {
	ID, Email, Role string
	SessionID       string
	// Scopes and TargetID are set for integration tokens only.
	Scopes   []string
	TargetID string
}

// Service authenticates requests and issues sessions.
type Service struct {
	store        Store
	signer       Signer
	mfaKey       string
	sessionHours int
}

// NewService returns an authentication service.
func NewService(store Store, signer Signer, mfaKey string, sessionHours int) *Service {
	return &Service{store: store, signer: signer, mfaKey: mfaKey, sessionHours: sessionHours}
}

// Signer returns the service's JWT signer.
func (s *Service) Signer() Signer { return s.signer }

// MFAKey returns the key used to encrypt TOTP secrets.
func (s *Service) MFAKey() string { return s.mfaKey }

// Authenticate resolves an Authorization header value (with or without its
// "Bearer " prefix) to an Actor. Integration tokens start with "meridian_";
// anything else must be a session JWT whose session is still active, and the
// actor's email and role are read fresh from the database so role changes
// and revocations apply immediately.
func (s *Service) Authenticate(ctx context.Context, header string) (Actor, error) {
	raw := strings.TrimPrefix(header, "Bearer ")
	if strings.HasPrefix(raw, APITokenPrefix) {
		token, err := s.store.ActiveAPIToken(ctx, HashToken(raw))
		if err != nil {
			return Actor{}, ErrInvalidAPIToken
		}
		s.store.TouchAPIToken(ctx, token.ID)
		actor := Actor{Email: "integration: " + token.Name, Role: RoleIntegration, Scopes: token.Scopes}
		if token.TargetID != nil {
			actor.TargetID = token.TargetID.String()
		}
		return actor, nil
	}
	claims, err := s.signer.ParseSession(raw)
	if err != nil {
		return Actor{}, ErrUnauthorized
	}
	email, role, err := s.store.ActiveSessionUser(ctx, claims.SessionUUID, claims.UserUUID)
	if err != nil {
		return Actor{}, ErrSessionRevoked
	}
	s.store.TouchSession(ctx, claims.SessionUUID)
	return Actor{ID: claims.UserID, Email: email, Role: role, SessionID: claims.SessionID}, nil
}

// AuthenticateAgent resolves an X-Meridian-Agent-Key header to an agent ID. An
// error other than ErrInvalidAgentKey and ErrRevokedAgentKey says nothing about
// the key.
func (s *Service) AuthenticateAgent(ctx context.Context, header string) (uuid.UUID, error) {
	key := strings.TrimSpace(header)
	if !strings.HasPrefix(key, AgentKeyPrefix) {
		return uuid.Nil, ErrInvalidAgentKey
	}
	return s.store.ActiveAgentID(ctx, HashToken(key))
}

// StartSession records a new session for a user and returns its signed token.
func (s *Service) StartSession(ctx context.Context, userID uuid.UUID, email, role string) (token string, expiresAt time.Time, err error) {
	expiresAt = time.Now().Add(time.Duration(s.sessionHours) * time.Hour)
	sessionID, err := s.store.CreateSession(ctx, userID, expiresAt)
	if err != nil {
		return "", time.Time{}, err
	}
	return s.signer.SessionToken(email, userID, sessionID, role, expiresAt), expiresAt, nil
}

// VerifyMFA accepts a current TOTP code, or else consumes a matching unused
// recovery code. It is false for users without MFA enabled.
func (s *Service) VerifyMFA(ctx context.Context, userID uuid.UUID, code string) bool {
	encrypted, err := s.store.EnabledMFASecret(ctx, userID)
	if err != nil {
		return false
	}
	secret, err := DecryptMFASecret(s.mfaKey, encrypted)
	if err == nil && ValidTOTP(secret, code) {
		return true
	}
	return s.store.UseRecoveryCode(ctx, userID, HashToken(strings.ToUpper(strings.TrimSpace(code)))) == nil
}
