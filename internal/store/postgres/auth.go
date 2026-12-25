package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/store"
)

// This file holds users, sessions, MFA, password resets and API tokens.

// ActiveAPIToken implements auth.Store.
func (s *Store) ActiveAPIToken(ctx context.Context, hash string) (auth.APIToken, error) {
	var t auth.APIToken
	err := s.pg.QueryRow(ctx, `SELECT id,name,target_id,scopes FROM api_tokens WHERE token_hash=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())`, hash).Scan(&t.ID, &t.Name, &t.TargetID, &t.Scopes)
	return t, err
}

// TouchAPIToken implements auth.Store.
func (s *Store) TouchAPIToken(ctx context.Context, id uuid.UUID) {
	_, _ = s.pg.Exec(ctx, `UPDATE api_tokens SET last_used_at=now() WHERE id=$1`, id)
}

// ActiveSessionUser implements auth.Store.
func (s *Store) ActiveSessionUser(ctx context.Context, sessionID, userID uuid.UUID) (email, role string, err error) {
	err = s.pg.QueryRow(ctx, `SELECT u.email,u.role FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now()`, sessionID, userID).Scan(&email, &role)
	return email, role, err
}

// TouchSession implements auth.Store.
func (s *Store) TouchSession(ctx context.Context, sessionID uuid.UUID) {
	_, _ = s.pg.Exec(ctx, `UPDATE user_sessions SET last_seen_at=now() WHERE id=$1`, sessionID)
}

// CreateSession implements auth.Store.
func (s *Store) CreateSession(ctx context.Context, userID uuid.UUID, expiresAt time.Time) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `INSERT INTO user_sessions(user_id,expires_at) VALUES($1,$2) RETURNING id`, userID, expiresAt).Scan(&id)
	return id, err
}

// ActiveAgentID implements auth.Store.
func (s *Store) ActiveAgentID(ctx context.Context, keyHash string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `SELECT id FROM agents WHERE key_hash=$1 AND revoked_at IS NULL`, keyHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, auth.ErrRevokedAgentKey
	}
	return id, err
}

// EnabledMFASecret implements auth.Store.
func (s *Store) EnabledMFASecret(ctx context.Context, userID uuid.UUID) (string, error) {
	var encrypted string
	err := s.pg.QueryRow(ctx, `SELECT mfa_secret FROM users WHERE id=$1 AND mfa_enabled=true`, userID).Scan(&encrypted)
	return encrypted, err
}

// UseRecoveryCode implements auth.Store.
func (s *Store) UseRecoveryCode(ctx context.Context, userID uuid.UUID, codeHash string) error {
	var id uuid.UUID
	return s.pg.QueryRow(ctx, `UPDATE mfa_recovery_codes SET used_at=now() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL RETURNING id`, userID, codeHash).Scan(&id)
}

// CredentialsByEmail returns what login needs for an exact email match.
func (s *Store) CredentialsByEmail(ctx context.Context, email string) (store.Credentials, error) {
	var c store.Credentials
	err := s.pg.QueryRow(ctx, `SELECT id,password_hash,role,mfa_enabled FROM users WHERE email=$1`, email).Scan(&c.ID, &c.PasswordHash, &c.Role, &c.MFAEnabled)
	return c, err
}

// UserByEmail finds a user by case-insensitive email.
func (s *Store) UserByEmail(ctx context.Context, email string) (id uuid.UUID, role string, err error) {
	err = s.pg.QueryRow(ctx, `SELECT id,role FROM users WHERE lower(email)=lower($1)`, email).Scan(&id, &role)
	return id, role, err
}

// UserIDByEmail finds a user ID by case-insensitive email.
func (s *Store) UserIDByEmail(ctx context.Context, email string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `SELECT id FROM users WHERE lower(email)=lower($1)`, email).Scan(&id)
	return id, err
}

// UserEmailRole returns a user's email and role.
func (s *Store) UserEmailRole(ctx context.Context, id uuid.UUID) (email, role string, err error) {
	err = s.pg.QueryRow(ctx, `SELECT email,role FROM users WHERE id=$1`, id).Scan(&email, &role)
	return email, role, err
}

// CreateUser inserts a user; it fails if the email is taken.
func (s *Store) CreateUser(ctx context.Context, email, passwordHash, role string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3) RETURNING id`, email, passwordHash, role).Scan(&id)
	return id, err
}

// ListUsers returns all users ordered by email.
func (s *Store) ListUsers(ctx context.Context) ([]store.User, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,email,role,created_at FROM users ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.User{}
	for rows.Next() {
		var u store.User
		if rows.Scan(&u.ID, &u.Email, &u.Role, &u.CreatedAt) == nil {
			out = append(out, u)
		}
	}
	return out, nil
}

// DeleteUser deletes a user other than actorID and returns the rows deleted.
func (s *Store) DeleteUser(ctx context.Context, id, actorID uuid.UUID) (int64, error) {
	tag, err := s.pg.Exec(ctx, `DELETE FROM users WHERE id=$1 AND id<>$2`, id, actorID)
	return tag.RowsAffected(), err
}

// ListSessions returns a user's 20 most recent sessions.
func (s *Store) ListSessions(ctx context.Context, userID string) ([]store.Session, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,created_at,expires_at,last_seen_at,revoked_at FROM user_sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 20`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Session{}
	for rows.Next() {
		var x store.Session
		if rows.Scan(&x.ID, &x.CreatedAt, &x.ExpiresAt, &x.LastSeenAt, &x.RevokedAt) == nil {
			out = append(out, x)
		}
	}
	return out, nil
}

// RevokeSession revokes one active session of a user and returns the rows changed.
func (s *Store) RevokeSession(ctx context.Context, sessionID uuid.UUID, userID string) (int64, error) {
	tag, err := s.pg.Exec(ctx, `UPDATE user_sessions SET revoked_at=now() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`, sessionID, userID)
	return tag.RowsAffected(), err
}

// RevokeUserSessions revokes every active session of a user.
func (s *Store) RevokeUserSessions(ctx context.Context, userID uuid.UUID) (int64, error) {
	tag, err := s.pg.Exec(ctx, `UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	return tag.RowsAffected(), err
}

// StartMFASetup stores a new encrypted TOTP secret and leaves MFA disabled
// until it is confirmed.
func (s *Store) StartMFASetup(ctx context.Context, userID, encryptedSecret string) error {
	_, err := s.pg.Exec(ctx, `UPDATE users SET mfa_secret=$1,mfa_enabled=false WHERE id=$2`, encryptedSecret, userID)
	return err
}

// MFAEnabled reports whether a user has MFA on.
func (s *Store) MFAEnabled(ctx context.Context, userID string) (bool, error) {
	var enabled bool
	err := s.pg.QueryRow(ctx, `SELECT mfa_enabled FROM users WHERE id=$1`, userID).Scan(&enabled)
	return enabled, err
}

// MFASecret returns a user's encrypted TOTP secret, whether or not MFA is enabled yet.
func (s *Store) MFASecret(ctx context.Context, userID uuid.UUID) (string, error) {
	var encrypted string
	err := s.pg.QueryRow(ctx, `SELECT mfa_secret FROM users WHERE id=$1`, userID).Scan(&encrypted)
	return encrypted, err
}

// EnableMFA replaces a user's recovery codes with codeHashes and turns MFA
// on, in one transaction.
func (s *Store) EnableMFA(ctx context.Context, userID uuid.UUID, codeHashes []string) error {
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, hash := range codeHashes {
		if _, err = tx.Exec(ctx, `INSERT INTO mfa_recovery_codes(user_id,code_hash) VALUES($1,$2)`, userID, hash); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET mfa_enabled=true WHERE id=$1`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DisableMFA turns MFA off, clears the secret and deletes recovery codes.
// Only the first step's error is returned, as recovery codes are unusable
// once MFA is off.
func (s *Store) DisableMFA(ctx context.Context, userID uuid.UUID) error {
	if _, err := s.pg.Exec(ctx, `UPDATE users SET mfa_enabled=false,mfa_secret=NULL WHERE id=$1`, userID); err != nil {
		return err
	}
	_, _ = s.pg.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id=$1`, userID)
	return nil
}

// CreatePasswordReset invalidates a user's earlier reset tokens and stores a
// new token hash valid for 30 minutes.
func (s *Store) CreatePasswordReset(ctx context.Context, userID uuid.UUID, tokenHash string) error {
	_, _ = s.pg.Exec(ctx, `UPDATE password_reset_tokens SET used_at=now() WHERE user_id=$1 AND used_at IS NULL`, userID)
	_, err := s.pg.Exec(ctx, `INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval '30 minutes')`, userID, tokenHash)
	return err
}

// ResetPassword consumes a reset token, sets the new password hash and
// revokes all of the user's sessions, in one transaction. It returns
// store.ErrResetTokenInvalid when the token is unknown, used or expired.
func (s *Store) ResetPassword(ctx context.Context, tokenHash, passwordHash string) error {
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var userID uuid.UUID
	if err = tx.QueryRow(ctx, `UPDATE password_reset_tokens SET used_at=now() WHERE token_hash=$1 AND used_at IS NULL AND expires_at>now() RETURNING user_id`, tokenHash).Scan(&userID); err != nil {
		return store.ErrResetTokenInvalid
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET password_hash=$1 WHERE id=$2`, passwordHash, userID); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListAPITokens returns all integration tokens, newest first.
func (s *Store) ListAPITokens(ctx context.Context) ([]store.APIToken, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,name,target_id,scopes,expires_at,revoked_at,last_used_at,created_at FROM api_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.APIToken{}
	for rows.Next() {
		var t store.APIToken
		if rows.Scan(&t.ID, &t.Name, &t.TargetID, &t.Scopes, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.CreatedAt) == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

// CreateAPIToken stores a token hash. createdBy is the admin's user ID, or "".
func (s *Store) CreateAPIToken(ctx context.Context, name, tokenHash string, targetID *uuid.UUID, scopes []string, expiresAt *time.Time, createdBy string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `INSERT INTO api_tokens(name,token_hash,target_id,scopes,expires_at,created_by) VALUES($1,$2,$3,$4,$5,NULLIF($6,'')::uuid) RETURNING id`, name, tokenHash, targetID, scopes, expiresAt, createdBy).Scan(&id)
	return id, err
}

// RevokeAPIToken revokes an active token and returns the rows changed.
func (s *Store) RevokeAPIToken(ctx context.Context, id uuid.UUID) (int64, error) {
	tag, err := s.pg.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	return tag.RowsAffected(), err
}

// RecordAudit appends to the audit history. Failures are ignored so auditing
// never breaks the action being audited.
func (s *Store) RecordAudit(ctx context.Context, actorID, actorEmail, action, resourceType, resourceID, summary string) {
	_, _ = s.pg.Exec(ctx, `INSERT INTO audit_events(actor_id,actor_email,action,resource_type,resource_id,summary) VALUES (NULLIF($1,'')::uuid,$2,$3,$4,NULLIF($5,''),$6)`, actorID, actorEmail, action, resourceType, resourceID, summary)
}

// ListAuditEvents returns the 100 most recent audit events.
func (s *Store) ListAuditEvents(ctx context.Context) ([]store.AuditEvent, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,actor_email,action,resource_type,resource_id,summary,created_at FROM audit_events ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.AuditEvent{}
	for rows.Next() {
		var e store.AuditEvent
		if rows.Scan(&e.ID, &e.ActorEmail, &e.Action, &e.ResourceType, &e.ResourceID, &e.Summary, &e.CreatedAt) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}
