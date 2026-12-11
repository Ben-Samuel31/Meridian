package api

import (
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/store"
)

func (s *Server) oidcConfig(c *gin.Context) { c.JSON(200, gin.H{"enabled": s.oidc.Enabled()}) }

func (s *Server) oidcLogin(c *gin.Context) {
	if !s.oidc.Enabled() {
		c.JSON(404, gin.H{"error": "SSO is not configured"})
		return
	}
	state, err := auth.NewState()
	if err != nil {
		c.JSON(500, gin.H{"error": "could not start SSO"})
		return
	}
	c.SetCookie("meridian_oidc_state", state, 300, "/auth/oidc", "", false, true)
	target, err := s.oidc.AuthCodeURL(state)
	if err != nil {
		c.JSON(500, gin.H{"error": "SSO configuration is invalid"})
		return
	}
	c.Redirect(http.StatusFound, target)
}

func (s *Server) oidcCallback(c *gin.Context) {
	stateCookie, err := c.Cookie("meridian_oidc_state")
	if err != nil || stateCookie == "" || !hmac.Equal([]byte(stateCookie), []byte(c.Query("state"))) {
		c.Redirect(http.StatusFound, s.cfg.DashboardURL+"/?sso_error=state")
		return
	}
	c.SetCookie("meridian_oidc_state", "", -1, "/auth/oidc", "", false, true)
	if c.Query("error") != "" || c.Query("code") == "" {
		c.Redirect(http.StatusFound, s.cfg.DashboardURL+"/?sso_error=cancelled")
		return
	}
	email, failure := s.oidc.Identity(c, c.Query("code"))
	if failure != "" {
		c.Redirect(http.StatusFound, s.cfg.DashboardURL+"/?sso_error="+failure)
		return
	}
	userID, role, err := s.db.UserByEmail(c, email)
	if err != nil {
		if !s.cfg.OIDCAutoProvision {
			c.Redirect(http.StatusFound, s.cfg.DashboardURL+"/?sso_error=access")
			return
		}
		role = s.cfg.OIDCDefaultRole
		if role != "admin" && role != "operator" && role != "viewer" {
			role = "viewer"
		}
		random := make([]byte, 32)
		_, _ = io.ReadFull(rand.Reader, random)
		hash, _ := bcrypt.GenerateFromPassword(random, bcrypt.DefaultCost)
		if userID, err = s.db.CreateUser(c, email, string(hash), role); err != nil {
			c.Redirect(http.StatusFound, s.cfg.DashboardURL+"/?sso_error=access")
			return
		}
	}
	signed, _, err := s.authn.StartSession(c, userID, email, role)
	if err != nil {
		c.Redirect(http.StatusFound, s.cfg.DashboardURL+"/?sso_error=session")
		return
	}
	c.Redirect(http.StatusFound, s.cfg.DashboardURL+"/?sso_token="+url.QueryEscape(signed))
}

func (s *Server) login(c *gin.Context) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "email and password are required"})
		return
	}
	user, err := s.db.CredentialsByEmail(c, in.Email)
	userID, role := user.ID, user.Role
	if err != nil || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(in.Password)) != nil {
		c.JSON(401, gin.H{"error": "invalid credentials"})
		return
	}
	if user.MFAEnabled {
		c.JSON(200, gin.H{"mfa_required": true, "challenge": s.authn.Signer().MFAChallenge(userID)})
		return
	}
	signed, expiresAt, err := s.authn.StartSession(c, userID, in.Email, role)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create session"})
		return
	}
	c.JSON(200, gin.H{"token": signed, "expires_at": expiresAt, "user": gin.H{"id": userID, "email": in.Email, "role": role}})
}

func (s *Server) verifyMFAChallenge(c *gin.Context) {
	var in struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "challenge and authentication code are required"})
		return
	}
	userID, err := s.authn.Signer().ParseMFAChallenge(in.Challenge)
	if err != nil || !s.authn.VerifyMFA(c, userID, in.Code) {
		c.JSON(401, gin.H{"error": "invalid or expired authentication code"})
		return
	}
	email, role, err := s.db.UserEmailRole(c, userID)
	if err != nil {
		c.JSON(401, gin.H{"error": "invalid authentication challenge"})
		return
	}
	signed, expiresAt, err := s.authn.StartSession(c, userID, email, role)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create session"})
		return
	}
	c.JSON(200, gin.H{"token": signed, "expires_at": expiresAt, "user": gin.H{"id": userID, "email": email, "role": role}})
}

func (s *Server) mfaSetup(c *gin.Context) {
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create MFA secret"})
		return
	}
	encrypted, err := auth.EncryptMFASecret(s.authn.MFAKey(), secret)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not protect MFA secret"})
		return
	}
	if err = s.db.StartMFASetup(c, c.GetString("actor_id"), encrypted); err != nil {
		c.JSON(500, gin.H{"error": "could not save MFA setup"})
		return
	}
	label := url.QueryEscape("Meridian:" + c.GetString("actor_email"))
	c.JSON(200, gin.H{"secret": secret, "otpauth_url": "otpauth://totp/" + label + "?secret=" + secret + "&issuer=Meridian&algorithm=SHA1&digits=6&period=30"})
}

func (s *Server) mfaStatus(c *gin.Context) {
	enabled, err := s.db.MFAEnabled(c, c.GetString("actor_id"))
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load MFA status"})
		return
	}
	c.JSON(200, gin.H{"enabled": enabled})
}

func (s *Server) mfaConfirm(c *gin.Context) {
	var in struct {
		Code string `json:"code"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "authentication code is required"})
		return
	}
	userID, _ := uuid.Parse(c.GetString("actor_id"))
	encrypted, err := s.db.MFASecret(c, userID)
	if err != nil {
		c.JSON(400, gin.H{"error": "start MFA setup first"})
		return
	}
	secret, err := auth.DecryptMFASecret(s.authn.MFAKey(), encrypted)
	if err != nil || !auth.ValidTOTP(secret, in.Code) {
		c.JSON(400, gin.H{"error": "invalid authentication code"})
		return
	}
	codes := []string{}
	hashes := []string{}
	for i := 0; i < 10; i++ {
		code, err := auth.NewRecoveryCode()
		if err != nil {
			c.JSON(500, gin.H{"error": "could not enable MFA"})
			return
		}
		codes = append(codes, code)
		hashes = append(hashes, auth.HashToken(code))
	}
	if err = s.db.EnableMFA(c, userID, hashes); err != nil {
		c.JSON(500, gin.H{"error": "could not enable MFA"})
		return
	}
	c.JSON(200, gin.H{"status": "MFA enabled", "recovery_codes": codes})
}

func (s *Server) mfaDisable(c *gin.Context) {
	var in struct {
		Code string `json:"code"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "authentication code is required"})
		return
	}
	userID, _ := uuid.Parse(c.GetString("actor_id"))
	if !s.authn.VerifyMFA(c, userID, in.Code) {
		c.JSON(401, gin.H{"error": "invalid authentication code"})
		return
	}
	if err := s.db.DisableMFA(c, userID); err != nil {
		c.JSON(500, gin.H{"error": "could not disable MFA"})
		return
	}
	c.JSON(200, gin.H{"status": "MFA disabled"})
}

func (s *Server) requestPasswordReset(c *gin.Context) {
	var in struct {
		Email string `json:"email"`
	}
	if c.ShouldBindJSON(&in) != nil || strings.TrimSpace(in.Email) == "" {
		c.JSON(400, gin.H{"error": "email is required"})
		return
	}
	if !s.mailer.Configured() {
		c.JSON(503, gin.H{"error": "password reset email is not configured"})
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	userID, err := s.db.UserIDByEmail(c, email)
	if err == nil {
		plain, tokenHash, err := auth.NewToken(auth.ResetTokenPrefix)
		if err != nil {
			c.JSON(500, gin.H{"error": "could not create password reset"})
			return
		}
		if err = s.db.CreatePasswordReset(c, userID, tokenHash); err != nil {
			c.JSON(500, gin.H{"error": "could not create password reset"})
			return
		}
		resetURL := s.cfg.DashboardURL + "/?reset_token=" + url.QueryEscape(plain)
		if err = s.mailer.Send([]string{email}, "Meridian password reset", "A password reset was requested for your Meridian account.\n\nSet a new password within 30 minutes:\n"+resetURL+"\n\nIf you did not request this, you can ignore this email."); err != nil {
			c.JSON(502, gin.H{"error": "could not deliver password reset email"})
			return
		}
	}
	// Always use the same success response after SMTP is confirmed, preventing account enumeration.
	c.JSON(202, gin.H{"status": "If an account exists for that email, a reset link has been sent."})
}

func (s *Server) confirmPasswordReset(c *gin.Context) {
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if c.ShouldBindJSON(&in) != nil || !strings.HasPrefix(in.Token, auth.ResetTokenPrefix) || len(in.Password) < 12 {
		c.JSON(400, gin.H{"error": "a valid reset token and a password of at least 12 characters are required"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not update password"})
		return
	}
	err = s.db.ResetPassword(c, auth.HashToken(in.Token), string(hash))
	if errors.Is(err, store.ErrResetTokenInvalid) {
		c.JSON(400, gin.H{"error": "reset link is invalid or expired"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "could not update password"})
		return
	}
	c.JSON(200, gin.H{"status": "password updated; please sign in"})
}

func (s *Server) logout(c *gin.Context) {
	sessionID, err := uuid.Parse(c.GetString("session_id"))
	if err != nil {
		c.JSON(401, gin.H{"error": "unauthorized"})
		return
	}
	if _, err = s.db.RevokeSession(c, sessionID, c.GetString("actor_id")); err != nil {
		c.JSON(500, gin.H{"error": "could not end session"})
		return
	}
	c.JSON(200, gin.H{"status": "signed out"})
}

func (s *Server) listSessions(c *gin.Context) {
	sessions, err := s.db.ListSessions(c, c.GetString("actor_id"))
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load sessions"})
		return
	}
	items := []gin.H{}
	for _, x := range sessions {
		items = append(items, gin.H{"id": x.ID, "created_at": x.CreatedAt, "expires_at": x.ExpiresAt, "last_seen_at": x.LastSeenAt, "revoked_at": x.RevokedAt, "current": x.ID.String() == c.GetString("session_id")})
	}
	c.JSON(200, items)
}

func (s *Server) revokeSession(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	revoked, err := s.db.RevokeSession(c, id, c.GetString("actor_id"))
	if err != nil {
		c.JSON(500, gin.H{"error": "could not revoke session"})
		return
	}
	if revoked == 0 {
		c.JSON(404, gin.H{"error": "active session not found"})
		return
	}
	c.JSON(200, gin.H{"status": "revoked"})
}

func (s *Server) revokeUserSessions(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	revoked, err := s.db.RevokeUserSessions(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not revoke user sessions"})
		return
	}
	c.JSON(200, gin.H{"revoked": revoked})
}
