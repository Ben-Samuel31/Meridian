package api

import (
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/meridian-observability/meridian/internal/auth"
)

func (s *Server) listAuditEvents(c *gin.Context) {
	events, err := s.db.ListAuditEvents(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load audit history"})
		return
	}
	out := []gin.H{}
	for _, e := range events {
		out = append(out, gin.H{"id": e.ID, "actor_email": e.ActorEmail, "action": e.Action, "resource_type": e.ResourceType, "resource_id": e.ResourceID, "summary": e.Summary, "created_at": e.CreatedAt})
	}
	c.JSON(200, out)
}

func (s *Server) createUser(c *gin.Context) {
	var in struct{ Email, Password, Role string }
	if c.ShouldBindJSON(&in) != nil || strings.TrimSpace(in.Email) == "" || len(in.Password) < 12 || (in.Role != "admin" && in.Role != "operator" && in.Role != "viewer") {
		c.JSON(400, gin.H{"error": "email, a password of at least 12 characters, and role admin, operator, or viewer are required"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create user"})
		return
	}
	id, err := s.db.CreateUser(c, strings.TrimSpace(in.Email), string(hash), in.Role)
	if err != nil {
		c.JSON(409, gin.H{"error": "a user with that email already exists"})
		return
	}
	c.JSON(201, gin.H{"id": id, "email": strings.TrimSpace(in.Email), "role": in.Role})
}

func (s *Server) listUsers(c *gin.Context) {
	users, err := s.db.ListUsers(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load users"})
		return
	}
	out := []gin.H{}
	for _, u := range users {
		out = append(out, gin.H{"id": u.ID, "email": u.Email, "role": u.Role, "created_at": u.CreatedAt})
	}
	c.JSON(200, out)
}

func (s *Server) deleteUser(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	actorID, err := uuid.Parse(c.GetString("actor_id"))
	if err != nil {
		c.JSON(401, gin.H{"error": "unauthorized"})
		return
	}
	deleted, err := s.db.DeleteUser(c, id, actorID)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not delete user"})
		return
	}
	if deleted == 0 {
		c.JSON(400, gin.H{"error": "you cannot delete your own account, or the user no longer exists"})
		return
	}
	c.Status(204)
}

func (s *Server) listAPITokens(c *gin.Context) {
	tokens, err := s.db.ListAPITokens(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load API tokens"})
		return
	}
	out := []gin.H{}
	for _, t := range tokens {
		out = append(out, gin.H{"id": t.ID, "name": t.Name, "target_id": t.TargetID, "scopes": t.Scopes, "expires_at": t.ExpiresAt, "revoked_at": t.RevokedAt, "last_used_at": t.LastUsedAt, "created_at": t.CreatedAt})
	}
	c.JSON(200, out)
}

func (s *Server) createAPIToken(c *gin.Context) {
	var in struct {
		Name, TargetID, ExpiresAt string   `json:"-"`
		Scopes                    []string `json:"scopes"`
	}
	var raw map[string]any
	if c.ShouldBindJSON(&raw) != nil {
		c.JSON(400, gin.H{"error": "invalid API token"})
		return
	}
	in.Name, _ = raw["name"].(string)
	in.TargetID, _ = raw["target_id"].(string)
	in.ExpiresAt, _ = raw["expires_at"].(string)
	if values, ok := raw["scopes"].([]any); ok {
		for _, v := range values {
			if value, ok := v.(string); ok {
				in.Scopes = append(in.Scopes, value)
			}
		}
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Scopes) == 0 {
		c.JSON(400, gin.H{"error": "name and at least one scope are required"})
		return
	}
	allowed := map[string]bool{"probes:run": true, "gates:run": true}
	for _, scope := range in.Scopes {
		if !allowed[scope] {
			c.JSON(400, gin.H{"error": "unsupported token scope"})
			return
		}
	}
	var targetID *uuid.UUID
	if strings.TrimSpace(in.TargetID) != "" {
		parsed, err := uuid.Parse(in.TargetID)
		if err != nil {
			c.JSON(400, gin.H{"error": "target_id must be a UUID"})
			return
		}
		targetID = &parsed
	}
	var expiresAt *time.Time
	if strings.TrimSpace(in.ExpiresAt) != "" {
		parsed, err := time.Parse(time.RFC3339, in.ExpiresAt)
		if err != nil || !parsed.After(time.Now()) {
			c.JSON(400, gin.H{"error": "expires_at must be a future ISO timestamp"})
			return
		}
		expiresAt = &parsed
	}
	plain, tokenHash, err := auth.NewToken(auth.APITokenPrefix)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not generate API token"})
		return
	}
	id, err := s.db.CreateAPIToken(c, strings.TrimSpace(in.Name), tokenHash, targetID, in.Scopes, expiresAt, c.GetString("actor_id"))
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create API token"})
		return
	}
	c.JSON(201, gin.H{"id": id, "name": strings.TrimSpace(in.Name), "token": plain, "scopes": in.Scopes, "target_id": targetID, "expires_at": expiresAt})
}

func (s *Server) revokeAPIToken(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	revoked, err := s.db.RevokeAPIToken(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not revoke API token"})
		return
	}
	if revoked == 0 {
		c.JSON(404, gin.H{"error": "active API token not found"})
		return
	}
	c.JSON(200, gin.H{"status": "revoked"})
}
