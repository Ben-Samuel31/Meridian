package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/meridian-observability/meridian/internal/auth"
)

// originAllowed reports whether origin exactly matches one entry in the
// comma-separated allowlist. An empty origin (non-browser request) never matches.
func originAllowed(origin, allowlist string) bool {
	if origin == "" {
		return false
	}
	for _, value := range strings.Split(allowlist, ",") {
		if strings.TrimRight(strings.TrimSpace(value), "/") == origin {
			return true
		}
	}
	return false
}

func cors(allowlist string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Vary", "Origin")
		if origin := c.GetHeader("Origin"); originAllowed(origin, allowlist) {
			c.Header("Access-Control-Allow-Origin", origin)
		}
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		if c.Request.Method == http.MethodOptions {
			c.Status(204)
			c.Abort()
			return
		}
		c.Next()
	}
}

func (s *Server) auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		actor, err := s.authn.Authenticate(c, c.GetHeader("Authorization"))
		if err != nil {
			c.JSON(401, gin.H{"error": err.Error()})
			c.Abort()
			return
		}
		c.Set("actor_email", actor.Email)
		c.Set("actor_role", actor.Role)
		c.Set("actor_id", actor.ID)
		if actor.Role == auth.RoleIntegration {
			c.Set("token_scopes", actor.Scopes)
			if actor.TargetID != "" {
				c.Set("token_target_id", actor.TargetID)
			}
			if c.Request.Method != http.MethodPost || (!strings.HasSuffix(c.Request.URL.Path, "/probe") && !strings.HasSuffix(c.Request.URL.Path, "/gate")) {
				c.JSON(403, gin.H{"error": "API tokens can only be used for their scoped probe or release-gate action"})
				c.Abort()
				return
			}
		} else {
			c.Set("session_id", actor.SessionID)
		}
		c.Next()
	}
}

func (s *Server) agentAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		id, err := s.authn.AuthenticateAgent(c, c.GetHeader("X-Meridian-Agent-Key"))
		if errors.Is(err, auth.ErrInvalidAgentKey) || errors.Is(err, auth.ErrRevokedAgentKey) {
			c.JSON(401, gin.H{"error": err.Error()})
			c.Abort()
			return
		}
		if err != nil { // not a 401: an agent may stop for good on that
			c.JSON(503, gin.H{"error": "could not check the agent key, try again later"})
			c.Abort()
			return
		}
		c.Set("agent_id", id.String())
		c.Next()
	}
}

func (s *Server) requireProbeScope(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString("actor_role") != "integration" {
			role := c.GetString("actor_role")
			if role != "admin" && role != "operator" {
				c.JSON(403, gin.H{"error": "your role does not have permission for this action"})
				c.Abort()
				return
			}
			c.Next()
			return
		}
		scopes, _ := c.Get("token_scopes")
		allowed := false
		for _, value := range scopes.([]string) {
			if value == scope {
				allowed = true
			}
		}
		if !allowed {
			c.JSON(403, gin.H{"error": "API token does not include the required scope"})
			c.Abort()
			return
		}
		if scopedTarget := c.GetString("token_target_id"); scopedTarget != "" && scopedTarget != c.Param("id") {
			c.JSON(403, gin.H{"error": "API token is not allowed for this target"})
			c.Abort()
			return
		}
		c.Next()
	}
}

func (s *Server) requireRoles(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		role, _ := c.Get("actor_role")
		for _, allowed := range roles {
			if role == allowed {
				c.Next()
				return
			}
		}
		c.JSON(403, gin.H{"error": "your role does not have permission for this action"})
		c.Abort()
	}
}

func (s *Server) audit(action, resourceType, summary string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if c.Writer.Status() < 200 || c.Writer.Status() >= 300 {
			return
		}
		email, _ := c.Get("actor_email")
		rawID, _ := c.Get("actor_id")
		resourceID := c.Param("id")
		s.db.RecordAudit(c, fmt.Sprint(rawID), fmt.Sprint(email), action, resourceType, resourceID, summary)
	}
}
