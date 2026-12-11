package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// OIDCConfig is a generic OpenID Connect provider (authorization-code flow).
type OIDCConfig struct {
	AuthURL, TokenURL, UserInfoURL      string
	ClientID, ClientSecret, RedirectURL string
}

// OIDC runs the authorization-code flow against one provider.
type OIDC struct {
	cfg    OIDCConfig
	client *http.Client
}

// NewOIDC returns an OIDC flow that calls the provider with client (which
// should come from netguard.NewHTTPClient).
func NewOIDC(cfg OIDCConfig, client *http.Client) *OIDC { return &OIDC{cfg: cfg, client: client} }

// Enabled reports whether every provider setting is present.
func (o *OIDC) Enabled() bool {
	c := o.cfg
	return c.AuthURL != "" && c.TokenURL != "" && c.UserInfoURL != "" && c.ClientID != "" && c.ClientSecret != "" && c.RedirectURL != ""
}

// NewState returns a random value for the CSRF state cookie.
func NewState() (string, error) {
	raw := make([]byte, 24)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// AuthCodeURL returns the provider login URL for state.
func (o *OIDC) AuthCodeURL(state string) (string, error) {
	target, err := url.Parse(o.cfg.AuthURL)
	if err != nil {
		return "", err
	}
	query := target.Query()
	query.Set("response_type", "code")
	query.Set("client_id", o.cfg.ClientID)
	query.Set("redirect_uri", o.cfg.RedirectURL)
	query.Set("scope", "openid profile email")
	query.Set("state", state)
	target.RawQuery = query.Encode()
	return target.String(), nil
}

// Failure stages reported by Identity, used as the dashboard's sso_error value.
const (
	FailureExchange = "exchange"
	FailureIdentity = "identity"
)

// Identity exchanges an authorization code for an access token and returns the
// user's lower-cased, provider-verified email. On failure it returns the stage
// that failed (FailureExchange or FailureIdentity) and an empty email.
func (o *OIDC) Identity(ctx context.Context, code string) (email, failure string) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {o.cfg.RedirectURL}, "client_id": {o.cfg.ClientID}, "client_secret": {o.cfg.ClientSecret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", FailureExchange
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := o.client.Do(req)
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp != nil {
			resp.Body.Close()
		}
		return "", FailureExchange
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1024*1024)).Decode(&token)
	resp.Body.Close()
	if err != nil || token.AccessToken == "" {
		return "", FailureIdentity
	}
	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, o.cfg.UserInfoURL, nil)
	if err != nil {
		return "", FailureIdentity
	}
	userReq.Header.Set("Authorization", "Bearer "+token.AccessToken)
	userResp, err := o.client.Do(userReq)
	if err != nil || userResp.StatusCode < 200 || userResp.StatusCode >= 300 {
		if userResp != nil {
			userResp.Body.Close()
		}
		return "", FailureIdentity
	}
	var profile struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	err = json.NewDecoder(io.LimitReader(userResp.Body, 1024*1024)).Decode(&profile)
	userResp.Body.Close()
	email = strings.ToLower(strings.TrimSpace(profile.Email))
	if err != nil || email == "" || !profile.EmailVerified {
		return "", FailureIdentity
	}
	return email, ""
}
