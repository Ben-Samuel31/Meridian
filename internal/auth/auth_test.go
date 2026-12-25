package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fakeStore struct {
	tokens        map[string]APIToken
	touchedTokens []uuid.UUID
	sessions      map[uuid.UUID]uuid.UUID // session -> user
	users         map[uuid.UUID][2]string // user -> email, role
	agents        map[string]uuid.UUID
	agentErr      error
	mfaSecrets    map[uuid.UUID]string
	recovery      map[string]bool // unused code hashes
}

func (f *fakeStore) ActiveAPIToken(_ context.Context, hash string) (APIToken, error) {
	t, ok := f.tokens[hash]
	if !ok {
		return APIToken{}, errors.New("no rows")
	}
	return t, nil
}
func (f *fakeStore) TouchAPIToken(_ context.Context, id uuid.UUID) {
	f.touchedTokens = append(f.touchedTokens, id)
}
func (f *fakeStore) ActiveSessionUser(_ context.Context, sid, uid uuid.UUID) (string, string, error) {
	if f.sessions[sid] != uid {
		return "", "", errors.New("no rows")
	}
	u := f.users[uid]
	return u[0], u[1], nil
}
func (f *fakeStore) TouchSession(context.Context, uuid.UUID) {}
func (f *fakeStore) CreateSession(_ context.Context, uid uuid.UUID, _ time.Time) (uuid.UUID, error) {
	sid := uuid.New()
	f.sessions[sid] = uid
	return sid, nil
}
func (f *fakeStore) ActiveAgentID(_ context.Context, hash string) (uuid.UUID, error) {
	if f.agentErr != nil {
		return uuid.Nil, f.agentErr
	}
	id, ok := f.agents[hash]
	if !ok {
		return uuid.Nil, ErrRevokedAgentKey
	}
	return id, nil
}
func (f *fakeStore) EnabledMFASecret(_ context.Context, uid uuid.UUID) (string, error) {
	s, ok := f.mfaSecrets[uid]
	if !ok {
		return "", errors.New("no rows")
	}
	return s, nil
}
func (f *fakeStore) UseRecoveryCode(_ context.Context, _ uuid.UUID, hash string) error {
	if !f.recovery[hash] {
		return errors.New("no rows")
	}
	delete(f.recovery, hash)
	return nil
}

func newFake() *fakeStore {
	return &fakeStore{tokens: map[string]APIToken{}, sessions: map[uuid.UUID]uuid.UUID{}, users: map[uuid.UUID][2]string{}, agents: map[string]uuid.UUID{}, mfaSecrets: map[uuid.UUID]string{}, recovery: map[string]bool{}}
}

func TestSessionLifecycle(t *testing.T) {
	store := newFake()
	svc := NewService(store, NewSigner("test-secret"), "mfa-key", 24)
	uid := uuid.New()
	store.users[uid] = [2]string{"current@example.com", "operator"}
	token, expires, err := svc.StartSession(context.Background(), uid, "login@example.com", "admin")
	if err != nil || time.Until(expires) < 23*time.Hour {
		t.Fatalf("StartSession: %v %v", err, expires)
	}
	actor, err := svc.Authenticate(context.Background(), "Bearer "+token)
	if err != nil {
		t.Fatal(err)
	}
	// Email and role come from the database, not from the token's claims.
	if actor.Email != "current@example.com" || actor.Role != "operator" || actor.ID != uid.String() || actor.SessionID == "" {
		t.Fatalf("unexpected actor %+v", actor)
	}
	for sid := range store.sessions {
		delete(store.sessions, sid) // revoke
	}
	if _, err := svc.Authenticate(context.Background(), "Bearer "+token); err != ErrSessionRevoked {
		t.Fatalf("revoked session: got %v", err)
	}
}

func TestAuthenticateRejectsForgedAndForeignTokens(t *testing.T) {
	store := newFake()
	svc := NewService(store, NewSigner("test-secret"), "k", 24)
	forged := NewSigner("other-secret").SessionToken("a@b.c", uuid.New(), uuid.New(), "admin", time.Now().Add(time.Hour))
	challenge := svc.Signer().MFAChallenge(uuid.New())
	for _, raw := range []string{"", "Bearer nonsense", "Bearer " + forged, "Bearer " + challenge} {
		if _, err := svc.Authenticate(context.Background(), raw); err != ErrUnauthorized {
			t.Fatalf("%q: got %v, want ErrUnauthorized", raw, err)
		}
	}
	expired := svc.Signer().SessionToken("a@b.c", uuid.New(), uuid.New(), "admin", time.Now().Add(-time.Minute))
	if _, err := svc.Authenticate(context.Background(), expired); err != ErrUnauthorized {
		t.Fatalf("expired token: got %v", err)
	}
}

func TestAPITokensAreLookedUpByHash(t *testing.T) {
	store := newFake()
	svc := NewService(store, NewSigner("s"), "k", 24)
	plain, hash, err := NewToken(APITokenPrefix)
	if err != nil || !strings.HasPrefix(plain, APITokenPrefix) || hash != HashToken(plain) || strings.Contains(hash, plain) {
		t.Fatalf("NewToken: %q %q %v", plain, hash, err)
	}
	target := uuid.New()
	store.tokens[hash] = APIToken{ID: uuid.New(), Name: "ci", TargetID: &target, Scopes: []string{"gates:run"}}
	actor, err := svc.Authenticate(context.Background(), "Bearer "+plain)
	if err != nil || actor.Role != RoleIntegration || actor.Email != "integration: ci" || actor.TargetID != target.String() || actor.ID != "" {
		t.Fatalf("unexpected actor %+v, %v", actor, err)
	}
	if len(store.touchedTokens) != 1 {
		t.Fatal("token use must update last_used_at")
	}
	if _, err := svc.Authenticate(context.Background(), "Bearer meridian_unknown"); err != ErrInvalidAPIToken {
		t.Fatalf("unknown token: got %v", err)
	}
}

func TestAgentKeys(t *testing.T) {
	store := newFake()
	svc := NewService(store, NewSigner("s"), "k", 24)
	plain, hash, _ := NewToken(AgentKeyPrefix)
	id := uuid.New()
	store.agents[hash] = id
	if got, err := svc.AuthenticateAgent(context.Background(), " "+plain+" "); err != nil || got != id {
		t.Fatalf("got %v %v", got, err)
	}
	if _, err := svc.AuthenticateAgent(context.Background(), "meridian_notanagent"); err != ErrInvalidAgentKey {
		t.Fatalf("wrong prefix: got %v", err)
	}
	if _, err := svc.AuthenticateAgent(context.Background(), AgentKeyPrefix+"revoked"); err != ErrRevokedAgentKey {
		t.Fatalf("unknown key: got %v", err)
	}
	store.agentErr = errors.New("connection refused")
	if _, err := svc.AuthenticateAgent(context.Background(), plain); !errors.Is(err, store.agentErr) || errors.Is(err, ErrRevokedAgentKey) {
		t.Fatalf("a failed lookup must not look like a revoked key: got %v", err)
	}
}

func TestMFASecretEncryptionAndTOTP(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	ciphertext, err := EncryptMFASecret("test-mfa-key", secret)
	if err != nil || ciphertext == secret {
		t.Fatalf("MFA secret was not encrypted: %v", err)
	}
	decoded, err := DecryptMFASecret("test-mfa-key", ciphertext)
	if err != nil || decoded != secret {
		t.Fatalf("MFA secret decrypt failed: %v", err)
	}
	if _, err := DecryptMFASecret("wrong-key", ciphertext); err == nil {
		t.Fatal("decrypting with the wrong key must fail")
	}
	code, ok := TOTPCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
	if !ok || code != "287082" {
		t.Fatalf("unexpected TOTP code: %q", code)
	}
}

func TestVerifyMFAAcceptsTOTPAndSingleUseRecoveryCodes(t *testing.T) {
	store := newFake()
	svc := NewService(store, NewSigner("s"), "mfa-key", 24)
	uid := uuid.New()
	if svc.VerifyMFA(context.Background(), uid, "123456") {
		t.Fatal("users without MFA must not verify")
	}
	secret, _ := NewTOTPSecret()
	store.mfaSecrets[uid], _ = EncryptMFASecret("mfa-key", secret)
	now, _ := TOTPCode(secret, time.Now())
	if !svc.VerifyMFA(context.Background(), uid, now) {
		t.Fatal("current TOTP code must verify")
	}
	recovery, _ := NewRecoveryCode()
	store.recovery[HashToken(recovery)] = true
	if !svc.VerifyMFA(context.Background(), uid, " "+strings.ToLower(recovery)+" ") {
		t.Fatal("recovery code must verify, ignoring case and spaces")
	}
	if svc.VerifyMFA(context.Background(), uid, recovery) {
		t.Fatal("a recovery code must only work once")
	}
}

func TestMFAChallengeRoundTrip(t *testing.T) {
	s := NewSigner("s")
	uid := uuid.New()
	got, err := s.ParseMFAChallenge(s.MFAChallenge(uid))
	if err != nil || got != uid {
		t.Fatalf("got %v %v", got, err)
	}
	session := s.SessionToken("a@b.c", uid, uuid.New(), "admin", time.Now().Add(time.Hour))
	if _, err := s.ParseMFAChallenge(session); err == nil {
		t.Fatal("a session token must not be accepted as an MFA challenge")
	}
}

func TestOIDCConfigurationRequiresCompleteProvider(t *testing.T) {
	cfg := OIDCConfig{AuthURL: "https://id.example/authorize", TokenURL: "https://id.example/token", UserInfoURL: "https://id.example/userinfo", ClientID: "client", ClientSecret: "secret", RedirectURL: "https://meridian.example/auth/oidc/callback"}
	if !NewOIDC(cfg, nil).Enabled() {
		t.Fatal("complete OIDC config should be enabled")
	}
	cfg.ClientSecret = ""
	if NewOIDC(cfg, nil).Enabled() {
		t.Fatal("incomplete OIDC config must be disabled")
	}
}

func TestOIDCIdentity(t *testing.T) {
	verified := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if r.FormValue("code") != "good" || r.FormValue("client_secret") != "secret" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"at"}`))
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer at" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if verified {
				_, _ = w.Write([]byte(`{"email":" Person@Example.COM ","email_verified":true}`))
			} else {
				_, _ = w.Write([]byte(`{"email":"person@example.com","email_verified":false}`))
			}
		}
	}))
	defer srv.Close()
	o := NewOIDC(OIDCConfig{AuthURL: srv.URL + "/authorize", TokenURL: srv.URL + "/token", UserInfoURL: srv.URL + "/userinfo", ClientID: "c", ClientSecret: "secret", RedirectURL: "https://m/cb"}, srv.Client())
	if email, failure := o.Identity(context.Background(), "good"); email != "person@example.com" || failure != "" {
		t.Fatalf("got %q %q", email, failure)
	}
	if _, failure := o.Identity(context.Background(), "bad"); failure != FailureExchange {
		t.Fatalf("bad code: failure %q", failure)
	}
	verified = false
	if _, failure := o.Identity(context.Background(), "good"); failure != FailureIdentity {
		t.Fatalf("unverified email must be rejected, failure %q", failure)
	}
	login, _ := o.AuthCodeURL("st")
	if !strings.Contains(login, "state=st") || !strings.Contains(login, "scope=openid+profile+email") {
		t.Fatalf("login URL %q", login)
	}
}
