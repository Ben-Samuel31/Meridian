package alert

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fakeStore struct {
	mu         sync.Mutex
	rules      []Rule
	askedFor   uuid.UUID // target and count of the last RulesForFailure
	askedCount int
	deliveries chan Delivery
	updated    map[uuid.UUID]string
	changes    []MonitoringChange
	changesErr error
	upSince    time.Time
}

func (f *fakeStore) RulesForFailure(_ context.Context, target uuid.UUID, count int) ([]Rule, error) {
	f.askedFor, f.askedCount = target, count
	return f.rules, nil
}
func (f *fakeStore) Rule(_ context.Context, id uuid.UUID) (Rule, error) {
	for _, r := range f.rules {
		if r.ID == id {
			return r, nil
		}
	}
	return Rule{}, errors.New("no rows")
}
func (f *fakeStore) RecordDelivery(_ context.Context, d Delivery) { f.deliveries <- d }
func (f *fakeStore) PlaintextWebhookRules(context.Context) ([]Rule, error) {
	var out []Rule
	for _, r := range f.rules {
		if !IsEncrypted(r.Webhook) {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeStore) SetRuleWebhook(_ context.Context, id uuid.UUID, webhook string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updated == nil {
		f.updated = map[uuid.UUID]string{}
	}
	f.updated[id] = webhook
	return nil
}

func next(t *testing.T, ch chan Delivery) Delivery {
	t.Helper()
	select {
	case d := <-ch:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a delivery record")
		return Delivery{}
	}
}

func TestAlertWebhookEncryptionAndMasking(t *testing.T) {
	c := NewWebhookCipher("test-only-key")
	plain := "https://hooks.example.test/services/very-sensitive-token"
	ciphertext, err := c.Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	if ciphertext == plain || !strings.HasPrefix(ciphertext, "enc:v1:") || strings.Contains(ciphertext, "very-sensitive-token") {
		t.Fatal("webhook was not encrypted")
	}
	decoded, err := c.Decrypt(ciphertext)
	if err != nil || decoded != plain {
		t.Fatalf("decrypt failed: %v, %q", err, decoded)
	}
	if _, err := NewWebhookCipher("other-key").Decrypt(ciphertext); err == nil {
		t.Fatal("decrypting with another key must fail")
	}
	if hint := Hint(plain); hint != "hooks.example.test" {
		t.Fatalf("unsafe hint: %q", hint)
	}
}

func TestWebhookEncryptionRequiresAKey(t *testing.T) {
	if _, err := NewWebhookCipher("  ").Encrypt("https://x.test"); err == nil {
		t.Fatal("encrypting without a key must fail instead of storing plain text")
	}
	if got, err := NewWebhookCipher("").Decrypt("https://legacy.test/hook"); err != nil || got != "https://legacy.test/hook" {
		t.Fatal("legacy plain-text webhooks must stay deliverable")
	}
}

func TestEncryptPlaintextWebhooks(t *testing.T) {
	c := NewWebhookCipher("k")
	sealed, _ := c.Encrypt("https://already.test")
	legacy := Rule{ID: uuid.New(), Webhook: "https://legacy.test/hook"}
	store := &fakeStore{rules: []Rule{legacy, {ID: uuid.New(), Webhook: sealed}}}
	if err := NewDispatcher(store, nil, c, NewMailer(SMTPConfig{})).EncryptPlaintextWebhooks(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.updated) != 1 || !IsEncrypted(store.updated[legacy.ID]) {
		t.Fatalf("expected only the legacy rule to be re-encrypted: %+v", store.updated)
	}
	if err := NewDispatcher(store, nil, NewWebhookCipher(""), nil).EncryptPlaintextWebhooks(context.Background()); err == nil {
		t.Fatal("startup must fail when plain-text webhooks exist and no key is configured")
	}
}

func TestDispatchDeliversWebhookAndRetries(t *testing.T) {
	var calls int
	var mu sync.Mutex
	var payload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
	}))
	defer srv.Close()
	c := NewWebhookCipher("k")
	sealed, _ := c.Encrypt(srv.URL)
	store := &fakeStore{deliveries: make(chan Delivery, 10), rules: []Rule{{ID: uuid.New(), Name: "Checkout", Webhook: sealed}}}
	d := NewDispatcher(store, srv.Client(), c, NewMailer(SMTPConfig{}))
	d.sleep = func(time.Duration) {}
	incident, target := uuid.New(), uuid.New()
	d.Dispatch(context.Background(), incident, target, 3)
	if store.askedFor != target || store.askedCount != 3 {
		t.Fatalf("rules must be matched on the given target and count: %v %d", store.askedFor, store.askedCount)
	}

	first := next(t, store.deliveries)
	if first.Status != "failed" || first.Attempt != 1 || first.ResponseStatus != 502 || first.Message != "webhook returned HTTP 502" {
		t.Fatalf("first attempt = %+v", first)
	}
	second := next(t, store.deliveries)
	if second.Status != "sent" || second.Attempt != 2 || *second.IncidentID != incident {
		t.Fatalf("second attempt = %+v", second)
	}
	mu.Lock()
	defer mu.Unlock()
	if payload["failure_count"] != float64(3) || !strings.Contains(payload["text"].(string), "Checkout has failed 3 consecutive times") {
		t.Fatalf("payload = %+v", payload)
	}
}

func TestEmailDeliveryAndMissingSMTP(t *testing.T) {
	emailTo := " a@example.com , b@example.com "
	rule := Rule{ID: uuid.New(), Name: "API", Webhook: "https://unused.test", EmailTo: &emailTo}
	store := &fakeStore{deliveries: make(chan Delivery, 10), rules: []Rule{rule}}

	d := NewDispatcher(store, nil, NewWebhookCipher("k"), NewMailer(SMTPConfig{}))
	d.deliverEmail(context.Background(), rule.ID, nil, rule.Name, 0, emailTo)
	if got := next(t, store.deliveries); got.Status != "failed" || got.Message != "SMTP is not configured" || got.Attempt != 1 {
		t.Fatalf("missing SMTP = %+v", got)
	}

	mailer := NewMailer(SMTPConfig{Host: "smtp.test", Port: "25", From: "meridian@test"})
	var sentTo []string
	var sentMsg string
	mailer.send = func(addr string, _ smtp.Auth, from string, to []string, msg []byte) error {
		sentTo, sentMsg = to, string(msg)
		return nil
	}
	d = NewDispatcher(store, nil, NewWebhookCipher("k"), mailer)
	d.deliverEmail(context.Background(), rule.ID, nil, rule.Name, 0, emailTo)
	if got := next(t, store.deliveries); got.Status != "sent" || got.Channel != "email" {
		t.Fatalf("email = %+v", got)
	}
	if len(sentTo) != 2 || sentTo[1] != "b@example.com" || !strings.Contains(sentMsg, "Subject: Meridian API alert: API\r\n") || !strings.Contains(sentMsg, "Incident: test delivery") {
		t.Fatalf("sent %v %q", sentTo, sentMsg)
	}
}

func TestSendTestErrors(t *testing.T) {
	store := &fakeStore{rules: []Rule{{ID: uuid.New(), Webhook: "enc:v1:not-base64!"}}}
	d := NewDispatcher(store, nil, NewWebhookCipher("k"), NewMailer(SMTPConfig{}))
	if err := d.SendTest(context.Background(), uuid.New()); err != ErrRuleNotFound {
		t.Fatalf("unknown rule: %v", err)
	}
	if err := d.SendTest(context.Background(), store.rules[0].ID); err != ErrWebhookUnavailable {
		t.Fatalf("corrupt webhook: %v", err)
	}
}
