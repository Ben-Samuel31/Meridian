package alert

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func (f *fakeStore) MonitoringChanges(_ context.Context, _, upSince time.Time) ([]MonitoringChange, error) {
	f.upSince = upSince
	changes := f.changes
	f.changes = nil
	return changes, f.changesErr
}

func TestMonitoringAlertsAreGrouped(t *testing.T) {
	texts := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		texts <- body["text"].(string)
	}))
	defer srv.Close()
	c := NewWebhookCipher("k")
	rule := func(path, email string) Rule {
		sealed, _ := c.Encrypt(srv.URL + path) // sealed differently every time
		return Rule{ID: uuid.New(), Webhook: sealed, EmailTo: &email}
	}
	office, cloud := uuid.New(), uuid.New()
	store := &fakeStore{deliveries: make(chan Delivery, 20), changes: []MonitoringChange{
		{Rule: rule("/ops", "ops@example.com"), Target: "Checkout", AgentID: office, Agent: "Office", Stopped: true},
		{Rule: rule("/ops", ""), Target: "Checkout", AgentID: office, Agent: "Office", Stopped: true},
		{Rule: rule("/ops", "ops@example.com"), Target: "Login", AgentID: office, Agent: "Office", Stopped: true},
		{Rule: rule("/ops", ""), Target: "Search", AgentID: cloud, Agent: "Cloud", Stopped: true, Connected: true},
		{Rule: rule("/ops", ""), Target: "Orders", AgentID: office, Agent: "Office"},
		{Rule: rule("/other", ""), Target: "Orders", AgentID: office, Agent: "Office"},
	}}
	mailer := NewMailer(SMTPConfig{Host: "smtp.test", Port: "25", From: "meridian@test"})
	mails := make(chan string, 10)
	mailer.send = func(_ string, _ smtp.Auth, _ string, _ []string, msg []byte) error { mails <- string(msg); return nil }
	d := NewDispatcher(store, srv.Client(), c, mailer)
	d.checkMonitoring(context.Background(), &monitoringWatch{}, time.Now())

	perRule := map[uuid.UUID]int{}
	for range 8 { // six rules by webhook, two by email
		got := next(t, store.deliveries)
		if got.Status != "sent" || got.IncidentID != nil {
			t.Fatalf("delivery %+v", got)
		}
		perRule[got.RuleID]++
	}
	if len(perRule) != 6 {
		t.Fatalf("every rule keeps its own history: %v", perRule)
	}
	count := map[string]int{}
	for range 4 {
		count[<-texts]++
	}
	stopped := `Meridian is getting no results from agent "Office" for Checkout, Login. The agent is not connected, so nothing is being checked.`
	for text, want := range map[string]int{
		stopped: 1,
		`Meridian is getting no results from agent "Cloud" for Search. The agent is connected but cannot run the check. Open Meridian to see why.`: 1,
		`Meridian is getting results from agent "Office" again for Orders.`:                                                                        2,
	} {
		if count[text] != want {
			t.Errorf("%d times %q, want %d; got %v", count[text], text, want, count)
		}
	}
	if mail := <-mails; len(mails) != 0 || len(texts) != 0 || !strings.Contains(mail, "Subject: Meridian alert: monitoring stopped\r\n") || !strings.Contains(mail, stopped) {
		t.Fatalf("mail %q, %d more mails, %d more posts", mail, len(mails), len(texts))
	}
}

func TestMonitoringForgivesMeridiansOwnDowntime(t *testing.T) {
	store := &fakeStore{}
	d := NewDispatcher(store, nil, NewWebhookCipher("k"), nil)
	w, start := &monitoringWatch{}, time.Now()
	tick := func(after time.Duration, wantSince time.Duration) {
		t.Helper()
		d.checkMonitoring(context.Background(), w, start.Add(after))
		if !store.upSince.Equal(start.Add(wantSince).Round(0)) {
			t.Fatalf("after %s: up since %s, want %s", after, store.upSince.Sub(start), wantSince)
		}
	}
	tick(0, 0)
	tick(30*time.Second, 0)
	tick(time.Hour, time.Hour) // the machine slept
	store.changesErr = errors.New("database down")
	for i := range 6 {
		d.checkMonitoring(context.Background(), w, start.Add(time.Hour+time.Duration(i+1)*30*time.Second))
	}
	store.changesErr = nil
	tick(time.Hour+4*time.Minute, time.Hour+4*time.Minute) // agents could not report either
}

func TestLongTargetListsAreCut(t *testing.T) {
	names := strings.Split(strings.Repeat("a", 12), "")
	if got := nameList(names); got != "a, a, a, a, a, a, a, a, a, a and 2 more" {
		t.Fatal(got)
	}
}
