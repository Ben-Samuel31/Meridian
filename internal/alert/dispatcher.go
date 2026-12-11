package alert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Rule is an alert rule as stored; Webhook is the stored (normally encrypted) value.
type Rule struct {
	ID      uuid.UUID
	Name    string
	Webhook string
	EmailTo *string
}

// Delivery is one recorded delivery attempt.
type Delivery struct {
	RuleID         uuid.UUID
	IncidentID     *uuid.UUID // nil for test sends
	Channel        string     // "webhook" or "email"
	Status         string     // "sent" or "failed"
	Attempt        int
	ResponseStatus int
	Message        string
}

// Store is the persistence the dispatcher needs.
type Store interface {
	// IncidentFailureCount returns an incident's target and consecutive failure count.
	IncidentFailureCount(ctx context.Context, incidentID uuid.UUID) (targetID uuid.UUID, count int, err error)
	// RulesForFailure returns enabled rules on targetID whose threshold equals count.
	RulesForFailure(ctx context.Context, targetID uuid.UUID, count int) ([]Rule, error)
	Rule(ctx context.Context, id uuid.UUID) (Rule, error)
	RecordDelivery(ctx context.Context, d Delivery)
	// PlaintextWebhookRules returns rules whose webhook is not yet encrypted.
	PlaintextWebhookRules(ctx context.Context) ([]Rule, error)
	SetRuleWebhook(ctx context.Context, id uuid.UUID, webhook string) error
}

// Dispatcher sends alerts for incidents.
type Dispatcher struct {
	store  Store
	client *http.Client
	cipher WebhookCipher
	mailer *Mailer
	sleep  func(time.Duration)
}

// NewDispatcher returns a dispatcher. client should come from
// netguard.NewHTTPClient so webhooks cannot reach private addresses.
func NewDispatcher(store Store, client *http.Client, cipher WebhookCipher, mailer *Mailer) *Dispatcher {
	return &Dispatcher{store: store, client: client, cipher: cipher, mailer: mailer, sleep: time.Sleep}
}

// maxAttempts is how many times each channel is tried; attempt n waits 2n
// seconds before the next.
const maxAttempts = 3

// Dispatch notifies every enabled rule whose failure threshold the incident
// has just reached. Deliveries run in the background and never block the probe.
func (d *Dispatcher) Dispatch(ctx context.Context, incidentID uuid.UUID) {
	targetID, count, err := d.store.IncidentFailureCount(ctx, incidentID)
	if err != nil {
		return
	}
	rules, err := d.store.RulesForFailure(ctx, targetID, count)
	if err != nil {
		return
	}
	for _, rule := range rules {
		webhook, err := d.cipher.Decrypt(rule.Webhook)
		if err != nil {
			continue
		}
		message := fmt.Sprintf("Meridian alert: %s has failed %d consecutive times. Open Meridian to investigate.", rule.Name, count)
		body, _ := json.Marshal(map[string]any{
			"text": message, "incident_id": incidentID, "failure_count": count,
			"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": message,
			"themeColor": "E85D75", "title": "Meridian API alert",
			"sections": []map[string]any{{"facts": []map[string]any{{"name": "Rule", "value": rule.Name}, {"name": "Consecutive failures", "value": strconv.Itoa(count)}, {"name": "Incident", "value": incidentID.String()}}}},
		})
		go d.deliverWebhook(context.Background(), rule.ID, &incidentID, webhook, body)
		if rule.EmailTo != nil && strings.TrimSpace(*rule.EmailTo) != "" {
			go d.deliverEmail(context.Background(), rule.ID, &incidentID, rule.Name, count, *rule.EmailTo)
		}
	}
}

// Errors returned by SendTest.
var (
	ErrRuleNotFound       = errors.New("alert rule not found")
	ErrWebhookUnavailable = errors.New("could not prepare webhook")
)

// SendTest queues a test delivery to every channel of a rule.
func (d *Dispatcher) SendTest(ctx context.Context, ruleID uuid.UUID) error {
	rule, err := d.store.Rule(ctx, ruleID)
	if err != nil {
		return ErrRuleNotFound
	}
	webhook, err := d.cipher.Decrypt(rule.Webhook)
	if err != nil {
		return ErrWebhookUnavailable
	}
	message := "Meridian test alert: " + rule.Name + ". Delivery configuration is being checked."
	body, _ := json.Marshal(map[string]any{"text": message, "@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": message, "themeColor": "3B82F6", "title": "Meridian test alert"})
	go d.deliverWebhook(context.Background(), ruleID, nil, webhook, body)
	if rule.EmailTo != nil && strings.TrimSpace(*rule.EmailTo) != "" {
		go d.deliverEmail(context.Background(), ruleID, nil, rule.Name, 0, *rule.EmailTo)
	}
	return nil
}

// EncryptPlaintextWebhooks encrypts any webhook stored before encryption
// existed. It runs at startup and fails if no encryption key is configured.
func (d *Dispatcher) EncryptPlaintextWebhooks(ctx context.Context) error {
	rules, err := d.store.PlaintextWebhookRules(ctx)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		encrypted, err := d.cipher.Encrypt(rule.Webhook)
		if err != nil {
			return fmt.Errorf("encrypt legacy alert webhook: %w", err)
		}
		if err := d.store.SetRuleWebhook(ctx, rule.ID, encrypted); err != nil {
			return err
		}
	}
	return nil
}

func (d *Dispatcher) record(ctx context.Context, ruleID uuid.UUID, incidentID *uuid.UUID, channel, status string, attempt, responseStatus int, message string) {
	d.store.RecordDelivery(ctx, Delivery{RuleID: ruleID, IncidentID: incidentID, Channel: channel, Status: status, Attempt: attempt, ResponseStatus: responseStatus, Message: message})
}

// deliverWebhook POSTs body, retrying non-2xx responses and errors.
func (d *Dispatcher) deliverWebhook(ctx context.Context, ruleID uuid.UUID, incidentID *uuid.UUID, webhook string, body []byte) {
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, strings.NewReader(string(body)))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			var resp *http.Response
			resp, err = d.client.Do(req)
			status := 0
			if resp != nil {
				status = resp.StatusCode
				resp.Body.Close()
				if status >= 200 && status < 300 {
					d.record(ctx, ruleID, incidentID, "webhook", "sent", attempt, status, "")
					return
				}
				if err == nil {
					err = fmt.Errorf("webhook returned HTTP %d", status)
				}
			}
			d.record(ctx, ruleID, incidentID, "webhook", "failed", attempt, status, fmt.Sprint(err))
		} else {
			d.record(ctx, ruleID, incidentID, "webhook", "failed", attempt, 0, err.Error())
		}
		if attempt < maxAttempts {
			d.sleep(time.Duration(attempt*2) * time.Second)
		}
	}
}

// deliverEmail sends the alert email, retrying failures. A missing SMTP
// configuration is recorded once and not retried.
func (d *Dispatcher) deliverEmail(ctx context.Context, ruleID uuid.UUID, incidentID *uuid.UUID, rule string, count int, recipients string) {
	if !d.mailer.Configured() {
		d.record(ctx, ruleID, incidentID, "email", "failed", 1, 0, ErrSMTPNotConfigured.Error())
		return
	}
	to := strings.Split(recipients, ",")
	for i := range to {
		to[i] = strings.TrimSpace(to[i])
	}
	incidentText := "test delivery"
	if incidentID != nil {
		incidentText = incidentID.String()
	}
	body := fmt.Sprintf("%s has failed %d consecutive times. Incident: %s\r\n", rule, count, incidentText)
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		err := d.mailer.Send(to, "Meridian API alert: "+rule, body)
		if err == nil {
			d.record(ctx, ruleID, incidentID, "email", "sent", attempt, 0, "")
			return
		}
		d.record(ctx, ruleID, incidentID, "email", "failed", attempt, 0, err.Error())
		if attempt < maxAttempts {
			d.sleep(time.Duration(attempt*2) * time.Second)
		}
	}
}
