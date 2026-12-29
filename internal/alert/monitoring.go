package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// MonitoringChange tells one alert rule that an agent stopped sending results
// for the rule's target, or sends them again.
type MonitoringChange struct {
	Rule          Rule
	Target, Agent string
	AgentID       uuid.UUID
	Stopped       bool
	Connected     bool // the agent itself still reaches Meridian
}

const monitoringCheck = 30 * time.Second

// monitoringWatch remembers since when agents could report: since the server
// started, or since it last slept or lost its database.
type monitoringWatch struct{ upSince, checked time.Time }

// WatchMonitoring alerts when agents stop or resume sending results, until ctx
// ends.
func (d *Dispatcher) WatchMonitoring(ctx context.Context) {
	ticker := time.NewTicker(monitoringCheck)
	defer ticker.Stop()
	w := &monitoringWatch{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.checkMonitoring(ctx, w, time.Now())
		}
	}
}

func (d *Dispatcher) checkMonitoring(ctx context.Context, w *monitoringWatch, now time.Time) {
	now = now.Round(0) // the monotonic clock can stand still while a machine sleeps
	if now.Sub(w.checked) > 3*monitoringCheck {
		w.upSince = now
	}
	ctx, cancel := context.WithTimeout(ctx, monitoringCheck)
	defer cancel()
	changes, err := d.store.MonitoringChanges(ctx, now, w.upSince)
	if err != nil {
		log.Printf("could not check whether agents still report: %v", err)
		return
	}
	w.checked = now
	d.dispatchMonitoring(changes)
}

// dispatchMonitoring sends one message per agent and destination, however many
// targets and rules lead there.
//
// shortcut: a crash between the state change and the delivery loses the
// message; store pending alerts when they must survive a restart.
func (d *Dispatcher) dispatchMonitoring(changes []MonitoringChange) {
	type key struct {
		agent       uuid.UUID
		stopped     bool
		channel, to string
	}
	type message struct {
		MonitoringChange
		targets []string
		rules   []uuid.UUID
	}
	messages := map[key]*message{}
	add := func(c MonitoringChange, channel, to string) {
		k := key{c.AgentID, c.Stopped, channel, to}
		if messages[k] == nil {
			messages[k] = &message{MonitoringChange: c}
		}
		m := messages[k]
		m.rules = append(m.rules, c.Rule.ID)
		if !slices.Contains(m.targets, c.Target) {
			m.targets = append(m.targets, c.Target)
		}
	}
	for _, c := range changes {
		if webhook, err := d.cipher.Decrypt(c.Rule.Webhook); err == nil {
			add(c, "webhook", webhook)
		}
		if c.Rule.EmailTo != nil && strings.TrimSpace(*c.Rule.EmailTo) != "" {
			add(c, "email", *c.Rule.EmailTo)
		}
	}
	for k, m := range messages {
		title, color := "monitoring resumed", "3FB68B"
		text := fmt.Sprintf("Meridian is getting results from agent %q again for %s.", m.Agent, nameList(m.targets))
		if m.Stopped {
			title, color = "monitoring stopped", "E8A33D"
			text = fmt.Sprintf("Meridian is getting no results from agent %q for %s. ", m.Agent, nameList(m.targets))
			if m.Connected {
				text += "The agent is connected but cannot run the check. Open Meridian to see why."
			} else {
				text += "The agent is not connected, so nothing is being checked."
			}
		}
		if k.channel == "email" {
			go d.sendEmail(context.Background(), m.rules, nil, "Meridian alert: "+title, text+"\r\n", k.to)
		} else {
			go d.deliverWebhook(context.Background(), m.rules, nil, k.to, card("Meridian alert: "+title, text, color))
		}
	}
}

// nameList joins names, and cuts a long list so chat tools accept it.
func nameList(names []string) string {
	const most = 10
	if len(names) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
	}
	return strings.Join(names, ", ")
}

// card is a message that both Slack and Teams webhooks accept.
func card(title, text, color string) []byte {
	body, _ := json.Marshal(map[string]any{"text": text, "@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": text, "themeColor": color, "title": title})
	return body
}
