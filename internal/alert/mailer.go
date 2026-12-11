package alert

import (
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
)

// SMTPConfig is the outgoing mail server.
type SMTPConfig struct {
	Host, Port, Username, Password, From string
}

// Mailer sends plain-text email over SMTP.
type Mailer struct {
	cfg  SMTPConfig
	send func(addr string, a smtp.Auth, from string, to []string, msg []byte) error
}

// NewMailer returns a mailer for cfg.
func NewMailer(cfg SMTPConfig) *Mailer { return &Mailer{cfg: cfg, send: smtp.SendMail} }

// ErrSMTPNotConfigured is returned when SMTP_HOST or SMTP_FROM is missing.
var ErrSMTPNotConfigured = errors.New("SMTP is not configured")

// Configured reports whether a host and sender are set.
func (m *Mailer) Configured() bool { return m.cfg.Host != "" && m.cfg.From != "" }

// Send delivers one message to all recipients.
func (m *Mailer) Send(to []string, subject, body string) error {
	if !m.Configured() {
		return ErrSMTPNotConfigured
	}
	message := fmt.Sprintf("To: %s\r\nFrom: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s", strings.Join(to, ","), m.cfg.From, subject, body)
	var auth smtp.Auth
	if m.cfg.Username != "" {
		auth = smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)
	}
	return m.send(net.JoinHostPort(m.cfg.Host, m.cfg.Port), auth, m.cfg.From, to, []byte(message))
}
