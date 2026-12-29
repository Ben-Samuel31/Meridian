// Command meridian runs the Meridian API server: it loads configuration,
// connects the stores, wires the services together and serves HTTP until
// interrupted.
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/alert"
	"github.com/meridian-observability/meridian/internal/api"
	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/config"
	"github.com/meridian-observability/meridian/internal/incident"
	"github.com/meridian-observability/meridian/internal/netguard"
	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/scheduler"
	mongostore "github.com/meridian-observability/meridian/internal/store/mongo"
	"github.com/meridian-observability/meridian/internal/store/postgres"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := config.Load()

	db, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		panic(err)
	}
	if err = db.Migrate(ctx); err != nil {
		panic(err)
	}
	if err = db.SeedAdmin(ctx, cfg.AdminEmail, cfg.AdminPassword); err != nil {
		panic(err)
	}
	mongo, err := mongostore.Connect(cfg.MongoURL, cfg.MongoDatabase)
	if err != nil {
		panic(err)
	}

	// Every outbound request (probes, webhooks, OIDC, workflows) goes through
	// the SSRF-guarded client.
	client := netguard.NewHTTPClient()
	webhooks := alert.NewWebhookCipher(cfg.AlertWebhookEncryptionKey)
	mailer := alert.NewMailer(alert.SMTPConfig{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, From: cfg.SMTPFrom})
	alerts := alert.NewDispatcher(db, client, webhooks, mailer)
	probes := probe.NewService(probe.NewEngine(client, db), db, mongo, incident.NewService(db, alerts))
	if err := alerts.EncryptPlaintextWebhooks(ctx); err != nil {
		panic(err)
	}
	sched := scheduler.New(ctx, func(ctx context.Context, targetID uuid.UUID) { _, _ = probes.Execute(ctx, targetID, "scheduler") })
	if err := sched.Start(db); err != nil {
		panic(err)
	}

	srv := api.New(api.Deps{
		Config:    cfg,
		Store:     db,
		Configs:   mongo,
		Scheduler: sched,
		Probes:    probes,
		Auth:      auth.NewService(db, auth.NewSigner(cfg.JWTSecret), cfg.MFAEncryptionKey, cfg.SessionHours),
		OIDC:      auth.NewOIDC(auth.OIDCConfig{AuthURL: cfg.OIDCAuthURL, TokenURL: cfg.OIDCTokenURL, UserInfoURL: cfg.OIDCUserInfoURL, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret, RedirectURL: cfg.OIDCRedirectURL}, client),
		Alerts:    alerts,
		Webhooks:  webhooks,
		Mailer:    mailer,
		Client:    client,
	})
	go srv.RunRetention(ctx)
	go alerts.WatchMonitoring(ctx)

	server := &http.Server{Addr: ":" + cfg.Port, Handler: srv.Handler()}
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			panic(err)
		}
	}()
	<-ctx.Done()
	sched.Stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdownCtx)
}
