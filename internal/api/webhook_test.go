package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/config"
)

func (f *fakeStore) RecordDeployment(_ context.Context, targetID uuid.UUID, version, _ string, _ time.Time, source, deliveryID string) error {
	f.deploys = append(f.deploys, strings.Join([]string{targetID.String(), version, source, deliveryID}, "/"))
	return nil
}

const testWebhookSecret = "webhook-test-secret"

func sign(secret, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestDeploymentWebhookVerifiesHMAC(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newFakeStore()
	srv := New(Deps{Config: config.Config{WebhookSecret: testWebhookSecret}, Store: db}).Handler()
	target := uuid.New()
	valid := `{"target_id":"` + target.String() + `","version":"v7","deployed_by":"ci","delivery_id":"d-7"}`
	post := func(body, signature string) int {
		req := httptest.NewRequest("POST", "/webhooks/deployments", strings.NewReader(body))
		if signature != "" {
			req.Header.Set("X-Meridian-Signature", signature)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}
	for name, tc := range map[string]struct {
		body, signature string
		want            int
	}{
		"missing signature":           {valid, "", 401},
		"garbage signature":           {valid, "sha256=00", 401},
		"wrong secret":                {valid, sign("other-secret", valid), 401},
		"signature of another body":   {valid, sign(testWebhookSecret, valid+" "), 401},
		"uppercase hex is not equal":  {valid, strings.ToUpper(sign(testWebhookSecret, valid)), 401},
		"invalid json":                {"{", sign(testWebhookSecret, "{"), 400},
		"invalid target":              {`{"target_id":"x","version":"v","delivery_id":"d"}`, sign(testWebhookSecret, `{"target_id":"x","version":"v","delivery_id":"d"}`), 400},
		"missing delivery id":         {`{"target_id":"` + target.String() + `","version":"v"}`, sign(testWebhookSecret, `{"target_id":"`+target.String()+`","version":"v"}`), 400},
		"valid without sha256 prefix": {valid, strings.TrimPrefix(sign(testWebhookSecret, valid), "sha256="), 202},
		"valid":                       {valid, sign(testWebhookSecret, valid), 202},
	} {
		if got := post(tc.body, tc.signature); got != tc.want {
			t.Errorf("%s: status %d, want %d", name, got, tc.want)
		}
	}
	if len(db.deploys) != 2 || db.deploys[0] != target.String()+"/v7/github/d-7" {
		t.Fatalf("only verified deliveries are recorded, with the default source: %v", db.deploys)
	}
}
