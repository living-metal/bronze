package ledger_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river/rivertype"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/adapter/customhmac"
	"github.com/living-metal/bronze/internal/adapter/stripe"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/queue"
)

type ledgerTestEnv struct {
	migrator *pgxpool.Pool
	app      *pgxpool.Pool
	keyring  *crypto.Keyring
}

func setupLedgerIntegrationEnv(t *testing.T) ledgerTestEnv {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres ledger integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()

	migratorPool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL: config.Secret(migratorURL),
		MaxConns:    4,
		MinConns:    1,
	})
	if err != nil {
		t.Fatalf("connect migrator pool: %v", err)
	}
	t.Cleanup(migratorPool.Close)

	if roleErr := db.VerifyMigratorRole(ctx, migratorPool); roleErr != nil {
		t.Fatalf("VerifyMigratorRole() error = %v", roleErr)
	}

	appPool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL: config.Secret(appURL),
		MaxConns:    8,
		MinConns:    1,
	})
	if err != nil {
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	if roleErr := db.VerifyAppRole(ctx, appPool); roleErr != nil {
		t.Fatalf("VerifyAppRole() error = %v", roleErr)
	}
	if dbErr := db.VerifyDisposableTestDB(ctx, migratorPool, appPool); dbErr != nil {
		t.Fatalf("VerifyDisposableTestDB() error = %v", dbErr)
	}

	if migrateErr := db.MigrateUp(ctx, migratorPool, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); migrateErr != nil {
		t.Fatalf("MigrateUp() error = %v", migrateErr)
	}

	keyring, err := crypto.NewSingleKeyring(1, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("NewSingleKeyring() error = %v", err)
	}

	return ledgerTestEnv{
		migrator: migratorPool,
		app:      appPool,
		keyring:  keyring,
	}
}

func provisionTenantAndSource(
	t *testing.T,
	env ledgerTestEnv,
	tenantEnv db.Environment,
	provider string,
	signingSecret []byte,
	sourceCfg []byte,
) (tenantID, sourceID uuid.UUID, rawAPIKey string) {
	t.Helper()
	ctx := t.Context()

	tenantID = uuid.Must(uuid.NewV7())
	sourceID = uuid.Must(uuid.NewV7())
	slug := "ldg-" + tenantID.String()[24:]

	if _, err := sqlcgen.New(env.migrator).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID:     tenantID,
		Name:   "Ledger Tenant " + slug,
		Slug:   slug,
		Status: "active",
	}); err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}

	aad := crypto.SourceSecretAAD(tenantID, string(tenantEnv), sourceID, 1)
	ciphertext, keyVersion, err := env.keyring.Encrypt(signingSecret, aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	if len(sourceCfg) == 0 {
		sourceCfg = []byte(`{}`)
	}

	rawToken, keyPrefix, keySalt, keyHash, err := crypto.GenerateAPIKey(string(tenantEnv))
	if err != nil {
		t.Fatalf("GenerateAPIKey() error = %v", err)
	}

	tc := db.TenantContext{TenantID: tenantID, Environment: tenantEnv}
	if err := db.WithTenantTx(ctx, env.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, kErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          uuid.Must(uuid.NewV7()),
			TenantID:    tenantID,
			Environment: string(tenantEnv),
			Name:        "Read Key",
			KeyPrefix:   keyPrefix,
			KeySalt:     keySalt,
			KeyHash:     keyHash,
			Scopes:      []string{"read", "ingest"},
		}); kErr != nil {
			return kErr
		}
		_, sErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantID,
			Environment:             string(tenantEnv),
			Name:                    provider + " source",
			Provider:                provider,
			Status:                  "active",
			SigningSecretCiphertext: ciphertext,
			KeyVersion:              keyVersion,
			ReplayWindowSeconds:     300,
			Config:                  sourceCfg,
		})
		return sErr
	}); err != nil {
		t.Fatalf("provisionTenantAndSource tx error = %v", err)
	}

	return tenantID, sourceID, rawToken
}

func loadStripeFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "adapter", "stripe", "testdata", name))
	if err != nil {
		t.Fatalf("read stripe fixture %s: %v", name, err)
	}
	return raw
}

func stripeEvent(id, eventType string, created int, object, previous string) []byte {
	return fmt.Appendf(nil, `{"id":%q,"object":"event","type":%q,"created":%d,"livemode":false,"data":{"object":%s,"previous_attributes":%s}}`, id, eventType, created, object, previous)
}

func saleEvent(key string) []byte {
	return stripeEvent("evt_"+key+"_sale", "payment_intent.succeeded", 1735690000,
		fmt.Sprintf(`{"id":"pi_%[1]s","object":"payment_intent","amount":5000,"amount_received":5000,"currency":"usd","status":"succeeded","latest_charge":"ch_%[1]s"}`, key), "null")
}

func refundEvent(key, seq string, created, previous, total int, refunds string) []byte {
	return stripeEvent("evt_"+key+"_refund"+seq, "charge.refunded", created,
		fmt.Sprintf(`{"id":"ch_%[1]s","object":"charge","payment_intent":"pi_%[1]s","amount":5000,"amount_captured":5000,"amount_refunded":%[2]d,"captured":true,"currency":"usd","refunded":%[3]t,"status":"succeeded","refunds":%[4]s}`, key, total, total == 5000, refunds),
		fmt.Sprintf(`{"amount_refunded":%d}`, previous))
}

func fullRefundEvent(key string) []byte {
	return refundEvent(key, "1", 1735690010, 0, 5000, fmt.Sprintf(`{"data":[{"id":"re_%s","amount":5000,"status":"succeeded"}]}`, key))
}

func refundFailedEvent(key string) []byte {
	return stripeEvent("evt_"+key+"_failed", "refund.failed", 1735690020,
		fmt.Sprintf(`{"id":"re_%[1]s","object":"refund","amount":5000,"currency":"usd","charge":"ch_%[1]s","payment_intent":"pi_%[1]s","status":"failed"}`, key), "null")
}

func disputeEvent(key, eventType, status string, created int) []byte {
	return stripeEvent("evt_"+key+"_"+status, eventType, created,
		fmt.Sprintf(`{"id":"dp_%[1]s","object":"dispute","amount":5000,"currency":"usd","charge":"ch_%[1]s","payment_intent":"pi_%[1]s","reason":"fraudulent","status":%[2]q}`, key, status), "null")
}

func payoutEvent(key, status string, created int) []byte {
	return stripeEvent("evt_"+key+"_"+status, "payout."+status, created,
		fmt.Sprintf(`{"id":"po_%s","object":"payout","amount":1870,"currency":"usd","status":%q}`, key, status), "null")
}

func TestLedgerIntegration_EndToEndProjectionRetriesOutOfOrderAndBerylExport(t *testing.T) {
	env := setupLedgerIntegrationEnv(t)
	ctx := t.Context()

	reg, err := ingest.NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}

	riverInsertClient, err := queue.NewInsertOnlyClient(env.app, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	fixedNow := time.Date(2026, 3, 1, 10, 0, 1, 0, time.UTC)
	ingestSvc, err := ingest.NewPostgresService(env.app, riverInsertClient, env.keyring, ingest.SourceCacheOptions{
		Now: func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}

	normalizer, err := ledger.NewNormalizer(env.app, reg)
	if err != nil {
		t.Fatalf("NewNormalizer() error = %v", err)
	}

	queryStore, err := ledger.NewPostgresQueryStore(env.app)
	if err != nil {
		t.Fatalf("NewPostgresQueryStore() error = %v", err)
	}

	auth, err := api.NewPostgresKeyAuthenticator(env.app)
	if err != nil {
		t.Fatalf("NewPostgresKeyAuthenticator() error = %v", err)
	}

	srv := api.New(api.Options{
		Ingester:      ingestSvc,
		Authenticator: auth,
		Ledger:        queryStore,
	})

	stripeSecret := []byte("synthetic_stripe_secret_ledger_test")
	tenantA, sourceA, apiKeyA := provisionTenantAndSource(t, env, db.EnvSandbox, ingest.ProviderStripe, stripeSecret, nil)
	tenantB, sourceB, apiKeyB := provisionTenantAndSource(t, env, db.EnvSandbox, ingest.ProviderStripe, stripeSecret, nil)

	ingestAndNormalize := func(t *testing.T, tenantID, sourceID uuid.UUID, rawBody []byte) (rawEventID uuid.UUID) {
		t.Helper()
		hdr := http.Header{
			"Content-Type":         {"application/json"},
			stripe.SignatureHeader: {stripe.ComputeSignatureHeader(stripeSecret, fixedNow, rawBody)},
		}
		res, iErr := ingestSvc.Ingest(ctx, sourceID, hdr, rawBody)
		if iErr != nil {
			t.Fatalf("Ingest() error = %v", iErr)
		}
		if res.Duplicate {
			t.Fatalf("expected non-duplicate accept for %s", res.ExternalEventID)
		}
		rawEventID = uuid.MustParse(res.RawEventID)
		args := queue.NormalizeRawEventArgs{
			TenantID:          tenantID,
			Environment:       string(db.EnvSandbox),
			SourceID:          sourceID,
			RawEventID:        rawEventID,
			RawEventCreatedAt: fixedNow,
			Provider:          ingest.ProviderStripe,
		}
		if nErr := normalizer.NormalizeRawEvent(ctx, args); nErr != nil {
			t.Fatalf("NormalizeRawEvent(%s) error = %v", res.ExternalEventID, nErr)
		}
		// Simulate River at-least-once retry redelivery: must converge cleanly with zero duplicate facts!
		if retryErr := normalizer.NormalizeRawEvent(ctx, args); retryErr != nil {
			t.Fatalf("NormalizeRawEvent(retry %s) error = %v", res.ExternalEventID, retryErr)
		}
		return rawEventID
	}

	// 1. Out-of-order Payments sequence on pi_syn_001:
	//    succeeded -> created -> authorized -> captured -> failed -> partial refund 1 -> partial refund 2 -> dispute funds reinstated -> dispute funds withdrawn -> full refund.
	//    Proves:
	//    - settled NEVER regresses on stale pending/authorized/captured/failed
	//    - commutative cumulative refund/dispute totals even when reinstated funds arrive before withdrawn funds
	//    - retries produce 0 duplicate canonical_events or ledger_entries
	for _, fixture := range []string{
		"04_payment_intent_succeeded.json",
		"01_payment_intent_created.json",
		"03_payment_intent_amount_capturable_updated.json",
		"10_charge_captured.json",
		"08_payment_intent_payment_failed.json",
		"13_charge_refunded_partial_first.json",
		"14_charge_refunded_partial_second.json",
	} {
		ingestAndNormalize(t, tenantA, sourceA, loadStripeFixture(t, fixture))
	}
	for _, body := range []string{
		`{"id":"evt_syn_dp_reinstated","object":"event","type":"charge.dispute.funds_reinstated","created":1735689761,"livemode":false,"data":{"object":{"id":"dp_syn_016","object":"dispute","amount":5000,"currency":"usd","charge":"ch_syn_001","payment_intent":"pi_syn_001","reason":"fraudulent","status":"won","created":1735689750}}}`,
		`{"id":"evt_syn_dp_withdrawn","object":"event","type":"charge.dispute.funds_withdrawn","created":1735689751,"livemode":false,"data":{"object":{"id":"dp_syn_016","object":"dispute","amount":5000,"currency":"usd","charge":"ch_syn_001","payment_intent":"pi_syn_001","reason":"fraudulent","status":"needs_response","created":1735689750}}}`,
	} {
		ingestAndNormalize(t, tenantA, sourceA, []byte(body))
	}
	ingestAndNormalize(t, tenantA, sourceA, loadStripeFixture(t, "15_charge_refunded_full.json"))

	getJSON := func(t *testing.T, apiKey, path string, out any) {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d (body=%s), want 200", path, rec.Code, rec.Body.String())
		}
		if uErr := json.Unmarshal(rec.Body.Bytes(), out); uErr != nil {
			t.Fatalf("GET %s: unmarshal: %v", path, uErr)
		}
	}

	// Verify Tenant A's projected transaction via HTTP API GET /v1/transactions
	txReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/transactions?external_object_id=pi_syn_001", nil)
	txReq.Header.Set("Authorization", "Bearer "+apiKeyA)
	txRec := httptest.NewRecorder()
	srv.Router.ServeHTTP(txRec, txReq)
	if txRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/transactions = %d (body=%s), want 200", txRec.Code, txRec.Body.String())
	}
	var txPage ledger.TransactionPage
	if uErr := json.Unmarshal(txRec.Body.Bytes(), &txPage); uErr != nil {
		t.Fatalf("unmarshal txPage: %v", uErr)
	}
	if len(txPage.Data) != 1 {
		t.Fatalf("len(txPage.Data) = %d, want 1", len(txPage.Data))
	}
	tx := txPage.Data[0]
	if tx.Status != string(domain.StatusReversed) || tx.AmountMinor != 5000 || tx.RefundedAmountMinor != 5000 || tx.DisputedAmountMinor != 0 || tx.Currency != "USD" {
		t.Fatalf("projected transaction = %+v, want (status=reversed, amount=5000, refunded=5000, disputed=0, USD)", tx)
	}

	// Verify exactly 9 immutable ledger entries (0 duplicates from retry redeliveries) via cursor pagination (limit=4 -> 3 pages).
	// charge.captured adds none: it reports the settlement payment_intent.succeeded already recorded.
	var allEntries []ledger.EntryRecord
	cursor := ""
	for range 5 {
		url := fmt.Sprintf("/v1/transactions/%s/entries?limit=4", tx.ID)
		if cursor != "" {
			url += "&cursor=" + cursor
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		req.Header.Set("Authorization", "Bearer "+apiKeyA)
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET entries = %d (body=%s), want 200", rec.Code, rec.Body.String())
		}
		var page ledger.EntryPage
		if uErr := json.Unmarshal(rec.Body.Bytes(), &page); uErr != nil {
			t.Fatalf("unmarshal entryPage: %v", uErr)
		}
		allEntries = append(allEntries, page.Data...)
		if !page.HasMore {
			break
		}
		cursor = page.NextCursor
	}
	if len(allEntries) != 9 {
		t.Fatalf("total paginated ledger entries = %d, want 9 (no duplicates on retry)", len(allEntries))
	}

	// Beryl export of pi_syn_001 holds only settled movements: no pending, authorized, captured
	// or failed rows. The reinstated dispute is a compensating credit beside its withdrawal.
	var lifecycleObs ledger.ObservationPage
	getJSON(t, apiKeyA, "/v1/observations?external_object_id=pi_syn_001", &lifecycleObs)
	gotKinds := make(map[string]int)
	for _, o := range lifecycleObs.Data {
		gotKinds[o.Kind]++
		ext := o.Extensions.Bronze
		if o.AmountMinor <= 0 || (ext.Status != string(domain.StatusSettled) && ext.Status != string(domain.StatusReversed)) {
			t.Fatalf("exported a row that is not a settled movement: %+v", o)
		}
	}
	wantKinds := map[string]int{ledger.BerylKindSale: 1, ledger.BerylKindRefund: 3, ledger.BerylKindDispute: 2}
	if !maps.Equal(gotKinds, wantKinds) {
		t.Fatalf("pi_syn_001 observation kinds = %v, want %v", gotKinds, wantKinds)
	}
	var salePage ledger.ObservationPage
	getJSON(t, apiKeyA, "/v1/observations?external_object_id=pi_syn_001&kind=sale&limit=1", &salePage)
	if len(salePage.Data) != 1 || salePage.HasMore {
		t.Fatalf("kind=sale page = (%d rows, has_more=%t), want (1, false)", len(salePage.Data), salePage.HasMore)
	}

	// payment_intent.succeeded and charge.succeeded for one Connect sale record each movement
	// once, whichever arrives first.
	for i, chargeFirst := range []bool{false, true} {
		piBody := fmt.Appendf(nil, `{"id":"evt_dual_pi_%[1]d","object":"event","type":"payment_intent.succeeded","created":1735689800,"livemode":false,"data":{"object":{"id":"pi_dual_%[1]d","object":"payment_intent","amount":10000,"amount_received":10000,"application_fee_amount":250,"currency":"usd","status":"succeeded","latest_charge":"ch_dual_%[1]d","created":1735689800}}}`, i)
		chBody := fmt.Appendf(nil, `{"id":"evt_dual_ch_%[1]d","object":"event","type":"charge.succeeded","created":1735689800,"livemode":false,"data":{"object":{"id":"ch_dual_%[1]d","object":"charge","payment_intent":"pi_dual_%[1]d","amount":10000,"amount_captured":10000,"application_fee_amount":250,"captured":true,"paid":true,"currency":"usd","status":"succeeded","created":1735689800,"balance_transaction":{"id":"txn_dual_%[1]d","amount":10000,"fee":570,"net":9430,"currency":"usd","fee_details":[{"amount":320,"currency":"usd","type":"stripe_fee"},{"amount":250,"currency":"usd","type":"application_fee"}]}}}}`, i)
		bodies := [][]byte{piBody, chBody}
		if chargeFirst {
			bodies = [][]byte{chBody, piBody}
		}
		for _, body := range bodies {
			ingestAndNormalize(t, tenantA, sourceA, body)
		}

		var dualTx ledger.TransactionPage
		getJSON(t, apiKeyA, fmt.Sprintf("/v1/transactions?external_object_id=pi_dual_%d", i), &dualTx)
		if len(dualTx.Data) != 1 || dualTx.Data[0].Status != string(domain.StatusSettled) || dualTx.Data[0].AmountMinor != 10000 {
			t.Fatalf("dual-subscribed transaction (chargeFirst=%t) = %+v, want one settled at 10000", chargeFirst, dualTx.Data)
		}
		var dualEntries ledger.EntryPage
		getJSON(t, apiKeyA, fmt.Sprintf("/v1/transactions/%s/entries", dualTx.Data[0].ID), &dualEntries)
		got := make(map[string]int)
		for _, e := range dualEntries.Data {
			var meta struct {
				FeeKind string `json:"fee_kind"`
			}
			if uErr := json.Unmarshal(e.Metadata, &meta); uErr != nil {
				t.Fatalf("unmarshal entry metadata: %v", uErr)
			}
			got[fmt.Sprintf("%s/%s/%d", e.EntryType, meta.FeeKind, e.AmountMinor)]++
		}
		want := map[string]int{"settlement//10000": 1, "fee/application_fee/250": 1, "fee/stripe_fee/320": 1}
		if !maps.Equal(got, want) {
			t.Fatalf("dual-subscribed entries (chargeFirst=%t) = %v, want %v", chargeFirst, got, want)
		}
	}

	// A refund that overtakes a partial capture settles neither the authorization nor its amount.
	for _, tc := range []struct {
		object        string
		refunded      int64
		wantStatus    domain.TransactionStatus
		fullyRefunded bool
	}{
		{object: "pi_ooo_partial", refunded: 1000, wantStatus: domain.StatusSettled},
		{object: "pi_ooo_full", refunded: 3000, wantStatus: domain.StatusReversed, fullyRefunded: true},
	} {
		for _, body := range [][]byte{
			fmt.Appendf(nil, `{"id":"evt_%[1]s_created","object":"event","type":"payment_intent.created","created":1735689900,"livemode":false,"data":{"object":{"id":"%[1]s","object":"payment_intent","amount":5000,"currency":"usd","status":"requires_payment_method","created":1735689900}}}`, tc.object),
			fmt.Appendf(nil, `{"id":"evt_%[1]s_refunded","object":"event","type":"charge.refunded","created":1735689920,"livemode":false,"data":{"object":{"id":"ch_%[1]s","object":"charge","payment_intent":"%[1]s","amount":5000,"amount_captured":3000,"amount_refunded":%[2]d,"captured":true,"currency":"usd","refunded":%[3]t,"status":"succeeded","created":1735689910},"previous_attributes":{"amount_refunded":0}}}`, tc.object, tc.refunded, tc.fullyRefunded),
			fmt.Appendf(nil, `{"id":"evt_%[1]s_succeeded","object":"event","type":"payment_intent.succeeded","created":1735689910,"livemode":false,"data":{"object":{"id":"%[1]s","object":"payment_intent","amount":5000,"amount_received":3000,"currency":"usd","status":"succeeded","latest_charge":"ch_%[1]s","created":1735689900}}}`, tc.object),
		} {
			ingestAndNormalize(t, tenantA, sourceA, body)
		}
		var oooPage ledger.TransactionPage
		getJSON(t, apiKeyA, "/v1/transactions?external_object_id="+tc.object, &oooPage)
		if len(oooPage.Data) != 1 {
			t.Fatalf("%s: got %d transactions, want 1", tc.object, len(oooPage.Data))
		}
		if got := oooPage.Data[0]; got.Status != string(tc.wantStatus) || got.AmountMinor != 3000 || got.RefundedAmountMinor != tc.refunded {
			t.Fatalf("%s = (status=%s, amount=%d, refunded=%d), want (%s, 3000, %d)",
				tc.object, got.Status, got.AmountMinor, got.RefundedAmountMinor, tc.wantStatus, tc.refunded)
		}
	}

	// Compensating and out-of-order movements converge, and each one exports its own observation.
	for _, tc := range []struct {
		name         string
		object       string
		events       [][]byte
		wantStatus   domain.TransactionStatus
		wantAmount   int64
		wantRefunded int64
		wantDisputed int64
		kind         string
		wantRecords  map[string]string // record_id -> direction
	}{
		{
			name:       "failed refund settles the payment again",
			object:     "pi_refail",
			events:     [][]byte{saleEvent("refail"), fullRefundEvent("refail"), refundFailedEvent("refail")},
			wantStatus: domain.StatusSettled, wantAmount: 5000,
			kind: ledger.BerylKindRefund, wantRecords: map[string]string{"re_refail": "debit", "re_refail:reversal": "credit"},
		},
		{
			name:   "lost dispute before its withdrawal",
			object: "pi_lostooo",
			events: [][]byte{
				saleEvent("lostooo"),
				disputeEvent("lostooo", "charge.dispute.closed", "lost", 1735690020),
				disputeEvent("lostooo", "charge.dispute.funds_withdrawn", "needs_response", 1735690010),
			},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantDisputed: 5000,
			kind: ledger.BerylKindDispute, wantRecords: map[string]string{"dp_lostooo": "debit"},
		},
		{
			name:       "payout paid, then failed",
			object:     "po_paidfail",
			events:     [][]byte{payoutEvent("paidfail", "paid", 1735690010), payoutEvent("paidfail", "failed", 1735690020)},
			wantStatus: domain.StatusReversed, wantAmount: 1870,
			kind: ledger.BerylKindDeposit, wantRecords: map[string]string{"po_paidfail": "debit", "po_paidfail:reversal": "credit"},
		},
		{
			name:       "payout failed, then paid",
			object:     "po_failpaid",
			events:     [][]byte{payoutEvent("failpaid", "failed", 1735690020), payoutEvent("failpaid", "paid", 1735690010)},
			wantStatus: domain.StatusReversed, wantAmount: 1870,
			kind: ledger.BerylKindDeposit, wantRecords: map[string]string{"po_failpaid": "debit", "po_failpaid:reversal": "credit"},
		},
		{
			name:       "payout failed without being paid exports nothing",
			object:     "po_unpaid",
			events:     [][]byte{payoutEvent("unpaid", "created", 1735690010), payoutEvent("unpaid", "failed", 1735690020)},
			wantStatus: domain.StatusFailed, wantAmount: 1870,
			kind: ledger.BerylKindDeposit, wantRecords: map[string]string{},
		},
		{
			name:   "two refunds without an embedded refund list",
			object: "pi_tworef",
			events: [][]byte{
				saleEvent("tworef"),
				refundEvent("tworef", "1", 1735690010, 0, 1000, "null"),
				refundEvent("tworef", "2", 1735690020, 1000, 2500, "null"),
			},
			wantStatus: domain.StatusSettled, wantAmount: 5000, wantRefunded: 2500,
			kind: ledger.BerylKindRefund, wantRecords: map[string]string{
				"ch_tworef:refund:evt_tworef_refund1": "debit", "ch_tworef:refund:evt_tworef_refund2": "debit",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, body := range tc.events {
				ingestAndNormalize(t, tenantA, sourceA, body)
			}
			var got ledger.TransactionPage
			getJSON(t, apiKeyA, "/v1/transactions?external_object_id="+tc.object, &got)
			if len(got.Data) != 1 {
				t.Fatalf("got %d transactions, want 1", len(got.Data))
			}
			if g := got.Data[0]; g.Status != string(tc.wantStatus) || g.AmountMinor != tc.wantAmount ||
				g.RefundedAmountMinor != tc.wantRefunded || g.DisputedAmountMinor != tc.wantDisputed {
				t.Errorf("transaction = (status=%s, amount=%d, refunded=%d, disputed=%d), want (%s, %d, %d, %d)",
					g.Status, g.AmountMinor, g.RefundedAmountMinor, g.DisputedAmountMinor,
					tc.wantStatus, tc.wantAmount, tc.wantRefunded, tc.wantDisputed)
			}

			// The unfiltered export must admit the same rows as the kind filter.
			for _, query := range []string{"", "&kind=" + tc.kind} {
				var obs ledger.ObservationPage
				getJSON(t, apiKeyA, "/v1/observations?external_object_id="+tc.object+query, &obs)
				records := make(map[string]string)
				count := 0
				for _, o := range obs.Data {
					if o.Kind == tc.kind {
						records[o.Source.RecordID] = o.Direction
						count++
					}
				}
				if count != len(tc.wantRecords) || !maps.Equal(records, tc.wantRecords) {
					t.Errorf("%s observations (query %q) = %d rows %v, want %v", tc.kind, query, count, records, tc.wantRecords)
				}
			}
		})
	}

	// 2. Payout 17 end-to-end duplicate webhook + Beryl observation export (sale ch_017 2450 USD + fee 75 USD).
	payout17Body := []byte(`{
		"id": "evt_017",
		"object": "event",
		"type": "charge.succeeded",
		"created": 1772359201,
		"livemode": false,
		"data": {
			"object": {
				"id": "ch_017",
				"object": "charge",
				"amount": 2450,
				"amount_captured": 2450,
				"captured": true,
				"currency": "usd",
				"paid": true,
				"balance_transaction": {
					"id": "txn_017",
					"amount": 2450,
					"fee": 75,
					"net": 2375,
					"currency": "usd",
					"fee_details": [
						{"amount": 75, "currency": "usd", "type": "stripe_fee"}
					]
				}
			}
		}
	}`)
	payout17Hdr := http.Header{
		"Content-Type":         {"application/json"},
		stripe.SignatureHeader: {stripe.ComputeSignatureHeader(stripeSecret, fixedNow, payout17Body)},
	}
	// First request -> 202 accepted, second identical request -> 200 duplicate.
	firstRes, err := ingestSvc.Ingest(ctx, sourceA, payout17Hdr, payout17Body)
	if err != nil || firstRes.Duplicate || firstRes.Status != "accepted" {
		t.Fatalf("first payout-17 ingest = (%+v, %v), want accepted", firstRes, err)
	}
	secondRes, err := ingestSvc.Ingest(ctx, sourceA, payout17Hdr, payout17Body)
	if err != nil || !secondRes.Duplicate || secondRes.Status != "duplicate" {
		t.Fatalf("second payout-17 ingest = (%+v, %v), want duplicate", secondRes, err)
	}
	if norm17Err := normalizer.NormalizeRawEvent(ctx, queue.NormalizeRawEventArgs{
		TenantID:          tenantA,
		Environment:       string(db.EnvSandbox),
		SourceID:          sourceA,
		RawEventID:        uuid.MustParse(firstRes.RawEventID),
		RawEventCreatedAt: fixedNow,
		Provider:          ingest.ProviderStripe,
	}); norm17Err != nil {
		t.Fatalf("NormalizeRawEvent(evt_017) error = %v", norm17Err)
	}

	// Export Beryl portable observations for ch_017 via GET /v1/observations
	obsReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/observations?external_object_id=ch_017&currency=USD", nil)
	obsReq.Header.Set("Authorization", "Bearer "+apiKeyA)
	obsRec := httptest.NewRecorder()
	srv.Router.ServeHTTP(obsRec, obsReq)
	if obsRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/observations = %d (body=%s), want 200", obsRec.Code, obsRec.Body.String())
	}
	var obsPage ledger.ObservationPage
	if uErr := json.Unmarshal(obsRec.Body.Bytes(), &obsPage); uErr != nil {
		t.Fatalf("unmarshal obsPage: %v", uErr)
	}
	if len(obsPage.Data) != 2 {
		t.Fatalf("len(obsPage.Data) for ch_017 = %d, want 2 (1 sale + 1 fee)", len(obsPage.Data))
	}
	byKind := make(map[string]ledger.BerylObservation, 2)
	for _, o := range obsPage.Data {
		if o.SchemaVersion != ledger.BerylSchemaVersion || o.Source.Channel != ledger.BerylChannelWebhook {
			t.Fatalf("unexpected beryl envelope: %+v", o)
		}
		if o.Source.ProviderEventID == nil || *o.Source.ProviderEventID != "evt_017" {
			t.Fatalf("unexpected beryl provider_event_id: %+v", o.Source.ProviderEventID)
		}
		byKind[o.Kind] = o
	}
	if byKind[ledger.BerylKindSale].AmountMinor != 2450 || byKind[ledger.BerylKindSale].Source.RecordID != "ch_017" {
		t.Fatalf("unexpected sale observation: %+v", byKind[ledger.BerylKindSale])
	}
	if byKind[ledger.BerylKindFee].AmountMinor != 75 || byKind[ledger.BerylKindFee].Source.RecordID != "ch_017:fee:stripe_fee" {
		t.Fatalf("unexpected fee observation: %+v", byKind[ledger.BerylKindFee])
	}

	// 3. Tenant B isolation with identical external IDs (evt_017 / ch_017):
	//    Tenant B cannot read Tenant A's transaction, and Tenant B's own evt_017 stays completely isolated.
	crossReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/transactions/"+tx.ID.String(), nil)
	crossReq.Header.Set("Authorization", "Bearer "+apiKeyB)
	crossRec := httptest.NewRecorder()
	srv.Router.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET /v1/transactions/{id} = %d, want 404", crossRec.Code)
	}
	ingestAndNormalize(t, tenantB, sourceB, payout17Body)

	obsBReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/observations?kind=sale", nil)
	obsBReq.Header.Set("Authorization", "Bearer "+apiKeyB)
	obsBRec := httptest.NewRecorder()
	srv.Router.ServeHTTP(obsBRec, obsBReq)
	if obsBRec.Code != http.StatusOK {
		t.Fatalf("Tenant B GET /v1/observations = %d, want 200", obsBRec.Code)
	}
	var obsBPage ledger.ObservationPage
	if uErr := json.Unmarshal(obsBRec.Body.Bytes(), &obsBPage); uErr != nil {
		t.Fatalf("unmarshal obsBPage: %v", uErr)
	}
	if len(obsBPage.Data) != 1 || obsBPage.Data[0].TenantID != tenantB.String() {
		t.Fatalf("Tenant B observations leaked or missing: %+v", obsBPage.Data)
	}

	// 4. Custom HMAC declarative JSONPath end-to-end ingest + normalize + projection.
	customSecret := []byte("synthetic_custom_hmac_secret")
	customCfgRaw := []byte(`{
		"signature_header": "X-Partner-Sig",
		"signature_algorithm": "sha512",
		"signature_encoding": "base64",
		"timestamp_header": "X-Partner-Ts",
		"mapping": {
			"external_event_id": "$.meta.id",
			"event_type": "$.meta.kind",
			"external_object_id": "$.tx.ref",
			"occurred_at": "$.meta.at",
			"amount_minor": "$.tx.minor",
			"currency": "$.tx.ccy",
			"direction": "$.tx.dir",
			"status": "$.tx.state",
			"event_type_map": {"PAYMENT_OK": "payment.succeeded"},
			"direction_map": {"IN": "credit"},
			"status_map": {"DONE": "settled"}
		}
	}`)
	tenantC, sourceC, apiKeyC := provisionTenantAndSource(t, env, db.EnvLive, ingest.ProviderCustomHMAC, customSecret, customCfgRaw)
	customCfg, err := customhmac.ParseAndValidateConfig(customCfgRaw)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig() error = %v", err)
	}
	customBody := []byte(`{"meta":{"id":"cust_evt_1","kind":"PAYMENT_OK","at":"2026-03-01T10:00:01Z"},"tx":{"ref":"ord_99","minor":1500,"ccy":"JPY","dir":"IN","state":"DONE"}}`)
	tsStr := fixedNow.Format(time.RFC3339)
	customSig, err := customhmac.ComputeSignature(customCfg, customSecret, tsStr, customBody)
	if err != nil {
		t.Fatalf("ComputeSignature() error = %v", err)
	}
	custRes, err := ingestSvc.Ingest(ctx, sourceC, http.Header{
		"Content-Type":  {"application/json"},
		"X-Partner-Sig": {customSig},
		"X-Partner-Ts":  {tsStr},
	}, customBody)
	if err != nil || custRes.Duplicate {
		t.Fatalf("Custom HMAC Ingest() = (%+v, %v)", custRes, err)
	}
	if normCustErr := normalizer.NormalizeRawEvent(ctx, queue.NormalizeRawEventArgs{
		TenantID:          tenantC,
		Environment:       string(db.EnvLive),
		SourceID:          sourceC,
		RawEventID:        uuid.MustParse(custRes.RawEventID),
		RawEventCreatedAt: fixedNow,
		Provider:          ingest.ProviderCustomHMAC,
	}); normCustErr != nil {
		t.Fatalf("Custom HMAC NormalizeRawEvent() error = %v", normCustErr)
	}
	custTxReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/transactions?currency=JPY", nil)
	custTxReq.Header.Set("Authorization", "Bearer "+apiKeyC)
	custTxRec := httptest.NewRecorder()
	srv.Router.ServeHTTP(custTxRec, custTxReq)
	if custTxRec.Code != http.StatusOK {
		t.Fatalf("Custom HMAC GET /v1/transactions = %d (body=%s)", custTxRec.Code, custTxRec.Body.String())
	}
	var custTxPage ledger.TransactionPage
	if uErr := json.Unmarshal(custTxRec.Body.Bytes(), &custTxPage); uErr != nil {
		t.Fatalf("unmarshal custTxPage: %v", uErr)
	}
	if len(custTxPage.Data) != 1 || custTxPage.Data[0].AmountMinor != 1500 || custTxPage.Data[0].Currency != "JPY" {
		t.Fatalf("unexpected custom_hmac JPY transaction: %+v", custTxPage.Data)
	}

	// 5. Append-only triggers & grants block UPDATE/DELETE on canonical_events and ledger_entries
	//    and DELETE on transactions (even under bronze_migrator table owner!).
	for _, stmt := range []string{
		"UPDATE public.canonical_events SET event_type = 'event.unclassified'",
		"DELETE FROM public.canonical_events",
		"UPDATE public.ledger_entries SET amount_minor = 0",
		"DELETE FROM public.ledger_entries",
		"DELETE FROM public.transactions",
	} {
		if _, mutErr := env.migrator.Exec(ctx, stmt); mutErr == nil {
			t.Fatalf("expected append-only trigger to reject %q, but it succeeded", stmt)
		} else {
			var pgErr *pgconn.PgError
			if !errors.As(mutErr, &pgErr) || pgErr.Code != "55000" {
				t.Fatalf("statement %q error = %v, want SQLSTATE 55000", stmt, mutErr)
			}
		}
	}

	// 6. Unparseable payload (fractional amount) cancels River job cleanly via river.JobCancel without partial writes.
	badBody := []byte(`{"id":"evt_bad_float","object":"event","type":"payment_intent.succeeded","created":1772359201,"livemode":false,"data":{"object":{"id":"pi_bad_float","amount":19.99,"currency":"usd"}}}`)
	badHdr := http.Header{
		"Content-Type":         {"application/json"},
		stripe.SignatureHeader: {stripe.ComputeSignatureHeader(stripeSecret, fixedNow, badBody)},
	}
	badRes, err := ingestSvc.Ingest(ctx, sourceA, badHdr, badBody)
	if err != nil {
		t.Fatalf("Ingest(bad float) error = %v", err)
	}
	normErr := normalizer.NormalizeRawEvent(ctx, queue.NormalizeRawEventArgs{
		TenantID:          tenantA,
		Environment:       string(db.EnvSandbox),
		SourceID:          sourceA,
		RawEventID:        uuid.MustParse(badRes.RawEventID),
		RawEventCreatedAt: fixedNow,
		Provider:          ingest.ProviderStripe,
	})
	var cancelErr *rivertype.JobCancelError
	if !errors.As(normErr, &cancelErr) {
		t.Fatalf("NormalizeRawEvent(fractional amount) err = %v, want *rivertype.JobCancelError", normErr)
	}
}

// permutations returns every ordering of the indexes 0 to n-1.
func permutations(n int) [][]int {
	if n == 0 {
		return [][]int{nil}
	}
	var orders [][]int
	for _, shorter := range permutations(n - 1) {
		for at := range n {
			orders = append(orders, slices.Insert(slices.Clone(shorter), at, n-1))
		}
	}
	return orders
}

// projectedPayment is the part of a transaction row that must not depend on arrival order.
type projectedPayment struct {
	status, direction          string
	amount, refunded, disputed int64
	chargeID                   string // from the row's metadata, which names the event that set the amount
}

// TestLedgerIntegration_EveryArrivalOrderConverges replays each scenario once per arrival order and
// requires the same transaction and the same exported observations every time.
func TestLedgerIntegration_EveryArrivalOrderConverges(t *testing.T) {
	env := setupLedgerIntegrationEnv(t)
	ctx := t.Context()

	reg, err := ingest.NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}
	riverInsertClient, err := queue.NewInsertOnlyClient(env.app, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}
	fixedNow := time.Date(2026, 3, 1, 10, 0, 1, 0, time.UTC)
	ingestSvc, err := ingest.NewPostgresService(env.app, riverInsertClient, env.keyring, ingest.SourceCacheOptions{
		Now: func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}
	normalizer, err := ledger.NewNormalizer(env.app, reg)
	if err != nil {
		t.Fatalf("NewNormalizer() error = %v", err)
	}
	store, err := ledger.NewPostgresQueryStore(env.app)
	if err != nil {
		t.Fatalf("NewPostgresQueryStore() error = %v", err)
	}

	type source struct {
		provider           string
		tenantID, sourceID uuid.UUID
		sign               func(body []byte) http.Header
	}
	secret := []byte("synthetic_arrival_order_secret")
	stripeSource := source{provider: ingest.ProviderStripe, sign: func(body []byte) http.Header {
		return http.Header{stripe.SignatureHeader: {stripe.ComputeSignatureHeader(secret, fixedNow, body)}}
	}}
	stripeSource.tenantID, stripeSource.sourceID, _ = provisionTenantAndSource(t, env, db.EnvSandbox, stripeSource.provider, secret, nil)
	customSource := source{provider: ingest.ProviderCustomHMAC, sign: func(body []byte) http.Header {
		ts := fixedNow.Format(time.RFC3339)
		return http.Header{
			customhmac.DefaultTimestampHeader: {ts},
			customhmac.DefaultSignatureHeader: {customhmac.ComputeDefaultSignature(secret, ts, body)},
		}
	}}
	customSource.tenantID, customSource.sourceID, _ = provisionTenantAndSource(t, env, db.EnvSandbox, customSource.provider, secret, []byte(`{
		"mapping": {
			"external_event_id": "$.id",
			"event_type": "$.type",
			"external_object_id": "$.order",
			"occurred_at": "$.at",
			"amount_minor": "$.amount",
			"default_currency": "USD",
			"direction": "$.direction",
			"default_direction": "credit",
			"status": "$.status"
		}
	}`))
	customCaptureMappedSource := source{provider: ingest.ProviderCustomHMAC, sign: customSource.sign}
	customCaptureMappedSource.tenantID, customCaptureMappedSource.sourceID, _ = provisionTenantAndSource(t, env, db.EnvSandbox, customCaptureMappedSource.provider, secret, []byte(`{
		"mapping": {
			"external_event_id": "$.id",
			"event_type": "$.type",
			"external_object_id": "$.order",
			"occurred_at": "$.at",
			"amount_minor": "$.amount",
			"default_currency": "USD",
			"direction": "$.direction",
			"default_direction": "credit",
			"status": "$.status",
			"entry_type_map": {"payment.captured": "capture"}
		}
	}`))

	intentEvent := func(key, id, eventType string, created, amount int) []byte {
		return stripeEvent("evt_"+key+"_"+id, "payment_intent."+eventType, created,
			fmt.Sprintf(`{"id":"pi_%[1]s","object":"payment_intent","amount":%[2]d,"amount_capturable":%[2]d,"currency":"usd","latest_charge":"ch_%[1]s_%[3]s"}`, key, amount, id), "null")
	}
	// customEvent leaves direction out when it is empty, so the mapping's default_direction applies.
	customEvent := func(key, id, eventType, status, direction string, minute, amount int) []byte {
		if direction != "" {
			direction = fmt.Sprintf(`,"direction":%q`, direction)
		}
		return fmt.Appendf(nil, `{"id":"evt_%[1]s_%[2]s","type":%[3]q,"order":"ord_%[1]s","at":"2026-03-01T09:%02[4]d:00Z","amount":%[5]d,"status":%[6]q%[7]s}`,
			key, id, eventType, minute, amount, status, direction)
	}
	customSale := func(key string) []byte {
		return customEvent(key, "sale", "payment.succeeded", "settled", "", 0, 1000)
	}

	// In wantObservations, KEY stands for the key each replay puts in its provider IDs.
	for i, tc := range []struct {
		name             string
		source           source
		events           func(key string) [][]byte
		want             projectedPayment
		wantObservations []string // "<kind> <direction> <amount> <record_id>"
	}{
		{
			name:   "sale, refund, refund failed",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{saleEvent(key), fullRefundEvent(key), refundFailedEvent(key)}
			},
			want: projectedPayment{status: "settled", direction: "credit", amount: 5000, chargeID: "ch_KEY"},
			wantObservations: []string{
				"refund credit 5000 re_KEY:reversal", "refund debit 5000 re_KEY", "sale credit 5000 ch_KEY",
			},
		},
		{
			name:   "sale, full refund, stale authorization and pending",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					saleEvent(key), fullRefundEvent(key),
					intentEvent(key, "auth", "amount_capturable_updated", 1735689950, 6000),
					intentEvent(key, "pending", "processing", 1735689940, 7000),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 5000, refunded: 5000, chargeID: "ch_KEY"},
			wantObservations: []string{"refund debit 5000 re_KEY", "sale credit 5000 ch_KEY"},
		},
		{
			name:   "failed refund beside an open dispute",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					saleEvent(key), fullRefundEvent(key), refundFailedEvent(key),
					disputeEvent(key, "charge.dispute.funds_withdrawn", "needs_response", 1735690030),
				}
			},
			want: projectedPayment{status: "settled", direction: "credit", amount: 5000, disputed: 5000, chargeID: "ch_KEY"},
			wantObservations: []string{
				"dispute debit 5000 dp_KEY", "refund credit 5000 re_KEY:reversal", "refund debit 5000 re_KEY", "sale credit 5000 ch_KEY",
			},
		},
		{
			name:   "authorized 10:00, failed 10:10",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					intentEvent(key, "auth", "amount_capturable_updated", 1735725600, 5000),
					intentEvent(key, "failed", "payment_failed", 1735726200, 4000),
				}
			},
			want: projectedPayment{status: "failed", direction: "credit", amount: 4000, chargeID: "ch_KEY_failed"},
		},
		{
			name:   "failed 10:00, authorized 10:10",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					intentEvent(key, "failed", "payment_failed", 1735725600, 4000),
					intentEvent(key, "auth", "amount_capturable_updated", 1735726200, 5000),
				}
			},
			want: projectedPayment{status: "authorized", direction: "credit", amount: 5000, chargeID: "ch_KEY_auth"},
		},
		{
			name:   "authorized and failed in the same second",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					intentEvent(key, "auth", "amount_capturable_updated", 1735725600, 5000),
					intentEvent(key, "failed", "payment_failed", 1735725600, 4000),
				}
			},
			want: projectedPayment{status: "failed", direction: "credit", amount: 4000, chargeID: "ch_KEY_failed"},
		},
		{
			name:   "authorized 10:00, failed 10:10, processing 10:20",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					intentEvent(key, "auth", "amount_capturable_updated", 1735725600, 5000),
					intentEvent(key, "failed", "payment_failed", 1735726200, 4000),
					intentEvent(key, "processing", "processing", 1735726800, 6000),
				}
			},
			want: projectedPayment{status: "failed", direction: "credit", amount: 4000, chargeID: "ch_KEY_failed"},
		},
		{
			name:   "authorized 10:00, failed 10:10, authorized again 10:20",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					intentEvent(key, "auth", "amount_capturable_updated", 1735725600, 5000),
					intentEvent(key, "failed", "payment_failed", 1735726200, 4000),
					intentEvent(key, "retry", "amount_capturable_updated", 1735726800, 4500),
				}
			},
			want: projectedPayment{status: "authorized", direction: "credit", amount: 4500, chargeID: "ch_KEY_retry"},
		},
		{
			name:   "custom sale, refund pending, refund settled",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "rpending", "refund.created", "pending", "debit", 10, 500),
					customEvent(key, "rsettled", "refund.succeeded", "settled", "debit", 20, 500),
				}
			},
			want:             projectedPayment{status: "settled", direction: "credit", amount: 1000, refunded: 500},
			wantObservations: []string{"refund debit 500 ord_KEY:refund:evt_KEY_rsettled", "sale credit 1000 ord_KEY"},
		},
		{
			name:   "custom sale, refund pending, refund failed",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "rpending", "refund.created", "pending", "debit", 10, 400),
					customEvent(key, "rfailed", "refund.failed", "failed", "debit", 20, 400),
				}
			},
			want:             projectedPayment{status: "settled", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY"},
		},
		{
			name:   "custom return with the mapping's default credit",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{customSale(key), customEvent(key, "return", "payment.returned", "reversed", "", 10, 1000)}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY", "sale debit 1000 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "custom return sent as credit, stale authorization",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "return", "payment.returned", "reversed", "credit", 20, 1000),
					customEvent(key, "auth", "payment.authorized", "authorized", "credit", 10, 1200),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY", "sale debit 1000 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "custom partial return sent as debit",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{customSale(key), customEvent(key, "return", "payment.returned", "reversed", "debit", 10, 400)}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY", "sale debit 400 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "custom partial return sent as a settled debit, stale authorization",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "return", "payment.returned", "settled", "debit", 20, 400),
					customEvent(key, "auth", "payment.authorized", "authorized", "credit", 10, 1200),
				}
			},
			want:             projectedPayment{status: "settled", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY", "sale debit 400 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "custom capture above the settled amount, return",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "capture", "payment.captured", "captured", "credit", 10, 1100),
					customEvent(key, "return", "payment.returned", "reversed", "credit", 20, 1000),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY", "sale debit 1000 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "custom payment returned in two parts",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "return1", "payment.returned", "reversed", "debit", 10, 400),
					customEvent(key, "return2", "payment.returned", "reversed", "debit", 20, 600),
				}
			},
			want: projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{
				"sale credit 1000 ord_KEY", "sale debit 400 ord_KEY:reversal:evt_KEY_return1", "sale debit 600 ord_KEY:reversal:evt_KEY_return2",
			},
		},
		{
			name:   "custom return beside a refund that failed",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "refund", "refund.succeeded", "settled", "debit", 10, 400),
					customEvent(key, "rfailed", "refund.failed", "settled", "credit", 20, 400),
					customEvent(key, "return", "payment.returned", "reversed", "credit", 30, 1000),
				}
			},
			want: projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{
				"refund credit 400 ord_KEY:refund:evt_KEY_rfailed", "refund debit 400 ord_KEY:refund:evt_KEY_refund",
				"sale credit 1000 ord_KEY", "sale debit 1000 ord_KEY:reversal:evt_KEY_return",
			},
		},
		{
			name:   "custom lost dispute, stale authorization",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "lost", "dispute.lost", "reversed", "debit", 20, 1000),
					customEvent(key, "auth", "payment.authorized", "authorized", "credit", 10, 1200),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000, disputed: 1000},
			wantObservations: []string{"dispute debit 1000 ord_KEY:dispute:evt_KEY_lost", "sale credit 1000 ord_KEY"},
		},
		{
			name:   "custom sale with two fees",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "fee1", "fee.charged", "settled", "debit", 10, 30),
					customEvent(key, "fee2", "fee.charged", "settled", "debit", 20, 20),
				}
			},
			want: projectedPayment{status: "settled", direction: "credit", amount: 1000},
			wantObservations: []string{
				"fee debit 20 ord_KEY:fee:evt_KEY_fee2", "fee debit 30 ord_KEY:fee:evt_KEY_fee1", "sale credit 1000 ord_KEY",
			},
		},
		{
			name:   "custom sale with payment.refunded debit",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "ref", "payment.refunded", "settled", "debit", 10, 400),
				}
			},
			want:             projectedPayment{status: "settled", direction: "credit", amount: 1000, refunded: 400},
			wantObservations: []string{"refund debit 400 ord_KEY:refund:evt_KEY_ref", "sale credit 1000 ord_KEY"},
		},
		{
			name:   "custom full payment.refunded with default credit direction",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "ref", "payment.refunded", "reversed", "", 10, 1000),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000, refunded: 1000},
			wantObservations: []string{"refund debit 1000 ord_KEY:refund:evt_KEY_ref", "sale credit 1000 ord_KEY"},
		},
		{
			name:   "custom full refund.succeeded with default credit direction",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "ref", "refund.succeeded", "settled", "", 10, 1000),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000, refunded: 1000},
			wantObservations: []string{"refund debit 1000 ord_KEY:refund:evt_KEY_ref", "sale credit 1000 ord_KEY"},
		},
		{
			name:   "custom settled payment.captured mapped to capture alongside payment.succeeded",
			source: customCaptureMappedSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customEvent(key, "cap", "payment.captured", "settled", "credit", 0, 1000),
					customSale(key),
				}
			},
			want:             projectedPayment{status: "settled", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY"},
		},
		{
			name:   "custom outgoing settled payment",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customEvent(key, "out", "payment.out", "settled", "debit", 10, 1000),
				}
			},
			want:             projectedPayment{status: "settled", direction: "debit", amount: 1000},
			wantObservations: []string{"transfer debit 1000 ord_KEY"},
		},
		{
			name:   "custom outgoing payment returned as transfer.returned credit",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customEvent(key, "out", "payment.out", "settled", "debit", 10, 1000),
					customEvent(key, "tret", "transfer.returned", "reversed", "credit", 20, 1000),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "debit", amount: 1000, refunded: 1000},
			wantObservations: []string{"transfer credit 1000 ord_KEY:reversal:evt_KEY_tret", "transfer debit 1000 ord_KEY"},
		},
		{
			name:   "custom outgoing failed payment",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customEvent(key, "outfail", "payment.out", "failed", "debit", 10, 1000),
				}
			},
			want: projectedPayment{status: "failed", direction: "debit", amount: 1000},
		},
		{
			name:   "custom full return sent as settled debit",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "return", "payment.returned", "settled", "debit", 10, 1000),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY", "sale debit 1000 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "custom settled capture reversed by settled return",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customEvent(key, "cap", "payment.captured", "settled", "credit", 0, 1000),
					customEvent(key, "return", "payment.returned", "settled", "debit", 10, 1000),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY", "sale debit 1000 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "custom duplicate settled sale reversed by settled return",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "sale2", "payment.succeeded", "settled", "credit", 5, 1000),
					customEvent(key, "return", "payment.returned", "settled", "debit", 10, 1000),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000},
			wantObservations: []string{"sale credit 1000 ord_KEY", "sale credit 1000 ord_KEY", "sale debit 1000 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "custom partial settled return plus refund reverses sale",
			source: customSource,
			events: func(key string) [][]byte {
				return [][]byte{
					customSale(key),
					customEvent(key, "return", "payment.returned", "settled", "debit", 10, 600),
					customEvent(key, "refund", "refund.succeeded", "settled", "debit", 20, 400),
				}
			},
			want:             projectedPayment{status: "reversed", direction: "credit", amount: 1000, refunded: 400},
			wantObservations: []string{"refund debit 400 ord_KEY:refund:evt_KEY_refund", "sale credit 1000 ord_KEY", "sale debit 600 ord_KEY:reversal:evt_KEY_return"},
		},
		{
			name:   "two authorizations in the same second",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					intentEvent(key, "auth_hi", "amount_capturable_updated", 1735725600, 5000),
					intentEvent(key, "auth_lo", "amount_capturable_updated", 1735725600, 4500),
				}
			},
			want: projectedPayment{status: "authorized", direction: "credit", amount: 5000, chargeID: "ch_KEY_auth_hi"},
		},
		{
			name:   "two equal failures in the same second tie-break by charge_id",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					intentEvent(key, "fail_a", "payment_failed", 1735725600, 5000),
					intentEvent(key, "fail_b", "payment_failed", 1735725600, 5000),
				}
			},
			want: projectedPayment{status: "failed", direction: "credit", amount: 5000, chargeID: "ch_KEY_fail_b"},
		},
		{
			name:   "legacy charge hold released by refund",
			source: stripeSource,
			events: func(key string) [][]byte {
				return [][]byte{
					[]byte(fmt.Sprintf(`{"id":"evt_%s_auth","object":"event","api_version":"2024-06-20","created":1735725600,"livemode":false,"type":"charge.succeeded","data":{"object":{"id":"pi_%s","amount":5000,"amount_captured":0,"captured":false,"currency":"usd","created":1735725600}}}`, key, key)),
					[]byte(fmt.Sprintf(`{"id":"evt_%s_rel","object":"event","api_version":"2024-06-20","created":1735725610,"livemode":false,"type":"charge.refunded","data":{"object":{"id":"pi_%s","amount":5000,"amount_captured":0,"amount_refunded":5000,"captured":false,"refunded":true,"currency":"usd","created":1735725600},"previous_attributes":{"amount_refunded":0,"refunded":false}}}`, key, key)),
				}
			},
			want: projectedPayment{status: "canceled", direction: "credit", amount: 5000, chargeID: "pi_KEY"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenantCtx := db.TenantContext{TenantID: tc.source.tenantID, Environment: db.EnvSandbox}
			for j, order := range permutations(len(tc.events(""))) {
				key := fmt.Sprintf("c%do%dx", i, j)
				events := tc.events(key)
				for _, idx := range order {
					body := events[idx]
					res, iErr := ingestSvc.Ingest(ctx, tc.source.sourceID, tc.source.sign(body), body)
					if iErr != nil || res.Duplicate {
						t.Fatalf("order %v: Ingest(%s) = (%+v, %v), want accepted", order, body, res, iErr)
					}
					if nErr := normalizer.NormalizeRawEvent(ctx, queue.NormalizeRawEventArgs{
						TenantID:          tc.source.tenantID,
						Environment:       string(db.EnvSandbox),
						SourceID:          tc.source.sourceID,
						RawEventID:        uuid.MustParse(res.RawEventID),
						RawEventCreatedAt: fixedNow,
						Provider:          tc.source.provider,
					}); nErr != nil {
						t.Fatalf("order %v: NormalizeRawEvent(%s) error = %v", order, res.ExternalEventID, nErr)
					}
				}

				externalObjectID := "pi_" + key
				if tc.source.provider == ingest.ProviderCustomHMAC {
					externalObjectID = "ord_" + key
				}
				txs, lErr := store.ListTransactions(ctx, tenantCtx, ledger.TransactionFilter{ExternalObjectID: &externalObjectID})
				if lErr != nil || len(txs.Data) != 1 {
					t.Fatalf("order %v: ListTransactions() = (%d rows, %v), want 1", order, len(txs.Data), lErr)
				}
				tx := txs.Data[0]
				var meta struct {
					ChargeID string `json:"charge_id"`
				}
				if uErr := json.Unmarshal(tx.Metadata, &meta); uErr != nil {
					t.Fatalf("order %v: unmarshal transaction metadata: %v", order, uErr)
				}
				got := projectedPayment{
					status: tx.Status, direction: tx.Direction,
					amount: tx.AmountMinor, refunded: tx.RefundedAmountMinor, disputed: tx.DisputedAmountMinor,
					chargeID: strings.ReplaceAll(meta.ChargeID, key, "KEY"),
				}
				if got != tc.want {
					t.Errorf("order %v: transaction = %+v, want %+v", order, got, tc.want)
				}

				page, oErr := store.ListObservations(ctx, tenantCtx, ledger.ObservationFilter{ExternalObjectID: &externalObjectID})
				if oErr != nil {
					t.Fatalf("order %v: ListObservations() error = %v", order, oErr)
				}
				var observations []string
				for _, o := range page.Data {
					observations = append(observations, strings.ReplaceAll(fmt.Sprintf("%s %s %d %s", o.Kind, o.Direction, o.AmountMinor, o.Source.RecordID), key, "KEY"))
				}
				slices.Sort(observations)
				if !slices.Equal(observations, tc.wantObservations) {
					t.Errorf("order %v: observations = %q, want %q", order, observations, tc.wantObservations)
				}
			}
		})
	}
}
