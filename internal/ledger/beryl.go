package ledger

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/living-metal/bronze/internal/domain"
)

const (
	// BerylSchemaVersion identifies Bronze's portable observation export format aligned
	// with the Beryl observation contract (distinct from the illustrative "example/1" fixture).
	BerylSchemaVersion = "beryl.observation/0.1"

	// BerylChannelWebhook is the channel identifier for observations derived from
	// signed webhooks received by Bronze (distinct from "provider_api" imports).
	BerylChannelWebhook = "webhook"

	// BerylMaxSafeInteger is IEEE 754 Number.MAX_SAFE_INTEGER (2^53 - 1), enforcing
	// exact JSON numeric interchange across Go, Python and JavaScript readers (RFC 8259).
	BerylMaxSafeInteger = domain.MaxSafeAmountMinor
)

// Beryl observation kinds exported by Bronze. Core Beryl kinds are sale, refund, fee
// and deposit; transfer and dispute preserve distinct financial movements without conflation.
// A sale with direction debit is a payment that was returned.
const (
	BerylKindSale     = "sale"
	BerylKindRefund   = "refund"
	BerylKindFee      = "fee"
	BerylKindDeposit  = "deposit"
	BerylKindTransfer = "transfer"
	BerylKindDispute  = "dispute"
)

// ErrInvalidBerylObservation indicates a Bronze record cannot be mapped cleanly to a
// portable Beryl observation (e.g. scope mismatch, missing webhook event ID or safe-int overflow).
var ErrInvalidBerylObservation = errors.New("invalid beryl observation")

// BerylSource records the upstream identity, transport channel and explicit timestamps
// separating when the event occurred at the provider from when Bronze observed the receipt.
type BerylSource struct {
	Provider        string    `json:"provider" doc:"Upstream provider slug (e.g. stripe, custom_hmac)."`
	AccountID       string    `json:"account_id" doc:"Scoped upstream account identifier or bronze source scope."`
	Channel         string    `json:"channel" enum:"webhook" doc:"Observation acquisition channel (always webhook for Bronze)."`
	ProviderEventID *string   `json:"provider_event_id" doc:"Provider transport event ID (always non-null for webhook observations; nullable in Beryl for API imports)."`
	RecordID        string    `json:"record_id" doc:"Provider business object identifier distinct from the transport event ID."`
	OccurredAt      time.Time `json:"occurred_at" doc:"UTC timestamp when the financial event occurred upstream."`
	ObservedAt      time.Time `json:"observed_at" doc:"UTC timestamp when Bronze received and persisted the signed webhook."`
}

// BerylReference is an explicit, namespaced link to an upstream or Bronze record.
type BerylReference struct {
	Namespace string `json:"namespace" doc:"Explicit owner/kind namespace (e.g. bronze.raw_event, provider.sale)."`
	ID        string `json:"id" doc:"Identifier within the given namespace."`
}

// BerylBronzeExtension carries Bronze-specific immutable ledger context under an optional
// extension block so generic Beryl readers may ignore it while lossless relays preserve it.
type BerylBronzeExtension struct {
	EntryType         string `json:"entry_type" doc:"Bronze immutable ledger entry_type."`
	Direction         string `json:"direction" enum:"credit,debit" doc:"Bronze money movement direction."`
	Status            string `json:"status" doc:"Bronze transaction lifecycle status recorded by the entry."`
	EventType         string `json:"event_type" doc:"Bronze canonical event_type."`
	ProviderEventType string `json:"provider_event_type,omitempty" doc:"Original provider-specific event type."`
}

// BerylExtensions groups producer-namespaced optional extensions.
type BerylExtensions struct {
	Bronze BerylBronzeExtension `json:"bronze" doc:"Bronze-specific ledger and event provenance metadata."`
}

// BerylObservation is a portable, Beryl-aligned financial observation exported from
// an immutable Bronze ledger_entries + canonical_events pair without altering internal storage.
type BerylObservation struct {
	SchemaVersion string           `json:"schema_version" doc:"Portable Beryl observation contract version."`
	ObservationID string           `json:"observation_id" doc:"Stable deterministic observation ID within Bronze's scope."`
	TenantID      string           `json:"tenant_id" doc:"Owning tenant identifier."`
	Environment   string           `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	Source        BerylSource      `json:"source" doc:"Upstream provenance, channel and timestamps."`
	Kind          string           `json:"kind" enum:"sale,refund,fee,deposit,transfer,dispute" doc:"Normalized Beryl observation kind. A sale with direction debit is a returned payment."`
	Direction     string           `json:"direction" enum:"credit,debit" doc:"Money movement direction (credit or debit). Always paired with non-negative amount_minor."`
	AmountMinor   int64            `json:"amount_minor" minimum:"0" doc:"Non-negative integer magnitude in minor currency units (RFC 8259 safe integer)."`
	Currency      string           `json:"currency" minLength:"3" maxLength:"3" doc:"Uppercase ISO-4217 3-letter currency code."`
	References    []BerylReference `json:"references" doc:"Explicit namespaced references connecting this observation to Bronze and provider records."`
	Extensions    *BerylExtensions `json:"extensions,omitempty" doc:"Optional producer-scoped extension fields."`
}

// ObservationPage is a cursor-paginated list of Beryl-aligned portable observations.
type ObservationPage struct {
	Data       []BerylObservation `json:"data" doc:"Page of portable Beryl observations ordered by occurred_at DESC, id DESC."`
	NextCursor string             `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool               `json:"has_more" doc:"True when additional matching observations exist beyond this page."`
}

// ObservationFilter specifies optional filters and keyset cursor parameters for GET /v1/observations.
type ObservationFilter struct {
	Provider         *string
	Kind             *string
	Currency         *string
	ExternalObjectID *string
	From             *time.Time
	To               *time.Time
	Cursor           *Cursor
	Limit            int
}

// berylExportRule states which ledger entry_type, direction and status a Beryl kind exports.
// An empty direction or status accepts both.
type berylExportRule struct {
	kind      string
	entryType domain.EntryType
	direction domain.Direction
	status    domain.TransactionStatus
}

// berylExportRules is shared by IsExportableBerylEntry and berylExportSQL. Every rule also
// requires a settled or reversed status and a positive amount.
var berylExportRules = []berylExportRule{
	{BerylKindSale, domain.EntrySettlement, domain.DirectionCredit, domain.StatusSettled},
	{BerylKindSale, domain.EntrySettlement, domain.DirectionDebit, ""}, // a returned payment
	{BerylKindRefund, domain.EntryRefund, "", ""},
	{BerylKindFee, domain.EntryFee, domain.DirectionDebit, ""},
	{BerylKindDeposit, domain.EntryPayout, "", ""},
	{BerylKindTransfer, domain.EntryTransfer, "", ""},
	{BerylKindDispute, domain.EntryDispute, "", ""},
}

// IsBerylKind reports whether kind is an observation kind Bronze exports.
func IsBerylKind(kind string) bool {
	return slices.ContainsFunc(berylExportRules, func(r berylExportRule) bool { return r.kind == kind })
}

// IsExportableBerylEntry returns the Beryl kind of a ledger entry that records settled money
// movement, in either direction. It returns false for lifecycle rows and zero amounts, and for a
// failed payout, whose credit only counts when the payout was paid first (see berylExportSQL).
func IsExportableBerylEntry(entry EntryRecord) (kind string, ok bool) {
	status := domain.TransactionStatus(entry.Status)
	if entry.AmountMinor <= 0 || (status != domain.StatusSettled && status != domain.StatusReversed) {
		return "", false
	}
	for _, r := range berylExportRules {
		if string(r.entryType) == entry.EntryType &&
			(r.direction == "" || string(r.direction) == entry.Direction) &&
			(r.status == "" || r.status == status) {
			return r.kind, true
		}
	}
	return "", false
}

// failedPaidPayoutSQL selects the credit that gives back a payout Bronze also saw paid. A payout
// that failed without being paid never exported a deposit, so it has nothing to give back.
// OFFSET 0 stops the planner from hashing every paid payout, which reads the whole table.
const failedPaidPayoutSQL = `(l.entry_type = 'payout' AND l.direction = 'credit' AND l.status = 'failed' AND l.amount_minor > 0 AND EXISTS (
  SELECT 1
  FROM public.ledger_entries p
  WHERE p.tenant_id = l.tenant_id
    AND p.environment = l.environment
    AND p.source_id = l.source_id
    AND p.external_object_id = l.external_object_id
    AND p.entry_type = 'payout'
    AND p.status = 'settled'
  OFFSET 0
))`

// berylExportSQL renders the IsExportableBerylEntry predicate for ledger_entries alias l,
// narrowed to one kind unless kind is empty. Deposits also admit the credit of a failed payout that
// was paid at some point. Only package constants reach the SQL text.
func berylExportSQL(kind string) string {
	var movements []string
	for _, r := range berylExportRules {
		if kind != "" && r.kind != kind {
			continue
		}
		cond := "l.entry_type = '" + string(r.entryType) + "'"
		if r.direction != "" {
			cond += " AND l.direction = '" + string(r.direction) + "'"
		}
		if r.status != "" {
			cond += " AND l.status = '" + string(r.status) + "'"
		}
		movements = append(movements, "("+cond+")")
	}
	settled := "l.status IN ('settled', 'reversed') AND l.amount_minor > 0 AND (" + strings.Join(movements, " OR ") + ")"
	if kind != "" && kind != BerylKindDeposit {
		return settled
	}
	movement := "((" + settled + ") OR " + failedPaidPayoutSQL + ")"
	if kind == BerylKindDeposit {
		// Implied by movement, but the planner only matches the partial index on a top-level condition.
		return "l.entry_type = 'payout' AND l.status IN ('settled', 'reversed', 'failed') AND l.amount_minor > 0 AND " + movement
	}
	return movement
}

// MapBerylObservation translates a persisted Bronze CanonicalEventRecord and immutable
// EntryRecord into a portable Beryl-aligned observation while keeping receipt, canonical
// event, ledger entry and provider business object identities distinct and explicitly linked.
func MapBerylObservation(event CanonicalEventRecord, entry EntryRecord) (BerylObservation, error) {
	return mapBerylObservation(event, entry, false)
}

// mapBerylObservation also accepts a failed payout's credit when allowFailedPayoutReversal is set.
// Callers must have checked that the payout was paid, as berylExportSQL does.
func mapBerylObservation(event CanonicalEventRecord, entry EntryRecord, allowFailedPayoutReversal bool) (BerylObservation, error) {
	if event.TenantID != entry.TenantID || event.Environment != entry.Environment || event.SourceID != entry.SourceID {
		return BerylObservation{}, fmt.Errorf("%w: tenant/environment/source scope mismatch between event and ledger entry", ErrInvalidBerylObservation)
	}
	if event.ID != entry.CanonicalEventID {
		return BerylObservation{}, fmt.Errorf("%w: canonical_event_id mismatch", ErrInvalidBerylObservation)
	}
	if strings.TrimSpace(event.ExternalEventID) == "" {
		return BerylObservation{}, fmt.Errorf("%w: webhook observation requires non-empty external_event_id", ErrInvalidBerylObservation)
	}
	kind, ok := IsExportableBerylEntry(entry)
	if !ok && allowFailedPayoutReversal && entry.AmountMinor > 0 &&
		entry.EntryType == string(domain.EntryPayout) &&
		entry.Direction == string(domain.DirectionCredit) &&
		entry.Status == string(domain.StatusFailed) {
		kind, ok = BerylKindDeposit, true
	}
	if !ok {
		return BerylObservation{}, fmt.Errorf("%w: %s %s entry with status %q and amount_minor %d is not a settled money movement", ErrInvalidBerylObservation, entry.Direction, entry.EntryType, entry.Status, entry.AmountMinor)
	}
	if entry.AmountMinor > BerylMaxSafeInteger {
		return BerylObservation{}, fmt.Errorf("%w: amount_minor %d exceeds Beryl safe integer maximum %d", ErrInvalidBerylObservation, entry.AmountMinor, BerylMaxSafeInteger)
	}
	cur, err := domain.ParseCurrency(entry.Currency)
	if err != nil {
		return BerylObservation{}, fmt.Errorf("%w: %w", ErrInvalidBerylObservation, err)
	}

	fields := extractStringFields(event.Data, event.Metadata, entry.Metadata)

	accountID := fields["stripe_account_id"]
	if accountID == "" {
		accountID = "source:" + entry.SourceID.String()
	}

	recordID := resolveBerylRecordID(kind, event.ExternalEventID, entry, fields)
	if recordID == "" {
		return BerylObservation{}, fmt.Errorf("%w: unable to determine provider record_id", ErrInvalidBerylObservation)
	}

	providerEventID := event.ExternalEventID
	refs := buildBerylReferences(event, entry, fields)

	return BerylObservation{
		SchemaVersion: BerylSchemaVersion,
		ObservationID: "brz_obs_" + entry.ID.String(),
		TenantID:      entry.TenantID.String(),
		Environment:   entry.Environment,
		Source: BerylSource{
			Provider:        event.Provider,
			AccountID:       accountID,
			Channel:         BerylChannelWebhook,
			ProviderEventID: &providerEventID,
			RecordID:        recordID,
			OccurredAt:      entry.OccurredAt.UTC(),
			ObservedAt:      event.RawEventCreatedAt.UTC(),
		},
		Kind:        kind,
		Direction:   entry.Direction,
		AmountMinor: entry.AmountMinor,
		Currency:    string(cur),
		References:  refs,
		Extensions: &BerylExtensions{
			Bronze: BerylBronzeExtension{
				EntryType:         entry.EntryType,
				Direction:         entry.Direction,
				Status:            entry.Status,
				EventType:         event.EventType,
				ProviderEventType: event.ProviderEventType,
			},
		},
	}, nil
}

// resolveBerylRecordID names the provider business object an entry moved money for. Two movements of
// one object never share an ID: compensating credits get a suffix, and a movement whose own object
// ID is missing from the payload is told apart by its event ID.
func resolveBerylRecordID(kind, externalEventID string, entry EntryRecord, fields map[string]string) string {
	isCredit := entry.Direction == string(domain.DirectionCredit)
	chargeID := cmp.Or(fields["charge_id"], entry.ExternalObjectID)

	switch kind {
	case BerylKindSale:
		if isCredit {
			return chargeID
		}
		return chargeID + ":reversal:" + externalEventID
	case BerylKindRefund:
		return movementRecordID(fields["refund_id"], isCredit, ":reversal", chargeID+":refund:"+externalEventID)
	case BerylKindDispute:
		return movementRecordID(fields["dispute_id"], isCredit, ":reinstated", chargeID+":dispute:"+externalEventID)
	case BerylKindFee:
		return chargeID + ":fee:" + cmp.Or(fields["fee_kind"], externalEventID)
	case BerylKindDeposit:
		return movementRecordID(cmp.Or(fields["payout_id"], entry.ExternalObjectID), isCredit, ":reversal", "")
	case BerylKindTransfer:
		if id := fields["reversal_id"]; id != "" {
			return id
		}
		transferID := cmp.Or(fields["transfer_id"], entry.ExternalObjectID)
		if isTransferReversalEntry(domain.LedgerEntry{
			EntryType: domain.EntryType(entry.EntryType),
			Direction: domain.Direction(entry.Direction),
			Status:    domain.TransactionStatus(entry.Status),
			Metadata:  json.RawMessage(entry.Metadata),
		}) {
			return transferID + ":reversal:" + externalEventID
		}
		return transferID
	}
	return entry.ExternalObjectID
}

// movementRecordID returns id, marked with creditSuffix for a compensating credit, or fallback when
// the payload did not carry id.
func movementRecordID(id string, isCredit bool, creditSuffix, fallback string) string {
	switch {
	case id == "":
		return fallback
	case isCredit:
		return id + creditSuffix
	default:
		return id
	}
}

func buildBerylReferences(event CanonicalEventRecord, entry EntryRecord, fields map[string]string) []BerylReference {
	seen := make(map[BerylReference]struct{}, 10)
	add := func(ns, id string) {
		if ns == "" || id == "" {
			return
		}
		seen[BerylReference{Namespace: ns, ID: id}] = struct{}{}
	}

	add("bronze.raw_event", event.RawEventID.String())
	add("bronze.canonical_event", event.ID.String())
	add("bronze.ledger_entry", entry.ID.String())
	add("bronze.source", entry.SourceID.String())
	add("provider.object", entry.ExternalObjectID)

	fieldNamespaces := []struct {
		key string
		ns  string
	}{
		{key: "charge_id", ns: "provider.sale"},
		{key: "payment_intent_id", ns: "provider.payment_intent"},
		{key: "refund_id", ns: "provider.refund"},
		{key: "dispute_id", ns: "provider.dispute"},
		{key: "payout_id", ns: "provider.payout"},
		{key: "transfer_id", ns: "provider.transfer"},
		{key: "reversal_id", ns: "provider.transfer_reversal"},
		{key: "destination_account_id", ns: "provider.destination_account"},
		{key: "financial_account_id", ns: "provider.financial_account"},
	}
	for _, fn := range fieldNamespaces {
		if id := fields[fn.key]; id != "" {
			add(fn.ns, id)
		}
	}

	refs := make([]BerylReference, 0, len(seen))
	for ref := range seen {
		refs = append(refs, ref)
	}
	slices.SortFunc(refs, func(a, b BerylReference) int {
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return refs
}

func extractStringFields(objects ...JSONObject) map[string]string {
	out := make(map[string]string, 8)
	for _, obj := range objects {
		trimmed := bytes.TrimSpace(obj)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			continue
		}
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			continue
		}
		for k, v := range m {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				out[k] = s
			}
		}
	}
	return out
}
