package stripe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
)

// Compile-time check that Adapter satisfies adapter.ProviderAdapter.
var _ adapter.ProviderAdapter = Adapter{}

// Adapter implements adapter.ProviderAdapter for Stripe Payments, Connect and Treasury.
type Adapter struct{}

// New returns a stateless, concurrency-safe Stripe ProviderAdapter.
func New() Adapter {
	return Adapter{}
}

// Provider returns the stable registry slug "stripe".
func (Adapter) Provider() string {
	return adapter.ProviderStripe
}

// ValidateConfig validates per-source JSON configuration for Stripe sources.
func (Adapter) ValidateConfig(sourceConfig json.RawMessage) error {
	trimmed := bytes.TrimSpace(sourceConfig)
	if len(trimmed) == 0 {
		return nil
	}
	if err := domain.ValidateJSONBObject(trimmed); err != nil {
		return fmt.Errorf("stripe source config: %w", err)
	}
	var cfg struct{}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("stripe source config: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("stripe source config: unexpected trailing data")
	}
	return nil
}

// VerifySignature verifies the Stripe-Signature header in constant time against exact wire bytes.
func (Adapter) VerifySignature(_ context.Context, input adapter.VerifyInput) error {
	return VerifySignature(
		input.Headers,
		input.RawBody,
		input.PrimarySecret,
		input.SecondarySecret,
		input.ReplayWindow,
		input.Now,
	)
}

// ExtractEventID extracts and validates the bounded top-level Stripe event `id`.
func (Adapter) ExtractEventID(_ context.Context, input adapter.ExtractInput) (string, error) {
	env, err := decodeEventIdentityEnvelope(input.RawBody)
	if err != nil {
		return "", fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
	}
	if err := domain.ValidateExternalID("Stripe event id", env.ID, true); err != nil {
		return "", fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
	}
	return env.ID, nil
}

// ClassifyEvent maps a Stripe webhook event type into a canonical domain.EventType
// and reports whether the event produces immutable financial ledger entries.
func (Adapter) ClassifyEvent(_ context.Context, input adapter.ClassifyInput) (adapter.EventClassification, error) {
	providerType := strings.TrimSpace(input.ProviderEventType)
	var env eventIdentityEnvelope
	var parsedEnv bool
	needsObjectInspect := providerType == "" ||
		providerType == "charge.succeeded" ||
		providerType == "charge.refunded" ||
		providerType == "charge.dispute.closed" ||
		providerType == "refund.updated" ||
		providerType == "charge.refund.updated"

	if needsObjectInspect && len(bytes.TrimSpace(input.RawBody)) > 0 {
		var err error
		if env, err = decodeEventIdentityEnvelope(input.RawBody); err != nil {
			return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
		}
		parsedEnv = true
		if providerType == "" {
			providerType = env.Type
		}
	}
	if err := domain.ValidateExternalID("Stripe event type", providerType, true); err != nil {
		return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
	}

	var hdr genericObjectHeader
	if parsedEnv && (providerType == "charge.succeeded" ||
		providerType == "charge.dispute.closed" ||
		providerType == "refund.updated" ||
		providerType == "charge.refund.updated") {
		var err error
		hdr, err = extractObjectHeader(env.Data, providerType)
		if err != nil {
			return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
		}
	}

	canonicalType, financial := classifyStripeEventType(providerType, hdr)
	if parsedEnv && providerType == "charge.refunded" {
		var err error
		if canonicalType, financial, err = classifyChargeRefunded(input.RawBody); err != nil {
			return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
		}
	}
	return adapter.EventClassification{
		ProviderEventType: providerType,
		CanonicalType:     canonicalType,
		Financial:         financial,
	}, nil
}

// Normalize transforms a verified Stripe webhook payload into a provider-agnostic
// CanonicalEvent and zero or more immutable LedgerEntry records. An event whose livemode
// contradicts the source environment keeps its canonical event but records no money.
func (Adapter) Normalize(_ context.Context, input adapter.NormalizeInput) (adapter.NormalizationResult, error) {
	env, err := decodeEventEnvelope(input.RawBody)
	if err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode stripe event: %w", adapter.ErrUnparseablePayload, err)
	}
	if env.Object != "" && env.Object != "event" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: unexpected stripe object %q, want event", adapter.ErrUnparseablePayload, env.Object)
	}
	if env.ID != "" && input.ExternalEventID != "" && env.ID != input.ExternalEventID {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: stripe event id %q does not match external_event_id %q", adapter.ErrUnparseablePayload, env.ID, input.ExternalEventID)
	}

	providerType, err := checkedID("event.type", firstNonEmpty(env.Type, input.ProviderEventType), true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	extEventID, err := checkedID("event.id", firstNonEmpty(input.ExternalEventID, env.ID), true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var dataEnv eventDataEnvelope
	if decErr := decodeStrictJSON(env.Data, &dataEnv); decErr != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode stripe data: %w", adapter.ErrUnparseablePayload, decErr)
	}
	if len(bytes.TrimSpace(dataEnv.Object)) == 0 {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: missing stripe data.object", adapter.ErrUnparseablePayload)
	}

	env.livemodeMismatch = env.Livemode != (input.Environment == db.EnvLive)
	res, err := normalizeObject(input, env, providerType, extEventID, dataEnv)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	if env.livemodeMismatch {
		res.LedgerEntries = nil
	}
	return res, nil
}

func normalizeObject(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	dataEnv eventDataEnvelope,
) (adapter.NormalizationResult, error) {
	switch {
	case strings.HasPrefix(providerType, "payment_intent."):
		return normalizePaymentIntent(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "charge.dispute."):
		return normalizeDispute(input, env, providerType, extEventID, dataEnv.Object)
	case providerType == "charge.refunded":
		return normalizeChargeRefunded(input, env, providerType, extEventID, dataEnv.Object, dataEnv.PreviousAttributes)
	case providerType == "charge.refund.updated" || strings.HasPrefix(providerType, "refund."):
		return normalizeRefund(input, env, providerType, extEventID, dataEnv.Object, dataEnv.PreviousAttributes)
	case strings.HasPrefix(providerType, "charge."):
		return normalizeCharge(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "transfer."):
		return normalizeTransfer(input, env, providerType, extEventID, dataEnv.Object, dataEnv.PreviousAttributes)
	case strings.HasPrefix(providerType, "payout."):
		return normalizePayout(input, env, providerType, extEventID, dataEnv.Object)
	case providerType == "account.updated":
		return normalizeAccountUpdated(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "treasury.received_credit."):
		return normalizeTreasuryCredit(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "treasury.received_debit."):
		return normalizeTreasuryDebit(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "treasury.outbound_payment."):
		return normalizeTreasuryOutboundPayment(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "treasury.inbound_transfer."):
		return normalizeTreasuryInboundTransfer(input, env, providerType, extEventID, dataEnv.Object)
	default:
		return normalizeUnclassified(input, env, providerType, extEventID, dataEnv.Object)
	}
}

func isFailedRefundStatus(status string) bool {
	return status == "failed" || status == "canceled"
}

func isDisputeWarningInquiry(status string) bool {
	return strings.HasPrefix(status, "warning_")
}

func classifyStripeEventType(providerType string, hdr genericObjectHeader) (domain.EventType, bool) {
	switch providerType {
	case "payment_intent.created", "payment_intent.processing":
		return domain.EventPaymentProcessing, true
	case "payment_intent.requires_action":
		return domain.EventPaymentRequiresAction, true
	case "payment_intent.amount_capturable_updated":
		return domain.EventPaymentAuthorized, true
	case "payment_intent.succeeded":
		return domain.EventPaymentSucceeded, true
	case "payment_intent.payment_failed":
		return domain.EventPaymentFailed, true
	case "payment_intent.canceled":
		return domain.EventPaymentCanceled, true

	case "charge.pending":
		return domain.EventPaymentProcessing, true
	case "charge.captured":
		return domain.EventPaymentCaptured, true
	case "charge.succeeded":
		if !hdr.isCaptured() {
			return domain.EventPaymentAuthorized, true
		}
		return domain.EventPaymentSucceeded, true
	case "charge.failed":
		return domain.EventPaymentFailed, true
	case "charge.expired":
		return domain.EventPaymentCanceled, true
	case "charge.refunded":
		return domain.EventRefundSucceeded, true
	case "refund.created":
		return domain.EventRefundCreated, false
	// Stripe reports one failed refund through several overlapping events. Each records the returned
	// money under the same refund:credit:<refund_id> key, so the ledger keeps one credit.
	case "refund.failed":
		return domain.EventRefundFailed, true
	case "refund.updated", "charge.refund.updated":
		if isFailedRefundStatus(hdr.Status) && (hdr.refundFailedTransition == nil || *hdr.refundFailedTransition) {
			return domain.EventRefundFailed, true
		}
		return domain.EventRefundUpdated, false

	// Disputed money moves only on funds_withdrawn and funds_reinstated. An escalated inquiry
	// withdraws funds without a second charge.dispute.created.
	case "charge.dispute.created":
		return domain.EventDisputeCreated, false
	case "charge.dispute.updated":
		return domain.EventDisputeUpdated, false
	case "charge.dispute.funds_withdrawn":
		return domain.EventDisputeUpdated, true
	case "charge.dispute.funds_reinstated":
		return domain.EventDisputeWon, true
	case "charge.dispute.closed":
		if isDisputeWarningInquiry(hdr.Status) {
			return domain.EventDisputeClosed, false
		}
		switch hdr.Status {
		case "won":
			return domain.EventDisputeWon, false
		case "lost":
			return domain.EventDisputeLost, true
		default:
			return domain.EventDisputeClosed, false
		}

	case "transfer.created":
		return domain.EventTransferCreated, true
	case "transfer.updated":
		return domain.EventTransferUpdated, false
	case "transfer.reversed":
		return domain.EventTransferReversed, true
	case "payout.created":
		return domain.EventPayoutCreated, true
	case "payout.updated":
		return domain.EventPayoutUpdated, false
	case "payout.paid":
		return domain.EventPayoutPaid, true
	case "payout.failed":
		return domain.EventPayoutFailed, true
	case "payout.canceled":
		return domain.EventPayoutCanceled, true
	case "account.updated":
		return domain.EventAccountUpdated, false

	case "treasury.received_credit.created", "treasury.received_credit.succeeded":
		return domain.EventTreasuryCreditReceived, true
	case "treasury.received_credit.failed":
		return domain.EventTreasuryCreditFailed, true
	case "treasury.received_debit.created":
		return domain.EventTreasuryDebitReceived, true
	case "treasury.outbound_payment.created", "treasury.outbound_payment.processing":
		return domain.EventTreasuryOutboundPaymentCreated, true
	case "treasury.outbound_payment.expected_arrival_date_updated":
		return domain.EventTreasuryOutboundPaymentUpdated, false
	case "treasury.outbound_payment.posted":
		return domain.EventTreasuryOutboundPaymentPosted, true
	case "treasury.outbound_payment.failed":
		return domain.EventTreasuryOutboundPaymentFailed, true
	case "treasury.outbound_payment.canceled":
		return domain.EventTreasuryOutboundPaymentCanceled, true
	case "treasury.outbound_payment.returned":
		return domain.EventTreasuryOutboundPaymentReturn, true
	case "treasury.inbound_transfer.created":
		return domain.EventTreasuryInboundTransferCreated, true
	case "treasury.inbound_transfer.succeeded":
		return domain.EventTreasuryInboundTransferSuccess, true
	case "treasury.inbound_transfer.failed":
		return domain.EventTreasuryInboundTransferFailed, true
	case "treasury.inbound_transfer.canceled":
		return domain.EventTreasuryInboundTransferCanceled, true

	default:
		return domain.EventUnclassified, false
	}
}

func normalizePaymentIntent(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{})
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var pi paymentIntentObject
	if err := decodeStrictJSON(rawObj, &pi); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode payment_intent: %w", adapter.ErrUnparseablePayload, err)
	}
	piID, err := checkedID("payment_intent.id", pi.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	latestChargeID, err := checkedID("payment_intent.latest_charge", string(pi.LatestCharge), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	currency, err := parseCurrencyOrErr(pi.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	amount, err := parseRequiredAmount("payment_intent.amount", pi.Amount, currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var (
		entryType   domain.EntryType
		status      domain.TransactionStatus
		entryAmount = amount
	)
	switch providerType {
	case "payment_intent.created", "payment_intent.processing", "payment_intent.requires_action":
		entryType = domain.EntryAuthorization
		status = domain.StatusPending
	case "payment_intent.amount_capturable_updated":
		entryType = domain.EntryAuthorization
		status = domain.StatusAuthorized
		if capAmt, ok, capErr := parseOptionalAmount("payment_intent.amount_capturable", pi.AmountCapturable, currency); capErr != nil {
			return adapter.NormalizationResult{}, capErr
		} else if ok {
			entryAmount = capAmt
		}
	case "payment_intent.succeeded":
		entryType = domain.EntrySettlement
		status = domain.StatusSettled
		if recvAmt, ok, recvErr := parseOptionalAmount("payment_intent.amount_received", pi.AmountReceived, currency); recvErr != nil {
			return adapter.NormalizationResult{}, recvErr
		} else if ok && recvAmt > 0 {
			entryAmount = recvAmt
		}
	case "payment_intent.payment_failed":
		entryType = domain.EntryAuthorization
		status = domain.StatusFailed
	case "payment_intent.canceled":
		entryType = domain.EntryAuthorization
		status = domain.StatusCanceled
	default:
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, pi.Created, input.RawEventCreatedAt)
	appFee, hasAppFee, err := parseOptionalAmount("payment_intent.application_fee_amount", pi.ApplicationFeeAmount, currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	dataMap := baseCanonicalData(env, "payment_intent", piID)
	dataMap["payment_intent_id"] = piID
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(domain.DirectionCredit)
	if latestChargeID != "" {
		dataMap["charge_id"] = latestChargeID
	}
	if pi.CancellationReason != "" {
		dataMap["cancellation_reason"] = pi.CancellationReason
	}
	if hasAppFee && appFee > 0 && providerType == "payment_intent.succeeded" {
		dataMap["application_fee_minor"] = appFee
	}

	extraMeta := map[string]any{"provider_object": "payment_intent", "payment_intent_id": piID}
	if latestChargeID != "" {
		extraMeta["charge_id"] = latestChargeID
	}
	eventMeta, err := buildStripeMetadata(env, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, piID, entryType, domain.DirectionCredit, entryAmount, currency, status, occurredAt, eventMeta),
	}
	if entryType == domain.EntrySettlement {
		entries[0].MovementKey = settlementMovementKey(piID)
	}
	if providerType == "payment_intent.succeeded" && hasAppFee && appFee > 0 {
		feeMetaMap := map[string]any{
			"provider_object":   "payment_intent",
			"payment_intent_id": piID,
			"fee_kind":          "application_fee",
		}
		if latestChargeID != "" {
			feeMetaMap["charge_id"] = latestChargeID
		}
		feeMeta, feeErr := buildStripeMetadata(env, feeMetaMap)
		if feeErr != nil {
			return adapter.NormalizationResult{}, feeErr
		}
		feeEntry := newLedgerEntry(input, piID, domain.EntryFee, domain.DirectionDebit, appFee, currency, domain.StatusSettled, occurredAt, feeMeta)
		feeEntry.MovementKey = feeMovementKey("application_fee", piID)
		entries = append(entries, feeEntry)
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, piID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeCharge(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	var ch chargeObject
	if err := decodeStrictJSON(rawObj, &ch); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode charge: %w", adapter.ErrUnparseablePayload, err)
	}
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{Captured: ch.Captured})
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	chID, err := checkedID("charge.id", ch.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	piID, err := checkedID("charge.payment_intent", string(ch.PaymentIntent), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	currency, err := parseCurrencyOrErr(ch.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	amount, err := parseRequiredAmount("charge.amount", ch.Amount, currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var (
		entryType   domain.EntryType
		status      domain.TransactionStatus
		entryAmount = amount
		settled     = false
	)
	switch providerType {
	case "charge.pending":
		entryType = domain.EntryAuthorization
		status = domain.StatusPending
	case "charge.captured", "charge.succeeded":
		if providerType == "charge.succeeded" && !ch.isCaptured() {
			canonicalType = domain.EventPaymentAuthorized
			entryType = domain.EntryAuthorization
			status = domain.StatusAuthorized
		} else {
			settled = true
			entryType = domain.EntrySettlement
			status = domain.StatusSettled
			if capAmt, ok, capErr := parseOptionalAmount("charge.amount_captured", ch.AmountCaptured, currency); capErr != nil {
				return adapter.NormalizationResult{}, capErr
			} else if ok && capAmt > 0 {
				entryAmount = capAmt
			}
		}
	case "charge.failed":
		entryType = domain.EntryAuthorization
		status = domain.StatusFailed
	case "charge.expired":
		entryType = domain.EntryAuthorization
		status = domain.StatusCanceled
	default:
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	extObjID := firstNonEmpty(piID, chID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, ch.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "charge", chID)
	dataMap["charge_id"] = chID
	if piID != "" {
		dataMap["payment_intent_id"] = piID
	}
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(domain.DirectionCredit)
	dataMap["captured"] = ch.isCaptured()
	if ch.FailureCode != "" {
		dataMap["failure_code"] = ch.FailureCode
	}

	extraMeta := map[string]any{
		"provider_object": "charge",
		"charge_id":       chID,
	}
	if piID != "" {
		extraMeta["payment_intent_id"] = piID
	}
	eventMeta, err := buildStripeMetadata(env, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, extObjID, entryType, domain.DirectionCredit, entryAmount, currency, status, occurredAt, eventMeta),
	}

	if settled {
		entries[0].MovementKey = settlementMovementKey(extObjID)
		appFee, hasAppFee, feeErr := parseOptionalAmount("charge.application_fee_amount", ch.ApplicationFeeAmount, currency)
		if feeErr != nil {
			return adapter.NormalizationResult{}, feeErr
		}
		fees, resolveErr := resolveChargeFees(ch.BalanceTransaction, currency, appFee, hasAppFee)
		if resolveErr != nil {
			return adapter.NormalizationResult{}, resolveErr
		}
		for _, f := range fees {
			switch f.FeeKind {
			case "application_fee":
				dataMap["application_fee_minor"] = f.Amount
			case "stripe_fee", "stripe_processing_fee":
				dataMap["processing_fee_minor"] = f.Amount
				dataMap["processing_fee_currency"] = string(f.Currency)
			}
			feeMetaMap := map[string]any{
				"provider_object": "charge",
				"charge_id":       chID,
				"fee_kind":        f.FeeKind,
			}
			if piID != "" {
				feeMetaMap["payment_intent_id"] = piID
			}
			feeMeta, mErr := buildStripeMetadata(env, feeMetaMap)
			if mErr != nil {
				return adapter.NormalizationResult{}, mErr
			}
			feeEntry := newLedgerEntry(input, extObjID, domain.EntryFee, domain.DirectionDebit, f.Amount, f.Currency, domain.StatusSettled, occurredAt, feeMeta)
			feeEntry.MovementKey = feeMovementKey(f.FeeKind, extObjID)
			entries = append(entries, feeEntry)
		}
	}

	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

// refundedCharge is a charge.refunded payload whose totals exclude any released hold.
type refundedCharge struct {
	chargeObject
	currency     domain.Currency
	chargeAmount int64
	total        int64
	delta        int64
	direction    domain.Direction
	full         bool
	holdReleased bool // the event reports only a release: no captured money was returned
}

func decodeRefundedCharge(rawObj, rawPrev json.RawMessage, apiVersion string) (refundedCharge, error) {
	var ch chargeObject
	if err := decodeStrictJSON(rawObj, &ch); err != nil {
		return refundedCharge{}, fmt.Errorf("%w: decode refunded charge: %w", adapter.ErrUnparseablePayload, err)
	}
	currency, err := parseCurrencyOrErr(ch.Currency)
	if err != nil {
		return refundedCharge{}, err
	}
	amount, err := parseRequiredAmount("charge.amount", ch.Amount, currency)
	if err != nil {
		return refundedCharge{}, err
	}
	amountCaptured, hasCaptured, err := parseOptionalAmount("charge.amount_captured", ch.AmountCaptured, currency)
	if err != nil {
		return refundedCharge{}, err
	}
	total, err := parseRequiredAmount("charge.amount_refunded", ch.AmountRefunded, currency)
	if err != nil {
		return refundedCharge{}, err
	}

	var released int64
	switch {
	case ch.Captured == nil:
	case !*ch.Captured && amountCaptured == 0: // a multicapture charge stays uncaptured until its final capture
		released = amount
	case *ch.Captured && hasCaptured && predatesBasil(apiVersion):
		released = max(0, amount-amountCaptured)
	}

	rc := refundedCharge{chargeObject: ch, currency: currency, chargeAmount: amount, total: max(0, total-released)}
	if amountCaptured > 0 {
		rc.chargeAmount = amountCaptured
	}
	rc.delta, rc.direction, err = resolveRefundDelta(rc.total, released, ch.Refunds, rawPrev, currency)
	if err != nil {
		return refundedCharge{}, err
	}
	rc.holdReleased = released > 0 && rc.total == 0 && rc.delta == 0
	rc.full = !rc.holdReleased && (ch.Refunded || (rc.chargeAmount > 0 && rc.total >= rc.chargeAmount))
	return rc, nil
}

// predatesBasil reports whether apiVersion is older than 2025-03-31.basil, the first version that
// leaves released holds out of amount_refunded. Unknown versions report false.
func predatesBasil(apiVersion string) bool {
	date, _, _ := strings.Cut(apiVersion, ".")
	_, err := time.Parse(time.DateOnly, date)
	return err == nil && date < "2025-03-31"
}

// classify returns the canonical type and whether the event produces a ledger entry. A canceled
// uncaptured hold emits a canceled authorization entry; a decrease in amount_refunded emits none
// because refund.failed, refund.updated and charge.refund.updated own that credit under
// refund:credit:<refund_id>.
func (rc refundedCharge) classify() (domain.EventType, bool) {
	switch {
	case rc.holdReleased && !rc.isCaptured():
		return domain.EventPaymentCanceled, true
	case rc.holdReleased:
		return domain.EventUnclassified, false
	case rc.direction == domain.DirectionCredit:
		return domain.EventRefundFailed, false
	default:
		return domain.EventRefundSucceeded, rc.delta > 0 || rc.full
	}
}

func classifyChargeRefunded(rawBody []byte) (domain.EventType, bool, error) {
	env, err := decodeEventEnvelope(rawBody)
	if err != nil {
		return "", false, err
	}
	var dataEnv eventDataEnvelope
	if decErr := decodeStrictJSON(env.Data, &dataEnv); decErr != nil {
		return "", false, decErr
	}
	rc, err := decodeRefundedCharge(dataEnv.Object, dataEnv.PreviousAttributes, env.APIVersion)
	if err != nil {
		return "", false, err
	}
	eventType, financial := rc.classify()
	return eventType, financial, nil
}

func normalizeChargeRefunded(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
	rawPrev json.RawMessage,
) (adapter.NormalizationResult, error) {
	rc, err := decodeRefundedCharge(rawObj, rawPrev, env.APIVersion)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	chID, err := checkedID("charge.id", rc.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	piID, err := checkedID("charge.payment_intent", string(rc.PaymentIntent), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	status := domain.StatusSettled
	if rc.full && rc.direction == domain.DirectionDebit {
		status = domain.StatusReversed
	}
	partialRefund := !rc.full && !rc.holdReleased

	extObjID := firstNonEmpty(piID, chID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, rc.Created, input.RawEventCreatedAt)

	refundID := ""
	refundReason := ""
	refund, refundIdx := latestEffectiveRefund(rc.Refunds)
	if rc.direction == domain.DirectionCredit {
		refund, refundIdx = onlyFailedRefund(rc.Refunds)
	}
	if refund != nil && rc.delta > 0 { // without a delta, no refund in the list belongs to this event
		refundID, err = checkedID(fmt.Sprintf("charge.refunds.data[%d].id", refundIdx), refund.ID, false)
		if err != nil {
			return adapter.NormalizationResult{}, err
		}
		refundReason = refund.Reason
	}

	eventType, financial := rc.classify()

	dataMap := baseCanonicalData(env, "charge", chID)
	dataMap["charge_id"] = chID
	if piID != "" {
		dataMap["payment_intent_id"] = piID
	}
	if refundID != "" {
		dataMap["refund_id"] = refundID
	}
	if refundReason != "" {
		dataMap["reason"] = refundReason
	}
	dataMap["amount_minor"] = rc.delta
	dataMap["refund_total_minor"] = rc.total
	dataMap["charge_amount_minor"] = rc.chargeAmount
	dataMap["partial_refund"] = partialRefund
	dataMap["currency"] = string(rc.currency)
	if eventType == domain.EventPaymentCanceled {
		dataMap["status"] = string(domain.StatusCanceled)
		dataMap["direction"] = string(domain.DirectionCredit)
	} else if !rc.holdReleased {
		dataMap["status"] = string(status)
		dataMap["direction"] = string(rc.direction)
	}

	extraMeta := map[string]any{
		"provider_object":     "charge",
		"charge_id":           chID,
		"refund_total_minor":  rc.total,
		"charge_amount_minor": rc.chargeAmount,
		"partial_refund":      partialRefund,
	}
	if piID != "" {
		extraMeta["payment_intent_id"] = piID
	}
	if refundID != "" {
		extraMeta["refund_id"] = refundID
	}
	if rc.holdReleased {
		extraMeta["hold_released"] = true
	}
	eventMeta, err := buildStripeMetadata(env, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	switch {
	case eventType == domain.EventPaymentCanceled:
		entries = []domain.LedgerEntry{
			newLedgerEntry(input, extObjID, domain.EntryAuthorization, domain.DirectionCredit, rc.chargeAmount, rc.currency, domain.StatusCanceled, occurredAt, eventMeta),
		}
	case financial:
		entry := newLedgerEntry(input, extObjID, domain.EntryRefund, rc.direction, rc.delta, rc.currency, status, occurredAt, eventMeta)
		if refundID != "" { // empty on a zero-amount status entry, which must not claim the refund's key
			entry.MovementKey = "refund:debit:" + refundID
		}
		entries = []domain.LedgerEntry{entry}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, eventType, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

// resolveRefundDelta returns the refunded amount this event adds (debit) or, when an earlier
// refund failed and amount_refunded decreased, gives back (credit). totalRefunded already
// excludes the released hold.
func resolveRefundDelta(
	totalRefunded int64,
	released int64,
	refunds *refundList,
	rawPrev json.RawMessage,
	currency domain.Currency,
) (int64, domain.Direction, error) {
	trimmedPrev := bytes.TrimSpace(rawPrev)
	hasPrevObj := len(trimmedPrev) > 0 && !bytes.Equal(trimmedPrev, []byte("null"))
	if hasPrevObj {
		var prev chargePreviousAttributes
		if err := decodeStrictJSON(trimmedPrev, &prev); err != nil {
			return 0, "", fmt.Errorf("%w: decode charge previous_attributes: %w", adapter.ErrUnparseablePayload, err)
		}
		prevRefunded, hasPrevAmt, err := parseOptionalAmount("previous_attributes.amount_refunded", prev.AmountRefunded, currency)
		if err != nil {
			return 0, "", err
		}
		if !hasPrevAmt {
			return 0, domain.DirectionDebit, nil
		}
		// shortcut: on a pre-2025-03-31 multicapture charge, if prior real refunds are already at
		// least as large as the released hold AND Stripe omits previous_attributes.captured, the
		// totals alone cannot tell whether prevRefunded already included released.
		if (prev.Captured == nil || *prev.Captured) && prevRefunded >= released {
			prevRefunded -= released
		}
		direction, from, to := domain.DirectionDebit, prevRefunded, totalRefunded
		if totalRefunded < prevRefunded {
			direction, from, to = domain.DirectionCredit, totalRefunded, prevRefunded
		}
		delta, err := domain.CheckedSubInt64(to, from)
		if err != nil {
			return 0, "", fmt.Errorf("%w: refund delta (total=%d, prev=%d): %w", adapter.ErrUnparseablePayload, totalRefunded, prevRefunded, err)
		}
		return delta, direction, nil
	}

	if latest, idx := latestEffectiveRefund(refunds); latest != nil && latest.Amount != "" {
		latestAmt, err := parseRequiredAmount(fmt.Sprintf("charge.refunds.data[%d].amount", idx), latest.Amount, currency)
		if err != nil {
			return 0, "", err
		}
		return min(latestAmt, totalRefunded), domain.DirectionDebit, nil
	}
	return totalRefunded, domain.DirectionDebit, nil
}

func latestEffectiveRefund(list *refundList) (item *refundItem, idx int) {
	if list == nil {
		return nil, -1
	}
	for i := range list.Data {
		if !isFailedRefundStatus(list.Data[i].Status) {
			return &list.Data[i], i
		}
	}
	return nil, -1
}

// onlyFailedRefund returns the failed or canceled refund when the list holds exactly one. With
// several, the payload does not say which one a decrease in amount_refunded belongs to.
func onlyFailedRefund(list *refundList) (item *refundItem, idx int) {
	idx = -1
	if list == nil {
		return nil, -1
	}
	for i := range list.Data {
		if isFailedRefundStatus(list.Data[i].Status) {
			if item != nil {
				return nil, -1
			}
			item, idx = &list.Data[i], i
		}
	}
	return item, idx
}

// refundTransitionedToFailed reports whether an update moved a refund into failed or canceled,
// as opposed to changing other fields of a refund that was already there.
func refundTransitionedToFailed(rawPrev json.RawMessage) (bool, error) {
	trimmedPrev := bytes.TrimSpace(rawPrev)
	if len(trimmedPrev) == 0 || bytes.Equal(trimmedPrev, []byte("null")) {
		return true, nil
	}
	var prev refundPreviousAttributes
	if err := decodeStrictJSON(trimmedPrev, &prev); err != nil {
		return false, fmt.Errorf("%w: decode refund previous_attributes: %w", adapter.ErrUnparseablePayload, err)
	}
	return prev.Status != "" && !isFailedRefundStatus(prev.Status), nil
}

func normalizeRefund(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
	rawPrev json.RawMessage,
) (adapter.NormalizationResult, error) {
	if providerType != "refund.created" &&
		providerType != "refund.failed" &&
		providerType != "refund.updated" &&
		providerType != "charge.refund.updated" {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var rf refundObject
	if err := decodeStrictJSON(rawObj, &rf); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode refund: %w", adapter.ErrUnparseablePayload, err)
	}
	rfID, err := checkedID("refund.id", rf.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	chID, err := checkedID("refund.charge", string(rf.Charge), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	piID, err := checkedID("refund.payment_intent", string(rf.PaymentIntent), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	currency, err := parseCurrencyOrErr(rf.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	amount, err := parseRequiredAmount("refund.amount", rf.Amount, currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	hdr := genericObjectHeader{Status: rf.Status}
	if providerType == "refund.updated" || providerType == "charge.refund.updated" {
		transitioned, prevErr := refundTransitionedToFailed(rawPrev)
		if prevErr != nil {
			return adapter.NormalizationResult{}, prevErr
		}
		hdr.refundFailedTransition = &transitioned
	}

	canonicalType, financial := classifyStripeEventType(providerType, hdr)
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	extObjID := firstNonEmpty(piID, chID, rfID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, rf.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "refund", rfID)
	dataMap["refund_id"] = rfID
	if chID != "" {
		dataMap["charge_id"] = chID
	}
	if piID != "" {
		dataMap["payment_intent_id"] = piID
	}
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	if rf.Status != "" {
		dataMap["provider_status"] = rf.Status
	}
	if rf.Reason != "" {
		dataMap["reason"] = rf.Reason
	}
	if rf.FailureReason != "" {
		dataMap["failure_reason"] = rf.FailureReason
	}
	if financial {
		dataMap["status"] = string(domain.StatusSettled)
		dataMap["direction"] = string(domain.DirectionCredit)
	}

	extraMeta := map[string]any{"provider_object": "refund", "refund_id": rfID}
	if chID != "" {
		extraMeta["charge_id"] = chID
	}
	if piID != "" {
		extraMeta["payment_intent_id"] = piID
	}
	eventMeta, err := buildStripeMetadata(env, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	if financial {
		entry := newLedgerEntry(input, extObjID, domain.EntryRefund, domain.DirectionCredit, amount, currency, domain.StatusSettled, occurredAt, eventMeta)
		entry.MovementKey = "refund:credit:" + rfID
		entries = []domain.LedgerEntry{entry}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeDispute(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	var dp disputeObject
	if err := decodeStrictJSON(rawObj, &dp); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode dispute: %w", adapter.ErrUnparseablePayload, err)
	}
	dpID, err := checkedID("dispute.id", dp.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	chID, err := checkedID("dispute.charge", string(dp.Charge), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	piID, err := checkedID("dispute.payment_intent", string(dp.PaymentIntent), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{Status: dp.Status})
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	currency, err := parseCurrencyOrErr(dp.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	amount, err := parseRequiredAmount("dispute.amount", dp.Amount, currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	extObjID := firstNonEmpty(piID, chID, dpID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, dp.Created, input.RawEventCreatedAt)

	isInquiry := isDisputeWarningInquiry(dp.Status)
	dataMap := baseCanonicalData(env, "dispute", dpID)
	dataMap["dispute_id"] = dpID
	if chID != "" {
		dataMap["charge_id"] = chID
	}
	if piID != "" {
		dataMap["payment_intent_id"] = piID
	}
	if dp.Reason != "" {
		dataMap["reason"] = dp.Reason
	}
	if dp.Status != "" {
		dataMap["provider_status"] = dp.Status
	}
	if isInquiry {
		dataMap["inquiry"] = true
	}
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)

	extraMeta := map[string]any{"provider_object": "dispute", "dispute_id": dpID}
	if chID != "" {
		extraMeta["charge_id"] = chID
	}
	if piID != "" {
		extraMeta["payment_intent_id"] = piID
	}
	if dp.Reason != "" {
		extraMeta["reason"] = dp.Reason
	}

	var (
		direction   domain.Direction
		movementKey string
		entryAmount = amount
	)
	switch {
	case !financial:
	case providerType == "charge.dispute.funds_withdrawn":
		direction, movementKey = domain.DirectionDebit, "dispute:debit:"+dpID
	case providerType == "charge.dispute.funds_reinstated":
		direction, movementKey = domain.DirectionCredit, "dispute:credit:"+dpID
	default:
		// Lost: funds_withdrawn already moved the money. The projector decides whether the loss
		// covers the whole principal, so the entry stays settled.
		direction, movementKey = domain.DirectionDebit, "dispute:lost:"+dpID
		entryAmount = 0
		extraMeta["dispute_outcome"] = "lost"
		extraMeta["dispute_amount_minor"] = amount
	}
	if financial {
		dataMap["status"] = string(domain.StatusSettled)
		dataMap["direction"] = string(direction)
	}

	eventMeta, err := buildStripeMetadata(env, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	if financial {
		entry := newLedgerEntry(input, extObjID, domain.EntryDispute, direction, entryAmount, currency, domain.StatusSettled, occurredAt, eventMeta)
		entry.MovementKey = movementKey
		entries = []domain.LedgerEntry{entry}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeTransfer(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
	rawPrev json.RawMessage,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{})
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var tr transferObject
	if err := decodeStrictJSON(rawObj, &tr); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode transfer: %w", adapter.ErrUnparseablePayload, err)
	}
	trID, err := checkedID("transfer.id", tr.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	destID, err := checkedID("transfer.destination", string(tr.Destination), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	currency, err := parseCurrencyOrErr(tr.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	amount, err := parseRequiredAmount("transfer.amount", tr.Amount, currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	direction := domain.DirectionDebit
	status := domain.StatusSettled
	entryAmount := amount
	var (
		totalReversed   int64
		reversalID      string
		isFullReversal  bool
		isReversalEvent = providerType == "transfer.reversed"
	)

	if isReversalEvent {
		direction = domain.DirectionCredit
		var revErr error
		totalReversed, revErr = parseRequiredAmount("transfer.amount_reversed", tr.AmountReversed, currency)
		if revErr != nil {
			return adapter.NormalizationResult{}, revErr
		}
		entryAmount, revErr = resolveTransferReversalDelta(totalReversed, tr.Reversals, rawPrev, currency)
		if revErr != nil {
			return adapter.NormalizationResult{}, revErr
		}
		if tr.Reversals != nil && len(tr.Reversals.Data) > 0 {
			reversalID, err = checkedID("transfer.reversals.data[0].id", tr.Reversals.Data[0].ID, false)
			if err != nil {
				return adapter.NormalizationResult{}, err
			}
		}
		isFullReversal = tr.Reversed || (amount > 0 && totalReversed >= amount)
		if isFullReversal {
			status = domain.StatusReversed
		}
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, tr.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "transfer", trID)
	dataMap["transfer_id"] = trID
	if destID != "" {
		dataMap["destination_account_id"] = destID
	}
	if tr.TransferGroup != "" {
		dataMap["transfer_group"] = tr.TransferGroup
	}
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	if isReversalEvent {
		dataMap["reversed_total_minor"] = totalReversed
		dataMap["transfer_amount_minor"] = amount
		dataMap["partial_reversal"] = !isFullReversal
		if reversalID != "" {
			dataMap["reversal_id"] = reversalID
		}
	}

	extraMeta := map[string]any{"provider_object": "transfer", "transfer_id": trID}
	if destID != "" {
		extraMeta["destination_account_id"] = destID
	}
	if isReversalEvent {
		extraMeta["reversed_total_minor"] = totalReversed
		extraMeta["transfer_amount_minor"] = amount
		extraMeta["partial_reversal"] = !isFullReversal
		if reversalID != "" {
			extraMeta["reversal_id"] = reversalID
		}
	}
	eventMeta, err := buildStripeMetadata(env, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	if financial && (!isReversalEvent || entryAmount > 0 || isFullReversal) {
		entry := newLedgerEntry(input, trID, domain.EntryTransfer, direction, entryAmount, currency, status, occurredAt, eventMeta)
		if reversalID != "" && entryAmount > 0 { // a zero-amount status entry must not claim the reversal's key
			entry.MovementKey = "transfer:reversal:" + reversalID
		}
		entries = []domain.LedgerEntry{entry}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, trID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func resolveTransferReversalDelta(
	totalReversed int64,
	reversals *reversalList,
	rawPrev json.RawMessage,
	currency domain.Currency,
) (int64, error) {
	trimmedPrev := bytes.TrimSpace(rawPrev)
	hasPrevObj := len(trimmedPrev) > 0 && !bytes.Equal(trimmedPrev, []byte("null"))
	if hasPrevObj {
		var prev transferPreviousAttributes
		if err := decodeStrictJSON(trimmedPrev, &prev); err != nil {
			return 0, fmt.Errorf("%w: decode transfer previous_attributes: %w", adapter.ErrUnparseablePayload, err)
		}
		if prevRev, hasPrevAmt, pErr := parseOptionalAmount("previous_attributes.amount_reversed", prev.AmountReversed, currency); pErr != nil {
			return 0, pErr
		} else if hasPrevAmt {
			delta, subErr := domain.CheckedSubInt64(totalReversed, prevRev)
			if subErr != nil || delta < 0 {
				return 0, fmt.Errorf("%w: invalid transfer reversal delta (total=%d, prev=%d)", adapter.ErrUnparseablePayload, totalReversed, prevRev)
			}
			return delta, nil
		}
		return 0, nil
	}

	if reversals != nil && len(reversals.Data) > 0 && reversals.Data[0].Amount != "" {
		latestAmt, err := parseRequiredAmount("transfer.reversals.data[0].amount", reversals.Data[0].Amount, currency)
		if err != nil {
			return 0, err
		}
		return latestAmt, nil
	}
	return totalReversed, nil
}

func normalizePayout(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{})
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var po payoutObject
	if err := decodeStrictJSON(rawObj, &po); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode payout: %w", adapter.ErrUnparseablePayload, err)
	}
	poID, err := checkedID("payout.id", po.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	currency, err := parseCurrencyOrErr(po.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	amount, err := parseRequiredAmount("payout.amount", po.Amount, currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	direction := domain.DirectionDebit
	status := domain.StatusPending
	switch providerType {
	case "payout.created":
		status = domain.StatusPending
	case "payout.paid":
		status = domain.StatusSettled
	case "payout.failed":
		direction = domain.DirectionCredit
		status = domain.StatusFailed
	case "payout.canceled":
		direction = domain.DirectionCredit
		status = domain.StatusCanceled
	case "payout.updated":
		switch po.Status {
		case "paid":
			status = domain.StatusSettled
		case "failed":
			direction = domain.DirectionCredit
			status = domain.StatusFailed
		case "canceled":
			direction = domain.DirectionCredit
			status = domain.StatusCanceled
		default:
			status = domain.StatusPending
		}
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, po.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "payout", poID)
	dataMap["payout_id"] = poID
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	if po.Method != "" {
		dataMap["method"] = po.Method
	}
	if po.FailureCode != "" {
		dataMap["failure_code"] = po.FailureCode
	}

	eventMeta, err := buildStripeMetadata(env, map[string]any{"provider_object": "payout", "payout_id": poID})
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	if financial {
		entries = []domain.LedgerEntry{
			newLedgerEntry(input, poID, domain.EntryPayout, direction, amount, currency, status, occurredAt, eventMeta),
		}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, poID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeAccountUpdated(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	var acct accountObject
	if err := decodeStrictJSON(rawObj, &acct); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode account: %w", adapter.ErrUnparseablePayload, err)
	}
	acctID, err := checkedID("account.id", acct.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, acct.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "account", acctID)
	dataMap["account_id"] = acctID
	dataMap["charges_enabled"] = acct.ChargesEnabled
	dataMap["payouts_enabled"] = acct.PayoutsEnabled
	dataMap["details_submitted"] = acct.DetailsSubmit
	if acct.Type != "" {
		dataMap["account_type"] = acct.Type
	}
	if acct.Country != "" {
		dataMap["country"] = acct.Country
	}
	if acct.DefaultCurrency != "" {
		if cur, curErr := domain.ParseCurrency(acct.DefaultCurrency); curErr == nil {
			dataMap["default_currency"] = string(cur)
		}
	}

	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	eventMeta, err := buildStripeMetadata(env, map[string]any{"provider_object": "account"})
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, domain.EventAccountUpdated, acctID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: nil,
	}, nil
}

func normalizeTreasuryCredit(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	return normalizeTreasuryMovement(input, env, providerType, extEventID, rawObj, "treasury.received_credit", domain.DirectionCredit)
}

func normalizeTreasuryDebit(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	return normalizeTreasuryMovement(input, env, providerType, extEventID, rawObj, "treasury.received_debit", domain.DirectionDebit)
}

func normalizeTreasuryOutboundPayment(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	dir := domain.DirectionDebit
	switch providerType {
	case "treasury.outbound_payment.failed",
		"treasury.outbound_payment.canceled",
		"treasury.outbound_payment.returned":
		dir = domain.DirectionCredit
	}
	return normalizeTreasuryMovement(input, env, providerType, extEventID, rawObj, "treasury.outbound_payment", dir)
}

func normalizeTreasuryInboundTransfer(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	return normalizeTreasuryMovement(input, env, providerType, extEventID, rawObj, "treasury.inbound_transfer", domain.DirectionCredit)
}

func normalizeTreasuryMovement(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
	objectKind string,
	direction domain.Direction,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{})
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var obj treasuryObject
	if err := decodeStrictJSON(rawObj, &obj); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode %s: %w", adapter.ErrUnparseablePayload, objectKind, err)
	}
	objID, err := checkedID(objectKind+".id", obj.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	faID, err := checkedID(objectKind+".financial_account", string(obj.FinancialAccount), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	currency, err := parseCurrencyOrErr(obj.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	amount, err := parseRequiredAmount(objectKind+".amount", obj.Amount, currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	status := mapTreasuryStatus(providerType, obj.Status)
	occurredAt := parseUnixTimestampOrFallback(env.Created, obj.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, objectKind, objID)
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	if faID != "" {
		dataMap["financial_account_id"] = faID
	}
	if obj.Network != "" {
		dataMap["network"] = obj.Network
	}

	extraMeta := map[string]any{"provider_object": objectKind}
	if faID != "" {
		extraMeta["financial_account_id"] = faID
	}
	if obj.Network != "" {
		extraMeta["network"] = obj.Network
	}
	eventMeta, err := buildStripeMetadata(env, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	if financial {
		entry := newLedgerEntry(input, objID, domain.EntryTransfer, direction, amount, currency, status, occurredAt, eventMeta)
		if status == domain.StatusSettled && amount > 0 {
			entry.MovementKey = treasurySettledMovementKey(objID)
		}
		entries = []domain.LedgerEntry{entry}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, objID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func mapTreasuryStatus(providerType, objStatus string) domain.TransactionStatus {
	switch {
	case strings.HasSuffix(providerType, ".posted"), strings.HasSuffix(providerType, ".succeeded"):
		return domain.StatusSettled
	case strings.HasSuffix(providerType, ".returned"):
		return domain.StatusReversed
	case strings.HasSuffix(providerType, ".failed"):
		return domain.StatusFailed
	case strings.HasSuffix(providerType, ".canceled"):
		return domain.StatusCanceled
	}
	switch objStatus {
	case "succeeded", "posted":
		return domain.StatusSettled
	case "returned":
		return domain.StatusReversed
	case "failed":
		return domain.StatusFailed
	case "canceled":
		return domain.StatusCanceled
	default:
		return domain.StatusPending
	}
}

func normalizeUnclassified(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	var hdr genericObjectHeader
	if err := decodeStrictJSON(rawObj, &hdr); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode unclassified stripe object: %w", adapter.ErrUnparseablePayload, err)
	}

	extObjID, err := checkedID("data.object.id", hdr.ID, false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	occurredAt := parseUnixTimestampOrFallback(env.Created, hdr.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, firstNonEmpty(hdr.Object, "unknown"), extObjID)
	dataJSON, err := marshalCanonicalJSON(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	eventMeta, err := buildStripeMetadata(env, nil)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, domain.EventUnclassified, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: nil,
	}, nil
}

func newCanonicalEvent(
	input adapter.NormalizeInput,
	providerType string,
	extEventID string,
	eventType domain.EventType,
	extObjID string,
	occurredAt time.Time,
	data json.RawMessage,
	metadata json.RawMessage,
) domain.CanonicalEvent {
	return domain.CanonicalEvent{
		TenantID:          input.TenantID,
		Environment:       input.Environment,
		SourceID:          input.SourceID,
		RawEventID:        input.RawEventID,
		RawEventCreatedAt: input.RawEventCreatedAt.UTC(),
		Provider:          adapter.ProviderStripe,
		ProviderEventType: providerType,
		ExternalEventID:   extEventID,
		EventType:         eventType,
		ExternalObjectID:  extObjID,
		OccurredAt:        occurredAt.UTC(),
		Data:              data,
		Metadata:          metadata,
	}
}

// settlementMovementKey is shared by payment_intent.succeeded, charge.succeeded and
// charge.captured so a source subscribed to several records the settlement once.
func settlementMovementKey(extObjID string) string {
	return "settlement:" + extObjID
}

func feeMovementKey(feeKind, extObjID string) string {
	return "fee:" + feeKind + ":" + extObjID
}

// treasurySettledMovementKey is shared by the events that report one settled Treasury object, such
// as treasury.received_credit.created and .succeeded.
func treasurySettledMovementKey(objID string) string {
	return "treasury:settled:" + objID
}

func newLedgerEntry(
	input adapter.NormalizeInput,
	extObjID string,
	entryType domain.EntryType,
	direction domain.Direction,
	amountMinor int64,
	currency domain.Currency,
	status domain.TransactionStatus,
	occurredAt time.Time,
	metadata json.RawMessage,
) domain.LedgerEntry {
	return domain.LedgerEntry{
		TenantID:         input.TenantID,
		Environment:      input.Environment,
		SourceID:         input.SourceID,
		ExternalObjectID: extObjID,
		EntryType:        entryType,
		Direction:        direction,
		AmountMinor:      amountMinor,
		Currency:         currency,
		Status:           status,
		OccurredAt:       occurredAt.UTC(),
		Metadata:         metadata,
	}
}

func baseCanonicalData(env eventEnvelope, providerObject, objectID string) map[string]any {
	m := map[string]any{
		"provider_object": providerObject,
		"livemode":        env.Livemode,
	}
	if objectID != "" {
		m["object_id"] = objectID
	}
	if env.APIVersion != "" {
		m["api_version"] = env.APIVersion
	}
	if env.Account != "" {
		m["stripe_account_id"] = env.Account
	}
	return m
}

func buildStripeMetadata(env eventEnvelope, extra map[string]any) (json.RawMessage, error) {
	m := make(map[string]any, len(extra)+2)
	for k, v := range extra {
		m[k] = v
	}
	if env.Account != "" {
		m["stripe_account_id"] = env.Account
	}
	if env.livemodeMismatch {
		m["livemode_mismatch"] = true
	}
	if len(m) == 0 {
		return nil, nil
	}
	return marshalCanonicalJSON(m)
}

func marshalCanonicalJSON(m map[string]any) (json.RawMessage, error) {
	raw, err := domain.MarshalJSONBObject(m)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", adapter.ErrUnparseablePayload, err)
	}
	return raw, nil
}

func extractObjectHeader(rawData json.RawMessage, providerType string) (genericObjectHeader, error) {
	var dataEnv eventDataEnvelope
	if err := decodeStrictJSON(rawData, &dataEnv); err != nil {
		return genericObjectHeader{}, err
	}
	if len(bytes.TrimSpace(dataEnv.Object)) == 0 {
		return genericObjectHeader{}, errors.New("missing stripe data.object")
	}
	var hdr genericObjectHeader
	if err := decodeStrictJSON(dataEnv.Object, &hdr); err != nil {
		return genericObjectHeader{}, err
	}
	if providerType == "refund.updated" || providerType == "charge.refund.updated" {
		transitioned, err := refundTransitionedToFailed(dataEnv.PreviousAttributes)
		if err != nil {
			return genericObjectHeader{}, err
		}
		hdr.refundFailedTransition = &transitioned
	}
	return hdr, nil
}
