package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/delivery"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/routing"
)

// CreateRouteInput defines the request body for POST /v1/routes.
type CreateRouteInput struct {
	Body struct {
		Name                    string            `json:"name" minLength:"1" maxLength:"128" doc:"Human-readable route name."`
		DestinationURL          string            `json:"destination_url" minLength:"1" maxLength:"2048" doc:"Public http or https destination. Credentials, fragments and private, loopback or metadata hosts are rejected."`
		PayloadMode             string            `json:"payload_mode,omitempty" enum:"canonical,raw" default:"canonical" doc:"Send the canonical event or the raw provider payload."`
		Filter                  ledger.JSONObject `json:"filter,omitempty" doc:"Event filter JSON object. Criteria are AND-ed. Omit it or send {} to match every event. Fields: providers, event_types, external_object_ids, currencies, directions, statuses, min_amount_minor and max_amount_minor. Currency, direction, status and amount criteria must all match on the same ledger entry. Amount bounds need exactly one currency."`
		MaxAttempts             int32             `json:"max_attempts,omitempty" minimum:"1" maximum:"50" default:"10" doc:"Maximum attempts per delivery."`
		TimeoutMS               int32             `json:"timeout_ms,omitempty" minimum:"500" maximum:"60000" default:"10000" doc:"HTTP timeout per attempt in milliseconds."`
		MaxConcurrency          int32             `json:"max_concurrency,omitempty" minimum:"1" maximum:"256" default:"10" doc:"Maximum concurrent attempts to this route."`
		RateLimitPerSec         int32             `json:"rate_limit_per_sec,omitempty" minimum:"1" maximum:"10000" default:"100" doc:"Maximum attempts started per second."`
		BreakerFailureThreshold int32             `json:"breaker_failure_threshold,omitempty" minimum:"1" maximum:"100" default:"5" doc:"Consecutive failures that open the circuit breaker."`
		BreakerCooldownSeconds  int32             `json:"breaker_cooldown_seconds,omitempty" minimum:"1" maximum:"3600" default:"30" doc:"Seconds the circuit breaker stays open before a probe."`
	}
}

// CreateRouteOutput is the response envelope for POST /v1/routes.
type CreateRouteOutput struct {
	Body routing.CreateRouteResult
}

// ListRoutesInput defines query parameters for GET /v1/routes.
type ListRoutesInput struct {
	Status string `query:"status" enum:"active,paused,disabled" doc:"Filter by route status."`
	Cursor string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of routes to return (1..100)."`
}

// ListRoutesOutput is the response envelope for GET /v1/routes.
type ListRoutesOutput struct {
	Body routing.RoutePage
}

// RouteIDInput defines path parameters for operations on one route.
type RouteIDInput struct {
	ID uuid.UUID `path:"id" format:"uuid" doc:"Route UUIDv7 identifier."`
}

// RouteOutput is the response envelope for a single route.
type RouteOutput struct {
	Body routing.RouteRecord
}

// UpdateRouteBody carries the settings to change. Omitted fields keep their current value.
type UpdateRouteBody struct {
	Name                    *string            `json:"name,omitempty" minLength:"1" maxLength:"128" doc:"Human-readable route name."`
	DestinationURL          *string            `json:"destination_url,omitempty" minLength:"1" maxLength:"2048" doc:"Public http or https destination. Credentials, fragments and private, loopback or metadata hosts are rejected."`
	PayloadMode             *string            `json:"payload_mode,omitempty" enum:"canonical,raw" doc:"Send the canonical event or the raw provider payload."`
	Filter                  *ledger.JSONObject `json:"filter,omitempty" doc:"Event filter JSON object. It replaces the whole current filter. Currency, direction, status and amount criteria must all match on the same ledger entry. Amount bounds need exactly one currency."`
	MaxAttempts             *int32             `json:"max_attempts,omitempty" minimum:"1" maximum:"50" doc:"Maximum attempts per delivery."`
	TimeoutMS               *int32             `json:"timeout_ms,omitempty" minimum:"500" maximum:"60000" doc:"HTTP timeout per attempt in milliseconds."`
	MaxConcurrency          *int32             `json:"max_concurrency,omitempty" minimum:"1" maximum:"256" doc:"Maximum concurrent attempts to this route."`
	RateLimitPerSec         *int32             `json:"rate_limit_per_sec,omitempty" minimum:"1" maximum:"10000" doc:"Maximum attempts started per second."`
	BreakerFailureThreshold *int32             `json:"breaker_failure_threshold,omitempty" minimum:"1" maximum:"100" doc:"Consecutive failures that open the circuit breaker."`
	BreakerCooldownSeconds  *int32             `json:"breaker_cooldown_seconds,omitempty" minimum:"1" maximum:"3600" doc:"Seconds the circuit breaker stays open before a probe."`
}

// UpdateRouteInput defines the request for PATCH /v1/routes/{id}.
type UpdateRouteInput struct {
	ID   uuid.UUID `path:"id" format:"uuid" doc:"Route UUIDv7 identifier."`
	Body UpdateRouteBody
}

// SetRouteStatusInput defines the request for POST /v1/routes/{id}/status.
type SetRouteStatusInput struct {
	ID   uuid.UUID `path:"id" format:"uuid" doc:"Route UUIDv7 identifier."`
	Body struct {
		Status string `json:"status" enum:"active,paused,disabled" doc:"New route status."`
	}
}

// SetRouteStatusOutput is the response envelope for POST /v1/routes/{id}/status.
type SetRouteStatusOutput struct {
	Body routing.SetStatusResult
}

// RotateRouteSecretOutput is the response envelope for POST /v1/routes/{id}/rotate-secret.
type RotateRouteSecretOutput struct {
	Body routing.RotateSecretResult
}

// ListRouteRevisionsOutput is the response envelope for GET /v1/routes/{id}/revisions.
type ListRouteRevisionsOutput struct {
	Body struct {
		Data []routing.RouteRevisionRecord `json:"data" doc:"Every revision of the route, newest first."`
	}
}

// ListDeliveriesInput defines query parameters for GET /v1/deliveries.
type ListDeliveriesInput struct {
	RouteID          string `query:"route_id" format:"uuid" doc:"Filter by destination route UUID."`
	CanonicalEventID string `query:"canonical_event_id" format:"uuid" doc:"Filter by canonical event UUID."`
	Status           string `query:"status" enum:"pending,in_flight,snoozed,paused,delivered,dlq" doc:"Filter by delivery status."`
	From             string `query:"from" format:"date-time" doc:"Inclusive RFC3339 lower bound on created_at."`
	To               string `query:"to" format:"date-time" doc:"Inclusive RFC3339 upper bound on created_at."`
	Cursor           string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit            int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of deliveries to return (1..100)."`
}

// ListDeliveriesOutput is the response envelope for GET /v1/deliveries.
type ListDeliveriesOutput struct {
	Body delivery.DeliveryPage
}

// DeliveryIDInput defines path parameters for operations on one delivery.
type DeliveryIDInput struct {
	ID uuid.UUID `path:"id" format:"uuid" doc:"Delivery UUIDv7 identifier."`
}

// GetDeliveryOutput is the response envelope for GET /v1/deliveries/{id}.
type GetDeliveryOutput struct {
	Body delivery.DeliveryRecord
}

// ListDeliveryAttemptsOutput is the response envelope for GET /v1/deliveries/{id}/attempts.
type ListDeliveryAttemptsOutput struct {
	Body struct {
		Data []delivery.DeliveryAttemptRecord `json:"data" doc:"Every recorded attempt, in attempt order."`
	}
}

// ListDLQInput defines query parameters for GET /v1/dlq.
type ListDLQInput struct {
	RouteID string `query:"route_id" format:"uuid" doc:"Filter by destination route UUID."`
	Status  string `query:"status" enum:"open,replayed" doc:"Filter by operator handling status."`
	From    string `query:"from" format:"date-time" doc:"Inclusive RFC3339 lower bound on created_at."`
	To      string `query:"to" format:"date-time" doc:"Inclusive RFC3339 upper bound on created_at."`
	Cursor  string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit   int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of DLQ entries to return (1..100)."`
}

// ListDLQOutput is the response envelope for GET /v1/dlq.
type ListDLQOutput struct {
	Body delivery.DLQPage
}

// DLQEntryIDInput defines path parameters for GET /v1/dlq/{id}.
type DLQEntryIDInput struct {
	ID uuid.UUID `path:"id" format:"uuid" doc:"DLQ entry UUIDv7 identifier."`
}

// GetDLQEntryOutput is the response envelope for GET /v1/dlq/{id}.
type GetDLQEntryOutput struct {
	Body delivery.DLQRecord
}

// ReplayDLQInput defines the request body for POST /v1/dlq/replay. It has no actor field: the
// actor always comes from the authenticated API key. dry_run is required so that leaving it out
// cannot start a replay, and an explicitly empty dlq_ids is rejected because it would select all.
type ReplayDLQInput struct {
	Body struct {
		DryRun               bool        `json:"dry_run" doc:"Required. true previews the selection without writing anything. false enqueues new deliveries."`
		Reason               string      `json:"reason" minLength:"1" maxLength:"512" doc:"Why the replay is needed. Recorded on every replay."`
		RouteID              *uuid.UUID  `json:"route_id,omitempty" format:"uuid" doc:"Select entries for this route."`
		CanonicalEventID     *uuid.UUID  `json:"canonical_event_id,omitempty" format:"uuid" doc:"Select entries for this canonical event."`
		DLQIDs               []uuid.UUID `json:"dlq_ids,omitempty" format:"uuid" minItems:"1" maxItems:"100" doc:"Select these DLQ entries, including ones already replayed. Omit it to select open entries by the other criteria."`
		From                 string      `json:"from,omitempty" format:"date-time" doc:"Inclusive RFC3339 lower bound on the entry's created_at."`
		To                   string      `json:"to,omitempty" format:"date-time" doc:"Inclusive RFC3339 upper bound on the entry's created_at."`
		Cursor               string      `json:"cursor,omitempty" doc:"Opaque cursor returned by the previous page of the same replay or preview."`
		Limit                int         `json:"limit,omitempty" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of entries handled by this request (1..100)."`
		AllowRevisionUpgrade bool        `json:"allow_revision_upgrade,omitempty" doc:"Approve sending to the route's current revision when it changed after the original delivery was planned."`
	}
}

// ReplayDLQOutput is the response envelope for POST /v1/dlq/replay.
type ReplayDLQOutput struct {
	Body delivery.ReplayResult
}

func (s *Server) registerDeliveryRoutes(routes routing.Service, deliveries delivery.QueryStore, replay delivery.ReplayService) {
	s.registerRouteOperations(routes)
	s.registerDeliveryOperations(deliveries)
	s.registerReplayOperation(replay)

	// Huma leaves json.RawMessage untyped, but a route filter is always a JSON object.
	schemas := s.Huma.OpenAPI().Components.Schemas.Map()
	for _, name := range []string{"RouteRecord", "RouteRevisionRecord"} {
		filter := schemas[name].Properties["filter"]
		filter.Type = huma.TypeObject
		filter.AdditionalProperties = true
	}
}

func (s *Server) registerRouteOperations(routes routing.Service) {
	const unavailable = "route management is not configured"

	registerTenantOperation(s, huma.Operation{
		OperationID: "create-route",
		Method:      http.MethodPost,
		Path:        "/v1/routes",
		Summary:     "Create a delivery route",
		Description: "Creates an active route with its first immutable revision. The response is the only one that ever contains this `signing_secret`. Store it now: it cannot be retrieved again, only rotated. " +
			"Creating a route with `payload_mode: raw` needs a key with the `payload` scope as well as `admin`. " +
			"The entry-level filter criteria (`currencies`, `directions`, `statuses`, `min_amount_minor` and `max_amount_minor`) must all match on a single ledger entry, and amount bounds require exactly one currency.",
		Tags:          []string{"routes"},
		DefaultStatus: http.StatusCreated,
	}, routes != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *CreateRouteInput) (*CreateRouteOutput, error) {
		body := &input.Body
		result, err := routes.CreateRoute(ctx, authed.TenantContext(), routing.CreateRouteInput{
			Name:                    body.Name,
			DestinationURL:          body.DestinationURL,
			PayloadMode:             body.PayloadMode,
			Filter:                  json.RawMessage(body.Filter),
			MaxAttempts:             body.MaxAttempts,
			TimeoutMS:               body.TimeoutMS,
			MaxConcurrency:          body.MaxConcurrency,
			RateLimitPerSec:         body.RateLimitPerSec,
			BreakerFailureThreshold: body.BreakerFailureThreshold,
			BreakerCooldownSeconds:  body.BreakerCooldownSeconds,
			AllowRawPayload:         authed.HasScope(db.ScopePayload),
		})
		if err != nil {
			return nil, err
		}
		return &CreateRouteOutput{Body: result}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "list-routes",
		Method:      http.MethodGet,
		Path:        "/v1/routes",
		Summary:     "List delivery routes",
		Description: "Returns a cursor-paginated list of routes scoped to the authenticated tenant and environment, newest first. Signing secrets are never included.",
		Tags:        []string{"routes"},
	}, routes != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *ListRoutesInput) (*ListRoutesOutput, error) {
		common, err := parseCommonFilter("", "", "", "", input.Cursor, input.Limit)
		if err != nil {
			return nil, err
		}
		page, err := routes.ListRoutes(ctx, authed.TenantContext(), routing.RouteFilter{
			Status: optionalString(input.Status),
			Cursor: common.cursor,
			Limit:  common.limit,
		})
		if err != nil {
			return nil, err
		}
		return &ListRoutesOutput{Body: page}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "get-route",
		Method:      http.MethodGet,
		Path:        "/v1/routes/{id}",
		Summary:     "Get a delivery route by ID",
		Description: "Fetches a route's current configuration. Signing secrets are never included.",
		Tags:        []string{"routes"},
		Errors:      []int{http.StatusNotFound},
	}, routes != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *RouteIDInput) (*RouteOutput, error) {
		route, err := routes.GetRoute(ctx, authed.TenantContext(), input.ID)
		if err != nil {
			return nil, err
		}
		return &RouteOutput{Body: route}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "update-route",
		Method:      http.MethodPatch,
		Path:        "/v1/routes/{id}",
		Summary:     "Update a delivery route",
		Description: "Changes the given settings and records the result as a new immutable revision. Deliveries already planned keep the revision they were planned under. Replaying one of them afterwards needs `allow_revision_upgrade`. " +
			"Switching a route to `payload_mode: raw` or changing the destination of a raw route needs a key with the `payload` scope as well as `admin`. " +
			"When you switch a route to raw, send `destination_url` in the same request, because a switch alone approves whatever destination the route already has. " +
			"The entry-level filter criteria (`currencies`, `directions`, `statuses`, `min_amount_minor` and `max_amount_minor`) must all match on a single ledger entry, and amount bounds require exactly one currency.",
		Tags:   []string{"routes"},
		Errors: []int{http.StatusNotFound},
	}, routes != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *UpdateRouteInput) (*RouteOutput, error) {
		body := &input.Body
		if *body == (UpdateRouteBody{}) { // a revision without changes would only block replays
			return nil, huma.Error400BadRequest("at least one route setting is required")
		}
		route, err := routes.UpdateRoute(ctx, authed.TenantContext(), input.ID, routing.UpdateRouteInput{
			Name:                    body.Name,
			DestinationURL:          body.DestinationURL,
			PayloadMode:             body.PayloadMode,
			Filter:                  (*json.RawMessage)(body.Filter),
			MaxAttempts:             body.MaxAttempts,
			TimeoutMS:               body.TimeoutMS,
			MaxConcurrency:          body.MaxConcurrency,
			RateLimitPerSec:         body.RateLimitPerSec,
			BreakerFailureThreshold: body.BreakerFailureThreshold,
			BreakerCooldownSeconds:  body.BreakerCooldownSeconds,
			AllowRawPayload:         authed.HasScope(db.ScopePayload),
		})
		if err != nil {
			return nil, err
		}
		return &RouteOutput{Body: route}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "set-route-status",
		Method:      http.MethodPost,
		Path:        "/v1/routes/{id}/status",
		Summary:     "Activate, pause or disable a delivery route",
		Description: "`paused` and `disabled` both pause the route's pending and snoozed deliveries. An attempt already in flight may still finish. " +
			"A `paused` route keeps planning matching incoming events, with their deliveries in `paused` status until the route resumes. " +
			"A `disabled` route skips new events, and reactivating it does not backfill them. " +
			"`active` resumes and enqueues the paused deliveries in bounded batches. If that request fails partway, send `active` again to resume the rest.",
		Tags:   []string{"routes"},
		Errors: []int{http.StatusNotFound},
	}, routes != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *SetRouteStatusInput) (*SetRouteStatusOutput, error) {
		result, err := routes.SetRouteStatus(ctx, authed.TenantContext(), input.ID, input.Body.Status)
		if err != nil {
			return nil, err
		}
		return &SetRouteStatusOutput{Body: result}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "rotate-route-secret",
		Method:      http.MethodPost,
		Path:        "/v1/routes/{id}/rotate-secret",
		Summary:     "Rotate a route's signing secret",
		Description: "Replaces the signing secret and keeps the previous one as secondary, so each delivery carries both signatures. The response is the only one that ever contains the new `signing_secret`. Update the receiver before rotating again: a second rotation drops the older secret.",
		Tags:        []string{"routes"},
		Errors:      []int{http.StatusNotFound},
	}, routes != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *RouteIDInput) (*RotateRouteSecretOutput, error) {
		result, err := routes.RotateRouteSecret(ctx, authed.TenantContext(), input.ID)
		if err != nil {
			return nil, err
		}
		return &RotateRouteSecretOutput{Body: result}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "list-route-revisions",
		Method:      http.MethodGet,
		Path:        "/v1/routes/{id}/revisions",
		Summary:     "List a route's immutable revisions",
		Description: "Returns every settings snapshot of a route, newest first.",
		Tags:        []string{"routes"},
		Errors:      []int{http.StatusNotFound},
	}, routes != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *RouteIDInput) (*ListRouteRevisionsOutput, error) {
		revisions, err := routes.ListRouteRevisions(ctx, authed.TenantContext(), input.ID)
		if err != nil {
			return nil, err
		}
		out := &ListRouteRevisionsOutput{}
		out.Body.Data = revisions
		return out, nil
	})
}

func (s *Server) registerDeliveryOperations(deliveries delivery.QueryStore) {
	const unavailable = "delivery query store is not configured"

	registerTenantOperation(s, huma.Operation{
		OperationID: "list-deliveries",
		Method:      http.MethodGet,
		Path:        "/v1/deliveries",
		Summary:     "List outbound deliveries",
		Description: "Returns a cursor-paginated list of logical deliveries, newest first. `delivered` means the receiver acknowledged the request, not that it booked anything.",
		Tags:        []string{"deliveries"},
	}, deliveries != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *ListDeliveriesInput) (*ListDeliveriesOutput, error) {
		common, err := parseCommonFilter("", "", input.From, input.To, input.Cursor, input.Limit)
		if err != nil {
			return nil, err
		}
		routeID, err := parseOptionalUUID("route_id", input.RouteID)
		if err != nil {
			return nil, err
		}
		eventID, err := parseOptionalUUID("canonical_event_id", input.CanonicalEventID)
		if err != nil {
			return nil, err
		}
		page, err := deliveries.ListDeliveries(ctx, authed.TenantContext(), delivery.DeliveryFilter{
			RouteID:          routeID,
			CanonicalEventID: eventID,
			Status:           optionalString(input.Status),
			From:             common.from,
			To:               common.to,
			Cursor:           common.cursor,
			Limit:            common.limit,
		})
		if err != nil {
			return nil, err
		}
		return &ListDeliveriesOutput{Body: page}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "get-delivery",
		Method:      http.MethodGet,
		Path:        "/v1/deliveries/{id}",
		Summary:     "Get a delivery by ID",
		Description: "Fetches the current state of one logical delivery.",
		Tags:        []string{"deliveries"},
		Errors:      []int{http.StatusNotFound},
	}, deliveries != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *DeliveryIDInput) (*GetDeliveryOutput, error) {
		record, err := deliveries.GetDelivery(ctx, authed.TenantContext(), input.ID)
		if err != nil {
			return nil, err
		}
		return &GetDeliveryOutput{Body: record}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "list-delivery-attempts",
		Method:      http.MethodGet,
		Path:        "/v1/deliveries/{id}/attempts",
		Summary:     "List a delivery's immutable attempts",
		Description: "Returns every recorded attempt in order. An `uncertain` attempt has no recorded response, so the receiver may have processed it.",
		Tags:        []string{"deliveries"},
		Errors:      []int{http.StatusNotFound},
	}, deliveries != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *DeliveryIDInput) (*ListDeliveryAttemptsOutput, error) {
		attempts, err := deliveries.ListDeliveryAttempts(ctx, authed.TenantContext(), input.ID)
		if err != nil {
			return nil, err
		}
		out := &ListDeliveryAttemptsOutput{}
		out.Body.Data = attempts
		return out, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "list-dlq-entries",
		Method:      http.MethodGet,
		Path:        "/v1/dlq",
		Summary:     "List dead-lettered deliveries",
		Description: "Returns a cursor-paginated list of DLQ entries, newest first.",
		Tags:        []string{"dlq"},
	}, deliveries != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *ListDLQInput) (*ListDLQOutput, error) {
		common, err := parseCommonFilter("", "", input.From, input.To, input.Cursor, input.Limit)
		if err != nil {
			return nil, err
		}
		routeID, err := parseOptionalUUID("route_id", input.RouteID)
		if err != nil {
			return nil, err
		}
		page, err := deliveries.ListDLQEntries(ctx, authed.TenantContext(), delivery.DLQFilter{
			RouteID: routeID,
			Status:  optionalString(input.Status),
			From:    common.from,
			To:      common.to,
			Cursor:  common.cursor,
			Limit:   common.limit,
		})
		if err != nil {
			return nil, err
		}
		return &ListDLQOutput{Body: page}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "get-dlq-entry",
		Method:      http.MethodGet,
		Path:        "/v1/dlq/{id}",
		Summary:     "Get a DLQ entry by ID",
		Description: "Fetches one dead-lettered delivery with its failure reason and replay history.",
		Tags:        []string{"dlq"},
		Errors:      []int{http.StatusNotFound},
	}, deliveries != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *DLQEntryIDInput) (*GetDLQEntryOutput, error) {
		entry, err := deliveries.GetDLQEntry(ctx, authed.TenantContext(), input.ID)
		if err != nil {
			return nil, err
		}
		return &GetDLQEntryOutput{Body: entry}, nil
	})
}

func (s *Server) registerReplayOperation(replay delivery.ReplayService) {
	registerTenantOperation(s, huma.Operation{
		OperationID: "replay-dlq",
		Method:      http.MethodPost,
		Path:        "/v1/dlq/replay",
		Summary:     "Preview or replay dead-lettered deliveries",
		Description: "Handles one page of matching DLQ entries. Always send `dry_run: true` first and review the eligible and skipped entries. " +
			"With `dry_run: false`, every eligible entry gets a new delivery with a fresh idempotency key, linked to the original. " +
			"Without `dlq_ids`, only entries with `status: \"open\"` are selected, so repeating a broad replay does not send already-replayed entries again. " +
			"To deliberately replay an already-replayed entry, name it in `dlq_ids`. Receivers cannot deduplicate that new delivery by idempotency key. " +
			"Criteria are AND-ed, and sending none selects every open entry, one page at a time. " +
			"The replay actor is recorded from the authenticated API key.",
		Tags: []string{"dlq"},
	}, replay != nil, "replay service is not configured", func(ctx context.Context, authed db.AuthenticatedAPIKey, input *ReplayDLQInput) (*ReplayDLQOutput, error) {
		body := &input.Body
		common, err := parseCommonFilter("", "", body.From, body.To, body.Cursor, body.Limit)
		if err != nil {
			return nil, err
		}
		result, err := replay.ReplayDLQ(ctx, authed.TenantContext(), delivery.ReplayInput{
			Actor:                "api_key:" + authed.APIKeyID.String(),
			Reason:               body.Reason,
			DryRun:               body.DryRun,
			RouteID:              body.RouteID,
			CanonicalEventID:     body.CanonicalEventID,
			DLQIDs:               body.DLQIDs,
			From:                 common.from,
			To:                   common.to,
			Cursor:               common.cursor,
			Limit:                common.limit,
			AllowRevisionUpgrade: body.AllowRevisionUpgrade,
		})
		if err != nil {
			return nil, err
		}
		return &ReplayDLQOutput{Body: result}, nil
	})
}

// registerTenantOperation registers a bearer-authenticated operation that answers 503 while its
// service is not configured and maps handler errors to RFC 9457 problems.
func registerTenantOperation[I, O any](s *Server, op huma.Operation, configured bool, unavailable string,
	handler func(ctx context.Context, authed db.AuthenticatedAPIKey, input *I) (*O, error),
) {
	op.Security = []map[string][]string{{bearerSecuritySchemeName: {}}}
	op.Errors = append(op.Errors, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusUnprocessableEntity, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable)

	huma.Register(s.Huma, op, func(ctx context.Context, input *I) (*O, error) {
		authed, ok := AuthenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if !configured {
			return nil, huma.Error503ServiceUnavailable(unavailable)
		}
		out, err := handler(ctx, authed, input)
		if err != nil {
			return nil, deliveryProblem(ctx, op.OperationID, err)
		}
		return out, nil
	})
}

func deliveryProblem(ctx context.Context, operationID string, err error) error {
	var problem huma.StatusError
	switch {
	case errors.As(err, &problem):
		return err
	case errors.Is(err, routing.ErrRouteNotFound):
		return huma.Error404NotFound("route not found")
	case errors.Is(err, delivery.ErrDeliveryNotFound):
		return huma.Error404NotFound("delivery not found")
	case errors.Is(err, delivery.ErrDLQEntryNotFound):
		return huma.Error404NotFound("dlq entry not found")
	case errors.Is(err, routing.ErrPayloadScopeRequired):
		return huma.Error403Forbidden(routing.ErrPayloadScopeRequired.Error())
	case errors.Is(err, ledger.ErrInvalidCursor):
		return huma.Error400BadRequest("invalid pagination cursor")
	case errors.Is(err, routing.ErrInvalidRoute), errors.Is(err, routing.ErrInvalidFilter), errors.Is(err, delivery.ErrInvalidReplay):
		return huma.Error400BadRequest(err.Error()) // these name the rejected field
	}
	logging.FromContext(ctx).ErrorContext(ctx, "api operation failed",
		slog.String("operation", operationID), slog.String("error", err.Error()))
	return huma.Error500InternalServerError("failed to " + strings.ReplaceAll(operationID, "-", " "))
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func parseOptionalUUID(name, raw string) (*uuid.UUID, error) {
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, huma.Error400BadRequest(name + " must be a valid UUID")
	}
	return &id, nil
}
