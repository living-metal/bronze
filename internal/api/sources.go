package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/sources"
)

// CreateSourceInput defines the request body for POST /v1/sources.
type CreateSourceInput struct {
	Body struct {
		Name                string            `json:"name" minLength:"1" maxLength:"128" doc:"Human-readable source name, unique per tenant and environment."`
		Provider            string            `json:"provider" minLength:"1" maxLength:"64" example:"stripe" doc:"Provider adapter: stripe or custom_hmac. It cannot be changed later."`
		Config              ledger.JSONObject `json:"config,omitempty" doc:"Provider-specific settings. Omit it to use the provider's defaults. A custom_hmac source without an amount mapping records events but no amounts."`
		ReplayWindowSeconds int32             `json:"replay_window_seconds,omitempty" minimum:"1" maximum:"86400" default:"300" doc:"Maximum age of a signed webhook timestamp in seconds."`
		SigningSecret       string            `json:"signing_secret" minLength:"1" maxLength:"1024" doc:"Signing secret issued by the provider, up to 1024 bytes. No response ever contains it."`
	}
}

// ListSourcesInput defines query parameters for GET /v1/sources.
type ListSourcesInput struct {
	Name   string `query:"name" maxLength:"128" doc:"Filter by exact source name."`
	Status string `query:"status" enum:"active,paused,disabled" doc:"Filter by source status."`
	Cursor string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of sources to return (1..100)."`
}

// ListSourcesOutput is the response envelope for GET /v1/sources.
type ListSourcesOutput struct {
	Body sources.SourcePage
}

// SourceIDInput defines path parameters for operations on one source.
type SourceIDInput struct {
	ID uuid.UUID `path:"id" format:"uuid" doc:"Source UUIDv7 identifier."`
}

// SourceOutput is the response envelope for a single source.
type SourceOutput struct {
	Body sources.SourceRecord
}

// UpdateSourceBody carries the settings to change. Omitted fields keep their current value.
type UpdateSourceBody struct {
	Name                *string            `json:"name,omitempty" minLength:"1" maxLength:"128" doc:"Human-readable source name, unique per tenant and environment."`
	Config              *ledger.JSONObject `json:"config,omitempty" doc:"Provider-specific settings. They replace the whole current config."`
	ReplayWindowSeconds *int32             `json:"replay_window_seconds,omitempty" minimum:"1" maximum:"86400" doc:"Maximum age of a signed webhook timestamp in seconds."`
}

// UpdateSourceInput defines the request for PATCH /v1/sources/{id}.
type UpdateSourceInput struct {
	ID   uuid.UUID `path:"id" format:"uuid" doc:"Source UUIDv7 identifier."`
	Body UpdateSourceBody
}

// SetSourceStatusInput defines the request for POST /v1/sources/{id}/status.
type SetSourceStatusInput struct {
	ID   uuid.UUID `path:"id" format:"uuid" doc:"Source UUIDv7 identifier."`
	Body struct {
		Status string `json:"status" enum:"active,paused,disabled" doc:"New source status."`
	}
}

// RotateSourceSecretInput defines the request for POST /v1/sources/{id}/rotate-secret.
type RotateSourceSecretInput struct {
	ID   uuid.UUID `path:"id" format:"uuid" doc:"Source UUIDv7 identifier."`
	Body struct {
		SigningSecret string `json:"signing_secret" minLength:"1" maxLength:"1024" doc:"New signing secret issued by the provider, up to 1024 bytes. No response ever contains it."`
	}
}

func (s *Server) registerSourceRoutes(service sources.Service) {
	const unavailable = "source management is not configured"

	registerTenantOperation(s, huma.Operation{
		OperationID: "create-source",
		Method:      http.MethodPost,
		Path:        "/v1/sources",
		Summary:     "Create a webhook source",
		Description: "Creates an active source. Register its `ingest_path` on this server as the webhook URL with the provider. " +
			"The signing secret is stored encrypted and never returned.",
		Tags:          []string{"sources"},
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusConflict},
	}, service != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *CreateSourceInput) (*SourceOutput, error) {
		body := &input.Body
		return sourceOutput(service.CreateSource(ctx, authed.TenantContext(), sources.CreateSourceInput{
			Name:                body.Name,
			Provider:            body.Provider,
			Config:              json.RawMessage(body.Config),
			ReplayWindowSeconds: body.ReplayWindowSeconds,
			SigningSecret:       config.Secret(body.SigningSecret),
		}))
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "list-sources",
		Method:      http.MethodGet,
		Path:        "/v1/sources",
		Summary:     "List webhook sources",
		Description: "Returns a cursor-paginated list of sources scoped to the authenticated tenant and environment, newest first. Signing secrets are never included.",
		Tags:        []string{"sources"},
	}, service != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *ListSourcesInput) (*ListSourcesOutput, error) {
		common, err := parseCommonFilter("", "", "", "", input.Cursor, input.Limit)
		if err != nil {
			return nil, err
		}
		page, err := service.ListSources(ctx, authed.TenantContext(), sources.SourceFilter{
			Name:   optionalString(input.Name),
			Status: optionalString(input.Status),
			Cursor: common.cursor,
			Limit:  common.limit,
		})
		if err != nil {
			return nil, sourceProblem(err)
		}
		return &ListSourcesOutput{Body: page}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "get-source",
		Method:      http.MethodGet,
		Path:        "/v1/sources/{id}",
		Summary:     "Get a webhook source by ID",
		Description: "Fetches a source's current configuration. Signing secrets are never included.",
		Tags:        []string{"sources"},
		Errors:      []int{http.StatusNotFound},
	}, service != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *SourceIDInput) (*SourceOutput, error) {
		return sourceOutput(service.GetSource(ctx, authed.TenantContext(), input.ID))
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "update-source",
		Method:      http.MethodPatch,
		Path:        "/v1/sources/{id}",
		Summary:     "Update a webhook source",
		Description: "Changes the given settings. " +
			"A `config` that changes how the event ID or event type is read is refused with 409 while webhooks from this source are still being processed, because they could no longer be processed afterwards. " +
			"On a busy source, set the status to `paused` first and wait. " +
			"Webhooks still in the queue are read with the new mapping and fail for good if it does not fit them. " +
			"If the new mapping may not fit them, pause the source and wait before changing it. " +
			"After a change to how the event ID is read, webhooks accepted before it are no longer recognized, so one that the provider sends again is counted twice.",
		Tags:   []string{"sources"},
		Errors: []int{http.StatusNotFound, http.StatusConflict},
	}, service != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *UpdateSourceInput) (*SourceOutput, error) {
		body := &input.Body
		if *body == (UpdateSourceBody{}) {
			return nil, huma.Error400BadRequest("at least one source setting is required")
		}
		return sourceOutput(service.UpdateSource(ctx, authed.TenantContext(), input.ID, sources.UpdateSourceInput{
			Name:                body.Name,
			Config:              (*json.RawMessage)(body.Config),
			ReplayWindowSeconds: body.ReplayWindowSeconds,
		}))
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "set-source-status",
		Method:      http.MethodPost,
		Path:        "/v1/sources/{id}/status",
		Summary:     "Activate, pause or disable a webhook source",
		Description: "A `paused` source answers webhooks with 503, so providers retry them. A `disabled` source answers 404. Webhooks accepted earlier are still processed.",
		Tags:        []string{"sources"},
		Errors:      []int{http.StatusNotFound},
	}, service != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *SetSourceStatusInput) (*SourceOutput, error) {
		return sourceOutput(service.SetSourceStatus(ctx, authed.TenantContext(), input.ID, input.Body.Status))
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "rotate-source-secret",
		Method:      http.MethodPost,
		Path:        "/v1/sources/{id}/rotate-secret",
		Summary:     "Rotate a source's signing secret",
		Description: "Makes the given secret current and keeps accepting the previous one until the rotation is finished with `DELETE /v1/sources/{id}/secondary-secret`. " +
			"Rotating again before that is refused with 409, because it would drop a secret the provider may still use.",
		Tags:   []string{"sources"},
		Errors: []int{http.StatusNotFound, http.StatusConflict},
	}, service != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *RotateSourceSecretInput) (*SourceOutput, error) {
		return sourceOutput(service.RotateSourceSecret(ctx, authed.TenantContext(), input.ID, config.Secret(input.Body.SigningSecret)))
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "finish-source-rotation",
		Method:      http.MethodDelete,
		Path:        "/v1/sources/{id}/secondary-secret",
		Summary:     "Finish a signing secret rotation",
		Description: "Stops accepting the previous signing secret. Finish only after the provider signs with the new one. Without a rotation in progress, this changes nothing.",
		Tags:        []string{"sources"},
		Errors:      []int{http.StatusNotFound},
	}, service != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *SourceIDInput) (*SourceOutput, error) {
		return sourceOutput(service.FinishSourceRotation(ctx, authed.TenantContext(), input.ID))
	})
}

func sourceOutput(source sources.SourceRecord, err error) (*SourceOutput, error) {
	if err != nil {
		return nil, sourceProblem(err)
	}
	return &SourceOutput{Body: source}, nil
}

// sourceProblem maps source service errors to problems. It returns other errors unchanged, to be logged and answered with a 500.
func sourceProblem(err error) error {
	if errors.Is(err, sources.ErrSourceNotFound) {
		return huma.Error404NotFound(sources.ErrSourceNotFound.Error())
	}
	if errors.Is(err, sources.ErrInvalidSource) {
		return huma.Error400BadRequest(err.Error()) // names the rejected setting
	}
	for _, conflict := range []error{sources.ErrNameTaken, sources.ErrRotationInProgress, sources.ErrReceiptsQueued} {
		if errors.Is(err, conflict) {
			return huma.Error409Conflict(conflict.Error())
		}
	}
	return err
}
