package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/db"
)

// CreateAPIKeyInput defines the request body for POST /v1/api-keys.
type CreateAPIKeyInput struct {
	Body struct {
		Name             string   `json:"name" minLength:"1" maxLength:"128" doc:"Human-readable key name. Use one key per person or system."`
		Scopes           []string `json:"scopes" minItems:"1" maxItems:"5" uniqueItems:"true" enum:"admin,read,ingest,replay,payload" doc:"Scopes to grant. admin implies read, ingest and replay, but not payload."`
		ExpiresInSeconds int64    `json:"expires_in_seconds,omitempty" minimum:"60" maximum:"315360000" doc:"Seconds until the key expires, counted by the server. Omit it, or send null, for a key that never expires."`
	}
}

// CreateAPIKeyOutput is the response envelope for POST /v1/api-keys.
type CreateAPIKeyOutput struct {
	Body access.CreateKeyResult
}

// ListAPIKeysInput defines query parameters for GET /v1/api-keys.
type ListAPIKeysInput struct {
	Cursor string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of keys to return (1..100)."`
}

// ListAPIKeysOutput is the response envelope for GET /v1/api-keys.
type ListAPIKeysOutput struct {
	Body access.KeyPage
}

// KeyIDInput defines path parameters for operations on one API key.
type KeyIDInput struct {
	ID uuid.UUID `path:"id" format:"uuid" doc:"API key UUIDv7 identifier, not the key itself."`
}

// KeyOutput is the response envelope for a single API key.
type KeyOutput struct {
	Body access.KeyRecord
}

func (s *Server) registerKeyRoutes(keys access.KeyService) {
	const unavailable = "api key management is not configured"

	registerTenantOperation(s, huma.Operation{
		OperationID: "create-api-key",
		Method:      http.MethodPost,
		Path:        "/v1/api-keys",
		Summary:     "Create an API key",
		Description: "Creates a key in the caller's tenant and environment. The response is the only one that ever contains this `api_key`. Store it now: it cannot be retrieved again. " +
			"A key can grant only scopes it holds, so granting `payload` needs a key with `payload` as well as `admin`. " +
			"A new key cannot expire later than the key that creates it.",
		Tags:          []string{"api-keys"},
		DefaultStatus: http.StatusCreated,
	}, keys != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *CreateAPIKeyInput) (*CreateAPIKeyOutput, error) {
		result, err := keys.CreateKey(ctx, authed, access.CreateKeyInput{
			Name:      input.Body.Name,
			Scopes:    input.Body.Scopes,
			ExpiresIn: time.Duration(input.Body.ExpiresInSeconds) * time.Second,
		})
		if err != nil {
			return nil, keyProblem(err)
		}
		return &CreateAPIKeyOutput{Body: result}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "list-api-keys",
		Method:      http.MethodGet,
		Path:        "/v1/api-keys",
		Summary:     "List API keys",
		Description: "Returns a cursor-paginated list of keys scoped to the authenticated tenant and environment, newest first. Revoked and expired keys are included. The keys themselves are never included.",
		Tags:        []string{"api-keys"},
	}, keys != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *ListAPIKeysInput) (*ListAPIKeysOutput, error) {
		common, err := parseCommonFilter("", "", "", "", input.Cursor, input.Limit)
		if err != nil {
			return nil, err
		}
		page, err := keys.ListKeys(ctx, authed.TenantContext(), common.cursor, common.limit)
		if err != nil {
			return nil, keyProblem(err)
		}
		return &ListAPIKeysOutput{Body: page}, nil
	})

	registerTenantOperation(s, huma.Operation{
		OperationID: "revoke-api-key",
		Method:      http.MethodPost,
		Path:        "/v1/api-keys/{id}/revoke",
		Summary:     "Revoke an API key",
		Description: "Revokes a key for good. A key can revoke itself. Once this returns, the key can neither call the API nor create another key. Keys it created earlier stay valid: find them by `created_by_key_id`. Revoking a key again changes nothing.",
		Tags:        []string{"api-keys"},
		Errors:      []int{http.StatusNotFound},
	}, keys != nil, unavailable, func(ctx context.Context, authed db.AuthenticatedAPIKey, input *KeyIDInput) (*KeyOutput, error) {
		key, err := keys.RevokeKey(ctx, authed.TenantContext(), input.ID)
		if err != nil {
			return nil, keyProblem(err)
		}
		return &KeyOutput{Body: key}, nil
	})
}

// keyProblem maps key service errors to problems. It returns other errors unchanged, to be logged and answered with a 500.
func keyProblem(err error) error {
	switch {
	case errors.Is(err, access.ErrKeyNotFound):
		return huma.Error404NotFound(access.ErrKeyNotFound.Error())
	case errors.Is(err, access.ErrCreatorInactive):
		return huma.Error401Unauthorized(access.ErrCreatorInactive.Error())
	case errors.Is(err, access.ErrScopeNotHeld):
		return huma.Error403Forbidden(err.Error()) // names the scope
	case errors.Is(err, access.ErrInvalidKey):
		return huma.Error400BadRequest(err.Error()) // names the rejected setting
	}
	return err
}
