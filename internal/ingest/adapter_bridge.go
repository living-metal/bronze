package ingest

import (
	"fmt"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/adapter/customhmac"
	"github.com/living-metal/bronze/internal/adapter/stripe"
)

// NewBuiltinRegistry builds a thread-safe adapter.Registry pre-populated with built-in
// adapters for "stripe" (Payments/Connect/Treasury) and "custom_hmac" (configurable
// HMAC-SHA256/SHA512 + declarative JSONPath normalization).
func NewBuiltinRegistry() (*adapter.Registry, error) {
	reg := adapter.NewRegistry()
	if err := reg.Register(stripe.New()); err != nil {
		return nil, fmt.Errorf("register stripe adapter: %w", err)
	}
	if err := reg.Register(customhmac.New()); err != nil {
		return nil, fmt.Errorf("register custom_hmac adapter: %w", err)
	}
	return reg, nil
}
