package model

import "context"

type primaryRoutesKey struct{}

// WithPrimaryRoutes marks a lookup that must never leave over a backup route,
// as prewarming.
func WithPrimaryRoutes(ctx context.Context) context.Context {
	return context.WithValue(ctx, primaryRoutesKey{}, true)
}

// PrimaryRoutesOnly reports a lookup marked by WithPrimaryRoutes.
func PrimaryRoutesOnly(ctx context.Context) bool {
	only, _ := ctx.Value(primaryRoutesKey{}).(bool)
	return only
}
