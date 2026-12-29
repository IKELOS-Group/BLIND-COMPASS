package cache

import (
	"context"

	"blind-compass/internal/model"
)

type validationKey struct{}

// WithValidation returns a context in which a Resolver can report, with
// SetValidation, what it concluded about its response.
func WithValidation(ctx context.Context) (context.Context, *model.Validation) {
	v := new(model.Validation)
	return context.WithValue(ctx, validationKey{}, v), v
}

// SetValidation records the verdict on the response a Resolver is returning.
// The cache stores it with the entry.
func SetValidation(ctx context.Context, v model.Validation) {
	if slot, ok := ctx.Value(validationKey{}).(*model.Validation); ok {
		*slot = v
	}
}

// rejected reports an answer shown to be bogus, which nothing may stand in for.
func rejected(v model.Validation) bool {
	return v.Verdict == model.VerdictBogus && !v.Transient
}
