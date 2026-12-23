package httpx

import (
	"context"
	"uuid"
)

type contextKey string

const cspNonceContextKey contextKey = "csp-nonce"
const uuidContextKey contextKey = "uuid"

func WithCSPNonce(ctx context.Context, nonce string) context.Context {
	return context.WithValue(ctx, cspNonceContextKey, nonce)
}

func WithUUID(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, uuidContextKey, id)
}

func CSPNonce(ctx context.Context) string {
	nonce, _ := ctx.Value(cspNonceContextKey).(string)
	return nonce
}

func UUID(ctx context.Context) uuid.UUID {
	id, _ := ctx.Value(uuidContextKey).(uuid.UUID)
	return id
}
