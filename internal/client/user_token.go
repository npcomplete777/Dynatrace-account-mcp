package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

type userBearerKey struct{}

// WithUserBearerToken attaches a caller-scoped Dynatrace bearer token to ctx
// (used by Streamable HTTP passthrough mode and RFC 8693 token exchange so
// Dynatrace enforces each human caller's individual IAM permissions).
func WithUserBearerToken(ctx context.Context, token string) context.Context {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return ctx
	}
	return context.WithValue(ctx, userBearerKey{}, tok)
}

// UserBearerTokenFromContext returns the caller-scoped Dynatrace bearer token
// attached to ctx, or "" when using server-configured credentials.
func UserBearerTokenFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tok, _ := ctx.Value(userBearerKey{}).(string)
	return tok
}

// UserScopeHashFromContext returns a short non-reversible SHA-256 fingerprint
// of the caller's per-request token (or "" when using shared server credentials)
// so singleflight caches never share query results across distinct user tokens.
func UserScopeHashFromContext(ctx context.Context) string {
	tok := UserBearerTokenFromContext(ctx)
	if tok == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:8])
}
