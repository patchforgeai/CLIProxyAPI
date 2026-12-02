package logging

import "context"

// devyre: which access token the last upstream request of a client's request carried, as a digest
// (sdk/cliproxy/auth/devyre_long_lived.go): the executor notes it as it reads the upstream's
// refusal, and MarkResult takes it with the result, so an answer about a token a renewal replaced
// while the request was in flight is never taken for the credential's own. Kept beside the
// response headers, in the holder each client request has.

// NoteSentWith notes the digest of the access token the upstream request carried.
func NoteSentWith(ctx context.Context, digest string) {
	if ctx == nil {
		return
	}
	holder, ok := ctx.Value(responseHeadersKey{}).(*responseHeadersHolder)
	if !ok || holder == nil {
		return
	}
	holder.mu.Lock()
	defer holder.mu.Unlock()
	holder.sentWith = digest
}

// TakeSentWith returns the noted digest and forgets it, so a later attempt of the same client
// request on another credential never reads it as its own.
func TakeSentWith(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	holder, ok := ctx.Value(responseHeadersKey{}).(*responseHeadersHolder)
	if !ok || holder == nil {
		return ""
	}
	holder.mu.Lock()
	defer holder.mu.Unlock()
	digest := holder.sentWith
	holder.sentWith = ""
	return digest
}
