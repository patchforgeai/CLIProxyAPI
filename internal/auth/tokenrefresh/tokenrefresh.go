// Package tokenrefresh is the one way a refresh token is spent at a provider's token endpoint,
// for every provider whose accounts Anvil serves (Claude and ChatGPT): one request at a time for
// each token, at most two at once for a provider, a 429 that holds the provider's next refreshes
// until its Retry-After (up to an hour; a minute doubling with each further 429 where it says
// none), save a credential's last try before its access token ends (LastTryLead), a replay only
// of an answer that says the request was not taken, and a failure that says what it means for
// the sign-in (Kind).
//
// devyre: Claude's and ChatGPT's refreshes each had their own copy of this (anthropic_auth.go,
// openai_auth.go); ChatGPT's replayed a request whose answer may have been lost, which spends a
// single-use refresh token for nothing. devyre/README.md, "A sign-in's life", has the reasoning.
package tokenrefresh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

const (
	// attempts bounds how often one refresh sends its request: a replay follows only an answer
	// that says the request was not taken (a 5xx).
	attempts = 3
	// timeout bounds one refresh, its replays and the waits between them included. It is the
	// caller's, not its context's: a refresh whose caller goes away still lands its answer.
	timeout = 30 * time.Second
	// perProvider is how many refreshes of one provider go out at once.
	perProvider = 2
	// The hold a 429 asks for, as its Retry-After says, within these bounds: honoured up to an
	// hour. Before round 16 of Anvil's convenience audit (A2) it was cut to 5 minutes: told to wait
	// 30, the router asked again after 5, spending the limit it waited out.
	minHold = 5 * time.Second
	maxHold = time.Hour
	// unsaidHold is the hold of a 429 that says no Retry-After, doubled with each further 429 of
	// the provider (up to maxHold) until one of its refreshes works. Before round 16 it was 5 s.
	unsaidHold = time.Minute
	// maxExcerpt bounds the part of an answer that is not an OAuth error kept for logs.
	maxExcerpt = 200
)

// Kind is what a failed refresh means for the sign-in.
type Kind string

const (
	// The provider ended the sign-in at its time limit (Claude's "Refresh token expired",
	// OpenAI's refresh_token_expired). Terminal.
	KindEnded Kind = "ended"
	// The refresh token was already spent (OpenAI's refresh_token_reused). Terminal.
	KindReused Kind = "reused"
	// The provider revoked the sign-in (OpenAI's refresh_token_invalidated: signed out, or
	// signed in again elsewhere). Terminal.
	KindRevoked Kind = "revoked"
	// The provider put the account on hold (Claude's account_on_hold). Terminal.
	KindOnHold Kind = "on_hold"
	// Any other invalid_grant, or a 401 from a token endpoint whose client reads every 401 as
	// final (Exchange.UnauthorizedEnds): the provider refuses this refresh token and always will.
	// Terminal.
	KindRefused Kind = "refused"

	// The request never reached the server (DNS, dial, TLS handshake): the token is unspent.
	KindUnreachable Kind = "unreachable"
	// The request went out and no readable answer came back (a timeout, a reset, a body that
	// is not one): the provider may have spent the token.
	KindLost Kind = "lost"
	// The token endpoint answered 429.
	KindRateLimited Kind = "rate_limited"
	// The token endpoint answered 5xx.
	KindServer Kind = "server_error"
	// A Cloudflare challenge or another page in place of the token endpoint's answer: a 403 whose
	// body is no JSON, a proxy's or a captive portal's page (pageInPlace). Passing.
	KindBlocked Kind = "blocked"
	// A 403 the token endpoint gave itself (its JSON, or nothing), not a page in its place: the provider
	// refuses this refresh in words no end above names (an organization disabled, say). Before
	// round 14 of Anvil's convenience audit (A/B's F2) it was read as Cloudflare's, and a
	// supervising app said "sent a check page" of it.
	KindForbidden Kind = "forbidden"
	// Another 4xx the provider named no grant error for (Claude's 401 without one included).
	KindRejected Kind = "rejected"
)

// LastTryLead is how long before its access token ends a credential's last refresh goes, whatever
// holds it: a 429's hold on its provider lets it through (WithAccessEnds), and its own wait after
// a 429 never runs past it (the conductor's applyRefreshFailure). A hold never runs an access token
// out untried (round 16 of Anvil's convenience audit, A2); a 429 to that last try leaves the
// sign-in retrying, never ended.
const LastTryLead = 2 * time.Minute

// LostAnswerTriesBy is how long after a refresh whose answer was lost (KindLost: the provider may
// have taken it, spending its refresh token, and its replacement was in the answer) the same token
// is tried again at the latest, whatever holds it: inside the while in which the provider may still
// take a spent refresh token. ChatGPT's is about an hour by an OpenAI engineer's word, which no
// documentation says (openai/codex#10332, 2026-02-01: the server "allows a refresh token to be used
// multiple times over a limited time window (on the order of an hour)"); none is known for Claude,
// where a try in time costs nothing a later one would not. A quarter of an hour short of it, for its
// "on the order of". Before round 17 of Anvil's convenience audit (A3's review) a 429's hour on the
// lost answer's next try put that try at about 65 minutes.
const LostAnswerTriesBy = 45 * time.Minute

// LastTry reports whether a refresh at now is its credential's last before its access token ends
// at ends: within LastTryLead of it, and not past it.
func LastTry(ends, now time.Time) bool {
	if ends.IsZero() {
		return false
	}
	left := ends.Sub(now)
	return left > 0 && left <= LastTryLead
}

type lastTriesKey struct{}

// lastTryBy is a moment by which a credential's refresh goes whatever holds it, and what it is.
type lastTryBy struct {
	at   time.Time
	what string
}

// WithAccessEnds tells Refresh when the access token of the credential it refreshes ends: its last
// try before then goes through a 429's hold on the provider (LastTry).
func WithAccessEnds(ctx context.Context, ends time.Time) context.Context {
	return withLastTryBy(ctx, ends, "its access token ends")
}

// WithLostAnswerEnds tells Refresh until when the refresh token of an earlier refresh whose answer
// was lost may still be taken (LostAnswerTriesBy after it): its last try before then goes through
// a 429's hold on the provider too (LastTry).
func WithLostAnswerEnds(ctx context.Context, ends time.Time) context.Context {
	return withLastTryBy(ctx, ends, "the while for its lost answer's token ends")
}

func withLastTryBy(ctx context.Context, at time.Time, what string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if at.IsZero() {
		return ctx
	}
	kept, _ := ctx.Value(lastTriesKey{}).([]lastTryBy)
	return context.WithValue(ctx, lastTriesKey{}, append(slices.Clone(kept), lastTryBy{at: at, what: what}))
}

// lastTryOf is the moment, of those ctx carries, whose last try a refresh at now is (LastTry).
func lastTryOf(ctx context.Context, now time.Time) (lastTryBy, bool) {
	if ctx == nil {
		return lastTryBy{}, false
	}
	kept, _ := ctx.Value(lastTriesKey{}).([]lastTryBy)
	for _, by := range kept {
		if LastTry(by.at, now) {
			return by, true
		}
	}
	return lastTryBy{}, false
}

// Refuses reports whether a failed refresh with status was the token endpoint's own refusal of
// it: a 4xx it answered itself, which no end above names (KindRejected, KindForbidden), never a
// 408 or a 429, which say nothing of the token. The same one again and again is a refusal that
// does not pass by itself: a supervising app offers a new sign-in once it has lasted for hours
// with the access token run out (round 14 of Anvil's convenience audit, A/B's F2: such a sign-in
// read "Reconnecting" for good, retried every five minutes).
func (k Kind) Refuses(status int) bool {
	return (k == KindRejected || k == KindForbidden) && status >= 400 && status < 500 &&
		status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}

// Terminal reports whether the provider will never take this refresh token again: only a new
// sign-in, or a token file another writer replaced, can bring the credential back.
func (k Kind) Terminal() bool {
	switch k {
	case KindEnded, KindReused, KindRevoked, KindOnHold, KindRefused:
		return true
	default:
		return false
	}
}

// Failure is a refresh that did not give new tokens.
type Failure struct {
	Provider string
	// Account names the credential in logs: its index (auth_index, a hash of its file's path),
	// which holds no address; never a token, nor the file's name, which holds the address.
	Account string
	Kind    Kind
	// Status is the token endpoint's HTTP status; 0 when no answer came.
	Status int
	// Code and Description are the OAuth error the provider gave (RFC 6749 §5.2's `error` and
	// `error_description`, or OpenAI's `error.code` and `error.message`).
	Code        string
	Description string
	// Excerpt is the start of an answer that carried no OAuth error (an HTML page), for logs.
	Excerpt string
	// Wait is how long the provider asked to be left alone: a 429's Retry-After, clamped, or the
	// hold of one that said none (a minute, doubling with each further 429 of the provider).
	Wait time.Duration
	// Said is set when the provider named Wait itself: this 429's Retry-After, or, for a refresh
	// an earlier 429 holds (Held), that one's. Unset, Wait is the router's own pause, and so is a
	// Retry-After past the hour it holds a provider at most (maxHold): the provider named a later
	// time than Wait ends at (round 17 of Anvil's convenience audit, A2's review).
	Said bool
	// cut: this 429's Retry-After asked for longer than maxHold, and Wait is the ceiling.
	cut bool
	// Held is set when no request went out because an earlier 429 still holds the provider.
	Held bool
	// Attempts is how many requests the refresh sent.
	Attempts int
	// Err is the transport or decoding error, when there is one.
	Err error
}

func (f *Failure) Error() string {
	if f == nil {
		return "token refresh failed"
	}
	if f.Held {
		return fmt.Sprintf("token refresh failed with status %d: refresh held for %s after a 429", f.Status, f.Wait.Round(time.Second))
	}
	if f.Status == 0 {
		return fmt.Sprintf("token refresh failed (%s): %v", f.Kind, f.Err)
	}
	answer := f.Answer()
	if f.Err != nil {
		return fmt.Sprintf("token refresh failed with status %d: %s: %v", f.Status, answer, f.Err)
	}
	return fmt.Sprintf("token refresh failed with status %d: %s", f.Status, answer)
}

// Answer is the provider's answer in a few words: its OAuth error and description, else the
// start of its body; for a request that got none, why (the transport's error). Never a token: a
// failed answer carries none, and a transport error names the endpoint, not the request's body.
func (f *Failure) Answer() string {
	if f == nil {
		return ""
	}
	switch {
	case f.Held:
		return fmt.Sprintf("held for %s after a 429", f.Wait.Round(time.Second))
	case f.Status == 0 && f.Err != nil:
		return excerpt([]byte(f.Err.Error()))
	case f.Code != "" && f.Description != "":
		return f.Code + ": " + f.Description
	case f.Code != "":
		return f.Code
	case f.Description != "":
		return f.Description
	case f.Excerpt != "":
		return f.Excerpt
	case f.Status != 0:
		return http.StatusText(f.Status)
	default:
		return ""
	}
}

// StatusCode is the token endpoint's HTTP status (statusCoder in the conductor).
func (f *Failure) StatusCode() int {
	if f == nil {
		return 0
	}
	return f.Status
}

// RetryAfter is how long a 429 asked to wait, when it did (retryAfterProvider in the conductor).
func (f *Failure) RetryAfter() *time.Duration {
	if f == nil || f.Wait <= 0 {
		return nil
	}
	wait := f.Wait
	return &wait
}

func (f *Failure) Unwrap() error {
	if f == nil {
		return nil
	}
	return f.Err
}

// replayable reports whether the same request may be sent again at once: only after a 5xx,
// whose server took nothing. A request that may have been taken (KindLost) is never replayed:
// the refresh token is single use, and a replay of a spent one is refused for good.
func (f *Failure) replayable() bool {
	return f != nil && f.Kind == KindServer
}

// AsFailure returns the Failure err holds, if any.
func AsFailure(err error) (*Failure, bool) {
	var failure *Failure
	if errors.As(err, &failure) && failure != nil {
		return failure, true
	}
	return nil, false
}

// Answer is a token endpoint's answer to a refresh.
type Answer struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
	// RefreshTokenExpiresIn is how long the sign-in lasts from this answer, when the answer says
	// (Claude's does); nil when it does not.
	RefreshTokenExpiresIn *int64 `json:"refresh_token_expires_in"`
	// Body is the whole answer, for what a provider adds (Claude's account and organization).
	Body []byte `json:"-"`
	// ReceivedAt is when the answer came.
	ReceivedAt time.Time `json:"-"`
}

// ExpiresAt is when the new access token ends.
func (a *Answer) ExpiresAt() time.Time {
	return a.ReceivedAt.Add(time.Duration(a.ExpiresIn) * time.Second)
}

// SignInEndsAt is when the sign-in ends by this answer, and whether it said.
func (a *Answer) SignInEndsAt() (time.Time, bool) {
	return SignInEnd(a.ReceivedAt, a.RefreshTokenExpiresIn)
}

// SignInEnd is when a sign-in ends by an answer received at receivedAt that gave expiresIn
// seconds (`refresh_token_expires_in`), and whether it gave any.
func SignInEnd(receivedAt time.Time, expiresIn *int64) (time.Time, bool) {
	if expiresIn == nil || *expiresIn <= 0 {
		return time.Time{}, false
	}
	return receivedAt.Add(time.Duration(*expiresIn) * time.Second).UTC().Truncate(time.Second), true
}

// EndAfterRefresh is when a sign-in ends once a refresh answered (RFC 3339, empty when unknown):
// the earlier of the end it kept and the end the answer gave, as Claude Code keeps it, since a
// refresh never makes a sign-in last longer; the kept one when the answer gave none. A sign-in
// with no kept end learns none from one answer: it may give a fresh lifetime rather than what is
// left of the sign-in's, and an end later than the real one would say it lasts when it does not.
// EndAfterAnswers learns one from two answers that agree.
func EndAfterRefresh(kept, answered string) string {
	keptAt, keptOK := ParseEnd(kept)
	if !keptOK {
		return ""
	}
	if answeredAt, answeredOK := ParseEnd(answered); answeredOK && answeredAt.Before(keptAt) {
		return FormatEnd(answeredAt)
	}
	return FormatEnd(keptAt)
}

// EndAnswered is the end a refresh's answer gave while the sign-in kept none, and when that
// answer came (RFC 3339 both): what a later answer is held against (EndAfterAnswers). Zero: none.
type EndAnswered struct {
	End string
	At  string
}

const (
	// EndsAgreeWithin is how close two answers' ends lie when both give what is left of one
	// sign-in: the same time, but for rounding to the second at each end.
	EndsAgreeWithin = time.Minute
	// AnswersApart is how far apart two answers must come to tell what is left of a sign-in from a
	// fresh lifetime: a fresh lifetime moves the end as far as the answers lie apart, far past
	// EndsAgreeWithin. Claude's refreshes come about four hours apart.
	AnswersApart = time.Hour
)

// EndAfterAnswers is EndAfterRefresh for a sign-in that kept no end, made before ends were kept
// (devyre/README.md, "A sign-in's life"): it returns the end to keep (empty: none yet) and the
// answer to hold the next one against. An answer that came at least AnswersApart after the one
// held, giving the same end within EndsAgreeWithin, says what is left of the sign-in rather than
// a fresh lifetime (which would have moved the end as far as the answers lie apart): the earlier
// of the two ends is kept from then on. One that gives another end replaces the one held; one
// that came sooner after it leaves it held, for a later answer to be held against. A kept end
// only ever moves earlier, as EndAfterRefresh keeps it, and nothing is held beside it.
func EndAfterAnswers(kept string, held EndAnswered, answered string, at time.Time) (string, EndAnswered) {
	if _, keptOK := ParseEnd(kept); keptOK {
		return EndAfterRefresh(kept, answered), EndAnswered{}
	}
	answeredEnd, answeredOK := ParseEnd(answered)
	if !answeredOK {
		return "", held
	}
	heldEnd, heldEndOK := ParseEnd(held.End)
	heldAt, heldAtOK := ParseEnd(held.At)
	if !heldEndOK || !heldAtOK {
		return "", EndAnswered{End: FormatEnd(answeredEnd), At: FormatEnd(at)}
	}
	if at.Sub(heldAt) < AnswersApart {
		return "", held
	}
	if gap := answeredEnd.Sub(heldEnd); gap <= EndsAgreeWithin && gap >= -EndsAgreeWithin {
		if answeredEnd.Before(heldEnd) {
			return FormatEnd(answeredEnd), EndAnswered{}
		}
		return FormatEnd(heldEnd), EndAnswered{}
	}
	return "", EndAnswered{End: FormatEnd(answeredEnd), At: FormatEnd(at)}
}

// ParseEnd reads an end as the token files keep it (RFC 3339).
func ParseEnd(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, value)
	if err != nil || at.IsZero() {
		return time.Time{}, false
	}
	return at, true
}

// FormatEnd writes an end as the token files keep it: RFC 3339 in UTC, to the second.
func FormatEnd(at time.Time) string {
	return at.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// Exchange is one provider's refresh request.
type Exchange struct {
	// Provider names the provider ("claude", "codex"): its refreshes share the hold and slots.
	Provider string
	// Account names the credential in logs: its index (cliproxyauth `Auth.SignInIndex`), which
	// holds no address; never the file's name, which holds it.
	Account      string
	RefreshToken string
	// Send sends the provider's own refresh request with ctx.
	Send func(ctx context.Context) (*http.Response, error)
	// Read reads an answer's body; io.ReadAll when nil.
	Read func(*http.Response) ([]byte, error)
	// UnauthorizedEnds: a 401 from the token endpoint ends the sign-in whatever its body says,
	// as the provider's own client reads it (Codex 0.162.1: every 401 at a refresh is
	// permanent). Without it a 401 ends it only with an invalid_grant (Claude Code 2.1.332); one
	// without (an empty body, an edge proxy's page) is passing.
	UnauthorizedEnds bool
}

var (
	// flights are the refreshes under way, by provider and refresh token.
	flights = make(map[string]*flight)
	mu      sync.Mutex
	held    = make(map[string]time.Time)
	// heldSaid says, for each provider's hold, whether its 429 named it (a Retry-After).
	heldSaid = make(map[string]bool)
	// strikes are the 429s of each provider since its last refresh that worked.
	strikes = make(map[string]int)
	slots   = make(map[string]chan struct{})
	// now is the clock, and replayWait the pause before a replay (tests).
	now        = time.Now
	replayWait = func(attempt int) time.Duration { return time.Duration(attempt-1) * time.Second }
)

// Reset forgets every hold and refresh in flight: for tests, which share the package state.
func Reset() {
	mu.Lock()
	defer mu.Unlock()
	held = make(map[string]time.Time)
	heldSaid = make(map[string]bool)
	strikes = make(map[string]int)
	slots = make(map[string]chan struct{})
	flights = make(map[string]*flight)
}

// HeldUntil is when an earlier 429 stops holding the provider's refreshes; zero when none does.
func HeldUntil(provider string) time.Time {
	mu.Lock()
	defer mu.Unlock()
	until := held[provider]
	if !until.After(now()) {
		return time.Time{}
	}
	return until
}

// hold holds provider's refreshes for wait, which its 429 named (said) or not: a hold that ends
// later than the one in place replaces it.
func hold(provider string, wait time.Duration, said bool) {
	mu.Lock()
	defer mu.Unlock()
	until := now().Add(wait)
	if until.After(held[provider]) {
		held[provider] = until
		heldSaid[provider] = said
	}
}

// heldSaidOf reports whether provider's hold in place is one its 429 named.
func heldSaidOf(provider string) bool {
	mu.Lock()
	defer mu.Unlock()
	return heldSaid[provider]
}

// rateLimitHold counts a 429 of provider and is how long it holds the provider: what its
// Retry-After said (said, clamped), else unsaidHold doubled for each 429 before it since the
// provider's last refresh that worked, up to maxHold.
func rateLimitHold(provider string, said time.Duration) time.Duration {
	mu.Lock()
	defer mu.Unlock()
	strikes[provider]++
	if said > 0 {
		return said
	}
	wait := unsaidHold
	for i := 1; i < strikes[provider] && wait < maxHold; i++ {
		wait *= 2
	}
	return min(wait, maxHold)
}

// refreshed forgets provider's 429s: one of its refreshes worked.
func refreshed(provider string) {
	mu.Lock()
	defer mu.Unlock()
	delete(strikes, provider)
}

func slotsOf(provider string) chan struct{} {
	mu.Lock()
	defer mu.Unlock()
	s := slots[provider]
	if s == nil {
		s = make(chan struct{}, perProvider)
		slots[provider] = s
	}
	return s
}

// heldFailure is the failure of a refresh an earlier 429 holds the provider from sending, nil when
// none does, or when it is its credential's last try before its access token ends, or before the
// while for a lost answer's token ends (LastTry, WithAccessEnds, WithLostAnswerEnds), which goes
// through the hold.
func heldFailure(ctx context.Context, x Exchange) error {
	until := HeldUntil(x.Provider)
	if until.IsZero() {
		return nil
	}
	if by, ok := lastTryOf(ctx, now()); ok {
		log.WithFields(log.Fields{"provider": x.Provider, "auth_index": x.Account}).
			Infof("token refresh of %s %s goes through the hold on %s until %s: %s at %s", x.Provider, x.Account, x.Provider, until.UTC().Format(time.RFC3339), by.what, by.at.UTC().Format(time.RFC3339))
		return nil
	}
	return &Failure{
		Provider: x.Provider,
		Account:  x.Account,
		Kind:     KindRateLimited,
		Status:   http.StatusTooManyRequests,
		Wait:     until.Sub(now()),
		Said:     heldSaidOf(x.Provider),
		Held:     true,
	}
}

// ErrNotSent: the refresh was given up before its request went out (its caller ended while it
// waited for a slot). It says nothing of the sign-in: the token is unspent.
var ErrNotSent = errors.New("token refresh not sent")

// flight is one refresh of a refresh token, which the callers asking for it meanwhile share.
type flight struct {
	done    chan struct{}
	answer  *Answer
	err     error
	notSent bool
}

// Refresh spends x's refresh token and returns the answer, or a *Failure, or an error wrapping
// ErrNotSent and the caller's context error when the caller ended before anything was sent.
//
// Callers of one token share one refresh. The one that leads it waits for a slot of the
// provider with its own context; when it gives up before sending, the others do not share that:
// each tries again to lead, so a request's deadline never fails the refresh loop's caller.
func Refresh(ctx context.Context, x Exchange) (*Answer, error) {
	if strings.TrimSpace(x.RefreshToken) == "" {
		return nil, errors.New("refresh token is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	key := x.Provider + "\x00" + x.RefreshToken
	for {
		if err := heldFailure(ctx, x); err != nil {
			return nil, err
		}
		mu.Lock()
		if f := flights[key]; f != nil {
			mu.Unlock()
			select {
			case <-f.done:
			case <-ctx.Done():
				return nil, notSent(ctx)
			}
			if f.notSent {
				continue // its leader gave up before sending: lead it ourselves
			}
			return f.result()
		}
		f := &flight{done: make(chan struct{})}
		flights[key] = f
		mu.Unlock()
		f.answer, f.notSent, f.err = lead(ctx, x)
		mu.Lock()
		delete(flights, key)
		mu.Unlock()
		close(f.done)
		return f.result()
	}
}

func (f *flight) result() (*Answer, error) {
	if f.err != nil {
		return nil, f.err
	}
	// Each caller gets its own copy: they may change it.
	copied := *f.answer
	return &copied, nil
}

func notSent(ctx context.Context) error {
	return fmt.Errorf("%w: %w", ErrNotSent, ctx.Err())
}

// lead takes a slot of the provider and runs the refresh: a free slot even for a caller already
// gone (its refresh still lands), and nothing sent for one that ends while it waits.
func lead(ctx context.Context, x Exchange) (*Answer, bool, error) {
	s := slotsOf(x.Provider)
	select {
	case s <- struct{}{}:
	default:
		select {
		case s <- struct{}{}:
		case <-ctx.Done():
			return nil, true, notSent(ctx)
		}
	}
	defer func() { <-s }()
	// A 429 may have come while this one waited for a slot.
	if errHeld := heldFailure(ctx, x); errHeld != nil {
		return nil, false, errHeld
	}
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	answer, err := run(runCtx, x)
	return answer, false, err
}

func run(ctx context.Context, x Exchange) (*Answer, error) {
	var last *Failure
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return nil, last
			case <-time.After(replayWait(attempt)):
			}
		}
		answer, failure := exchange(ctx, x)
		if failure == nil {
			refreshed(x.Provider)
			return answer, nil
		}
		failure.Attempts = attempt
		if failure.Kind == KindRateLimited {
			failure.Said = failure.Wait > 0 && !failure.cut
			failure.Wait = rateLimitHold(x.Provider, failure.Wait)
			hold(x.Provider, failure.Wait, failure.Said)
		}
		last = failure
		log.WithFields(log.Fields{"provider": x.Provider, "auth_index": x.Account, "kind": failure.Kind}).
			Warnf("token refresh of %s %s, attempt %d, failed: %v", x.Provider, x.Account, attempt, failure)
		if !failure.replayable() {
			break
		}
	}
	return nil, last
}

func exchange(ctx context.Context, x Exchange) (*Answer, *Failure) {
	var getConn, gotConn atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { getConn.Store(true) },
		GotConn: func(httptrace.GotConnInfo) { gotConn.Store(true) },
	})
	resp, errSend := x.Send(ctx)
	if errSend != nil {
		kind := KindLost
		if neverSent(errSend, getConn.Load(), gotConn.Load()) {
			kind = KindUnreachable
		}
		return nil, &Failure{Provider: x.Provider, Account: x.Account, Kind: kind, Err: errSend}
	}
	defer func() { _ = resp.Body.Close() }()
	read := x.Read
	if read == nil {
		read = func(r *http.Response) ([]byte, error) { return io.ReadAll(r.Body) }
	}
	body, errRead := read(resp)
	if errRead != nil {
		return nil, &Failure{Provider: x.Provider, Account: x.Account, Kind: KindLost, Status: resp.StatusCode, Err: fmt.Errorf("read the answer: %w", errRead)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, answerFailure(x, resp, body)
	}
	var answer Answer
	if errDecode := json.Unmarshal(body, &answer); errDecode != nil || strings.TrimSpace(answer.AccessToken) == "" {
		if errDecode == nil {
			errDecode = errors.New("the answer has no access token")
		}
		// A 200 that cannot be read may have rotated the token: never replayed.
		return nil, &Failure{Provider: x.Provider, Account: x.Account, Kind: KindLost, Status: resp.StatusCode, Err: fmt.Errorf("read the answer: %w", errDecode)}
	}
	answer.Body = body
	answer.ReceivedAt = now()
	if strings.TrimSpace(answer.RefreshToken) == "" {
		// The provider kept the refresh token (it rotates it only sometimes).
		answer.RefreshToken = x.RefreshToken
	}
	return &answer, nil
}

// neverSent reports whether a request that failed with err never reached the server. Through a
// real http.Transport the trace says it: it asked for a connection (getConn) and never got one
// (dial, proxy, DNS, TLS handshake). A transport that reports no trace is judged by err alone.
func neverSent(err error, getConn, gotConn bool) bool {
	if getConn {
		return !gotConn
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)
}

// oauthError reads the OAuth error of an answer: RFC 6749's `error` and `error_description`,
// OpenAI's `error.code` and `error.message`, or a top-level `code`.
func oauthError(body []byte) (code, description string) {
	var answer map[string]any
	if json.Unmarshal(body, &answer) != nil {
		return "", ""
	}
	text := func(value any) string {
		s, _ := value.(string)
		return strings.TrimSpace(s)
	}
	switch e := answer["error"].(type) {
	case string:
		code = strings.TrimSpace(e)
	case map[string]any:
		code = text(e["code"])
		if code == "" {
			code = text(e["type"])
		}
		description = text(e["message"])
	}
	if top := text(answer["code"]); top != "" && (code == "" || code == "invalid_grant" || code == "invalid_request_error") {
		code = top
	}
	if d := text(answer["error_description"]); d != "" {
		description = d
	}
	return code, description
}

// The descriptions and codes the providers end a sign-in with, from their own clients (Claude
// Code 2.1.332, Codex 0.162.1).
const (
	claudeEnded  = "Refresh token expired"
	claudeOnHold = "account_on_hold"
)

// endedWords are Anthropic's words for a token refused for good, each with the kind of end it is,
// as Claude Code classes them (its server-denial reasons, read in its 2.1.296 bundle): "OAuth token
// has been revoked" (a 403 with it is its revoked token too), "OAuth access token has been
// revoked", "OAuth token has expired", an organization's or workspace's access revoked, and the
// OAuth application deactivated. Anything else, "OAuth access token is invalid" included, is a
// refusal in passing: only an answer that the token ended or was revoked ends it. Read of the API's
// answers (a long-lived token's, sdk/cliproxy/auth devyre_long_lived.go) and of the token
// endpoint's alike (answerFailure): round 14 of Anvil's convenience audit (A/B's F2) found a
// refresh refused in them retried every five minutes for good.
var endedWords = []struct {
	words string
	kind  Kind
}{
	{"oauth token has been revoked", KindRevoked},
	{"oauth access token has been revoked", KindRevoked},
	{"organization access has been revoked", KindRevoked},
	{"workspace access has been revoked", KindRevoked},
	{"oauth token application has been deactivated", KindRevoked},
	{"oauth token has expired", KindEnded},
	{"oauth access token has expired", KindEnded},
}

// EndedWords reports whether an answer's words say its token ended for good (endedWords: revoked,
// or expired), and as what kind of end.
func EndedWords(message string) (Kind, bool) {
	words := strings.ToLower(message)
	for _, refusal := range endedWords {
		if strings.Contains(words, refusal.words) {
			return refusal.kind, true
		}
	}
	return "", false
}

var openAITerminal = map[string]Kind{
	"refresh_token_expired":     KindEnded,
	"refresh_token_reused":      KindReused,
	"refresh_token_invalidated": KindRevoked,
}

func answerFailure(x Exchange, resp *http.Response, body []byte) *Failure {
	failure := &Failure{Provider: x.Provider, Account: x.Account, Status: resp.StatusCode}
	failure.Code, failure.Description = oauthError(body)
	if failure.Code == "" && failure.Description == "" {
		failure.Excerpt = excerpt(body)
	}
	status := resp.StatusCode
	authStatus := status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden
	ended, endedNamed := EndedWords(failure.Code + " " + failure.Description + " " + failure.Excerpt)
	// A 429 is a 429 whatever its body says; only a 4xx below it can refuse the token.
	switch kind, named := openAITerminal[strings.ToLower(failure.Code)]; {
	case isChallenge(resp, body):
		failure.Kind = KindBlocked
	case status == http.StatusTooManyRequests:
		failure.Kind = KindRateLimited
		failure.Wait, failure.cut = retryAfter(resp)
	case authStatus && failure.Description == claudeOnHold:
		failure.Kind = KindOnHold
	case named && status < 500:
		failure.Kind = kind
	case authStatus && endedNamed:
		failure.Kind = ended
	case strings.EqualFold(failure.Code, "invalid_grant") && status < 500:
		failure.Kind = KindRefused
		if strings.EqualFold(failure.Description, claudeEnded) {
			failure.Kind = KindEnded
		}
	case status == http.StatusUnauthorized && x.UnauthorizedEnds:
		failure.Kind = KindRefused
	case status >= 500:
		failure.Kind = KindServer
	case status == http.StatusForbidden && pageInPlace(body):
		failure.Kind = KindBlocked
	case status == http.StatusForbidden:
		failure.Kind = KindForbidden
	default:
		failure.Kind = KindRejected
	}
	return failure
}

// pageInPlace reports whether a 403's body is no answer of a token endpoint's, which both providers
// give in JSON (an OAuth error, or Anthropic's own shape), but a page another server put in its
// place: a proxy's or a captive portal's, HTML or text (Anvil's round 15 of the convenience audit,
// A1: such a page read as "claude.com refuses access", and its run offered a sign-in after six
// hours though the token was never asked). An empty 403 is the endpoint's own, as before.
func pageInPlace(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) > 0 && !json.Valid(trimmed)
}

// isChallenge reports whether an answer is Cloudflare's page rather than the token endpoint's.
func isChallenge(resp *http.Response, body []byte) bool {
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("cf-mitigated")), "challenge") {
		return true
	}
	lower := strings.ToLower(string(body[:min(len(body), 4096)]))
	return strings.Contains(lower, "challenge-platform") ||
		(strings.Contains(lower, "just a moment") && strings.Contains(lower, "cloudflare"))
}

// AnswerWords is a failed answer's words for a listing or a log, as Failure.Answer says them: its
// OAuth error and description, else the start of its body (devyre). Never an answer that carried
// a token: a failed one carries none.
func AnswerWords(status int, body []byte) string {
	failure := &Failure{Status: status}
	failure.Code, failure.Description = oauthError(body)
	if failure.Code == "" && failure.Description == "" {
		failure.Excerpt = excerpt(body)
	}
	return failure.Answer()
}

func excerpt(body []byte) string {
	head := strings.ToValidUTF8(string(body[:min(len(body), 4*maxExcerpt)]), "")
	return Cut(strings.Join(strings.Fields(head), " "), maxExcerpt)
}

// Cut is text at most limit bytes long, cut at a character's start with "…" where cut: what is
// kept of a provider's answer for a listing or a log, never half a character (devyre).
func Cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "…"
}

// retryAfter is the hold a 429 asks for: its Retry-After in seconds or as a date, else its
// Retry-After-Ms, within minHold and maxHold; 0 where it says none, or a date already past
// (rateLimitHold then holds the provider a minute, doubling with each further 429). A number too
// large for a duration is the ceiling, never unsaid. cut: it asked for longer than maxHold, which
// the hold is cut to.
func retryAfter(resp *http.Response) (hold time.Duration, cut bool) {
	if raw := strings.TrimSpace(resp.Header.Get("Retry-After")); raw != "" {
		if hold, cut, ok := holdOf(raw, time.Second); ok {
			return hold, cut
		}
		if when, err := http.ParseTime(raw); err == nil {
			if wait := when.Sub(now()); wait > 0 {
				return max(minHold, min(maxHold, wait)), wait > maxHold
			}
			return 0, false
		}
	}
	if raw := strings.TrimSpace(resp.Header.Get("Retry-After-Ms")); raw != "" {
		if hold, cut, ok := holdOf(raw, time.Millisecond); ok {
			return hold, cut
		}
	}
	return 0, false
}

// holdOf reads raw, a number of units, as a hold within minHold and maxHold, and whether it was cut
// to maxHold: false for no number, or a negative one.
func holdOf(raw string, unit time.Duration) (hold time.Duration, cut bool, ok bool) {
	count, err := strconv.ParseFloat(raw, 64)
	if (err != nil && !errors.Is(err, strconv.ErrRange)) || math.IsNaN(count) || count < 0 {
		return 0, false, false
	}
	if ceiling := float64(maxHold / unit); count >= ceiling {
		return maxHold, count > ceiling, true
	}
	return max(minHold, time.Duration(count*float64(unit))), false, true
}
