package management

// devyre: POST /v8/management/routing/quota-readings takes a reading another computer's router took
// of the same account, which a supervising app passes on: a long-lived Claude token's usage is
// read only from its own replies, and each computer's router meets only the replies of its own
// token, though the account's usage is one at Anthropic. The windows go into the quota store as
// `passed`, where the newer reading of each window wins (quotareading.Effective), so every
// computer routes on the account's freshest reading (the attack on Anvil's long-lived tokens,
// finding 7). The supervising app also keeps the last reading of each such account and passes it
// here again after a restart, so the readings survive one. Only an inference-only token's: the
// router reads any other credential's usage itself.

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quotareading"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// passedReadingRequest is the body of POST /v8/management/routing/quota-readings.
type passedReadingRequest struct {
	AuthIndex string                `json:"auth_index"`
	Windows   []passedReadingWindow `json:"windows"`
}

// passedReadingWindow is one window of a passed reading: Claude's `5h`, `7d` or `7d:<model>`.
type passedReadingWindow struct {
	ID          string     `json:"id"`
	UsedPercent *float64   `json:"used_percent"`
	ResetsAt    *time.Time `json:"resets_at"`
	ObservedAt  time.Time  `json:"observed_at"`
}

// maxPassedWindows bounds one passed reading.
const maxPassedWindows = 16

// PassRoutingQuotaReading handles POST /v8/management/routing/quota-readings: the windows of an
// inference-only Claude credential's reading another computer took. A window is taken as read no
// later than it arrived, so a computer whose clock runs ahead never outranks a reading taken here
// after it; one with an unknown window id, or without a usage, is left out.
func (h *Handler) PassRoutingQuotaReading(c *gin.Context) {
	var body passedReadingRequest
	if errBind := c.ShouldBindJSON(&body); errBind != nil || strings.TrimSpace(body.AuthIndex) == "" || len(body.Windows) > maxPassedWindows {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid reading"})
		return
	}
	auth := h.authByIndex(body.AuthIndex)
	if auth == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "auth credential not found for auth_index"})
		return
	}
	// Only an inference-only token's: any other credential's usage the router reads itself, and a
	// passed reading must never stand in for that (the attack's second round, a nit).
	if !coreauth.InferenceOnly(auth) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "only an inference-only Claude credential's reading is passed"})
		return
	}
	now := time.Now()
	windows := passedWindows(body.Windows, now)
	quotareading.Default().Put(auth.ID, "claude", windows)
	c.JSON(http.StatusOK, gin.H{"status": "ok", "windows": len(windows)})
}

// passedWindows reads a passed reading's windows as the store keeps Claude's.
func passedWindows(passed []passedReadingWindow, now time.Time) []quotareading.Window {
	windows := make([]quotareading.Window, 0, len(passed))
	for _, each := range passed {
		id := strings.ToLower(strings.TrimSpace(each.ID))
		if each.UsedPercent == nil || each.ObservedAt.IsZero() {
			continue
		}
		window := quotareading.Window{ID: id, UsedPercent: *each.UsedPercent, Source: quotareading.SourcePassed, ObservedAt: each.ObservedAt}
		switch {
		case id == "5h":
			window.Kind, window.Length = quotareading.KindShort, 5*time.Hour
		case id == "7d":
			window.Kind, window.Length = quotareading.KindLong, 7*24*time.Hour
		case strings.HasPrefix(id, "7d:") && len(id) > len("7d:"):
			window.Kind, window.Length, window.Model = quotareading.KindScoped, 7*24*time.Hour, strings.TrimPrefix(id, "7d:")
		default:
			continue
		}
		if window.ObservedAt.After(now) {
			window.ObservedAt = now
		}
		if each.ResetsAt != nil {
			window.ResetsAt = *each.ResetsAt
		}
		windows = append(windows, window)
	}
	return windows
}
