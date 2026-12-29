package management

// devyre: POST /v8/management/routing/quota-readings/ask has the router ask for the first reading of
// an inference-only Claude account no request has reached yet (coreauth DevyreAskReading): the
// supervising app calls it as the account is added, and again whenever none of its computers holds a
// reading of it. The app decides when, since it alone knows which of the account's computers asks.

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// askReadingRequest is the body of POST /v8/management/routing/quota-readings/ask.
type askReadingRequest struct {
	AuthIndex string `json:"auth_index"`
}

// AskRoutingQuotaReading handles POST /v8/management/routing/quota-readings/ask. Answers `status`
// "read" where the router holds a reading of the account's shared limits now, "unread" where the
// provider's answer gave none, with that answer's `upstream_status` where one came; 409 `not_asked`
// for a credential asked nothing now (coreauth.ErrReadingNotAsked), 404 `auth credential not found
// for auth_index` for an unknown one.
func (h *Handler) AskRoutingQuotaReading(c *gin.Context) {
	var body askReadingRequest
	if errBind := c.ShouldBindJSON(&body); errBind != nil || strings.TrimSpace(body.AuthIndex) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	auth := h.authByIndex(body.AuthIndex)
	if auth == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "auth credential not found for auth_index"})
		return
	}
	read, status, errAsk := h.authManager.DevyreAskReading(auth.ID)
	if errAsk != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "not_asked"})
		return
	}
	answer := gin.H{"status": "unread"}
	if read {
		answer["status"] = "read"
	}
	if status != 0 {
		answer["upstream_status"] = status
	}
	c.JSON(http.StatusOK, answer)
}
