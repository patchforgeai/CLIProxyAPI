package management

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	log "github.com/sirupsen/logrus"
)

// devyre: a Codex sign-in by OpenAI's device code (`GET codex-auth-url?flow=device`,
// devyre_oauth_redirect.go `devyreFlowQuery`), for a caller whose browser reaches no loopback
// listener of this computer (a phone signing in for it): answered with the code and the page to
// enter it on, as the xAI and Meta starts answer theirs, the router polling OpenAI meanwhile and
// saving the credential once the code is entered. GET oauth/status follows it, and DELETE cancels
// it, as any other sign-in.

// The device sign-in's two steps, a seam for tests (which reach no real host).
var (
	devyreStartCodexDevice  = sdkAuth.DevyreStartCodexDevice
	devyreFinishCodexDevice = sdkAuth.DevyreFinishCodexDevice
)

// devyreCodexDeviceExpiresIn is how long the code is waited for, in seconds (the CLI's own 15
// minutes).
const devyreCodexDeviceExpiresIn = 15 * 60

func (h *Handler) devyreRequestCodexDeviceToken(c *gin.Context) {
	ctx := PopulateAuthContext(context.Background(), c)
	device, errStart := devyreStartCodexDevice(ctx, h.cfg)
	if errStart != nil {
		log.Errorf("Failed to start the Codex device sign-in: %v", errStart)
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to start device authorization flow"})
		return
	}
	state, errState := misc.GenerateRandomState()
	if errState != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate state parameter"})
		return
	}
	RegisterOAuthSession(state, "codex")
	go h.devyreWaitForCodexDevice(ctx, h.cfg, device, state)
	c.JSON(http.StatusOK, gin.H{
		"status":     "ok",
		"url":        device.VerificationURL,
		"state":      state,
		"flow":       "device",
		"user_code":  device.UserCode,
		"expires_in": devyreCodexDeviceExpiresIn,
	})
}

func (h *Handler) devyreWaitForCodexDevice(ctx context.Context, cfg *config.Config, device *sdkAuth.DevyreCodexDevice, state string) {
	pollCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go watchOAuthSessionCancel(pollCtx, cancel, state, "codex")
	record, errWait := devyreFinishCodexDevice(pollCtx, cfg, device)
	if !IsOAuthSessionPending(state, "codex") {
		return
	}
	if errWait != nil {
		log.Errorf("Codex device sign-in failed: %v", errWait)
		SetOAuthSessionError(state, oauthSessionErrorWithCause("Authentication failed", errWait))
		return
	}
	if record == nil {
		SetOAuthSessionError(state, "Authentication failed")
		return
	}
	if errGuard := guardOAuthSessionPendingForSave(state, "codex"); errGuard != nil {
		return
	}
	if _, errSave := h.saveTokenRecord(ctx, record); errSave != nil {
		log.Errorf("Failed to save the Codex device sign-in's tokens: %v", errSave)
		SetOAuthSessionError(state, "Failed to save authentication tokens")
		return
	}
	CompleteOAuthSession(state)
}
