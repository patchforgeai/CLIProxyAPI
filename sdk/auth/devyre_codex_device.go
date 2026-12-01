package auth

// devyre: OpenAI's device-code sign-in, in two steps for a caller that answers between them (the
// management API's Codex start with `flow=device`, internal/api/handlers/management
// devyre_codex_device.go): the code and the page to enter it on, then the wait for it to be
// entered and the tokens it gives. The same requests, polling and exchange as the CLI's
// `-codex-device-login` (loginWithDeviceFlow).

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// DevyreCodexDevice is a device-code sign-in under way: the code the person enters, and where.
type DevyreCodexDevice struct {
	UserCode        string
	VerificationURL string
	deviceAuthID    string
	pollInterval    time.Duration
}

// DevyreStartCodexDevice asks OpenAI for a device code.
func DevyreStartCodexDevice(ctx context.Context, cfg *config.Config) (*DevyreCodexDevice, error) {
	client := util.SetProxy(&cfg.SDKConfig, &http.Client{})
	answer, err := requestCodexDeviceUserCode(ctx, client)
	if err != nil {
		return nil, err
	}
	code := strings.TrimSpace(answer.UserCode)
	if code == "" {
		code = strings.TrimSpace(answer.UserCodeAlt)
	}
	id := strings.TrimSpace(answer.DeviceAuthID)
	if code == "" || id == "" {
		return nil, fmt.Errorf("codex device flow did not return required fields")
	}
	return &DevyreCodexDevice{
		UserCode:        code,
		VerificationURL: codexDeviceVerificationURL,
		deviceAuthID:    id,
		pollInterval:    parseCodexDevicePollInterval(answer.Interval),
	}, nil
}

// DevyreFinishCodexDevice waits for the code to be entered (until ctx ends, 15 minutes at most),
// exchanges what it gives for tokens, and returns the credential to save.
func DevyreFinishCodexDevice(ctx context.Context, cfg *config.Config, device *DevyreCodexDevice) (*coreauth.Auth, error) {
	if device == nil {
		return nil, fmt.Errorf("no device sign-in")
	}
	client := util.SetProxy(&cfg.SDKConfig, &http.Client{})
	token, err := pollCodexDeviceToken(ctx, client, device.deviceAuthID, device.UserCode, device.pollInterval)
	if err != nil {
		return nil, err
	}
	authCode := strings.TrimSpace(token.AuthorizationCode)
	verifier := strings.TrimSpace(token.CodeVerifier)
	challenge := strings.TrimSpace(token.CodeChallenge)
	if authCode == "" || verifier == "" || challenge == "" {
		return nil, fmt.Errorf("codex device flow token response missing required fields")
	}
	service := codex.NewCodexAuth(cfg)
	bundle, err := service.ExchangeCodeForTokensWithRedirect(ctx, authCode, codexDeviceTokenExchangeRedirectURI,
		&codex.PKCECodes{CodeVerifier: verifier, CodeChallenge: challenge})
	if err != nil {
		return nil, codex.NewAuthenticationError(codex.ErrCodeExchangeFailed, err)
	}
	return NewCodexAuthenticator().buildAuthRecord(service, bundle)
}
