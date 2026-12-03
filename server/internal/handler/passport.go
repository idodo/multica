package handler

// Passport SSO login: an optional self-hosted login method backed by an
// internal Passport identity hub (Feishu-backed SSO with a PKCE +
// one-time-code identity protocol).
//
// A signed, expiring cookie binds the flow to the browser without replica
// affinity. Passport atomically consumes each authorization code.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/multica-ai/multica/server/internal/analytics"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/logger"
	obsmetrics "github.com/multica-ai/multica/server/internal/metrics"
)

const (
	passportLoginCookieName = "multica_passport_login"
	passportLoginCookieTTL  = 10 * time.Minute
	passportLoginPath       = "/sso/user/info"
	passportLoginPathBegin  = "/sso/account/login"
	// Bound for the `next` path carried through the round-trip. Generous
	// enough for every route we mint, small enough that the packed cookie
	// stays far under browser limits even with the verifier inside.
	passportNextMaxLen = 512

	passportLoginCodeNotConfigured = "passport_login_not_configured"
	passportLoginCodeInvalidState  = "passport_state_invalid"
	// The three codes below intentionally reuse the Google login's frontend
	// error-code names: the callback page's copy for account_disabled,
	// signup_prohibited and email_not_allowed applies verbatim, and unknown
	// codes already collapse to the generic login-failed message.
	passportLoginCodeAccountDisabled  = googleLoginCodeAccountDisabled
	passportLoginCodeSignupProhibited = googleLoginCodeSignupProhibited
	passportLoginCodeEmailNotAllowed  = googleLoginCodeEmailNotAllowed
	passportLoginCodeInvalidOauthCode = googleLoginCodeInvalidOAuthCode
)

// errPassportExchange collapses every provider-side rejection — signature
// mismatch, non-200 status, protocol error code, transport failure — into
// one sentinel: from this side they all mean the code was rejected.
var errPassportExchange = errors.New("passport identity exchange failed")

// passportHTTPClient bounds each Passport identity call. The API server sets
// no WriteTimeout, so an unanswered call would otherwise hold the handler
// open.
var passportHTTPClient = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type passportConfig struct {
	BaseURL, AppKey, AppSecret, RedirectURI string
	Origin                                  string
	Accounts                                map[string]string
}

func passportConfigFromEnv() (passportConfig, bool) {
	cfg := passportConfig{
		BaseURL:     strings.TrimRight(os.Getenv("PASSPORT_URL"), "/"),
		AppKey:      os.Getenv("PASSPORT_APP_KEY"),
		AppSecret:   os.Getenv("PASSPORT_APP_SECRET"),
		RedirectURI: os.Getenv("PASSPORT_REDIRECT_URI"),
	}
	if cfg.BaseURL == "" || cfg.AppKey == "" || cfg.AppSecret == "" || cfg.RedirectURI == "" {
		return passportConfig{}, false
	}
	base, callback := passportURL(cfg.BaseURL), passportURL(cfg.RedirectURI)
	if base == nil || base.Path != "" || callback == nil || callback.EscapedPath() != "/auth/passport/callback" ||
		json.Unmarshal([]byte(os.Getenv("PASSPORT_ACCOUNTS")), &cfg.Accounts) != nil || len(cfg.Accounts) == 0 {
		return passportConfig{}, false
	}
	cfg.Origin = callback.Scheme + "://" + callback.Host
	seen := make(map[string]bool)
	for id, raw := range cfg.Accounts {
		n, err := strconv.ParseInt(id, 10, 64)
		email := strings.ToLower(strings.TrimSpace(raw))
		addr, mailErr := mail.ParseAddress(email)
		if err != nil || n <= 0 || strconv.FormatInt(n, 10) != id || mailErr != nil || addr.Address != email || seen[email] {
			return passportConfig{}, false
		}
		cfg.Accounts[id] = email
		seen[email] = true
	}
	return cfg, true
}

func passportURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return nil
	}
	if u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return u
	}
	return nil
}

// PassportStatus reports whether the Passport login method is configured.
// The frontend polls this before rendering the login button, so an
// unconfigured deployment exposes nothing beyond a cheap public route.
func (h *Handler) PassportStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	_, ok := passportConfigFromEnv()
	writeJSON(w, http.StatusOK, struct {
		Enabled bool `json:"enabled"`
	}{Enabled: ok})
}

type passportBeginRequest struct {
	Next string `json:"next"`
}

// passportLoginCookie is the sealed state carried between begin and verify.
type passportLoginCookie struct {
	State       string `json:"state"`
	Verifier    string `json:"verifier"`
	RedirectURI string `json:"redirect_uri"`
	Next        string `json:"next,omitempty"`
	ExpiresAt   int64  `json:"expires_at"`
}

// passportRandomToken returns a 43-char base64url string backed by 32 random
// bytes — the exact shape Passport's randomValue check accepts for state,
// nonce and authorization codes.
func passportRandomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// passportPkceChallenge matches Passport's S256 derivation:
// base64url(SHA256(verifier)).
func passportPkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// sanitizePassportNext keeps only same-site absolute paths. The value rides
// back to the frontend after login, so an attacker-supplied absolute URL
// must not survive.
func sanitizePassportNext(next string) string {
	if next == "" || len(next) > passportNextMaxLen {
		return ""
	}
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return ""
	}
	return next
}

func passportLoginMAC(macKey, payload string) string {
	mac := hmac.New(sha256.New, []byte(macKey))
	mac.Write([]byte("passport-login-v1\n" + payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func packPassportLoginCookie(c passportLoginCookie, macKey string) (string, error) {
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + passportLoginMAC(macKey, payload), nil
}

func unpackPassportLoginCookie(value, macKey string) (passportLoginCookie, bool) {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok || payload == "" || sig == "" {
		return passportLoginCookie{}, false
	}
	if !hmac.Equal([]byte(passportLoginMAC(macKey, payload)), []byte(sig)) {
		return passportLoginCookie{}, false
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return passportLoginCookie{}, false
	}
	var c passportLoginCookie
	if err := json.Unmarshal(body, &c); err != nil || c.ExpiresAt <= time.Now().Unix() {
		return passportLoginCookie{}, false
	}
	return c, true
}

func (cfg passportConfig) cookieName() string {
	if strings.HasPrefix(cfg.Origin, "https://") {
		return "__Host-" + passportLoginCookieName
	}
	return passportLoginCookieName
}

func (cfg passportConfig) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.cookieName(),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   strings.HasPrefix(cfg.Origin, "https://"),
		// Lax (not Strict): the cookie is set on this origin and read back
		// after the top-level redirect from Passport; Strict would be dropped
		// on that cross-site navigation return.
		SameSite: http.SameSiteLaxMode,
	})
}

// PassportBegin mints the login state and returns the URL the browser should
// be redirected to. The PKCE verifier never leaves the server-controlled
// cookie; Passport requires a state of at least 32 chars, which the 43-char
// base64url token satisfies.
func (h *Handler) PassportBegin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cfg, ok := passportConfigFromEnv()
	if !ok {
		writeFeatureDisabled(w, passportLoginCodeNotConfigured, "Passport login is not configured")
		return
	}

	if r.Header.Get("Origin") != cfg.Origin {
		writeError(w, http.StatusForbidden, "invalid login origin")
		return
	}
	var req passportBeginRequest
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
	}

	state, err := passportRandomToken()
	if err != nil {
		slog.Error("passport login state generation failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	verifier, err := passportRandomToken()
	if err != nil {
		slog.Error("passport login verifier generation failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	packed, err := packPassportLoginCookie(passportLoginCookie{
		State:       state,
		Verifier:    verifier,
		RedirectURI: cfg.RedirectURI,
		Next:        sanitizePassportNext(req.Next),
		ExpiresAt:   time.Now().Add(passportLoginCookieTTL).Unix(),
	}, string(auth.JWTSecret()))
	if err != nil {
		slog.Error("passport login cookie packing failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	cfg.setCookie(w, packed, int(passportLoginCookieTTL.Seconds()))

	q := url.Values{
		"appKey":                {cfg.AppKey},
		"returnUrl":             {cfg.RedirectURI},
		"state":                 {state},
		"code_challenge":        {passportPkceChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	writeJSON(w, http.StatusOK, struct {
		URL string `json:"url"`
	}{URL: cfg.BaseURL + passportLoginPathBegin + "?" + q.Encode()})
}

type passportVerifyRequest struct {
	Code  string `json:"code"`
	State string `json:"state"`
}

type passportUserInfo struct {
	ID int64 `json:"id"`
}

// passportIdentityMAC reproduces Passport's request signature: HMAC-SHA256
// over "passport-identity-v2", POST, the request path, and the ksort'd
// RFC1738-encoded form — hash excluded, ~ escaped as PHP does.
func passportIdentityMAC(secret string, form url.Values) string {
	signed := url.Values{}
	for k, v := range form {
		if k != "hash" {
			signed[k] = v
		}
	}
	encoded := strings.ReplaceAll(signed.Encode(), "~", "%7E")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("passport-identity-v2\nPOST\n" + passportLoginPath + "\n" + encoded))
	return hex.EncodeToString(mac.Sum(nil))
}

// writePassportLoginActionableError mirrors the Google login's mapping of
// account restrictions onto error codes the frontend callback page already
// renders copy for.
func writePassportLoginActionableError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, auth.ErrTemporarilyDisabledUser):
		writeErrorCode(w, http.StatusForbidden, passportLoginCodeAccountDisabled, auth.TemporarilyDisabledUserError)
	case errors.Is(err, ErrSignupProhibited):
		writeErrorCode(w, http.StatusForbidden, passportLoginCodeSignupProhibited, ErrSignupProhibited.Error())
	case errors.Is(err, ErrEmailNotAllowed):
		writeErrorCode(w, http.StatusForbidden, passportLoginCodeEmailNotAllowed, ErrEmailNotAllowed.Error())
	default:
		return false
	}
	return true
}

// PassportVerify redeems the one-time code and finishes the login.
func (h *Handler) PassportVerify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cfg, ok := passportConfigFromEnv()
	if !ok {
		writeFeatureDisabled(w, passportLoginCodeNotConfigured, "Passport login is not configured")
		return
	}

	if r.Header.Get("Origin") != cfg.Origin {
		writeError(w, http.StatusForbidden, "invalid login origin")
		return
	}
	var req passportVerifyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Code == "" || req.State == "" {
		writeError(w, http.StatusBadRequest, "code and state are required")
		return
	}

	cookie, err := r.Cookie(cfg.cookieName())
	if err != nil || cookie.Value == "" {
		writeErrorCode(w, http.StatusUnauthorized, passportLoginCodeInvalidState, "login state missing; restart login")
		return
	}
	st, ok := unpackPassportLoginCookie(cookie.Value, string(auth.JWTSecret()))
	if !ok || st.RedirectURI != cfg.RedirectURI || !hmac.Equal([]byte(st.State), []byte(req.State)) {
		writeErrorCode(w, http.StatusUnauthorized, passportLoginCodeInvalidState, "login state invalid; restart login")
		return
	}

	nonce, err := passportRandomToken()
	if err != nil {
		slog.Error("passport nonce generation failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	form := url.Values{
		"appKey":        {cfg.AppKey},
		"ts":            {strconv.FormatInt(time.Now().Unix(), 10)},
		"nonce":         {nonce},
		"code":          {req.Code},
		"code_verifier": {st.Verifier},
		"redirect_uri":  {st.RedirectURI},
	}
	form.Set("hash", passportIdentityMAC(cfg.AppSecret, form))

	info, err := exchangePassportCode(r, cfg, form)
	if err != nil {
		writeErrorCode(w, http.StatusBadRequest, passportLoginCodeInvalidOauthCode, "failed to exchange code with Passport")
		return
	}

	cfg.setCookie(w, "", -1)
	email := cfg.Accounts[strconv.FormatInt(info.ID, 10)]
	if email == "" {
		writeErrorCode(w, http.StatusForbidden, "passport_account_not_linked", "This Passport account is not linked to Multica")
		return
	}

	user, isNew, err := h.findOrCreateUser(r.Context(), email)
	if err != nil {
		if writePassportLoginActionableError(w, err) {
			return
		}
		slog.Warn("passport login user lookup or creation failed", append(logger.RequestAttrs(r), "error", err, "email", email)...)
		writeError(w, http.StatusInternalServerError, "failed to create user")
		return
	}
	if isNew {
		evt := analytics.Signup(uuidToString(user.ID), user.Email, signupSourceFromRequest(r))
		evt.Properties["auth_method"] = "passport"
		obsmetrics.RecordEvent(h.Analytics, h.Metrics, evt)
	}

	tokenString, err := h.issueJWT(user)
	if err != nil {
		if writePassportLoginActionableError(w, err) {
			return
		}
		slog.Warn("passport login failed", append(logger.RequestAttrs(r), "error", err, "email", email)...)
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	if err := auth.SetAuthCookies(w, tokenString); err != nil {
		slog.Warn("failed to set auth cookies", "error", err)
	}
	if h.CFSigner != nil {
		for _, cookie := range h.CFSigner.SignedCookies(time.Now().Add(72 * time.Hour)) {
			http.SetCookie(w, cookie)
		}
	}

	slog.Info("user logged in via passport", append(logger.RequestAttrs(r), "user_id", uuidToString(user.ID), "email", user.Email)...)
	writeJSON(w, http.StatusOK, struct {
		Next string `json:"next"`
	}{
		Next: sanitizePassportNext(st.Next),
	})
}

// exchangePassportCode POSTs the signed form to Passport and decodes the
// identity payload.
func exchangePassportCode(r *http.Request, cfg passportConfig, form url.Values) (passportUserInfo, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, cfg.BaseURL+passportLoginPath, strings.NewReader(form.Encode()))
	if err != nil {
		return passportUserInfo{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := passportHTTPClient.Do(req)
	if err != nil {
		slog.Error("passport identity exchange failed", "error", err)
		return passportUserInfo{}, errPassportExchange
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.Warn("passport identity exchange returned error", "status", resp.StatusCode)
		return passportUserInfo{}, errPassportExchange
	}
	var out struct {
		Code *int             `json:"code"`
		Data passportUserInfo `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || out.Code == nil || *out.Code != 0 || out.Data.ID <= 0 {
		return passportUserInfo{}, errPassportExchange
	}
	return out.Data, nil
}
