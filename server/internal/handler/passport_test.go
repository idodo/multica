package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPassportBrowserBinding(t *testing.T) {
	const origin = "https://multica.example.com"
	t.Setenv("PASSPORT_URL", "https://passport.example.com")
	t.Setenv("PASSPORT_APP_KEY", "multica")
	t.Setenv("PASSPORT_APP_SECRET", "test-secret")
	t.Setenv("PASSPORT_REDIRECT_URI", origin+"/auth/passport/callback")
	t.Setenv("PASSPORT_ACCOUNTS", `{"42":"one@example.com"}`)
	var h Handler
	begin := httptest.NewRequest(http.MethodPost, "/auth/passport/begin", strings.NewReader(`{"next":"/invite/example"}`))
	begin.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	h.PassportBegin(w, begin)
	if w.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", w.Code, w.Body)
	}
	var result struct{ URL string }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	loginURL, err := url.Parse(result.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := loginURL.Query()
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) != 43 || len(q.Get("code_challenge")) != 43 {
		t.Fatal("missing browser binding or PKCE parameters")
	}
	for _, tc := range []struct {
		name, origin, state string
		cookie              *http.Cookie
		status              int
	}{
		{"wrong origin", "https://other.example.com", q.Get("state"), cookies[0], 403},
		{"wrong state", origin, "wrong", cookies[0], 401},
		{"missing cookie", origin, q.Get("state"), nil, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/auth/passport/verify", strings.NewReader(`{"code":"example","state":"`+tc.state+`"}`))
			req.Header.Set("Origin", tc.origin)
			if tc.cookie != nil {
				req.AddCookie(tc.cookie)
			}
			w := httptest.NewRecorder()
			h.PassportVerify(w, req)
			if w.Code != tc.status {
				t.Fatalf("verify: %d %s", w.Code, w.Body)
			}
		})
	}
	for _, mapping := range []string{"", `{"42":"one@example.com","43":"ONE@example.com"}`} {
		t.Setenv("PASSPORT_ACCOUNTS", mapping)
		w = httptest.NewRecorder()
		h.PassportStatus(w, httptest.NewRequest(http.MethodGet, "/auth/passport/status", nil))
		if !strings.Contains(w.Body.String(), `"enabled":false`) {
			t.Fatalf("invalid mapping enabled SSO: %s", w.Body)
		}
	}
}

func TestPassportStateExpiry(t *testing.T) {
	packed, err := packPassportLoginCookie(passportLoginCookie{ExpiresAt: time.Now().Add(-time.Minute).Unix()}, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := unpackPassportLoginCookie(packed, "test-key"); ok {
		t.Fatal("accepted expired login attempt")
	}
}

func TestPassportExchange(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != passportLoginPath || r.ParseForm() != nil || r.PostForm.Get("code") != "test-code" || r.PostForm.Get("hash") == "" {
			t.Error("unexpected identity exchange request")
			http.Error(w, "bad request", 400)
			return
		}
		io.WriteString(w, `{"code":0,"data":{"id":42}}`)
	}))
	defer s.Close()
	form := url.Values{"code": {"test-code"}}
	form.Set("hash", passportIdentityMAC("test-secret", form))
	got, err := exchangePassportCode(httptest.NewRequest(http.MethodPost, "/", nil), passportConfig{BaseURL: s.URL}, form)
	if err != nil || got.ID != 42 {
		t.Fatalf("exchange: %+v, %v", got, err)
	}
}
