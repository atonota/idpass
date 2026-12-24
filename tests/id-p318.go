package main

// ID-P318 (IP-P23): clean Go HTTP server using the installed github.com/atonota/idpass/sdk/go@v0.1.0
// module against a real Keycloak server over HTTPS. Every account and password is generated for
// this single trial run only.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	idpass "github.com/atonota/idpass/sdk/go"
	"golang.org/x/oauth2"
)

const (
	appAddr        = "127.0.0.1:9443"
	appOrigin      = "https://app.idpass.test:9443"
	callbackURL    = appOrigin + "/callback"
	proxyAppAddr   = "127.0.0.1:9444"
	proxyAppOrigin = "https://app.idpass.test:9444"
	proxyCallback  = proxyAppOrigin + "/callback"
)

var loginFormPattern = regexp.MustCompile(`<form[^>]+action="([^"]*login-actions/authenticate[^"]*)"`)

func mustEnv(name string) string {
	val := os.Getenv(name)
	if val == "" {
		panic("missing env: " + name)
	}
	return val
}

type meResult struct {
	Status       int    `json:"status"`
	Issuer       string `json:"iss,omitempty"`
	Subject      string `json:"sub,omitempty"`
	CacheControl string `json:"cacheControl"`
}

type cookieAudit struct {
	Present  bool `json:"present"`
	Secure   bool `json:"secure"`
	HTTPOnly bool `json:"httpOnly"`
	SameSite bool `json:"sameSiteLax"`
	RootPath bool `json:"rootPath"`
	NoDomain bool `json:"noDomain"`
	Opaque   bool `json:"opaque"`
}

type browser struct {
	client *http.Client
	jar    map[string]map[string]string
	audits map[string]cookieAudit
}

func newBrowser() *browser {
	return &browser{
		client: &http.Client{
			Timeout:       20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		jar:    make(map[string]map[string]string),
		audits: make(map[string]cookieAudit),
	}
}

func (b *browser) send(method, rawURL, form string, extraHeaders map[string]string, secrets ...string) (*http.Response, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", err
	}
	var body io.Reader
	if form != "" {
		body = strings.NewReader(form)
	}
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		return nil, "", err
	}
	if form != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if hostCookies := b.jar[u.Hostname()]; len(hostCookies) > 0 {
		parts := make([]string, 0, len(hostCookies))
		for name, value := range hostCookies {
			parts = append(parts, name+"="+value)
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}
	for _, c := range resp.Cookies() {
		hostJar := b.jar[u.Hostname()]
		if hostJar == nil {
			hostJar = make(map[string]string)
			b.jar[u.Hostname()] = hostJar
		}
		if c.MaxAge < 0 || c.Value == "" {
			delete(hostJar, c.Name)
			continue
		}
		hostJar[c.Name] = c.Value
		if u.Hostname() == "app.idpass.test" {
			opaque := len(c.Value) >= 16
			for _, s := range secrets {
				if s != "" && strings.Contains(c.Value, s) {
					opaque = false
				}
			}
			b.audits[c.Name] = cookieAudit{
				Present:  true,
				Secure:   c.Secure,
				HTTPOnly: c.HttpOnly,
				SameSite: c.SameSite == http.SameSiteLaxMode,
				RootPath: c.Path == "/",
				NoDomain: c.Domain == "",
				Opaque:   opaque,
			}
		}
	}
	return resp, string(raw), nil
}

func (b *browser) get(rawURL string, secrets ...string) (*http.Response, string, error) {
	return b.send(http.MethodGet, rawURL, "", nil, secrets...)
}

func waitForRealm(issuer string) error {
	client := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		resp, err := client.Get(issuer + "/.well-known/openid-configuration")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(1500 * time.Millisecond)
	}
	return errors.New("timed out waiting for Keycloak realm: " + issuer)
}

func signInAtKeycloak(b *browser, authURL, username, password string) (string, error) {
	resp, body, err := b.get(authURL)
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		return resp.Header.Get("Location"), nil
	}
	match := loginFormPattern.FindStringSubmatch(body)
	if match == nil {
		return fmt.Sprintf("page:%d", resp.StatusCode), nil
	}
	action := html.UnescapeString(match[1])
	actionURL, err := url.Parse(action)
	if err != nil {
		return "", err
	}
	baseURL, _ := url.Parse(authURL)
	target := baseURL.ResolveReference(actionURL).String()
	form := url.Values{
		"username":     {username},
		"password":     {password},
		"credentialId": {""},
	}.Encode()
	resp, body, err = b.send(http.MethodPost, target, form, nil)
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		return resp.Header.Get("Location"), nil
	}
	if loginFormPattern.MatchString(body) {
		return fmt.Sprintf("login-form:%d", resp.StatusCode), nil
	}
	return fmt.Sprintf("page:%d", resp.StatusCode), nil
}

func readMe(b *browser, origin string) (meResult, error) {
	resp, body, err := b.get(origin + "/me")
	if err != nil {
		return meResult{}, err
	}
	res := meResult{
		Status:       resp.StatusCode,
		CacheControl: resp.Header.Get("Cache-Control"),
	}
	if resp.StatusCode == http.StatusOK {
		_ = json.Unmarshal([]byte(body), &res)
	}
	return res, nil
}

func buildMux(login *idpass.Login) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", login.Begin)
	mux.Handle("/callback", login.Callback(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := idpass.Current(r)
		if !ok || user.Subject == "" || user.Issuer == "" {
			http.Error(w, "missing callback identity", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/me", http.StatusSeeOther)
	})))
	mux.Handle("/me", login.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := idpass.Current(r)
		if !ok {
			http.Error(w, "missing protected identity", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"iss": user.Issuer,
			"sub": user.Subject,
		})
	})))
	mux.HandleFunc("/logout", login.Logout)
	return mux
}

func listenTLS(addr string, handler http.Handler) (*http.Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair("/trial/app.crt", "/trial/app.key")
	if err != nil {
		ln.Close()
		return nil, err
	}
	srv := &http.Server{
		Handler:   handler,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	return srv, nil
}

func runJourney(b *browser, origin, cbURL, issuer, username, password, sub string) (map[string]any, string, error) {
	out := make(map[string]any)
	before, err := readMe(b, origin)
	if err != nil {
		return nil, "", err
	}
	out["before"] = before

	start, _, err := b.get(origin+"/login", username, sub)
	if err != nil {
		return nil, "", err
	}
	authURL := start.Header.Get("Location")
	if start.StatusCode != http.StatusFound || !strings.HasPrefix(authURL, issuer+"/protocol/openid-connect/auth?") {
		return nil, "", fmt.Errorf("unexpected login redirect: %d %s", start.StatusCode, authURL)
	}
	parsedAuth, err := url.Parse(authURL)
	if err != nil {
		return nil, "", err
	}
	q := parsedAuth.Query()
	out["pkceS256"] = q.Get("code_challenge_method") == "S256" && q.Get("code_challenge") != ""
	out["hasNonce"] = q.Get("nonce") != ""
	out["hasState"] = q.Get("state") != ""

	back, err := signInAtKeycloak(b, authURL, username, password)
	if err != nil {
		return nil, "", err
	}
	returned := strings.HasPrefix(back, cbURL+"?")
	if !returned {
		out["keycloak"] = back
		afterFail, err := readMe(b, origin)
		if err != nil {
			return nil, "", err
		}
		out["afterFail"] = afterFail
		return out, "", nil
	}
	out["keycloak"] = "returned"

	cbResp, _, err := b.get(back, username, sub)
	if err != nil {
		return nil, "", err
	}
	out["callbackStatus"] = cbResp.StatusCode
	out["callbackLocation"] = cbResp.Header.Get("Location")

	first, err := readMe(b, origin)
	if err != nil {
		return nil, "", err
	}
	second, err := readMe(b, origin)
	if err != nil {
		return nil, "", err
	}
	out["first"] = first
	out["second"] = second
	out["loginCookie"] = b.audits["__Host-idpass-login"]
	out["sessionCookie"] = b.audits["__Host-idpass"]
	return out, back, nil
}

// tamperingTransport forwards every request to the real Keycloak server over HTTPS while optionally
// mutating only the /token response so corrupted provider token payloads are tested end-to-end.
type tamperingTransport struct {
	base      http.RoundTripper
	faultMode *atomic.Value
}

func (t *tamperingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	mode, _ := t.faultMode.Load().(string)
	if mode == "" || !strings.HasSuffix(req.URL.Path, "/protocol/openid-connect/token") || resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err == nil {
		switch mode {
		case "tamper-access-token":
			payload["access_token"] = "tampered-access-token-breaking-at-hash"
		case "tamper-id-token":
			if tok, ok := payload["id_token"].(string); ok {
				parts := strings.Split(tok, ".")
				if len(parts) == 3 && len(parts[2]) > 4 {
					flip := "A"
					if strings.HasPrefix(parts[2], "A") {
						flip = "B"
					}
					parts[2] = flip + parts[2][1:]
					payload["id_token"] = strings.Join(parts, ".")
				}
			}
		case "missing-id-token":
			delete(payload, "id_token")
		}
		mutated, _ := json.Marshal(payload)
		raw = mutated
	}
	resp.Body = io.NopCloser(strings.NewReader(string(raw)))
	resp.ContentLength = int64(len(raw))
	resp.Header.Del("Content-Length")
	return resp, nil
}

func foreignRealmCallback(b *browser, foreignIssuer string) (string, *url.URL, error) {
	start, _, err := b.get(appOrigin + "/login")
	if err != nil {
		return "", nil, err
	}
	origAuth, err := url.Parse(start.Header.Get("Location"))
	if err != nil {
		return "", nil, err
	}
	foreignAuth := foreignIssuer + "/protocol/openid-connect/auth?" + origAuth.RawQuery
	back, err := signInAtKeycloak(b, foreignAuth, "mallory", mustEnv("IDPASS_P318_MALLORY"))
	if err != nil {
		return "", nil, err
	}
	parsedBack, err := url.Parse(back)
	if err != nil {
		return "", nil, err
	}
	return back, parsedBack, nil
}

func installedSDKInfo() map[string]any {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return map[string]any{"found": false}
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/atonota/idpass/sdk/go" {
			return map[string]any{
				"found":    true,
				"path":     dep.Path,
				"version":  dep.Version,
				"replaced": dep.Replace != nil,
				"sum":      dep.Sum != "",
			}
		}
	}
	return map[string]any{"found": false}
}

func main() {
	issuer := mustEnv("IDPASS_P318_ISSUER")
	foreignIssuer := mustEnv("IDPASS_P318_FOREIGN_ISSUER")
	clientID := mustEnv("IDPASS_P318_CLIENT")
	alicePass := mustEnv("IDPASS_P318_ALICE")
	bobPass := mustEnv("IDPASS_P318_BOB")

	var subjects map[string]string
	if err := json.Unmarshal([]byte(mustEnv("IDPASS_P318_SUBJECTS")), &subjects); err != nil {
		panic(err)
	}

	if err := waitForRealm(issuer); err != nil {
		panic(err)
	}
	if err := waitForRealm(foreignIssuer); err != nil {
		panic(err)
	}

	ctx := context.Background()
	login, err := idpass.NewLogin(ctx, issuer, clientID, callbackURL)
	if err != nil {
		panic(err)
	}
	srv, err := listenTLS(appAddr, buildMux(login))
	if err != nil {
		panic(err)
	}
	defer srv.Close()

	report := map[string]any{
		"go":       runtime.Version(),
		"sdkBuild": installedSDKInfo(),
		"subjects": subjects,
		"issuer":   issuer,
	}

	// ID-P318-A: positive flow with two isolated trial accounts on the real Keycloak server.
	alice := newBrowser()
	aliceJourney, aliceReturnURL, err := runJourney(alice, appOrigin, callbackURL, issuer, "alice", alicePass, subjects["alice"])
	if err != nil {
		panic(err)
	}
	report["alice"] = aliceJourney

	bob := newBrowser()
	bobJourney, _, err := runJourney(bob, appOrigin, callbackURL, issuer, "bob", bobPass, subjects["bob"])
	if err != nil {
		panic(err)
	}
	report["bob"] = bobJourney

	aliceAfterBob, err := readMe(alice, appOrigin)
	if err != nil {
		panic(err)
	}
	report["aliceAfterBob"] = aliceAfterBob

	// ID-P318-B (1): wrong password at real Keycloak never opens a session.
	wrongPassJourney, _, err := runJourney(newBrowser(), appOrigin, callbackURL, issuer, "alice", "wrong-"+alicePass, subjects["alice"])
	if err != nil {
		panic(err)
	}
	report["wrongPassword"] = wrongPassJourney

	// ID-P318-B (2): wrong provider response — real foreign Keycloak realm returning foreign iss.
	mixupBrowser := newBrowser()
	foreignBack, _, err := foreignRealmCallback(mixupBrowser, foreignIssuer)
	if err != nil {
		panic(err)
	}
	mixupResp, _, err := mixupBrowser.get(foreignBack)
	if err != nil {
		panic(err)
	}
	mixupMe, err := readMe(mixupBrowser, appOrigin)
	if err != nil {
		panic(err)
	}
	report["foreignIssuer"] = map[string]any{
		"returnedToApp": strings.HasPrefix(foreignBack, callbackURL+"?"),
		"hasForeignIss": strings.Contains(foreignBack, url.QueryEscape(foreignIssuer)),
		"callback":      mixupResp.StatusCode,
		"me":            mixupMe.Status,
	}

	// ID-P318-B (3): wrong provider response — foreign realm authorization code with iss stripped,
	// forcing token exchange against the real configured realm.
	foreignCodeBrowser := newBrowser()
	_, parsedForeign, err := foreignRealmCallback(foreignCodeBrowser, foreignIssuer)
	if err != nil {
		panic(err)
	}
	fq := parsedForeign.Query()
	fq.Del("iss")
	parsedForeign.RawQuery = fq.Encode()
	foreignCodeResp, _, err := foreignCodeBrowser.get(parsedForeign.String())
	if err != nil {
		panic(err)
	}
	foreignCodeMe, err := readMe(foreignCodeBrowser, appOrigin)
	if err != nil {
		panic(err)
	}
	report["foreignCode"] = map[string]any{
		"callback": foreignCodeResp.StatusCode,
		"me":       foreignCodeMe.Status,
	}

	// ID-P318-B (4): provider OAuth error response (error=access_denied) on callback.
	errBrowser := newBrowser()
	errStart, _, err := errBrowser.get(appOrigin + "/login")
	if err != nil {
		panic(err)
	}
	errAuth, _ := url.Parse(errStart.Header.Get("Location"))
	errQuery := url.Values{
		"error": {"access_denied"},
		"state": {errAuth.Query().Get("state")},
		"iss":   {issuer},
	}
	errCb, _, err := errBrowser.get(callbackURL + "?" + errQuery.Encode())
	if err != nil {
		panic(err)
	}
	errMe, err := readMe(errBrowser, appOrigin)
	if err != nil {
		panic(err)
	}
	report["providerError"] = map[string]any{
		"callback": errCb.StatusCode,
		"me":       errMe.Status,
	}

	// ID-P318-B (5): wrong state on a real Keycloak callback response.
	stateBrowser := newBrowser()
	stateStart, _, err := stateBrowser.get(appOrigin + "/login")
	if err != nil {
		panic(err)
	}
	stateBack, err := signInAtKeycloak(stateBrowser, stateStart.Header.Get("Location"), "alice", alicePass)
	if err != nil {
		panic(err)
	}
	parsedStateBack, _ := url.Parse(stateBack)
	sq := parsedStateBack.Query()
	sq.Set("state", "tampered-"+sq.Get("state"))
	parsedStateBack.RawQuery = sq.Encode()
	stateCb, _, err := stateBrowser.get(parsedStateBack.String())
	if err != nil {
		panic(err)
	}
	stateMe, err := readMe(stateBrowser, appOrigin)
	if err != nil {
		panic(err)
	}
	report["wrongState"] = map[string]any{
		"callback": stateCb.StatusCode,
		"me":       stateMe.Status,
	}

	// ID-P318-B (6): corrupted token responses from provider token endpoint
	// (baseline valid -> tampered id_token signature -> tampered access_token breaking at_hash -> missing id_token).
	var faultMode atomic.Value
	faultMode.Store("")
	proxyCtx := context.WithValue(ctx, oauth2.HTTPClient, &http.Client{
		Transport: &tamperingTransport{base: http.DefaultTransport, faultMode: &faultMode},
	})
	proxyLogin, err := idpass.NewLogin(proxyCtx, issuer, clientID, proxyCallback)
	if err != nil {
		panic(err)
	}
	proxySrv, err := listenTLS(proxyAppAddr, buildMux(proxyLogin))
	if err != nil {
		panic(err)
	}
	defer proxySrv.Close()

	tokenChecks := make(map[string]any)
	for _, mode := range []string{"", "tamper-id-token", "tamper-access-token", "missing-id-token"} {
		faultMode.Store(mode)
		tb := newBrowser()
		tj, _, err := runJourney(tb, proxyAppOrigin, proxyCallback, issuer, "alice", alicePass, subjects["alice"])
		if err != nil {
			panic(err)
		}
		label := mode
		if label == "" {
			label = "valid"
		}
		tokenChecks[label] = map[string]any{
			"callback": tj["callbackStatus"],
			"me":       tj["first"],
		}
	}
	report["providerToken"] = tokenChecks

	// ID-P318-B (7): forged session cookie, logout method check, session revocation & replay refusal.
	forgedBrowser := newBrowser()
	forgedBrowser.jar["app.idpass.test"] = map[string]string{"__Host-idpass": "forged-session-token"}
	forgedMe, err := readMe(forgedBrowser, appOrigin)
	if err != nil {
		panic(err)
	}

	oldAliceSession := alice.jar["app.idpass.test"]["__Host-idpass"]
	getLogout, _, err := alice.get(appOrigin + "/logout")
	if err != nil {
		panic(err)
	}
	postLogout, _, err := alice.send(http.MethodPost, appOrigin+"/logout", "", map[string]string{"Origin": appOrigin})
	if err != nil {
		panic(err)
	}
	afterLogout, err := readMe(alice, appOrigin)
	if err != nil {
		panic(err)
	}
	alice.jar["app.idpass.test"]["__Host-idpass"] = oldAliceSession
	restoredCookieMe, err := readMe(alice, appOrigin)
	if err != nil {
		panic(err)
	}
	replayCb, _, err := alice.get(aliceReturnURL)
	if err != nil {
		panic(err)
	}
	afterReplayMe, err := readMe(alice, appOrigin)
	if err != nil {
		panic(err)
	}
	report["sessionGuard"] = map[string]any{
		"forgedMe":         forgedMe.Status,
		"getLogout":        getLogout.StatusCode,
		"postLogout":       postLogout.StatusCode,
		"afterLogout":      afterLogout.Status,
		"hadOldCookie":     oldAliceSession != "",
		"restoredCookieMe": restoredCookieMe.Status,
		"replayCallback":   replayCb.StatusCode,
		"afterReplayMe":    afterReplayMe.Status,
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		panic(err)
	}
	fmt.Println("ID-P318 " + string(encoded))
}
