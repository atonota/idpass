// Package idpass implements login and session protection for Go HTTP applications.
// Register Begin, Callback(next), Protect(next) and Logout on the same HTTPS host.
// Use one Login instance per public Keycloak client. Pending logins and sessions
// live on this server, so a load balancer must keep requests on the originating instance.
package idpass

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const cookieName = "__Host-idpass-login"
const sessionCookie = "__Host-idpass"
const lifetime = 5 * time.Minute
const sessionLifetime = time.Hour

type Identity struct{ Issuer, Subject string }

type identityKey struct{}

// Current returns the verified user inside Callback or Protect handlers.
func Current(r *http.Request) (Identity, bool) {
	user, ok := r.Context().Value(identityKey{}).(Identity)
	return user, ok
}

type pending struct {
	state, nonce, verifier string
	expires                time.Time
}

type session struct {
	user    Identity
	expires time.Time
}

type Login struct {
	config   oauth2.Config
	verify   *oidc.IDTokenVerifier
	issuer   string
	callback *url.URL
	client   *http.Client
	mu       sync.Mutex
	attempts map[string]pending
	sessions map[string]session
}

// NewLogin takes trusted deployment settings, never values from a browser.
func NewLogin(ctx context.Context, issuer, clientID, redirectURI string) (*Login, error) {
	var callback *url.URL
	for _, raw := range []string{issuer, redirectURI} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || clientID == "" {
			return nil, errors.New("Geçersiz giriş ayarları")
		}
		callback = u
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if source, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok {
		client.Transport = source.Transport
	}
	ctx = oidc.ClientContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	var meta struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := provider.Claims(&meta); err != nil {
		return nil, err
	}
	endpoint := provider.Endpoint()
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, meta.JWKS} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return nil, errors.New("Geçersiz sağlayıcı adresi")
		}
	}
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	config := oauth2.Config{ClientID: clientID, Endpoint: endpoint, RedirectURL: redirectURI, Scopes: []string{oidc.ScopeOpenID}}
	return &Login{
		config: config, verify: provider.VerifierContext(ctx, &oidc.Config{ClientID: clientID}),
		issuer: issuer, callback: callback, client: client,
		attempts: make(map[string]pending), sessions: make(map[string]session),
	}, nil
}

func cookie(name, value string, age int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age}
}

func (l *Login) Begin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || r.Host != l.callback.Host {
		http.Error(w, "Geçersiz giriş isteği", http.StatusBadRequest)
		return
	}
	id := rand.Text()
	now := time.Now()
	p := pending{rand.Text(), rand.Text(), oauth2.GenerateVerifier(), now.Add(lifetime)}
	l.mu.Lock()
	for key, item := range l.attempts {
		if !item.expires.After(now) {
			delete(l.attempts, key)
		}
	}
	if len(l.attempts) >= 4096 {
		l.mu.Unlock()
		http.Error(w, "Daha sonra tekrar deneyin", http.StatusTooManyRequests)
		return
	}
	l.attempts[id] = p
	l.mu.Unlock()
	http.SetCookie(w, cookie(cookieName, id, int(lifetime.Seconds())))
	http.Redirect(w, r, l.config.AuthCodeURL(p.state, oidc.Nonce(p.nonce), oauth2.S256ChallengeOption(p.verifier)), http.StatusFound)
}

func (l *Login) take(id, state string) (pending, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p, ok := l.attempts[id]
	if !ok || p.state != state {
		return pending{}, false
	}
	delete(l.attempts, id)
	return p, p.expires.After(time.Now())
}

func (l *Login) openSession(r *http.Request, user Identity) string {
	sid := rand.Text()
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, old := range r.CookiesNamed(sessionCookie) {
		delete(l.sessions, old.Value)
	}
	var oldestKey string
	var oldestExp time.Time
	for key, item := range l.sessions {
		if !item.expires.After(now) {
			delete(l.sessions, key)
			continue
		}
		if oldestKey == "" || item.expires.Before(oldestExp) {
			oldestKey, oldestExp = key, item.expires
		}
	}
	if len(l.sessions) >= 4096 && oldestKey != "" {
		delete(l.sessions, oldestKey)
	}
	l.sessions[sid] = session{user: user, expires: now.Add(sessionLifetime)}
	return sid
}

func (l *Login) Callback(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		reject := func() { http.Error(w, "Giriş doğrulanamadı", http.StatusUnauthorized) }
		q, err := url.ParseQuery(r.URL.RawQuery)
		cookies := r.CookiesNamed(cookieName)
		if err != nil || r.Method != http.MethodGet || r.Host != l.callback.Host ||
			r.URL.EscapedPath() != l.callback.EscapedPath() || len(cookies) != 1 ||
			len(q["state"]) != 1 || len(q["code"]) != 1 || q.Get("code") == "" || q.Has("error") ||
			(q.Has("iss") && (len(q["iss"]) != 1 || q.Get("iss") != l.issuer)) {
			reject()
			return
		}
		p, ok := l.take(cookies[0].Value, q.Get("state"))
		if !ok {
			reject()
			return
		}
		http.SetCookie(w, cookie(cookieName, "", -1))
		ctx := oidc.ClientContext(r.Context(), l.client)
		tokens, err := l.config.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(p.verifier))
		if err != nil {
			reject()
			return
		}
		raw, _ := tokens.Extra("id_token").(string)
		token, err := l.verify.Verify(ctx, raw)
		if err != nil || token.Subject == "" || token.Nonce != p.nonce ||
			(token.AccessTokenHash != "" && token.VerifyAccessToken(tokens.AccessToken) != nil) {
			reject()
			return
		}
		var claims struct {
			Azp string `json:"azp"`
		}
		if token.Claims(&claims) != nil || ((len(token.Audience) > 1 || claims.Azp != "") && claims.Azp != l.config.ClientID) {
			reject()
			return
		}
		user := Identity{Issuer: token.Issuer, Subject: token.Subject}
		sid := l.openSession(r, user)
		http.SetCookie(w, cookie(sessionCookie, sid, int(sessionLifetime.Seconds())))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, user)))
	})
}

// Protect requires an active login session and exposes Identity through Current.
func (l *Login) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		cookies := r.CookiesNamed(sessionCookie)
		if r.Host != l.callback.Host || len(cookies) != 1 || cookies[0].Value == "" {
			http.Error(w, "Oturum açın", http.StatusUnauthorized)
			return
		}
		now := time.Now()
		l.mu.Lock()
		s, ok := l.sessions[cookies[0].Value]
		if ok && !s.expires.After(now) {
			delete(l.sessions, cookies[0].Value)
			ok = false
		}
		l.mu.Unlock()
		if !ok {
			http.Error(w, "Oturum açın", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, s.user)))
	})
}

// Logout ends the active browser session on POST requests from the same origin.
func (l *Login) Logout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.Error(w, "Geçersiz çıkış yöntemi", http.StatusMethodNotAllowed)
		return
	}
	origin := r.Header.Get("Origin")
	if r.Host != l.callback.Host || (origin != "" && origin != "https://"+l.callback.Host) {
		http.Error(w, "Geçersiz çıkış isteği", http.StatusBadRequest)
		return
	}
	l.mu.Lock()
	for _, c := range r.CookiesNamed(sessionCookie) {
		delete(l.sessions, c.Value)
	}
	l.mu.Unlock()
	http.SetCookie(w, cookie(sessionCookie, "", -1))
	w.WriteHeader(http.StatusNoContent)
}
