import test from 'node:test'
import {execFileSync} from 'node:child_process'
import {copyFileSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

// Compile the SDK and its native integration test in an isolated consumer module.
test('ID-198: Go doğrulanmış kimliği yalnız dönüş isteğine bağlar', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'idpass-go-'))
  try {
    writeFileSync(join(cwd, 'go.mod'), `module example.org/idpass

go 1.26.0

require (
    github.com/coreos/go-oidc/v3 v3.22.0
    github.com/go-jose/go-jose/v4 v4.1.8
    golang.org/x/oauth2 v0.38.0
)
`)
    writeFileSync(join(cwd, 'login_test.go'), nativeTest)
    copyFileSync(new URL('../sdk/go/login.go', import.meta.url), join(cwd, 'login.go'))
    execFileSync('go', ['test', '-mod=mod', '-count=1', '.'], {
      cwd, stdio: 'inherit', env: {...process.env, GOWORK: 'off'}
    })
  } finally {
    rmSync(cwd, {recursive: true, force: true})
  }
})

const nativeTest = String.raw`package idpass

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

func TestLogin(t *testing.T) {
	const callback = "https://app.example/callback"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []string{"", "state", "cookie", "duplicate", "host", "issuer", "signature", "audience", "azp", "expiry", "nonce"} {
		t.Run("login-"+failure, func(t *testing.T) {
			var issuer, challenge, nonce string
			exchanges := 0
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			defer server.Close()
			issuer = server.URL
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(map[string]any{
					"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
					"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
				})
			})
			mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig"}}})
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				exchanges++
				if r.Method != "POST" || r.FormValue("code") != "code" || r.FormValue("client_id") != "demo" ||
					r.FormValue("redirect_uri") != callback || r.FormValue("code_verifier") == "" ||
					oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != challenge {
					t.Error("wrong code exchange")
					w.WriteHeader(400)
					return
				}
				claims := map[string]any{
					"iss": issuer, "sub": "user", "aud": "demo", "azp": "demo", "nonce": nonce,
					"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
				}
				signerKey := key
				switch failure {
				case "issuer":
					claims["iss"] = "https://elsewhere.example"
				case "signature":
					signerKey = foreign
				case "audience":
					claims["aud"] = "other"
				case "azp":
					claims["azp"] = "other"
				case "expiry":
					claims["exp"] = 1
				case "nonce":
					claims["nonce"] = "wrong"
				}
				signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signerKey}, nil)
				if err != nil {
					t.Error(err)
					return
				}
				payload, _ := json.Marshal(claims)
				signed, err := signer.Sign(payload)
				if err != nil {
					t.Error(err)
					return
				}
				token, err := signed.CompactSerialize()
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]string{"access_token": "dummy", "id_token": token})
			})
			ctx := context.WithValue(context.Background(), oauth2.HTTPClient, server.Client())
			login, err := NewLogin(ctx, issuer, "demo", callback)
			if err != nil {
				t.Fatal(err)
			}
			start := httptest.NewRecorder()
			first := httptest.NewRequest("GET", "https://app.example/login", nil)
			login.Begin(start, first)
			location, err := start.Result().Location()
			if err != nil {
				t.Fatal(err)
			}
			q := location.Query()
			challenge, nonce = q.Get("code_challenge"), q.Get("nonce")
			state := q.Get("state")
			if location.Path != "/authorize" || q.Get("code_challenge_method") != "S256" ||
				challenge == "" || state == "" || nonce == "" || q.Get("redirect_uri") != callback {
				t.Fatal("missing authorization safeguards")
			}
			cookies := start.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
				t.Fatal("cookie")
			}
			if failure == "state" {
				state = "wrong"
			}
			if failure == "cookie" {
				cookies[0].Value = "wrong"
			}
			query := url.Values{"code": {"code"}, "state": {state}}
			if failure == "duplicate" {
				query.Add("state", state)
			}
			req := httptest.NewRequest("GET", callback+"?"+query.Encode(), nil)
			if failure == "host" {
				req.Host = "other.example"
			}
			req.AddCookie(cookies[0])
			calls := 0
			finish := login.Callback(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				id, ok := Current(r)
				if !ok || id.Subject != "user" || id.Issuer != issuer {
					t.Error("identity")
				}
				w.WriteHeader(204)
			}))
			response := httptest.NewRecorder()
			finish.ServeHTTP(response, req)
			if _, ok := Current(req); ok {
				t.Error("identity leaked to caller")
			}
			if _, ok := Current(first); ok {
				t.Error("identity leaked to original request")
			}
			if failure == "" {
				if calls != 1 || response.Code != 204 {
					t.Fatalf("login failed: %d", response.Code)
				}
				replay := httptest.NewRecorder()
				finish.ServeHTTP(replay, req)
				if calls != 1 || exchanges != 1 || replay.Code < 400 {
					t.Error("replay")
				}
			} else {
				if calls != 0 || response.Code < 400 {
					t.Error("invalid callback accepted")
				}
				switch failure {
				case "state", "host", "cookie", "duplicate":
					if exchanges != 0 {
						t.Error("code exchanged before validation")
					}
				default:
					if exchanges != 1 {
						t.Error("token verification not exercised")
					}
				}
			}
		})
	}
}
`
