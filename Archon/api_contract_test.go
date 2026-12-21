package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/mux"
)

// Operator GET endpoints must always answer with valid JSON — never a bare
// "null". A null body is what broke the report page: the client dereferenced
// data.success on it and threw. This is the regression net for that class of
// bug across the whole operator surface, not just the endpoint that failed.
func TestOperatorEndpointsNeverReturnNull(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef" //gitleaks:allow -- deterministic test fixture

	db, cleanup := newTestDB(t)
	defer cleanup()

	if err := db.CreateOperator("contract-op", "contract", "strong-test-password", "admin", ""); err != nil {
		t.Fatalf("CreateOperator: %v", err)
	}

	jti := "contract-jti"
	exp := time.Now().Add(time.Hour)
	if err := db.CreateAPISession("contract-sess", "contract-op", jti, "hash",
		"contract", []string{"admin"}, "truncated", "", exp.Unix()); err != nil {
		t.Fatalf("CreateAPISession: %v", err)
	}

	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{
		OperatorID: "contract-op", Username: "contract", Role: "admin", JTI: jti,
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(exp)},
	}).SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	api := NewAPIServer(db, Config{JWTSecret: secret})
	router := mux.NewRouter()
	api.SetupRoutes(router)

	paths := []string{
		"/api/stats",
		"/api/beacons",
		"/api/tasks",
		"/api/stager/sessions",
		"/api/exfil/transfers",
		"/api/operators",
		"/api/logs/files",
		"/api/tokens",
		"/api/dns-servers",
		"/api/http/profiles",
	}
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			body := w.Body.String()
			if w.Code == http.StatusTooManyRequests {
				t.Skip("rate limited")
			}
			if w.Code != http.StatusOK {
				t.Fatalf("%s: status %d body=%s", p, w.Code, body)
			}
			if body == "null" || body == "" {
				t.Fatalf("%s returned an empty/null body; clients must not need a null guard", p)
			}
			var v interface{}
			if err := json.Unmarshal([]byte(body), &v); err != nil {
				t.Fatalf("%s returned invalid JSON: %v", p, err)
			}
			if v == nil {
				t.Fatalf("%s decoded to nil", p)
			}
		})
	}
}
