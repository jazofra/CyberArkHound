package client

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func testClient(baseURL string) *Client {
	logger := logrus.New()
	logger.SetLevel(logrus.FatalLevel)
	client := NewClient(baseURL, "user", "pass", true, "", logger)
	client.ReqTimeout = time.Second
	client.HTTPClient.Timeout = time.Second
	client.RetryInitialBackoff = time.Millisecond
	client.RetryMaxBackoff = time.Millisecond
	client.RetryJitter = 0
	return client
}

func TestListSafesReducesPageLimitOnPVWAMappingError(t *testing.T) {
	var requestedLimits []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/PasswordVault/API/safes" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}

		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil {
			t.Fatalf("invalid limit: %v", err)
		}
		requestedLimits = append(requestedLimits, limit)

		w.Header().Set("Content-Type", "application/json")
		if limit > 50 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"ErrorCode":"CAWS00001E","ErrorMessage":"Error mapping types. IReadOnlyCollection` + "`" + `1 -> List` + "`" + `1"}`))
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"value": []map[string]string{{"safeName": "SafeA", "safeUrlId": "SafeA"}},
		})
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.SafePageLimit = 200

	safes, err := client.ListSafes(nil, nil)
	if err != nil {
		t.Fatalf("ListSafes returned error: %v", err)
	}
	if len(safes) != 1 || safes[0].SafeName != "SafeA" {
		t.Fatalf("unexpected safes: %+v", safes)
	}

	wantLimits := []int{200, 100, 50}
	if !reflect.DeepEqual(requestedLimits, wantLimits) {
		t.Fatalf("requested limits = %v, want %v", requestedLimits, wantLimits)
	}
}

func TestListSafesSkipsSafeThatPVWACannotReturn(t *testing.T) {
	const totalSafes = 100
	const poisoned = 37

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil {
			t.Fatalf("invalid limit: %v", err)
		}
		offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
		if err != nil {
			t.Fatalf("invalid offset: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")

		// PVWA cannot build any page containing the poisoned record.
		if offset <= poisoned && poisoned < offset+limit {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"ErrorCode":"CAWS00001E","ErrorMessage":"Error mapping types."}`))
			return
		}

		page := make([]map[string]string, 0, limit)
		for i := offset; i < offset+limit && i < totalSafes; i++ {
			name := fmt.Sprintf("Safe%03d", i)
			page = append(page, map[string]string{"safeName": name, "safeUrlId": name})
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": page})
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.SafePageLimit = 20

	safes, err := client.ListSafes(nil, nil)
	if err != nil {
		t.Fatalf("ListSafes returned error: %v", err)
	}
	if len(safes) != totalSafes-1 {
		t.Fatalf("collected %d safes, want %d", len(safes), totalSafes-1)
	}
	skippedName := fmt.Sprintf("Safe%03d", poisoned)
	for _, safe := range safes {
		if safe.SafeName == skippedName {
			t.Fatalf("unreadable safe %s should have been skipped", skippedName)
		}
	}
	// The skipped safe is a gap in the collection and must be reported.
	reasons := client.IncompleteReasons()
	if len(reasons) != 1 || !strings.Contains(reasons[0], "1 safe(s) could not be returned by PVWA") {
		t.Fatalf("skipped safe not reported as missing: %v", reasons)
	}
}

func TestListSafesReturnsCollectedSafesOnFatalError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
		if err != nil {
			t.Fatalf("invalid offset: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		if offset >= 40 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ErrorCode":"PASWS013E","ErrorMessage":"Not authorized"}`))
			return
		}

		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil {
			t.Fatalf("invalid limit: %v", err)
		}
		page := make([]map[string]string, 0, limit)
		for i := offset; i < offset+limit; i++ {
			name := fmt.Sprintf("Safe%03d", i)
			page = append(page, map[string]string{"safeName": name, "safeUrlId": name})
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": page})
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.SafePageLimit = 20

	safes, err := client.ListSafes(nil, nil)
	if err == nil {
		t.Fatal("ListSafes returned no error, want failure")
	}
	if len(safes) != 40 {
		t.Fatalf("ListSafes returned %d safes alongside the error, want the 40 collected before it", len(safes))
	}
}

func TestListSafesStopsAfterConsecutiveUnreadableSafes(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ErrorCode":"CAWS00001E","ErrorMessage":"Error mapping types."}`))
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.SafePageLimit = 1

	safes, err := client.ListSafes(nil, nil)
	if err == nil {
		t.Fatal("ListSafes returned no error, want failure")
	}
	if len(safes) != 0 {
		t.Fatalf("ListSafes returned %d safes, want 0", len(safes))
	}
	// One request per skipped safe: the mapping error is deterministic, so it
	// must not be retried inside requestWithRetries.
	if want := maxConsecutiveSafeSkips + 1; requests != want {
		t.Fatalf("made %d requests, want %d", requests, want)
	}
}

func TestRequestRetriesTransientServerErrors(t *testing.T) {
	var attempts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("upstream unavailable"))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"value": []map[string]string{{"safeName": "SafeA", "safeUrlId": "SafeA"}},
		})
	}))
	defer server.Close()

	client := testClient(server.URL)

	safes, err := client.ListSafes(nil, nil)
	if err != nil {
		t.Fatalf("ListSafes returned error: %v", err)
	}
	if len(safes) != 1 || safes[0].SafeName != "SafeA" {
		t.Fatalf("unexpected safes: %+v", safes)
	}
	if attempts != 3 {
		t.Fatalf("made %d attempts, want 3", attempts)
	}
}

func TestListUsersFallsBackWhenExtendedDetailsTimesOut(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("ExtendedDetails") == "true" {
			<-r.Context().Done()
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"Users": []map[string]string{{"username": "basic-user"}},
		})
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.UserExtendedDetailsTimeout = 10 * time.Millisecond

	users, err := client.ListUsers(nil)
	if err != nil {
		t.Fatalf("ListUsers returned error: %v", err)
	}
	if len(users) != 1 || users[0].Username != "basic-user" {
		t.Fatalf("unexpected users: %+v", users)
	}
}

func TestListUsersEnrichesIndividuallyWhenBulkExtendedDetailsTimesOut(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/PasswordVault/API/Users":
			if r.URL.Query().Get("ExtendedDetails") == "true" {
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Users": []map[string]string{{"id": "42", "username": "alice"}},
			})
		case "/PasswordVault/API/Users/42":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":                "42",
				"username":          "alice",
				"source":            "LDAP",
				"distinguishedName": "CN=alice,OU=Users,DC=corp,DC=local",
				"personalDetails": map[string]string{
					"email": "alice@corp.local",
				},
				"groupsMembership": []map[string]string{{"groupName": "Vault Admins"}},
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.UserExtendedDetailsTimeout = 10 * time.Millisecond
	client.UserEnrichmentWorkers = 2

	users, err := client.ListUsers(nil)
	if err != nil {
		t.Fatalf("ListUsers returned error: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(users))
	}
	if users[0].UserDN != "CN=alice,OU=Users,DC=corp,DC=local" {
		t.Fatalf("expected enriched userDN, got %q", users[0].UserDN)
	}
	if users[0].PersonalDetails.Email != "alice@corp.local" {
		t.Fatalf("expected enriched email, got %q", users[0].PersonalDetails.Email)
	}
	if len(users[0].GroupsMembership) != 1 || users[0].GroupsMembership[0].GroupName != "Vault Admins" {
		t.Fatalf("expected enriched groups, got %+v", users[0].GroupsMembership)
	}
}

func TestListUsersDecodesBodyAfterHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}

		time.Sleep(10 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"Users": []map[string]string{{"username": "delayed-user"}},
		})
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.UserExtendedDetailsTimeout = time.Second

	users, err := client.ListUsers(nil)
	if err != nil {
		t.Fatalf("ListUsers returned error: %v", err)
	}
	if len(users) != 1 || users[0].Username != "delayed-user" {
		t.Fatalf("unexpected users: %+v", users)
	}
}

func TestListUsersLimitsReauthAttemptsOnUnauthorized(t *testing.T) {
	logons := 0
	userRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/PasswordVault/API/Auth/CyberArk/Logon":
			logons++
			_, _ = fmt.Fprintf(w, "%q", fmt.Sprintf("token-%d", logons))
		case "/PasswordVault/API/Users":
			userRequests++
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ErrorCode":"CAWS00006E","ErrorMessage":"not authorized for users"}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.UserExtendedDetailsTimeout = 10 * time.Millisecond
	client.Token = "initial-token"

	_, err := client.ListUsers(nil)
	if err == nil {
		t.Fatal("expected ListUsers to return an authorization error")
	}
	if !strings.Contains(err.Error(), "not authorized for users") {
		t.Fatalf("expected 401 response body in error, got: %v", err)
	}
	if logons != 2 {
		t.Fatalf("logons = %d, want 2", logons)
	}
	if userRequests != 4 {
		t.Fatalf("user requests = %d, want 4", userRequests)
	}
}

func TestAuthenticatePersistsCookiesForAPIRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/PasswordVault/API/Auth/CyberArk/Logon":
			http.SetCookie(w, &http.Cookie{Name: "PVWAAffinity", Value: "node-a", Path: "/"})
			_, _ = w.Write([]byte(`"token"`))
		case "/PasswordVault/API/Users":
			cookie, err := r.Cookie("PVWAAffinity")
			if err != nil || cookie.Value != "node-a" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"ErrorCode":"ITACM040S","ErrorMessage":"User was automatically logged off from Vault"}`))
				return
			}

			if r.Header.Get("Authorization") != "token" {
				t.Fatalf("Authorization header = %q, want token", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Users": []map[string]interface{}{{"username": "cookie-user", "enableUser": true}},
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.UserExtendedDetailsTimeout = 10 * time.Millisecond
	if err := client.Authenticate(); err != nil {
		t.Fatalf("Authenticate returned error: %v", err)
	}

	users, err := client.ListUsers(nil)
	if err != nil {
		t.Fatalf("ListUsers returned error: %v", err)
	}
	if len(users) != 1 || users[0].Username != "cookie-user" {
		t.Fatalf("unexpected users: %+v", users)
	}
}

func TestNormalizeAuthMethod(t *testing.T) {
	cases := map[string]struct {
		want string
		ok   bool
	}{
		"":               {AuthMethodCyberArk, true},
		"CyberArk":       {AuthMethodCyberArk, true},
		"ldap":           {AuthMethodLDAP, true},
		"RADIUS":         {AuthMethodRADIUS, true},
		"Windows":        {AuthMethodWindows, true},
		"identity":       {AuthMethodIdentity, true},
		"ISPSS":          {AuthMethodIdentity, true},
		"privilegecloud": {AuthMethodIdentity, true},
		"bogus":          {"bogus", false},
	}
	for in, want := range cases {
		got, ok := NormalizeAuthMethod(in)
		if got != want.want || ok != want.ok {
			t.Errorf("NormalizeAuthMethod(%q) = (%q, %v), want (%q, %v)", in, got, ok, want.want, want.ok)
		}
	}
}

func TestAuthenticateUsesConfiguredSelfHostedMethod(t *testing.T) {
	var logonPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logonPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`"ldap-token"`))
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.AuthMethod = AuthMethodLDAP
	if err := client.Authenticate(); err != nil {
		t.Fatalf("Authenticate returned error: %v", err)
	}
	if logonPath != "/PasswordVault/API/Auth/LDAP/Logon" {
		t.Fatalf("logon path = %q, want /PasswordVault/API/Auth/LDAP/Logon", logonPath)
	}
	if client.authorizationHeaderValue(client.Token) != "ldap-token" {
		t.Fatalf("self-hosted auth header = %q, want raw token", client.authorizationHeaderValue(client.Token))
	}
}

func TestAuthenticateIdentityOAuthFlow(t *testing.T) {
	var gotGrant, gotID, gotSecret string
	authReqs := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/platformtoken":
			authReqs++
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}
			gotGrant = r.PostForm.Get("grant_type")
			gotID = r.PostForm.Get("client_id")
			gotSecret = r.PostForm.Get("client_secret")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"access_token": "abc.def.ghi",
				"token_type":   "Bearer",
				"expires_in":   900,
			})
		case "/PasswordVault/API/Users":
			if r.Header.Get("Authorization") != "Bearer abc.def.ghi" {
				t.Fatalf("Authorization = %q, want Bearer abc.def.ghi", r.Header.Get("Authorization"))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Users": []map[string]interface{}{{"username": "cloud-user", "enableUser": true}},
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.AuthMethod = AuthMethodIdentity
	client.IdentityTenantURL = server.URL
	client.UserExtendedDetailsTimeout = 10 * time.Millisecond

	if err := client.Authenticate(); err != nil {
		t.Fatalf("Authenticate returned error: %v", err)
	}
	if authReqs != 1 {
		t.Fatalf("token requests = %d, want 1", authReqs)
	}
	if gotGrant != "client_credentials" || gotID != "user" || gotSecret != "pass" {
		t.Fatalf("token form = (grant=%q, id=%q, secret=%q)", gotGrant, gotID, gotSecret)
	}
	if client.Token != "abc.def.ghi" {
		t.Fatalf("token = %q, want abc.def.ghi", client.Token)
	}

	users, err := client.ListUsers(nil)
	if err != nil {
		t.Fatalf("ListUsers returned error: %v", err)
	}
	if len(users) != 1 || users[0].Username != "cloud-user" {
		t.Fatalf("unexpected users: %+v", users)
	}

	// Logoff for identity must not call the PVWA Logoff endpoint.
	if err := client.Logoff(); err != nil {
		t.Fatalf("Logoff returned error: %v", err)
	}
	if client.Token != "" {
		t.Fatalf("token should be cleared after Logoff, got %q", client.Token)
	}
}

func TestAuthenticateIdentityRequiresTenantURL(t *testing.T) {
	client := testClient("https://example.invalid")
	client.AuthMethod = AuthMethodIdentity
	if err := client.Authenticate(); err == nil {
		t.Fatal("expected error when IdentityTenantURL is empty")
	}
}

// identityInteractiveServer returns an httptest server that rejects the OAuth2
// client_credentials grant and drives the interactive StartAuthentication →
// AdvanceAuthentication flow. The advance handler is supplied by the caller.
func identityInteractiveServer(t *testing.T, startResult map[string]interface{}, advance http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth2/platformtoken":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		case "/Security/StartAuthentication":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success": true,
				"Result":  startResult,
			})
		case "/Security/AdvanceAuthentication":
			advance(w, r)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
}

func TestAuthenticateIdentityFallsBackToInteractive(t *testing.T) {
	startResult := map[string]interface{}{
		"SessionId": "sess-1",
		"Challenges": []map[string]interface{}{
			{"Mechanisms": []map[string]interface{}{
				{"Name": "UP", "AnswerType": "Text", "MechanismId": "mech-up"},
			}},
		},
	}
	var gotAnswer, gotMech string
	server := identityInteractiveServer(t, startResult, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotAnswer = body["Answer"]
		gotMech = body["MechanismId"]
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"Result":  map[string]interface{}{"Summary": "LoginSuccess", "Token": "platform-bearer-xyz"},
		})
	})
	defer server.Close()

	client := testClient(server.URL)
	client.AuthMethod = AuthMethodIdentity
	client.IdentityTenantURL = server.URL

	if err := client.Authenticate(); err != nil {
		t.Fatalf("Authenticate returned error: %v", err)
	}
	if client.Token != "platform-bearer-xyz" {
		t.Fatalf("token = %q, want platform-bearer-xyz", client.Token)
	}
	if gotAnswer != "pass" || gotMech != "mech-up" {
		t.Fatalf("advance body = (answer=%q, mech=%q)", gotAnswer, gotMech)
	}
	if client.authorizationHeaderValue(client.Token) != "Bearer platform-bearer-xyz" {
		t.Fatalf("auth header = %q, want Bearer platform-bearer-xyz", client.authorizationHeaderValue(client.Token))
	}
}

func TestAuthenticateIdentityInteractiveMFARequired(t *testing.T) {
	startResult := map[string]interface{}{
		"SessionId": "sess-1",
		"Challenges": []map[string]interface{}{
			{"Mechanisms": []map[string]interface{}{
				{"Name": "UP", "AnswerType": "Text", "MechanismId": "mech-up"},
			}},
			{"Mechanisms": []map[string]interface{}{
				{"Name": "OTP", "AnswerType": "Text", "MechanismId": "mech-otp"},
			}},
		},
	}
	server := identityInteractiveServer(t, startResult, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"Result":  map[string]interface{}{"Summary": "StartNextChallenge"},
		})
	})
	defer server.Close()

	client := testClient(server.URL)
	client.AuthMethod = AuthMethodIdentity
	client.IdentityTenantURL = server.URL

	err := client.Authenticate()
	if err == nil {
		t.Fatal("expected MFA error")
	}
	if !strings.Contains(err.Error(), "multi-factor") {
		t.Fatalf("expected MFA error, got: %v", err)
	}
}

func TestAuthenticateIdentityInteractiveFederatedSAML(t *testing.T) {
	startResult := map[string]interface{}{
		"SessionId":      "sess-1",
		"IdpRedirectUrl": "https://idp.example.com/saml/login",
	}
	server := identityInteractiveServer(t, startResult, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("AdvanceAuthentication must not be called for federated accounts")
	})
	defer server.Close()

	client := testClient(server.URL)
	client.AuthMethod = AuthMethodIdentity
	client.IdentityTenantURL = server.URL

	err := client.Authenticate()
	if err == nil {
		t.Fatal("expected federated/SAML error")
	}
	if !strings.Contains(err.Error(), "federated/SAML") {
		t.Fatalf("expected federated/SAML error, got: %v", err)
	}
}

func TestAuthenticateIdentityInteractiveBadPassword(t *testing.T) {
	startResult := map[string]interface{}{
		"SessionId": "sess-1",
		"Challenges": []map[string]interface{}{
			{"Mechanisms": []map[string]interface{}{
				{"Name": "UP", "AnswerType": "Text", "MechanismId": "mech-up"},
			}},
		},
	}
	server := identityInteractiveServer(t, startResult, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"Message": "Authentication (login or challenge) has failed.",
		})
	})
	defer server.Close()

	client := testClient(server.URL)
	client.AuthMethod = AuthMethodIdentity
	client.IdentityTenantURL = server.URL

	err := client.Authenticate()
	if err == nil {
		t.Fatal("expected rejection error")
	}
	if !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected rejection error, got: %v", err)
	}
}

func TestListApplicationsWithAuthEnrichesAuthentications(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/PasswordVault/WebServices/PIMServices.svc/Applications/":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"application": []map[string]interface{}{
					{"AppID": "OpenApp", "Disabled": "No"},
					{"AppID": "LockedApp", "Disabled": "No"},
				},
			})
		case strings.Contains(r.URL.Path, "/Applications/OpenApp/Authentications"):
			// No restrictions configured.
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"authentication": []map[string]interface{}{},
			})
		case strings.Contains(r.URL.Path, "/Applications/LockedApp/Authentications"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"authentication": []map[string]interface{}{
					{"AuthType": "machineAddress", "AuthValue": "10.0.0.5"},
				},
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := testClient(server.URL)
	apps, err := client.ListApplicationsWithAuth(4)
	if err != nil {
		t.Fatalf("ListApplicationsWithAuth returned error: %v", err)
	}
	if len(apps) != 2 {
		t.Fatalf("expected 2 applications, got %d", len(apps))
	}

	byID := map[string][]string{}
	for _, a := range apps {
		var types []string
		for _, auth := range a.Authentications {
			types = append(types, auth.AuthType)
		}
		byID[a.AppID] = types
	}
	if len(byID["OpenApp"]) != 0 {
		t.Errorf("OpenApp should have no authentications, got %v", byID["OpenApp"])
	}
	if len(byID["LockedApp"]) != 1 || byID["LockedApp"][0] != "machineAddress" {
		t.Errorf("LockedApp should have a machineAddress authentication, got %v", byID["LockedApp"])
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"bare host", "pvwa.example.com", "https://pvwa.example.com"},
		{"bare host with port", "pvwa.example.com:8443", "https://pvwa.example.com:8443"},
		{"https preserved", "https://pvwa.example.com", "https://pvwa.example.com"},
		{"http preserved", "http://pvwa.example.com", "http://pvwa.example.com"},
		{"trailing slash trimmed", "https://pvwa.example.com/", "https://pvwa.example.com"},
		{"bare host trailing slash", "pvwa.example.com/", "https://pvwa.example.com"},
		{"whitespace trimmed", "  pvwa.example.com \n", "https://pvwa.example.com"},
		{"empty", "", ""},
		{"blank", "   ", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeBaseURL(tt.in); got != tt.want {
				t.Fatalf("NormalizeBaseURL(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNewClientNormalizesBaseURL(t *testing.T) {
	logger := logrus.New()
	logger.SetLevel(logrus.FatalLevel)
	c := NewClient("pvwa.example.com/", "user", "pass", false, "", logger)
	if c.BaseURL != "https://pvwa.example.com" {
		t.Fatalf("BaseURL = %q, want https://pvwa.example.com", c.BaseURL)
	}
}

// A scheme-less TLS server address must reach the server over HTTPS instead of
// failing with `unsupported protocol scheme ""`.
func TestAuthenticateAcceptsSchemelessURL(t *testing.T) {
	var logonPath string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logonPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`"token"`))
	}))
	defer server.Close()

	c := testClient(strings.TrimPrefix(server.URL, "https://"))
	if err := c.Authenticate(); err != nil {
		t.Fatalf("Authenticate() with scheme-less URL failed: %v", err)
	}
	if logonPath != "/PasswordVault/API/Auth/CyberArk/Logon" {
		t.Fatalf("logon path = %q", logonPath)
	}
}

// pagedServer serves `total` items of a listing in pages of at most
// serverCap items, whatever limit is asked for, with a nextLink while more
// remain — as a PVWA that caps the page size does.
func pagedServer(t *testing.T, path string, total, serverCap int, item func(i int) map[string]interface{}) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		page := make([]map[string]interface{}, 0, serverCap)
		for i := offset; i < total && len(page) < serverCap; i++ {
			page = append(page, item(i))
		}
		body := map[string]interface{}{"value": page, "count": total}
		if offset+len(page) < total {
			body["nextLink"] = fmt.Sprintf("api/x?offset=%d", offset+len(page))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
}

func TestListingsFollowNextLinkWhenServerCapsPageSize(t *testing.T) {
	const total, serverCap = 57, 25

	t.Run("safes", func(t *testing.T) {
		server := pagedServer(t, "/PasswordVault/API/safes", total, serverCap, func(i int) map[string]interface{} {
			return map[string]interface{}{"safeName": fmt.Sprintf("Safe%d", i)}
		})
		defer server.Close()
		safes, err := testClient(server.URL).ListSafes(nil, nil)
		if err != nil || len(safes) != total {
			t.Fatalf("got %d safes (err %v), want %d", len(safes), err, total)
		}
		if safes[total-1].SafeName != fmt.Sprintf("Safe%d", total-1) {
			t.Errorf("last safe is %q", safes[total-1].SafeName)
		}
	})

	t.Run("safe members", func(t *testing.T) {
		server := pagedServer(t, "/PasswordVault/API/Safes/S/Members", total, serverCap, func(i int) map[string]interface{} {
			return map[string]interface{}{"memberName": fmt.Sprintf("m%d", i)}
		})
		defer server.Close()
		members, err := testClient(server.URL).ListSafeMembers("S", "S")
		if err != nil || len(members) != total {
			t.Fatalf("got %d members (err %v), want %d", len(members), err, total)
		}
	})

	t.Run("accounts", func(t *testing.T) {
		server := pagedServer(t, "/PasswordVault/API/Accounts", total, serverCap, func(i int) map[string]interface{} {
			return map[string]interface{}{"id": strconv.Itoa(i)}
		})
		defer server.Close()
		accounts, err := testClient(server.URL).ListAccounts("S")
		if err != nil || len(accounts) != total {
			t.Fatalf("got %d accounts (err %v), want %d", len(accounts), err, total)
		}
		seen := make(map[string]bool)
		for _, a := range accounts {
			seen[a.ID] = true
		}
		if len(seen) != total {
			t.Errorf("got %d distinct accounts, want %d", len(seen), total)
		}
	})
}

func TestMorePages(t *testing.T) {
	for _, tc := range []struct {
		pageLen, limit int
		nextLink       string
		want           bool
	}{
		{0, 100, "", false},
		{0, 100, "next", false}, // an empty page ends the listing whatever the link says
		{40, 100, "", false},
		{40, 100, "next", true},
		{100, 100, "", true},
		{100, 100, "next", true},
	} {
		if got := morePages(tc.pageLen, tc.limit, tc.nextLink); got != tc.want {
			t.Errorf("morePages(%d, %d, %q) = %v, want %v", tc.pageLen, tc.limit, tc.nextLink, got, tc.want)
		}
	}
}

// The Users list, even with ExtendedDetails, leaves out enableUser, suspended
// and distinguishedName. Users missing them are completed from
// GET /API/Users/{id}; users the list already describes fully are not
// fetched again.
func TestListUsersFetchesStatusTheListLeavesOut(t *testing.T) {
	details := map[string]map[string]interface{}{
		"1": {"id": 1, "username": "ldap-user", "source": "LDAP", "enableUser": true, "suspended": false,
			"distinguishedName": "CN=ldap-user,OU=Users,DC=corp,DC=local"},
		"2": {"id": 2, "username": "suspended-user", "source": "CyberArk", "enableUser": true, "suspended": true},
		"3": {"id": 3, "username": "disabled-user", "source": "CyberArk", "enableUser": false, "suspended": false},
	}
	var detailCalls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/PasswordVault/API/Users" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"Users": []map[string]interface{}{
				{"id": 1, "username": "ldap-user", "source": "LDAP"},
				{"id": 2, "username": "suspended-user", "source": "CyberArk"},
				{"id": 3, "username": "disabled-user", "source": "CyberArk"},
				{"id": 4, "username": "local-user", "source": "CyberArk", "enableUser": true, "suspended": false},
			}})
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/PasswordVault/API/Users/")
		detailCalls = append(detailCalls, id)
		d, ok := details[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(d)
	}))
	defer server.Close()

	client := testClient(server.URL)
	client.UserEnrichmentWorkers = 1

	users, err := client.ListUsers(nil)
	if err != nil {
		t.Fatalf("ListUsers returned error: %v", err)
	}
	if len(users) != 4 {
		t.Fatalf("expected 4 users, got %d", len(users))
	}
	want := []struct {
		name               string
		enabled, suspended bool
		dn                 string
	}{
		{"ldap-user", true, false, "CN=ldap-user,OU=Users,DC=corp,DC=local"},
		{"suspended-user", true, true, ""},
		{"disabled-user", false, false, ""},
		{"local-user", true, false, ""},
	}
	for i, w := range want {
		u := users[i]
		if u.Username != w.name {
			t.Fatalf("user %d is %q, want %q", i, u.Username, w.name)
		}
		if u.Enabled == nil || *u.Enabled != w.enabled {
			t.Errorf("%s: enabled = %v, want %v", w.name, u.Enabled, w.enabled)
		}
		if u.Suspended == nil || *u.Suspended != w.suspended {
			t.Errorf("%s: suspended = %v, want %v", w.name, u.Suspended, w.suspended)
		}
		if u.UserDN != w.dn {
			t.Errorf("%s: DN = %q, want %q", w.name, u.UserDN, w.dn)
		}
	}
	if !reflect.DeepEqual(detailCalls, []string{"1", "2", "3"}) {
		t.Errorf("details fetched for %v, want only the users the list left incomplete [1 2 3]", detailCalls)
	}
}
