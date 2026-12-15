package models

import (
	"encoding/json"
	"testing"
)

func TestUserUnmarshalPVWAFieldNames(t *testing.T) {
	var u User
	if err := json.Unmarshal([]byte(`{"username":"jdoe","enableUser":true,"suspended":true,
		"distinguishedName":"CN=jdoe,DC=corp,DC=local"}`), &u); err != nil {
		t.Fatal(err)
	}
	if u.Enabled == nil || !*u.Enabled {
		t.Errorf("enableUser not decoded: %v", u.Enabled)
	}
	if u.Suspended == nil || !*u.Suspended {
		t.Errorf("suspended not decoded: %v", u.Suspended)
	}
	if u.UserDN != "CN=jdoe,DC=corp,DC=local" {
		t.Errorf("distinguishedName not decoded: %q", u.UserDN)
	}
}

func TestUserUnmarshalMissingStatusIsUnknown(t *testing.T) {
	var u User
	if err := json.Unmarshal([]byte(`{"username":"jdoe","source":"LDAP"}`), &u); err != nil {
		t.Fatal(err)
	}
	if u.Enabled != nil || u.Suspended != nil || u.StatusReported() {
		t.Errorf("absent flags must stay unknown, got enabled=%v suspended=%v", u.Enabled, u.Suspended)
	}
}

// Snapshots written by earlier releases used userDN, and "enabled": false
// for every user because PVWA never sends that key; it must not read as
// disabled.
func TestUserUnmarshalLegacySnapshotFields(t *testing.T) {
	var u User
	if err := json.Unmarshal([]byte(`{"username":"jdoe","enabled":false,"suspended":false,"userDN":"CN=jdoe,DC=corp,DC=local"}`), &u); err != nil {
		t.Fatal(err)
	}
	if u.UserDN != "CN=jdoe,DC=corp,DC=local" {
		t.Errorf("legacy userDN not decoded: %q", u.UserDN)
	}
	if u.Enabled != nil {
		t.Errorf("legacy enabled must be ignored, got %v", *u.Enabled)
	}
}

func TestUserRoundTrip(t *testing.T) {
	in := User{Username: "jdoe", Enabled: Bool(false), Suspended: Bool(true), UserDN: "CN=jdoe,DC=corp,DC=local"}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out User
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Enabled == nil || *out.Enabled || out.Suspended == nil || !*out.Suspended || out.UserDN != in.UserDN {
		t.Errorf("round trip lost flags: %s -> %+v", b, out)
	}
}
