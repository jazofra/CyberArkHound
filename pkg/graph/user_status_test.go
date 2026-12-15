package graph

import (
	"testing"

	"github.com/jazofra/CyberArkHound/pkg/models"
)

// User nodes carry the enabled, suspended and LDAP-sync state PVWA
// reported, and leave enabled/suspended off when PVWA did not report them.
func TestUserNodeStatusFlags(t *testing.T) {
	og, err := BuildOpenGraph(BuildInput{
		PVWATag: "T",
		Users: []models.User{
			{Username: "ldap", Source: "LDAP", Enabled: models.Bool(true), Suspended: models.Bool(false),
				UserDN: "CN=ldap,OU=Users,DC=corp,DC=local"},
			{Username: "suspended", Source: "CyberArk", Enabled: models.Bool(true), Suspended: models.Bool(true)},
			{Username: "disabled", Source: "CyberArk", Enabled: models.Bool(false), Suspended: models.Bool(false)},
			{Username: "local", Source: "CyberArk", Enabled: models.Bool(true), Suspended: models.Bool(false)},
			{Username: "dnonly", Enabled: models.Bool(true), UserDN: "CN=dnonly,DC=corp,DC=local"},
			{Username: "unknown", Source: "CyberArk"},
		},
	}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		id                 string
		enabled, suspended interface{}
		ldap               bool
	}{
		{"CAUSER-LDAP-T", true, false, true},
		{"CAUSER-SUSPENDED-T", true, true, false},
		{"CAUSER-DISABLED-T", false, false, false},
		{"CAUSER-LOCAL-T", true, false, false},
		{"CAUSER-DNONLY-T", true, nil, true},
		{"CAUSER-UNKNOWN-T", nil, nil, false},
	}
	for _, tt := range tests {
		n := og.Nodes[tt.id]
		if n == nil {
			t.Errorf("node %s missing", tt.id)
			continue
		}
		if got := n.Properties["enabled"]; got != tt.enabled {
			t.Errorf("%s: enabled = %v, want %v", tt.id, got, tt.enabled)
		}
		if got := n.Properties["suspended"]; got != tt.suspended {
			t.Errorf("%s: suspended = %v, want %v", tt.id, got, tt.suspended)
		}
		if got := n.Properties["isLDAPSynced"]; got != tt.ldap {
			t.Errorf("%s: isLDAPSynced = %v, want %v", tt.id, got, tt.ldap)
		}
	}
}
