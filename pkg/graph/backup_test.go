package graph

import (
	"strings"
	"testing"
	"time"

	"github.com/jazofra/CyberArkHound/pkg/models"
)

// backupVault has three safes and checks CyberArk's rule that a backup needs
// both the Backup All Safes authorization and backupSafe on the safe:
//   - Backup holds the authorization (display form) and gets backupSafe on
//     Prod through Backup Users, and on Ops through a nested group.
//   - replicator holds the authorization (API form) and backupSafe on Dev
//     directly, plus Prod through Backup Users.
//   - operator is in Backup Users but lacks the authorization: no edge.
//   - authOnly holds the authorization but no backupSafe anywhere: no edge.
//   - former's backupSafe membership on Dev has expired.
func backupVault() BuildInput {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	backup := map[string]interface{}{"backupSafe": true, "listAccounts": true}
	return BuildInput{
		Now:     now,
		PVWATag: "PVWA",
		Users: []models.User{
			{Username: "Backup", VaultAuthorization: []interface{}{"Backup All Safes", "AuditUsers"},
				GroupsMembership: []models.UserGroupMembership{{GroupName: "Backup Users"}, {GroupName: "Nested Inner"}}},
			{Username: "replicator", VaultAuthorization: []interface{}{"BackupAllSafes"}},
			{Username: "operator", VaultAuthorization: []interface{}{"AuditUsers"}},
			{Username: "authOnly", VaultAuthorization: []interface{}{"BackupAllSafes"}},
			{Username: "former", VaultAuthorization: []interface{}{"BackupAllSafes"}},
		},
		Groups: []models.Group{
			{GroupName: "Backup Users", Members: []models.GroupMember{
				{MemberName: "replicator", MemberType: "User"}, {MemberName: "operator", MemberType: "User"}}},
			{GroupName: "Nested Inner"},
			{GroupName: "Nested Outer", Members: []models.GroupMember{{MemberName: "Nested Inner", MemberType: "Group"}}},
		},
		Safes: []models.Safe{
			{SafeName: "Prod", SafeUrlId: "Prod", ManagingCPM: "PasswordManager"},
			{SafeName: "Dev", SafeUrlId: "Dev", ManagingCPM: "PasswordManager"},
			{SafeName: "Ops", SafeUrlId: "Ops", ManagingCPM: "PasswordManager"},
		},
		SafeMembers: []models.SafeMember{
			{MemberName: "Backup Users", MemberType: "Group", SafeName: "Prod", Permissions: backup},
			{MemberName: "Nested Outer", MemberType: "Group", SafeName: "Ops", Permissions: backup},
			{MemberName: "replicator", MemberType: "User", SafeName: "Dev", Permissions: backup},
			{MemberName: "former", MemberType: "User", SafeName: "Dev",
				MembershipExpirationDate: float64(now.Add(-time.Hour).Unix()), Permissions: backup},
			{MemberName: "authOnly", MemberType: "User", SafeName: "Dev",
				Permissions: map[string]interface{}{"backupSafe": false, "listAccounts": true}},
		},
	}
}

func TestCanBackupRequiresAuthorizationAndSafePermission(t *testing.T) {
	og, err := BuildOpenGraph(backupVault(), quietLogger())
	if err != nil {
		t.Fatal(err)
	}

	type key struct{ start, end string }
	got := make(map[key]*Edge)
	for _, e := range edgesOfKind(og, "CyberArk_CanBackup") {
		got[key{e.Start.Value, e.End.Value}] = e
	}
	want := map[key]struct {
		direct bool
		via    string
	}{
		{"CAUSER-BACKUP-PVWA", "CASAFE-PROD-PVWA"}:     {false, "Backup Users"},
		{"CAUSER-BACKUP-PVWA", "CASAFE-OPS-PVWA"}:      {false, "Nested Outer"},
		{"CAUSER-REPLICATOR-PVWA", "CASAFE-PROD-PVWA"}: {false, "Backup Users"},
		{"CAUSER-REPLICATOR-PVWA", "CASAFE-DEV-PVWA"}:  {true, ""},
	}
	for k, w := range want {
		e := got[k]
		if e == nil {
			t.Errorf("missing CyberArk_CanBackup edge %+v", k)
			continue
		}
		if boolProp(e.Props, "direct") != w.direct {
			t.Errorf("%+v direct = %v, want %v", k, e.Props["direct"], w.direct)
		}
		via, _ := e.Props["viaGroups"].([]string)
		if strings.Join(via, ",") != w.via {
			t.Errorf("%+v viaGroups = %v, want %q", k, via, w.via)
		}
	}
	// No edge for operator (no authorization), authOnly (no safe
	// permission), former (expired membership), or for any group.
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected CyberArk_CanBackup edge %+v", k)
		}
	}

	for user, want := range map[string]bool{"BACKUP": true, "REPLICATOR": true, "AUTHONLY": true, "OPERATOR": false} {
		if got := boolProp(og.Nodes["CAUSER-"+user+"-PVWA"].Properties, "backupAllSafes"); got != want {
			t.Errorf("%s backupAllSafes = %v, want %v", user, got, want)
		}
	}

	// The permission is also recorded on the principal's safePermissions,
	// which the export stores as a JSON string.
	perms, _ := og.Nodes["CAGROUP-BACKUP USERS-PVWA"].Properties["safePermissions"].(string)
	if !strings.Contains(perms, `"canBackupSafe":true`) {
		t.Errorf("safePermissions = %s, want canBackupSafe=true", perms)
	}
}

func TestCanBackupNotTraversable(t *testing.T) {
	if EdgeTraversability["CyberArk_CanBackup"] {
		t.Error("CyberArk_CanBackup must not be traversable: the copy stays encrypted without the Vault's key material")
	}
}

func TestBackupPathExposureFinding(t *testing.T) {
	og, _ := BuildOpenGraph(backupVault(), quietLogger())
	f := findingByID(ComputeFindings(og), "BACKUP_PATH_EXPOSURE")
	if f == nil {
		t.Fatal("expected a BACKUP_PATH_EXPOSURE finding")
	}
	// One object per user, however many safes it can back up.
	ids := findingObjectIDs(f)
	if f.Count != 2 || len(ids) != 2 {
		t.Fatalf("BACKUP_PATH_EXPOSURE = %+v, want Backup and replicator", f.Objects)
	}
	for _, id := range []string{"CAUSER-BACKUP-PVWA", "CAUSER-REPLICATOR-PVWA"} {
		if _, ok := ids[id]; !ok {
			t.Errorf("BACKUP_PATH_EXPOSURE is missing %s: %+v", id, f.Objects)
		}
	}
	if f.Objects[0].Name == "" {
		t.Errorf("objects should carry names: %+v", f.Objects)
	}
}

func TestBackupMembershipCycleTerminates(t *testing.T) {
	og, _ := BuildOpenGraph(BuildInput{
		PVWATag: "PVWA",
		Users: []models.User{{Username: "u", VaultAuthorization: []interface{}{"BackupAllSafes"},
			GroupsMembership: []models.UserGroupMembership{{GroupName: "A"}}}},
		Groups: []models.Group{
			{GroupName: "A", Members: []models.GroupMember{{MemberName: "B", MemberType: "Group"}}},
			{GroupName: "B", Members: []models.GroupMember{{MemberName: "A", MemberType: "Group"}}},
		},
		Safes: []models.Safe{{SafeName: "S", SafeUrlId: "S"}},
		SafeMembers: []models.SafeMember{{MemberName: "B", MemberType: "Group", SafeName: "S",
			Permissions: map[string]interface{}{"backupSafe": true}}},
	}, quietLogger())
	if n := len(edgesOfKind(og, "CyberArk_CanBackup")); n != 1 {
		t.Errorf("got %d CyberArk_CanBackup edges through a membership cycle, want 1", n)
	}
}
