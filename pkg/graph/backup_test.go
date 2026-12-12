package graph

import (
	"strings"
	"testing"
	"time"

	"github.com/jazofra/CyberArkHound/pkg/models"
)

// backupVault has two safes. "Backup Users" holds backupSafe on Prod, an
// expired membership holds it on Dev, and the backup user holds the Backup
// All Safes authorization (in its display form) as well as group membership.
func backupVault() BuildInput {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	return BuildInput{
		Now:     now,
		PVWATag: "PVWA",
		Users: []models.User{
			{Username: "Backup", VaultAuthorization: []interface{}{"Backup All Safes", "AuditUsers"}},
			{Username: "replicator", VaultAuthorization: []interface{}{"BackupAllSafes"}},
			{Username: "auditor", VaultAuthorization: []interface{}{"AuditUsers"}},
			{Username: "former"},
		},
		Groups: []models.Group{{GroupName: "Backup Users"}},
		Safes: []models.Safe{
			{SafeName: "Prod", SafeUrlId: "Prod", ManagingCPM: "PasswordManager"},
			{SafeName: "Dev", SafeUrlId: "Dev", ManagingCPM: "PasswordManager"},
		},
		SafeMembers: []models.SafeMember{
			{MemberName: "Backup Users", MemberType: "Group", SafeName: "Prod",
				Permissions: map[string]interface{}{"backupSafe": true, "listAccounts": true}},
			{MemberName: "former", MemberType: "User", SafeName: "Dev",
				MembershipExpirationDate: float64(now.Add(-time.Hour).Unix()),
				Permissions:              map[string]interface{}{"backupSafe": true}},
			{MemberName: "auditor", MemberType: "User", SafeName: "Dev",
				Permissions: map[string]interface{}{"backupSafe": false, "listAccounts": true}},
		},
	}
}

func TestCanBackupEdges(t *testing.T) {
	og, err := BuildOpenGraph(backupVault(), quietLogger())
	if err != nil {
		t.Fatal(err)
	}

	type key struct{ start, end, source string }
	got := make(map[key]bool)
	for _, e := range edgesOfKind(og, "CyberArk_CanBackup") {
		got[key{e.Start.Value, e.End.Value, stringProp(e.Props, "source")}] = true
	}
	want := map[key]bool{
		{"CAGROUP-BACKUP USERS-PVWA", "CASAFE-PROD-PVWA", "safeMember"}:      true,
		{"CAUSER-BACKUP-PVWA", "CASAFE-PROD-PVWA", "vaultAuthorization"}:     true,
		{"CAUSER-BACKUP-PVWA", "CASAFE-DEV-PVWA", "vaultAuthorization"}:      true,
		{"CAUSER-REPLICATOR-PVWA", "CASAFE-PROD-PVWA", "vaultAuthorization"}: true,
		{"CAUSER-REPLICATOR-PVWA", "CASAFE-DEV-PVWA", "vaultAuthorization"}:  true,
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing CyberArk_CanBackup edge %+v", k)
		}
	}
	// No edge for the expired membership, nor for a permission set to false.
	for k := range got {
		if !want[k] {
			t.Errorf("unexpected CyberArk_CanBackup edge %+v", k)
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
	// One object per principal, however many safes it can back up.
	ids := findingObjectIDs(f)
	for _, id := range []string{"CAGROUP-BACKUP USERS-PVWA", "CAUSER-BACKUP-PVWA", "CAUSER-REPLICATOR-PVWA"} {
		if _, ok := ids[id]; !ok {
			t.Errorf("BACKUP_PATH_EXPOSURE is missing %s: %+v", id, f.Objects)
		}
	}
	if f.Count != 3 {
		t.Errorf("BACKUP_PATH_EXPOSURE count = %d, want 3: %+v", f.Count, f.Objects)
	}
	if f.Objects[0].Name == "" {
		t.Errorf("objects should carry names: %+v", f.Objects)
	}
}

func TestBackupAllSafesWithoutSafes(t *testing.T) {
	og, _ := BuildOpenGraph(BuildInput{
		PVWATag: "PVWA",
		Users:   []models.User{{Username: "replicator", VaultAuthorization: []interface{}{"BackupAllSafes"}}},
	}, quietLogger())
	if n := len(edgesOfKind(og, "CyberArk_CanBackup")); n != 0 {
		t.Errorf("got %d CyberArk_CanBackup edges with no safes collected", n)
	}
}
