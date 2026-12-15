package graph

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/jazofra/CyberArkHound/pkg/models"
	"github.com/sirupsen/logrus"
)

// BuildInput bundles all inputs to BuildOpenGraph. Grouping them into a struct
// keeps call sites self-documenting and lets new data sources be added without
// breaking every caller's positional argument list.
type BuildInput struct {
	Users                     []models.User
	Groups                    []models.Group
	Safes                     []models.Safe
	SafeMembers               []models.SafeMember
	Accounts                  []models.Account
	TargetDomains             []string
	ParseSAMAccountNameFromDN bool
	PVWATag                   string
	AccountActivities         map[string][]models.AccountActivity
	Platforms                 []models.Platform
	PlatformConnectors        map[string][]string
	TargetPlatforms           []models.TargetPlatform
	LinkedAccounts            map[string][]models.LinkedAccount
	PSMServers                []models.PSMServer
	ConnectionComponents      []models.ConnectionComponent
	Applications              []models.Application
	// Now is the reference time for deciding whether a safe membership has
	// expired. The zero value means time.Now().
	Now time.Time
}

// reconcileManager is a principal able to introduce or control accounts in a
// safe, with the account-management permissions it holds there.
type reconcileManager struct {
	nodeID string
	perms  []string
}

// builder holds the state shared by the passes that turn a collection into a
// graph. Each pass adds one kind of object and the indexes later passes need,
// so the passes run in a fixed order (see BuildOpenGraph).
type builder struct {
	in            BuildInput
	og            *OpenGraph
	logger        *logrus.Logger
	debug         bool
	pvwaTag       string
	now           time.Time
	targetDomains []string

	// referenced records the kind and display name behind node IDs built for
	// objects that may never be collected themselves — a safe member missing
	// from the user list, a linked account in a safe the collector cannot see —
	// so typed placeholder nodes can be created for them at the end.
	referenced map[string]nodeRef

	usersByUsername map[string]string
	groupsByName    map[string]string
	safesByName     map[string]string

	// memberships records every (member, group) pair already linked, because
	// CyberArk_MemberOf edges come from two sources — each user's own
	// groupsMembership and each group's member list — and the edge must be
	// emitted once whichever source reports it.
	memberships map[[2]string]bool

	platformsByID             map[string]string // platformID (as given and lower-cased) -> platformNodeID
	platformDualControl       map[string]bool   // platformID (lowercase) -> requireDualControlPasswordAccessApproval
	platformSessionMonitoring map[string]bool   // platformID (lowercase) -> requirePrivilegedSessionMonitoringAndIsolation
	platformSessionRecording  map[string]bool   // platformID (lowercase) -> recordAndSaveSessionActivity
	platformPSMServerID       map[string]string // platformID (lowercase) -> PSMServerID
	// platformID (lowercase) -> ordered linked-account types as defined by the
	// platform. Position is significant: index 0 corresponds to ExtraPass1,
	// index 1 to ExtraPass2, and so on. Used to resolve the real type name of a
	// platform-defined "additional" linked account (e.g. a Unix JumpAccount or a
	// Cisco EnablePassword) instead of guessing from the ExtraPassID alone.
	platformLinkedTypes map[string][]models.PlatformLinkedAccountType

	accountsBySafe    map[string][]string // safeName -> []accountNodeIDs
	accountsByID      map[string]string   // accountID -> accountNodeID
	accountPlatformID map[string]string   // accountNodeID -> platformID (lowercase)
	accountIDToSafe   map[string]string   // accountID -> safeName (for reconcile-hijack mapping)

	applicationsByName map[string]string   // lowercase AppID -> appNodeID
	appIsUnrestricted  map[string]bool     // lowercase AppID -> no auth restrictions at all
	appAllowedMachines map[string][]string // lowercase AppID -> allowed machines/IPs
	appIsDefaultCCP    map[string]bool     // lowercase AppID -> is the default AIMWebService app

	// safeManagers lists, per safe, the principals who can introduce or control
	// accounts in it. These are the candidates for reconcile-account hijack: with
	// addAccounts/manageSafe on a safe whose platform has a reconcile account, a
	// principal can create or redirect an account so the CPM uses the
	// (privileged) reconcile account against a target of their choosing
	// (Nigmatullin, SO-CON 2026).
	safeManagers map[string][]reconcileManager

	// backupSafeGrants lists, per principal (user or group node ID), the safes
	// on which a current membership grants the backupSafe permission.
	backupSafeGrants map[string][]string
}

func newBuilder(in BuildInput, logger *logrus.Logger) *builder {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	pvwaTag := in.PVWATag
	if pvwaTag == "" {
		pvwaTag = "PVWA"
	}
	return &builder{
		in:            in,
		og:            NewOpenGraph(logger),
		logger:        logger,
		debug:         logger.IsLevelEnabled(logrus.DebugLevel),
		pvwaTag:       pvwaTag,
		now:           now,
		targetDomains: NormalizeDomains(in.TargetDomains),

		referenced:                make(map[string]nodeRef),
		usersByUsername:           make(map[string]string),
		groupsByName:              make(map[string]string),
		safesByName:               make(map[string]string),
		memberships:               make(map[[2]string]bool),
		platformsByID:             make(map[string]string),
		platformDualControl:       make(map[string]bool),
		platformSessionMonitoring: make(map[string]bool),
		platformSessionRecording:  make(map[string]bool),
		platformPSMServerID:       make(map[string]string),
		platformLinkedTypes:       make(map[string][]models.PlatformLinkedAccountType),
		accountsBySafe:            make(map[string][]string),
		accountsByID:              make(map[string]string),
		accountPlatformID:         make(map[string]string),
		accountIDToSafe:           make(map[string]string),
		applicationsByName:        make(map[string]string),
		appIsUnrestricted:         make(map[string]bool),
		appAllowedMachines:        make(map[string][]string),
		appIsDefaultCCP:           make(map[string]bool),
		safeManagers:              make(map[string][]reconcileManager),
		backupSafeGrants:          make(map[string][]string),
	}
}

// BuildOpenGraph converts CyberArk API data into BloodHound OpenGraph format.
func BuildOpenGraph(in BuildInput, logger *logrus.Logger) (*OpenGraph, error) {
	b := newBuilder(in, logger)
	if b.debug {
		logger.Debugf("Building OpenGraph (users=%d groups=%d safes=%d accounts=%d platforms=%d)",
			len(in.Users), len(in.Groups), len(in.Safes), len(in.Accounts), len(in.Platforms))
	}

	// The order matters: each pass uses the indexes built by earlier ones.
	b.addUsers()
	b.addGroups()
	b.addSafes()
	b.addPlatforms()
	b.addTargetPlatforms()
	b.addAccounts()
	b.addApplications()
	b.addSafeMembers()
	b.addBackupAuthorizations()
	b.addAccountActivities()
	b.addLinkedAccounts()
	b.addPSMServers()
	b.addConnectionComponents()
	b.addPlaceholders()
	b.addInstance()

	if b.debug {
		logger.Debugf("Graph build complete: nodes=%d internal_edges=%d external_edges=%d",
			len(b.og.Nodes), len(b.og.InternalEdges), len(b.og.ExternalEdges))
	}
	return b.og, nil
}

// progressInterval returns how many items are processed between progress
// messages: info at the default log level, debug at debug level, and a single
// message at the end when info logging is off.
func (b *builder) progressInterval(total, info, debug int) int {
	switch {
	case !b.logger.IsLevelEnabled(logrus.InfoLevel):
		return max(total, 1)
	case b.debug:
		return debug
	default:
		return info
	}
}

// ref returns the node ID for an object referenced by name, and remembers its
// kind and display name in case the object itself is never collected.
func (b *builder) ref(kind, prefix, key, name string) string {
	id := strings.ToUpper(fmt.Sprintf("%s-%s-%s", prefix, key, b.pvwaTag))
	if _, seen := b.referenced[id]; !seen {
		if name == "" {
			name = key
		}
		b.referenced[id] = nodeRef{kind: kind, name: name}
	}
	return id
}

// addMemberOf links a member to a group once, whichever source reports it.
func (b *builder) addMemberOf(memberNodeID, groupNodeID, source string) {
	key := [2]string{memberNodeID, groupNodeID}
	if b.memberships[key] {
		return
	}
	b.memberships[key] = true
	b.og.AddEdge("CyberArk_MemberOf", memberNodeID, groupNodeID,
		"id", "id", map[string]interface{}{"source": source}, false)
}

// addUsers creates the user nodes, their group memberships and the edges
// from the AD users they are synced from.
func (b *builder) addUsers() {
	og, logger, pvwaTag, users := b.og, b.logger, b.pvwaTag, b.in.Users
	usersByUsername, ref, addMemberOf := b.usersByUsername, b.ref, b.addMemberOf
	parseSAMAccountNameFromDN := b.in.ParseSAMAccountNameFromDN
	userInterval := b.progressInterval(len(users), 50, 10)

	logger.Infof("Processing %d users...", len(users))
	for idx, u := range users {
		if (idx+1)%userInterval == 0 || idx+1 == len(users) {
			logger.Infof("  Processed %d/%d users (%.1f%%)", idx+1, len(users), float64(idx+1)/float64(len(users))*100)
		}

		if u.Username == "" {
			continue
		}

		source := strings.ToLower(u.Source)
		isLDAP := strings.Contains(source, "ldap") || u.UserDN != ""

		caNodeID := strings.ToUpper(fmt.Sprintf("causer-%s-%s", u.Username, pvwaTag))

		// Serialize vault authorization if complex
		var vaultAuthSerialized interface{} = u.VaultAuthorization
		if len(u.VaultAuthorization) > 0 {
			if _, ok := u.VaultAuthorization[0].(map[string]interface{}); ok {
				// Complex structure, serialize
				vaultAuthSerialized = SanitizeProperties(map[string]interface{}{"auth": u.VaultAuthorization})["auth"]
			}
		}

		// Create user node
		props := map[string]interface{}{
			"id":                           caNodeID,
			"name":                         u.Username,
			"userId":                       models.IDString(u.ID),
			"isLDAPSynced":                 isLDAP,
			"distinguishedName":            u.UserDN,
			"authorizedInterfaces":         u.AuthorizedInterfaces,
			"componentUser":                u.ComponentUser,
			"source":                       source,
			"userType":                     u.UserType,
			"location":                     u.Location,
			"vaultAuthorization":           vaultAuthSerialized,
			"allowedAuthenticationMethods": u.AllowedAuthenticationMethods,
			"firstName":                    u.PersonalDetails.FirstName,
			"middleName":                   u.PersonalDetails.MiddleName,
			"lastName":                     u.PersonalDetails.LastName,
			"email":                        u.PersonalDetails.Email,
			"businessEmail":                u.PersonalDetails.BusinessEmail,
			"homeEmail":                    u.PersonalDetails.HomeEmail,
			"businessPhone":                u.PersonalDetails.BusinessPhone,
			"homePhone":                    u.PersonalDetails.HomePhone,
			"mobilePhone":                  u.PersonalDetails.MobilePhone,
			"faxNumber":                    u.PersonalDetails.FaxNumber,
			"street":                       u.PersonalDetails.Street,
			"city":                         u.PersonalDetails.City,
			"state":                        u.PersonalDetails.State,
			"zip":                          u.PersonalDetails.Zip,
			"country":                      u.PersonalDetails.Country,
			"title":                        u.PersonalDetails.Title,
			"organization":                 u.PersonalDetails.Organization,
			"department":                   u.PersonalDetails.Department,
			"profession":                   u.PersonalDetails.Profession,
			"safePermissions":              []interface{}{}, // Will be populated later
		}

		// enabled/suspended are set only when PVWA reported them: a user
		// whose details could not be fetched is unknown, not disabled.
		if u.Enabled != nil {
			props["enabled"] = *u.Enabled
		}
		if u.Suspended != nil {
			props["suspended"] = *u.Suspended
		}

		// Extract group membership
		groupNames := make([]string, 0, len(u.GroupsMembership))
		for _, gm := range u.GroupsMembership {
			if gm.GroupName != "" {
				groupNames = append(groupNames, gm.GroupName)
			}
		}
		props["groupsMembership"] = groupNames

		og.MergeNode(&Node{
			ID:         caNodeID,
			Kinds:      []string{"CyberArk_User", "CyberArkBase"},
			Properties: SanitizeProperties(props),
		})

		// Track user
		usersByUsername[u.Username] = caNodeID

		// Add MemberOf edges
		for _, gm := range u.GroupsMembership {
			if gm.GroupName != "" {
				addMemberOf(caNodeID, ref("CyberArk_Group", "cagroup", gm.GroupName, ""), "userDetails")
			}
		}

		// Add CyberArk_SyncsToUser edge if LDAP synced
		if isLDAP && u.UserDN != "" {
			domain := ParseDomainFromDN(u.UserDN)
			if domain != "" {
				adKey := adAccountName(u.Username)
				if parseSAMAccountNameFromDN {
					if sam := ParseSAMAccountNameFromDN(u.UserDN); sam != "" {
						adKey = sam
					}
				}

				adUserName := fmt.Sprintf("%s@%s", strings.ToUpper(adKey), strings.ToUpper(domain))
				og.AddEdge("CyberArk_SyncsToUser", adUserName, caNodeID,
					"name", "id", map[string]interface{}{
						"inferred": true,
						"source":   "LDAP",
						"domain":   domain,
						"userDN":   u.UserDN,
						"adKey":    adKey,
					}, true)
			}
		}
	}
}

// addGroups creates the group nodes, the memberships their member lists
// report and the edges from the AD groups they are synced from.
func (b *builder) addGroups() {
	og, logger, pvwaTag, groups := b.og, b.logger, b.pvwaTag, b.in.Groups
	usersByUsername, groupsByName, ref, addMemberOf := b.usersByUsername, b.groupsByName, b.ref, b.addMemberOf
	groupInterval := b.progressInterval(len(groups), 50, 10)

	logger.Infof("Processing %d groups...", len(groups))
	for idx, g := range groups {
		if (idx+1)%groupInterval == 0 || idx+1 == len(groups) {
			logger.Infof("  Processed %d/%d groups (%.1f%%)", idx+1, len(groups), float64(idx+1)/float64(len(groups))*100)
		}

		groupID := models.IDString(g.ID)
		groupName := g.GroupName
		if groupName == "" {
			groupName = groupID
		}
		if groupName == "" {
			continue
		}

		caGroupID := strings.ToUpper(fmt.Sprintf("cagroup-%s-%s", groupName, pvwaTag))
		isDirectorySynced := g.Directory != "" || g.DN != ""

		// Extract members
		memberNames := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			memberName := m.MemberName
			if memberName == "" {
				memberName = m.Username
			}
			if memberName != "" {
				memberNames = append(memberNames, memberName)
			}
		}

		props := map[string]interface{}{
			"id":                caGroupID,
			"name":              groupName,
			"groupId":           groupID,
			"groupType":         g.GroupType,
			"isDirectorySynced": isDirectorySynced,
			"directory":         g.Directory,
			"distinguishedName": g.DN,
			"location":          g.Location,
			"description":       g.Description,
			"memberCount":       len(memberNames),
			"members":           memberNames,
			"safePermissions":   []interface{}{}, // Will be populated later
		}

		og.MergeNode(&Node{
			ID:         caGroupID,
			Kinds:      []string{"CyberArk_Group", "CyberArkBase"},
			Properties: SanitizeProperties(props),
		})

		// Track group
		groupsByName[groupName] = caGroupID

		// Add MemberOf edges from the group's own member list. This covers
		// users whose details (and so groupsMembership) could not be fetched.
		for _, m := range g.Members {
			memberName := m.MemberName
			if memberName == "" {
				memberName = m.Username
			}
			if memberName == "" {
				continue
			}
			var memberNodeID string
			if strings.EqualFold(m.MemberType, "group") {
				memberNodeID = ref("CyberArk_Group", "cagroup", memberName, "")
			} else if id := usersByUsername[memberName]; id != "" {
				memberNodeID = id
			} else {
				memberNodeID = ref("CyberArk_User", "causer", memberName, "")
			}
			addMemberOf(memberNodeID, caGroupID, "groupMembers")
		}

		// Add CyberArk_SyncsToGroup edge if directory synced
		if isDirectorySynced && g.DN != "" {
			domain := ParseDomainFromDN(g.DN)
			if domain != "" {
				adGroupName := fmt.Sprintf("%s@%s", strings.ToUpper(groupName), strings.ToUpper(domain))
				og.AddEdge("CyberArk_SyncsToGroup", adGroupName, caGroupID,
					"name", "id", map[string]interface{}{
						"inferred": true,
						"source":   "LDAP",
						"domain":   domain,
						"groupDN":  g.DN,
					}, true)
			}
		}
	}
}

// addSafes creates the safe nodes with their creator and managing CPM.
func (b *builder) addSafes() {
	og, logger, pvwaTag, safes := b.og, b.logger, b.pvwaTag, b.in.Safes
	usersByUsername, safesByName, ref := b.usersByUsername, b.safesByName, b.ref
	safeInterval := b.progressInterval(len(safes), 20, 5)

	logger.Infof("Processing %d safes...", len(safes))
	for idx, s := range safes {
		if (idx+1)%safeInterval == 0 || idx+1 == len(safes) {
			logger.Infof("  Processed %d/%d safes (%.1f%%)", idx+1, len(safes), float64(idx+1)/float64(len(safes))*100)
		}

		if s.SafeName == "" {
			continue
		}

		safeNodeID := strings.ToUpper(fmt.Sprintf("casafe-%s-%s", s.SafeName, pvwaTag))

		props := map[string]interface{}{
			"id":                        safeNodeID,
			"name":                      s.SafeName,
			"safeName":                  s.SafeName,
			"safeUrlId":                 s.SafeUrlId,
			"safeNumber":                s.SafeNumber,
			"description":               s.Description,
			"location":                  s.Location,
			"creator":                   s.Creator.Name,
			"olacEnabled":               s.OlacEnabled,
			"managingCPM":               s.ManagingCPM,
			"numberOfVersionsRetention": s.NumberOfVersionsRetention,
			"numberOfDaysRetention":     s.NumberOfDaysRetention,
			"autoPurgeEnabled":          s.AutoPurgeEnabled,
			"creationTime":              s.CreationTime,
			"lastModificationTime":      s.LastModificationTime,
			"isExpiredMembershipEnable": s.IsExpiredMembershipEnable,
		}

		og.MergeNode(&Node{
			ID:         safeNodeID,
			Kinds:      []string{"CyberArk_Safe", "CyberArkBase"},
			Properties: SanitizeProperties(props),
		})

		safesByName[strings.ToLower(s.SafeName)] = safeNodeID

		// CyberArk_Created edge (User → Safe) — safe creator relationship
		if s.Creator.Name != "" {
			creatorNodeID := usersByUsername[s.Creator.Name]
			if creatorNodeID == "" {
				creatorNodeID = ref("CyberArk_User", "causer", s.Creator.Name, "")
			}
			og.AddEdge("CyberArk_Created", creatorNodeID, safeNodeID,
				"id", "id", map[string]interface{}{
					"creatorId": s.Creator.ID,
				}, false)
		}

		// CyberArk_ManagedBy edge (CPM User → Safe) — CPM management relationship
		if s.ManagingCPM != "" {
			cpmNodeID := usersByUsername[s.ManagingCPM]
			if cpmNodeID == "" {
				cpmNodeID = ref("CyberArk_User", "causer", s.ManagingCPM, "")
			}
			og.AddEdge("CyberArk_ManagedBy", cpmNodeID, safeNodeID,
				"id", "id", nil, false)
		}
	}
}

// addPlatforms creates the platform nodes from /API/Platforms and indexes
// the policy settings the account and safe-member passes need.
func (b *builder) addPlatforms() {
	og, logger, pvwaTag, platforms, platformConnectors := b.og, b.logger, b.pvwaTag, b.in.Platforms, b.in.PlatformConnectors
	platformsByID, platformDualControl := b.platformsByID, b.platformDualControl
	platformSessionMonitoring, platformSessionRecording := b.platformSessionMonitoring, b.platformSessionRecording
	platformPSMServerID, platformLinkedTypes := b.platformPSMServerID, b.platformLinkedTypes
	if len(platforms) == 0 {
		return
	}

	logger.Infof("Processing %d platforms...", len(platforms))
	for _, p := range platforms {
		pid := p.General.ID
		if pid == "" {
			pid = p.General.Name
		}
		if pid == "" {
			continue
		}
		platformNodeID := strings.ToUpper(fmt.Sprintf("caplatform-%s-%s", pid, pvwaTag))

		// Collect required and optional property names
		requiredProps := make([]string, 0, len(p.Properties.Required))
		for _, rp := range p.Properties.Required {
			requiredProps = append(requiredProps, rp.Name)
		}
		optionalProps := make([]string, 0, len(p.Properties.Optional))
		for _, op := range p.Properties.Optional {
			optionalProps = append(optionalProps, op.Name)
		}

		// Collect linked account type names
		linkedAccountTypes := make([]string, 0, len(p.LinkedAccounts))
		for _, la := range p.LinkedAccounts {
			linkedAccountTypes = append(linkedAccountTypes, la.Name)
		}

		props := map[string]interface{}{
			"id":             platformNodeID,
			"name":           p.General.Name,
			"platformId":     pid,
			"systemType":     p.General.SystemType,
			"active":         p.General.Active,
			"description":    p.General.Description,
			"platformBaseID": p.General.PlatformBaseID,
			"platformType":   p.General.PlatformType,

			// Properties
			"requiredProperties": requiredProps,
			"optionalProperties": optionalProps,

			// Linked account types defined for this platform
			"linkedAccountTypes": linkedAccountTypes,

			// Credentials management
			"allowedSafes":                          p.CredentialsManagement.AllowedSafes,
			"allowedSafesIsWildcard":                isWildcardAllowedSafes(p.CredentialsManagement.AllowedSafes),
			"allowManualChange":                     p.CredentialsManagement.AllowManualChange,
			"performPeriodicChange":                 p.CredentialsManagement.PerformPeriodicChange,
			"requirePasswordChangeEveryXDays":       p.CredentialsManagement.RequirePasswordChangeEveryXDays,
			"allowManualVerification":               p.CredentialsManagement.AllowManualVerification,
			"performPeriodicVerification":           p.CredentialsManagement.PerformPeriodicVerification,
			"requirePasswordVerificationEveryXDays": p.CredentialsManagement.RequirePasswordVerificationEveryXDays,
			"allowManualReconciliation":             p.CredentialsManagement.AllowManualReconciliation,
			"automaticReconcileWhenUnsynched":       p.CredentialsManagement.AutomaticReconcileWhenUnsynched,

			// Session management
			"requirePrivilegedSessionMonitoringAndIsolation": p.SessionManagement.RequirePrivilegedSessionMonitoringAndIsolation,
			"recordAndSaveSessionActivity":                   p.SessionManagement.RecordAndSaveSessionActivity,
			"psmServerID":                                    p.SessionManagement.PSMServerID,

			// Privileged access workflows
			"requireDualControlPasswordAccessApproval": p.PrivilegedAccessWorkflows.RequireDualControlPasswordAccessApproval,
			"enforceCheckinCheckoutExclusiveAccess":    p.PrivilegedAccessWorkflows.EnforceCheckinCheckoutExclusiveAccess,
			"enforceOnetimePasswordAccess":             p.PrivilegedAccessWorkflows.EnforceOnetimePasswordAccess,
		}

		// Add connection components if available
		if platformConnectors != nil {
			if connectors, ok := platformConnectors[pid]; ok {
				props["connectionComponents"] = connectors
			}
		}

		og.MergeNode(&Node{
			ID:         platformNodeID,
			Kinds:      []string{"CyberArk_Platform", "CyberArkBase"},
			Properties: SanitizeProperties(props),
		})

		platformsByID[pid] = platformNodeID
		platformsByID[strings.ToLower(pid)] = platformNodeID
		platformDualControl[strings.ToLower(pid)] = p.PrivilegedAccessWorkflows.RequireDualControlPasswordAccessApproval
		platformSessionMonitoring[strings.ToLower(pid)] = p.SessionManagement.RequirePrivilegedSessionMonitoringAndIsolation
		platformSessionRecording[strings.ToLower(pid)] = p.SessionManagement.RecordAndSaveSessionActivity
		if p.SessionManagement.PSMServerID != "" {
			platformPSMServerID[strings.ToLower(pid)] = p.SessionManagement.PSMServerID
		}
		if len(p.LinkedAccounts) > 0 {
			platformLinkedTypes[strings.ToLower(pid)] = p.LinkedAccounts
		}
	}
	logger.Infof("Indexed %d platform IDs for matching", len(platformsByID))
}

// addTargetPlatforms enriches platform nodes with Master Policy exception
// flags from the Targets endpoint. When /API/Platforms/ failed (e.g. HTTP 500),
// it creates fallback platform nodes from the Targets data so that
// account→platform and platform→PSMServer edges still work.
func (b *builder) addTargetPlatforms() {
	og, logger, pvwaTag, targetPlatforms := b.og, b.logger, b.pvwaTag, b.in.TargetPlatforms
	platformsByID, platformDualControl := b.platformsByID, b.platformDualControl
	platformSessionMonitoring, platformSessionRecording := b.platformSessionMonitoring, b.platformSessionRecording
	platformPSMServerID := b.platformPSMServerID
	if len(targetPlatforms) == 0 {
		return
	}

	fallbackCount := 0
	logger.Infof("Processing %d target platform exception flags...", len(targetPlatforms))
	for _, tp := range targetPlatforms {
		tpID := tp.PlatformID
		if tpID == "" {
			tpID = tp.Name
		}
		if tpID == "" {
			continue
		}
		platformNodeID, ok := platformsByID[tpID]
		if !ok {
			platformNodeID, ok = platformsByID[strings.ToLower(tpID)]
		}

		if !ok {
			// Fallback: create a rich platform node from target data when
			// the full /API/Platforms/ endpoint was unavailable.
			platformNodeID = strings.ToUpper(fmt.Sprintf("caplatform-%s-%s", tpID, pvwaTag))
			props := map[string]interface{}{
				"id":          platformNodeID,
				"name":        tp.Name,
				"platformId":  tpID,
				"active":      tp.Active,
				"systemType":  tp.SystemType,
				"psmServerID": tp.SessionManagement.PSMServerID,

				// Session management (from IsActive flags)
				"requirePrivilegedSessionMonitoringAndIsolation": tp.SessionManagement.RequirePrivilegedSessionMonitoringAndIsolation.IsActive,
				"recordAndSaveSessionActivity":                   tp.SessionManagement.RecordAndSaveSessionActivity.IsActive,

				// Privileged access workflows
				"requireDualControlPasswordAccessApproval": tp.PrivilegedAccessWorkflows.RequireDualControlPasswordAccessApproval.IsActive,
				"enforceCheckinCheckoutExclusiveAccess":    tp.PrivilegedAccessWorkflows.EnforceCheckinCheckoutExclusiveAccess.IsActive,
				"enforceOnetimePasswordAccess":             tp.PrivilegedAccessWorkflows.EnforceOnetimePasswordAccess.IsActive,
				"requireUsersToSpecifyReasonForAccess":     tp.PrivilegedAccessWorkflows.RequireUsersToSpecifyReasonForAccess.IsActive,

				// Credentials management
				"allowedSafes":                          tp.AllowedSafes,
				"allowedSafesIsWildcard":                isWildcardAllowedSafes(tp.AllowedSafes),
				"performPeriodicVerification":           tp.CredentialsManagementPolicy.Verification.PerformAutomatic,
				"requirePasswordVerificationEveryXDays": tp.CredentialsManagementPolicy.Verification.RequirePasswordEveryXDays,
				"allowManualVerification":               tp.CredentialsManagementPolicy.Verification.AllowManual,
				"performPeriodicChange":                 tp.CredentialsManagementPolicy.Change.PerformAutomatic,
				"requirePasswordChangeEveryXDays":       tp.CredentialsManagementPolicy.Change.RequirePasswordEveryXDays,
				"allowManualChange":                     tp.CredentialsManagementPolicy.Change.AllowManual,
				"automaticReconcileWhenUnsynched":       tp.CredentialsManagementPolicy.Reconcile.AutomaticReconcileWhenUnsynced,
				"allowManualReconciliation":             tp.CredentialsManagementPolicy.Reconcile.AllowManual,
				"changePasswordInResetMode":             tp.CredentialsManagementPolicy.SecretUpdateConfiguration.ChangePasswordInResetMode,

				// Credential management exception flags
				"verificationFrequencyIsException": tp.CredentialsManagementPolicy.Verification.IsRequirePasswordEveryXDaysAnException,
				"changeFrequencyIsException":       tp.CredentialsManagementPolicy.Change.IsRequirePasswordEveryXDaysAnException,

				"dataSource": "targets-fallback",
			}
			og.MergeNode(&Node{
				ID:         platformNodeID,
				Kinds:      []string{"CyberArk_Platform", "CyberArkBase"},
				Properties: SanitizeProperties(props),
			})
			platformsByID[tpID] = platformNodeID
			platformsByID[strings.ToLower(tpID)] = platformNodeID
			platformDualControl[strings.ToLower(tpID)] = tp.PrivilegedAccessWorkflows.RequireDualControlPasswordAccessApproval.IsActive
			platformSessionMonitoring[strings.ToLower(tpID)] = tp.SessionManagement.RequirePrivilegedSessionMonitoringAndIsolation.IsActive
			platformSessionRecording[strings.ToLower(tpID)] = tp.SessionManagement.RecordAndSaveSessionActivity.IsActive
			if tp.SessionManagement.PSMServerID != "" {
				platformPSMServerID[strings.ToLower(tpID)] = tp.SessionManagement.PSMServerID
			}
			fallbackCount++
		}

		// Merge exception flags into the existing platform node
		node := og.Nodes[platformNodeID]
		if node != nil {
			node.Properties["dualControlIsException"] = tp.PrivilegedAccessWorkflows.RequireDualControlPasswordAccessApproval.IsAnException
			node.Properties["exclusiveAccessIsException"] = tp.PrivilegedAccessWorkflows.EnforceCheckinCheckoutExclusiveAccess.IsAnException
			node.Properties["otpIsException"] = tp.PrivilegedAccessWorkflows.EnforceOnetimePasswordAccess.IsAnException
			node.Properties["reasonForAccessIsException"] = tp.PrivilegedAccessWorkflows.RequireUsersToSpecifyReasonForAccess.IsAnException
			node.Properties["sessionMonitoringIsException"] = tp.SessionManagement.RequirePrivilegedSessionMonitoringAndIsolation.IsAnException
			node.Properties["sessionRecordingIsException"] = tp.SessionManagement.RecordAndSaveSessionActivity.IsAnException
		}
	}
	if fallbackCount > 0 {
		logger.Infof("Created %d fallback platform nodes from Targets endpoint data", fallbackCount)
	}
}

// addAccounts creates the account nodes, their containment and platform
// edges, and the edges to the AD users and computers they correspond to.
func (b *builder) addAccounts() {
	og, logger, pvwaTag, debug, accounts := b.og, b.logger, b.pvwaTag, b.debug, b.in.Accounts
	targetDomains, ref, safesByName := b.targetDomains, b.ref, b.safesByName
	platformsByID, platformSessionMonitoring, platformSessionRecording := b.platformsByID, b.platformSessionMonitoring, b.platformSessionRecording
	platformPSMServerID := b.platformPSMServerID
	accountsBySafe, accountsByID, accountPlatformID, accountIDToSafe := b.accountsBySafe, b.accountsByID, b.accountPlatformID, b.accountIDToSafe
	accountInterval := b.progressInterval(len(accounts), 100, 25)

	logger.Infof("Processing %d accounts...", len(accounts))
	for idx, a := range accounts {
		if (idx+1)%accountInterval == 0 || idx+1 == len(accounts) {
			logger.Infof("  Processed %d/%d accounts (%.1f%%)", idx+1, len(accounts), float64(idx+1)/float64(len(accounts))*100)
		}

		if a.ID == "" {
			continue
		}

		accountNodeID := strings.ToUpper(fmt.Sprintf("caaccount-%s-%s", a.ID, pvwaTag))

		accountName := a.UserName
		if accountName == "" {
			accountName = a.Name
		}
		if accountName == "" {
			accountName = a.ID
		}
		accountName = StripAfterAt(accountName)

		// CyberArk's Gen2 Accounts API nests the secret-management state inside the
		// "secretManagement" object rather than at the account top level. Derive the
		// effective values from that object, falling back to any top-level field for
		// API variants that flatten it. Without this, booleans like
		// automaticManagementEnabled always decode to the Go zero value (false) even
		// when the secretManagement extended property clearly shows them as true.
		automaticManagementEnabled := a.AutomaticManagementEnabled
		if v, ok := mapBool(a.SecretManagement, "automaticManagementEnabled"); ok {
			automaticManagementEnabled = v
		}
		manualManagementReason := a.ManualManagementReason
		if v, ok := mapString(a.SecretManagement, "manualManagementReason"); ok {
			manualManagementReason = v
		}
		lastModifiedTime := a.LastModifiedTime
		if v, ok := mapFloat(a.SecretManagement, "lastModifiedTime"); ok {
			lastModifiedTime = v
		}
		lastVerifiedTime := a.LastVerifiedTime
		if v, ok := mapFloat(a.SecretManagement, "lastVerifiedTime"); ok {
			lastVerifiedTime = v
		}
		lastReconciledTime := a.LastReconciledTime
		if v, ok := mapFloat(a.SecretManagement, "lastReconciledTime"); ok {
			lastReconciledTime = v
		}

		props := map[string]interface{}{
			"id":                         accountNodeID,
			"name":                       accountName,
			"accountId":                  a.ID,
			"userName":                   a.UserName,
			"address":                    a.Address,
			"platformId":                 a.PlatformID,
			"safeName":                   a.SafeName,
			"safeUrlId":                  a.SafeUrlId,
			"secretType":                 a.SecretType,
			"status":                     a.Status,
			"enabled":                    !a.Disabled,
			"createdTime":                a.CreatedTime,
			"lastModifiedTime":           lastModifiedTime,
			"lastVerifiedTime":           lastVerifiedTime,
			"lastReconciledTime":         lastReconciledTime,
			"categoryModificationTime":   a.CategoryModificationTime,
			"automaticManagementEnabled": automaticManagementEnabled,
			"manualManagementReason":     manualManagementReason,
			"lastModifiedBy":             a.LastModifiedBy,
		}

		// Annotate the account with the PSM session-monitoring posture inherited
		// from its platform (used by the PSM-breakout-exposure finding). Only set
		// when platform data was available so absence is distinguishable from "off".
		if a.PlatformID != "" {
			platID := strings.ToLower(a.PlatformID)
			if mon, ok := platformSessionMonitoring[platID]; ok {
				props["sessionMonitoringEnabled"] = mon
			}
			if rec, ok := platformSessionRecording[platID]; ok {
				props["sessionRecordingEnabled"] = rec
			}
			if _, ok := platformPSMServerID[platID]; ok {
				props["managedByPSM"] = true
			}
		}

		// Add platform account properties if present
		if len(a.PlatformAccountProperties) > 0 {
			props["platformAccountProperties"] = SanitizeProperties(map[string]interface{}{"props": a.PlatformAccountProperties})["props"]
		}

		// Add secret management if present
		if len(a.SecretManagement) > 0 {
			props["secretManagement"] = SanitizeProperties(map[string]interface{}{"mgmt": a.SecretManagement})["mgmt"]
		}

		og.MergeNode(&Node{
			ID:         accountNodeID,
			Kinds:      []string{"CyberArk_Account", "CyberArkBase"},
			Properties: SanitizeProperties(props),
		})

		accountsByID[a.ID] = accountNodeID
		if a.SafeName != "" {
			accountIDToSafe[a.ID] = a.SafeName
		}

		// Track account's platform for dual control determination
		if a.PlatformID != "" {
			accountPlatformID[accountNodeID] = strings.ToLower(a.PlatformID)
		}

		// CyberArk_UsesPlatform edge (Account → Platform)
		if a.PlatformID != "" {
			platformNodeID, ok := platformsByID[a.PlatformID]
			if !ok {
				platformNodeID, ok = platformsByID[strings.ToLower(a.PlatformID)]
			}
			if ok {
				og.AddEdge("CyberArk_UsesPlatform", accountNodeID, platformNodeID,
					"id", "id", nil, false)
			} else if len(platformsByID) > 0 && debug {
				logger.Debugf("Account %s has platformId '%s' but no matching platform node found", a.ID, a.PlatformID)
			}
		}

		// Track accounts by safe
		if a.SafeName != "" {
			safeKey := strings.ToLower(a.SafeName)
			accountsBySafe[safeKey] = append(accountsBySafe[safeKey], accountNodeID)

			// Add CyberArk_Contains edge (Safe -> Account)
			safeNodeID := safesByName[safeKey]
			if safeNodeID == "" {
				safeNodeID = ref("CyberArk_Safe", "casafe", a.SafeName, "")
			}
			og.AddEdge("CyberArk_Contains", safeNodeID, accountNodeID,
				"id", "id", nil, false)
		}

		// Add CyberArk_SyncsToADUser and CyberArk_CanConnect edges if applicable:
		// an account whose address is a target domain is a domain account; one
		// whose address is a host in a target domain is a local account on that
		// computer, matched by its FQDN (the name BloodHound gives computers).
		if a.UserName != "" && a.Address != "" {
			adKey := adAccountName(a.UserName)
			if adKey == "" {
				if debug {
					logger.Debugf("CyberArk_SyncsToADUser: skipping account %s — no account name in '%s'", a.ID, a.UserName)
				}
				continue
			}
			address := strings.TrimRight(strings.ToLower(strings.TrimSpace(a.Address)), ".")
			domain, isDomain := matchTargetDomain(address, targetDomains)
			switch {
			case domain == "":
				if debug {
					logger.Debugf("CyberArk_SyncsToADUser: account %s (user=%s, address=%q) — no target domain match (domains: %q)", a.ID, a.UserName, a.Address, targetDomains)
				}
			case isDomain:
				adUserName := fmt.Sprintf("%s@%s", strings.ToUpper(adKey), strings.ToUpper(domain))
				og.AddEdge("CyberArk_SyncsToADUser", accountNodeID, adUserName,
					"id", "name", map[string]interface{}{
						"inferred": true,
						"source":   "CyberArk",
						"domain":   domain,
					}, true)
				if debug {
					logger.Debugf("CyberArk_SyncsToADUser: account %s (user=%s, address=%s) -> %s", a.ID, a.UserName, a.Address, adUserName)
				}
			default:
				og.AddEdge("CyberArk_CanConnect", accountNodeID, strings.ToUpper(address),
					"id", "name", map[string]interface{}{
						"inferred":  true,
						"source":    "CyberArk",
						"domain":    domain,
						"localUser": adKey,
					}, true)
			}
		} else if debug {
			logger.Debugf("CyberArk_SyncsToADUser: skipping account %s — missing userName=%q or address=%q", a.ID, a.UserName, a.Address)
		}
	}
}

// Process Applications (CCP / AIMWebService AppIDs), if provided.
//
// Tradecraft reference: Marat Nigmatullin (@_mnigma_, FalconForce),
// "4 GET requests = 3 Domain admins: CyberArk magic you didn't know about"
// (SO-CON 2026). CyberArk Applications are the identities the Central
// Credential Provider (CCP/AIMWebService) authenticates before serving
// credentials. An AppID whose authentication is weak or absent (no Allowed
// Machines and no OS user / path / hash / certificate binding) can be abused
// from anywhere that can reach the CCP endpoint to retrieve every credential
// the application is permitted to read — frequently in a single GET request.
func (b *builder) addApplications() {
	og, logger, pvwaTag, applications := b.og, b.logger, b.pvwaTag, b.in.Applications
	applicationsByName, appIsUnrestricted := b.applicationsByName, b.appIsUnrestricted
	appAllowedMachines, appIsDefaultCCP := b.appAllowedMachines, b.appIsDefaultCCP
	if len(applications) == 0 {
		return
	}

	logger.Infof("Processing %d applications (CCP/AIMWebService AppIDs)...", len(applications))
	unrestrictedCount := 0
	for _, app := range applications {
		if app.AppID == "" {
			continue
		}
		appNodeID := strings.ToUpper(fmt.Sprintf("caapp-%s-%s", app.AppID, pvwaTag))
		appKey := strings.ToLower(app.AppID)

		// Summarise the authentication restrictions configured on the AppID.
		allowedMachines := make([]string, 0)
		authMethods := make([]string, 0)
		seenAuthType := make(map[string]bool)
		hasMachine := false
		hasOSUser := false
		hasPath := false
		hasHash := false
		hasCertificate := false
		for _, a := range app.Authentications {
			at := strings.ToLower(strings.TrimSpace(a.AuthType))
			if at == "" {
				continue
			}
			if !seenAuthType[at] {
				seenAuthType[at] = true
				authMethods = append(authMethods, a.AuthType)
			}
			switch at {
			case "machineaddress":
				hasMachine = true
				if a.AuthValue != "" {
					allowedMachines = append(allowedMachines, a.AuthValue)
				}
			case "osuser":
				hasOSUser = true
			case "path":
				hasPath = true
			case "hash":
				hasHash = true
			case "certificateserialnumber", "certificateattributes", "certificate":
				hasCertificate = true
			}
		}

		// "Unrestricted" = nothing binds the AppID to a caller. Knowing the
		// AppID is sufficient to retrieve credentials via the CCP endpoint.
		// When the restrictions could not be read, nothing is known either
		// way, so the application is not flagged.
		isUnrestricted := !app.AuthenticationsUnknown && !hasMachine && !hasOSUser && !hasPath && !hasHash && !hasCertificate
		if isUnrestricted {
			unrestrictedCount++
		}
		// The out-of-the-box CCP application ("AIMWebService") most likely has
		// access to all safes and is a prime target (Nigmatullin, SO-CON 2026).
		isDefaultCCP := appKey == "aimwebservice"

		businessOwnerName := strings.TrimSpace(fmt.Sprintf("%s %s", app.BusinessOwnerFName, app.BusinessOwnerLName))

		props := map[string]interface{}{
			"id":                        appNodeID,
			"name":                      app.AppID,
			"appId":                     app.AppID,
			"description":               app.Description,
			"location":                  app.Location,
			"disabled":                  asBool(app.Disabled),
			"businessOwnerName":         businessOwnerName,
			"businessOwnerEmail":        app.BusinessOwnerEmail,
			"businessOwnerPhone":        app.BusinessOwnerPhone,
			"allowedMachines":           allowedMachines,
			"authMethods":               authMethods,
			"hasMachineRestriction":     hasMachine,
			"hasOSUserRestriction":      hasOSUser,
			"hasPathRestriction":        hasPath,
			"hasHashRestriction":        hasHash,
			"hasCertificateRestriction": hasCertificate,
			"isUnrestricted":            isUnrestricted,
			"isDefaultCCPApp":           isDefaultCCP,
		}
		if app.AuthenticationsUnknown {
			props["authenticationsUnknown"] = true
		}

		og.MergeNode(&Node{
			ID:         appNodeID,
			Kinds:      []string{"CyberArk_Application", "CyberArkBase"},
			Properties: SanitizeProperties(props),
		})

		applicationsByName[appKey] = appNodeID
		appIsUnrestricted[appKey] = isUnrestricted
		appAllowedMachines[appKey] = allowedMachines
		appIsDefaultCCP[appKey] = isDefaultCCP

		// CyberArk_CCPAllowedFrom external edges (Application → AD Computer).
		// The Allowed Machines list is the set of hosts permitted to present
		// this AppID to the CCP endpoint. When machineIsOnlyRestriction is true,
		// landing on one of these hosts is sufficient to wield the AppID — there
		// is no OS user / path / hash / certificate factor to also satisfy.
		machineIsOnlyRestriction := hasMachine && !hasOSUser && !hasPath && !hasHash && !hasCertificate
		for _, machine := range allowedMachines {
			m := strings.TrimSpace(machine)
			if m == "" {
				continue
			}
			og.AddEdge("CyberArk_CCPAllowedFrom", appNodeID, strings.ToUpper(m),
				"id", "name", map[string]interface{}{
					"machine":                  m,
					"machineIsOnlyRestriction": machineIsOnlyRestriction,
					"targetIsIP":               looksLikeIP(m),
					"inferred":                 true,
					"source":                   "CyberArk",
				}, true)
		}
	}
	logger.Infof("Created %d CyberArk_Application nodes (%d with no authentication restrictions)", len(applicationsByName), unrestrictedCount)
}

// addSafeMembers turns safe memberships into permission edges and records
// each principal's safe permissions on its node.
func (b *builder) addSafeMembers() {
	og, logger, pvwaTag, safeMembers, now := b.og, b.logger, b.pvwaTag, b.in.SafeMembers, b.now
	usersByUsername, groupsByName, safesByName, ref := b.usersByUsername, b.groupsByName, b.safesByName, b.ref
	applicationsByName, appIsUnrestricted := b.applicationsByName, b.appIsUnrestricted
	appAllowedMachines, appIsDefaultCCP := b.appAllowedMachines, b.appIsDefaultCCP
	accountsBySafe, accountPlatformID := b.accountsBySafe, b.accountPlatformID
	platformDualControl, platformSessionMonitoring, platformSessionRecording := b.platformDualControl, b.platformSessionMonitoring, b.platformSessionRecording
	safeManagers := b.safeManagers
	memberInterval := b.progressInterval(len(safeMembers), 100, 25)

	logger.Infof("Processing %d safe members...", len(safeMembers))

	// A membership whose expiration date has passed grants nothing, so it
	// produces no access edges and does not count as an approver; it is still
	// listed in the principal's safePermissions (membershipExpired=true).
	nowUnix := float64(now.Unix())
	isExpired := func(sm models.SafeMember) bool {
		return sm.MembershipExpirationDate > 0 && sm.MembershipExpirationDate <= nowUnix
	}

	// Pre-compute which safes have approvers (members with L1/L2 authorization).
	// This is used together with the platform's requireDualControlPasswordAccessApproval
	// setting to determine whether dual control is practically enforceable for each account.
	safesWithApprovers := make(map[string]bool)
	safesWithMembers := make(map[string]bool)
	for _, sm := range safeMembers {
		if sm.SafeName != "" {
			safesWithMembers[strings.ToLower(sm.SafeName)] = true
		}
		if isExpired(sm) {
			continue
		}
		for permKey, permVal := range sm.Permissions {
			normKey := NormPermName(permKey)
			isGranted := false
			switch v := permVal.(type) {
			case bool:
				isGranted = v
			case string:
				isGranted = strings.ToLower(v) == "true"
			}
			if isGranted && (normKey == "requestsauthorizationlevel1" || normKey == "requestsauthorizationlevel2") {
				safesWithApprovers[strings.ToLower(sm.SafeName)] = true
				break
			}
		}
	}

	// Track safe permissions for user/group nodes
	userSafePerms := make(map[string][]map[string]interface{})
	groupSafePerms := make(map[string][]map[string]interface{})

	expiredMemberships := 0

	for idx, sm := range safeMembers {
		if (idx+1)%memberInterval == 0 || idx+1 == len(safeMembers) {
			logger.Infof("  Processed %d/%d safe members (%.1f%%)", idx+1, len(safeMembers), float64(idx+1)/float64(len(safeMembers))*100)
		}

		if sm.MemberName == "" || sm.SafeName == "" {
			continue
		}
		expired := isExpired(sm)
		if expired {
			expiredMemberships++
		}

		// Application (CCP/AIMWebService AppID) safe members are routed to
		// CyberArk_CanRetrieveViaCCP edges instead of user/group access edges.
		// An application is recognised either by its CyberArk member type or by
		// matching the name of an AppID we collected from the Applications API.
		appKey := strings.ToLower(sm.MemberName)
		appNodeID, isApplication := applicationsByName[appKey]
		if !isApplication && strings.ToLower(sm.MemberType) == "application" {
			// Member is an application but was not in (or we did not collect) the
			// Applications list — create a minimal node so the edge has an anchor.
			appNodeID = strings.ToUpper(fmt.Sprintf("caapp-%s-%s", sm.MemberName, pvwaTag))
			og.MergeNode(&Node{
				ID:    appNodeID,
				Kinds: []string{"CyberArk_Application", "CyberArkBase"},
				Properties: SanitizeProperties(map[string]interface{}{
					"id":              appNodeID,
					"name":            sm.MemberName,
					"appId":           sm.MemberName,
					"isDefaultCCPApp": appKey == "aimwebservice",
				}),
			})
			applicationsByName[appKey] = appNodeID
			isApplication = true
		}

		if isApplication {
			// Determine whether the application can retrieve/use credentials in this safe.
			canRetrieve := false
			canUse := false
			grantedPerms := make([]string, 0)
			for permKey, permVal := range sm.Permissions {
				normKey := NormPermName(permKey)
				granted := false
				switch v := permVal.(type) {
				case bool:
					granted = v
				case string:
					granted = strings.ToLower(v) == "true"
				}
				if !granted {
					continue
				}
				grantedPerms = append(grantedPerms, permKey)
				switch normKey {
				case "retrieveaccounts":
					canRetrieve = true
				case "useaccounts":
					canUse = true
				}
			}
			// Permissions is a map, so sort for deterministic edge properties.
			sort.Strings(grantedPerms)

			if (canRetrieve || canUse) && !expired {
				// One properties map serves every edge from this application
				// into the safe; edge properties are never modified afterwards.
				props := map[string]interface{}{
					"safeName":            sm.SafeName,
					"permissions":         grantedPerms,
					"canRetrievePassword": canRetrieve,
					"appIsUnrestricted":   appIsUnrestricted[appKey],
					"allowedMachines":     appAllowedMachines[appKey],
					"isDefaultCCPApp":     appIsDefaultCCP[appKey],
					"inferred":            false,
				}
				for _, accountNodeID := range accountsBySafe[strings.ToLower(sm.SafeName)] {
					og.AddEdge("CyberArk_CanRetrieveViaCCP", appNodeID, accountNodeID, "id", "id", props, false)
				}
			}
			continue
		}

		// Determine if it's a user or group
		var memberNodeID string
		var isMemberGroup bool

		if strings.ToLower(sm.MemberType) == "group" {
			memberNodeID = groupsByName[sm.MemberName]
			isMemberGroup = true
		} else {
			memberNodeID = usersByUsername[sm.MemberName]
			isMemberGroup = false
		}

		if memberNodeID == "" {
			// Member not found, create placeholder
			if isMemberGroup {
				memberNodeID = ref("CyberArk_Group", "cagroup", sm.MemberName, "")
			} else {
				memberNodeID = ref("CyberArk_User", "causer", sm.MemberName, "")
			}
		}

		safeKey := strings.ToLower(sm.SafeName)
		safeNodeID := safesByName[safeKey]
		if safeNodeID == "" {
			safeNodeID = ref("CyberArk_Safe", "casafe", sm.SafeName, "")
		}

		// Normalize permission names
		normalizedPerms := make(map[string]bool)
		matchedPermNames := make([]string, 0)
		matchedPermParams := make(map[string]interface{})

		for permKey, permVal := range sm.Permissions {
			normKey := NormPermName(permKey)
			if normKey == "" {
				continue
			}

			// Check if permission is granted (value is true)
			isGranted := false
			switch v := permVal.(type) {
			case bool:
				isGranted = v
			case string:
				isGranted = strings.ToLower(v) == "true"
			}

			if isGranted {
				normalizedPerms[normKey] = true
				matchedPermNames = append(matchedPermNames, permKey)
			}

			// Store parameter value
			matchedPermParams[permKey] = permVal
		}
		// Permissions is a map, so sort for deterministic edge and node
		// properties: two collections of the same vault must export identically.
		sort.Strings(matchedPermNames)

		// Determine edge type based on permissions
		hasDirectAccess := false
		canGrantAccess := false
		accessWithoutConfirmation := false
		canApproveL1 := false
		canApproveL2 := false
		canBackup := false
		canManageAccounts := false
		mgmtPermNames := make([]string, 0)

		for normPerm := range normalizedPerms {
			if AccountAccessPermissions[normPerm] {
				hasDirectAccess = true
			}
			if EscalationPermissions[normPerm] {
				canGrantAccess = true
			}
			if ReconcileHijackPermissions[normPerm] {
				canManageAccounts = true
			}
			if AccountManagementPermissions[normPerm] {
				mgmtPermNames = append(mgmtPermNames, normPerm)
			}
			switch normPerm {
			case "accesswithoutconfirmation":
				accessWithoutConfirmation = true
			case "requestsauthorizationlevel1":
				canApproveL1 = true
			case "requestsauthorizationlevel2":
				canApproveL2 = true
			case BackupSafePermission:
				canBackup = true
			}
		}
		sort.Strings(mgmtPermNames)

		// Store safe permission details for node properties
		safePermDetail := map[string]interface{}{
			"safeName":                  sm.SafeName,
			"permissions":               matchedPermNames,
			"permissionParameters":      matchedPermParams,
			"hasDirectAccess":           hasDirectAccess,
			"canGrantAccess":            canGrantAccess,
			"accessWithoutConfirmation": accessWithoutConfirmation,
			"canApproveRequests":        canApproveL1 || canApproveL2,
			"canBackupSafe":             canBackup,
		}
		if sm.MembershipExpirationDate > 0 {
			safePermDetail["membershipExpirationDate"] = UnixToISO8601(sm.MembershipExpirationDate)
		}
		if expired {
			safePermDetail["membershipExpired"] = true
		}

		if isMemberGroup {
			groupSafePerms[memberNodeID] = append(groupSafePerms[memberNodeID], safePermDetail)
		} else {
			userSafePerms[memberNodeID] = append(userSafePerms[memberNodeID], safePermDetail)
		}

		// An expired membership grants nothing, so it creates no edges.
		if expired {
			continue
		}

		// Record principals able to introduce/control accounts in this safe so
		// reconcile-hijack edges can be built once linked-account data is processed.
		if canManageAccounts {
			safeManagers[safeKey] = append(safeManagers[safeKey], reconcileManager{
				nodeID: memberNodeID,
				perms:  mgmtPermNames,
			})
		}

		// Create edges based on permissions
		if hasDirectAccess {
			// Create edges to each account in the safe.
			// Dual control determination is per-account based on its platform's effective policy:
			//
			// 1. Primary: The platform's requireDualControlPasswordAccessApproval field
			//    reflects the effective Master Policy (including platform-level exceptions).
			//    This is the authoritative source for whether dual control is enabled.
			//
			// 2. Secondary: The safe must have at least one member with L1/L2 approval
			//    permissions for dual control to be practically enforceable — without
			//    approvers, no one can approve requests regardless of policy.
			//
			// 3. Bypass: A member with accessWithoutConfirmation=true can skip approval
			//    even when dual control is active.
			//
			// When platform data is not available (--include-platforms not used), we fall
			// back to the approver-presence heuristic: if the safe has members with L1/L2
			// permissions, we assume dual control is likely intended.
			//
			// The properties depend only on the account's platform, so accounts
			// on the same platform share one map (edge properties are never
			// modified afterwards); on large vaults this saves most of the
			// memory the edges take.
			propsByPlatform := make(map[string]map[string]interface{})
			accountsInSafe := accountsBySafe[safeKey]
			for _, accountNodeID := range accountsInSafe {
				platID := accountPlatformID[accountNodeID]
				if props, ok := propsByPlatform[platID]; ok {
					og.AddEdge("CyberArk_HasAccessTo", memberNodeID, accountNodeID, "id", "id", props, false)
					continue
				}
				// Whether dual control applies to this account at all, before
				// this member's own bypass is considered.
				dualControlApplies := safesWithApprovers[safeKey]
				if _, platformLoaded := platformDualControl[platID]; platID != "" && platformLoaded {
					// Platform data available: use the authoritative policy setting,
					// but only if the safe actually has approvers to enforce it.
					// Otherwise fall back to the approver-presence heuristic. That
					// occurs when --include-platforms is not used, or when the
					// account's platformId doesn't match any loaded platform.
					dualControlApplies = platformDualControl[platID] && safesWithApprovers[safeKey]
				}
				requiresApproval := dualControlApplies && !accessWithoutConfirmation
				// Look up session management properties from the account's platform
				requiresSessionMonitoring := false
				recordsSessionActivity := false
				if platID != "" {
					requiresSessionMonitoring = platformSessionMonitoring[platID]
					recordsSessionActivity = platformSessionRecording[platID]
				}

				props := map[string]interface{}{
					"safeName":                  sm.SafeName,
					"permissions":               matchedPermNames,
					"inferred":                  false,
					"requiresApproval":          requiresApproval,
					"requiresSessionMonitoring": requiresSessionMonitoring,
					"recordsSessionActivity":    recordsSessionActivity,
				}
				// Set only when true, so the many edges it does not apply to
				// stay as small as before.
				if dualControlApplies && accessWithoutConfirmation {
					props["bypassesApproval"] = true
				}
				propsByPlatform[platID] = props
				og.AddEdge("CyberArk_HasAccessTo", memberNodeID, accountNodeID, "id", "id", props, false)
			}
		}

		if canGrantAccess {
			// Create edge to the safe (privilege escalation path)
			og.AddEdge("CyberArk_CanGrantAccessTo", memberNodeID, safeNodeID,
				"id", "id", map[string]interface{}{
					"permissions": matchedPermNames,
					"inferred":    false,
				}, false)
		}

		// Backing up the safe also takes the Backup All Safes authorization,
		// so the edge is drawn in addBackupAuthorizations.
		if canBackup {
			b.backupSafeGrants[memberNodeID] = append(b.backupSafeGrants[memberNodeID], safeNodeID)
		}

		// Create approval edges for dual control
		if canApproveL1 || canApproveL2 {
			approvalLevel := 1
			if canApproveL2 {
				approvalLevel = 2
			}
			og.AddEdge("CyberArk_CanApprove", memberNodeID, safeNodeID,
				"id", "id", map[string]interface{}{
					"approvalLevel": approvalLevel,
					"inferred":      false,
				}, false)
		}
	}

	if expiredMemberships > 0 {
		logger.Infof("Skipped edges for %d expired safe memberships", expiredMemberships)
	}

	// Flag accounts whose platform requires dual control while nobody in their
	// safe can confirm a request. Only safes whose members were collected are
	// judged, so a safe that could not be read is not reported as lacking
	// approvers.
	for safeKey, accountNodeIDs := range accountsBySafe {
		if !safesWithMembers[safeKey] || safesWithApprovers[safeKey] {
			continue
		}
		for _, accountNodeID := range accountNodeIDs {
			if !platformDualControl[accountPlatformID[accountNodeID]] {
				continue
			}
			if node := og.Nodes[accountNodeID]; node != nil {
				node.Properties["dualControlWithoutApprovers"] = true
			}
		}
	}

	// Update user and group nodes with safe permissions
	for userNodeID, perms := range userSafePerms {
		if node, exists := og.Nodes[userNodeID]; exists {
			node.Properties["safePermissions"] = SanitizeProperties(map[string]interface{}{"perms": perms})["perms"]
		}
	}

	for groupNodeID, perms := range groupSafePerms {
		if node, exists := og.Nodes[groupNodeID]; exists {
			node.Properties["safePermissions"] = SanitizeProperties(map[string]interface{}{"perms": perms})["perms"]
		}
	}
}

// addBackupAuthorizations draws a CyberArk_CanBackup edge from each user to
// each safe it can replicate out of the Vault. CyberArk's documentation (Use
// the Backup Process) requires both halves: "a user must have the 'Backup All
// Safes' user authorization and the 'Backup Safe' authorization in the Safe
// being replicated". The authorization is read from the user's details; the
// safe permission may be the user's own or come from any group it belongs to,
// directly or through nested groups. Users holding the authorization are
// marked backupAllSafes=true whether or not they hold the safe permission.
//
// A replication (PAReplicate) copies the safe's files and the Vault metadata
// to the backup machine still encrypted, which is why the edge is not
// traversable. Anyone who also obtains the Vault's key material — the recovery
// private key (recprv.key), or the server key (server.key) with the Vault
// database or the Backup.key — can decrypt that copy offline, outside the safe
// permissions, dual control and the audit trail (Synacktiv,
// cyberark-vault-dissector).
func (b *builder) addBackupAuthorizations() {
	// Groups each member belongs to directly, from both membership sources.
	groupsOf := make(map[string][]string)
	for key := range b.memberships {
		groupsOf[key[0]] = append(groupsOf[key[0]], key[1])
	}

	holders, edges := 0, 0
	for _, u := range b.in.Users {
		if u.Username == "" || !hasVaultAuthorization(u.VaultAuthorization, BackupAllSafesAuthorization) {
			continue
		}
		userNodeID := b.usersByUsername[u.Username]
		node := b.og.Nodes[userNodeID]
		if node == nil {
			continue
		}
		holders++
		node.Properties["backupAllSafes"] = true

		// safe node ID -> how the user holds backupSafe on it.
		type grant struct {
			direct bool
			groups map[string]bool
		}
		grants := make(map[string]*grant)
		grantOf := func(safeNodeID string) *grant {
			g := grants[safeNodeID]
			if g == nil {
				g = &grant{groups: make(map[string]bool)}
				grants[safeNodeID] = g
			}
			return g
		}
		for _, safeNodeID := range b.backupSafeGrants[userNodeID] {
			grantOf(safeNodeID).direct = true
		}
		// Walk the user's groups, nested ones included; seen guards cycles.
		seen := map[string]bool{}
		queue := append([]string(nil), groupsOf[userNodeID]...)
		for len(queue) > 0 {
			groupNodeID := queue[0]
			queue = queue[1:]
			if seen[groupNodeID] {
				continue
			}
			seen[groupNodeID] = true
			for _, safeNodeID := range b.backupSafeGrants[groupNodeID] {
				name := groupNodeID
				if gn := b.og.Nodes[groupNodeID]; gn != nil {
					if n := stringProp(gn.Properties, "name"); n != "" {
						name = n
					}
				} else if r, ok := b.referenced[groupNodeID]; ok && r.name != "" {
					name = r.name
				}
				grantOf(safeNodeID).groups[name] = true
			}
			queue = append(queue, groupsOf[groupNodeID]...)
		}

		safeNodeIDs := make([]string, 0, len(grants))
		for id := range grants {
			safeNodeIDs = append(safeNodeIDs, id)
		}
		sort.Strings(safeNodeIDs)
		for _, safeNodeID := range safeNodeIDs {
			g := grants[safeNodeID]
			viaGroups := make([]string, 0, len(g.groups))
			for name := range g.groups {
				viaGroups = append(viaGroups, name)
			}
			sort.Strings(viaGroups)
			b.og.AddEdge("CyberArk_CanBackup", userNodeID, safeNodeID, "id", "id", map[string]interface{}{
				"direct":    g.direct,
				"viaGroups": viaGroups,
				"inferred":  false,
			}, false)
			edges++
		}
	}
	if holders > 0 {
		b.logger.Infof("%d users hold the Backup All Safes authorization; %d user-safe pairs can be backed up", holders, edges)
	}
}

// hasVaultAuthorization reports whether a user's vaultAuthorization list holds
// the given authorization, compared after NormPermName so that both the API's
// "BackupAllSafes" and the display form "Backup All Safes" match.
func hasVaultAuthorization(auths []interface{}, want string) bool {
	for _, a := range auths {
		if s, ok := a.(string); ok && NormPermName(s) == want {
			return true
		}
	}
	return false
}

// addAccountActivities creates one CyberArk_UsedAccount edge per user and
// account from the collected activity.
func (b *builder) addAccountActivities() {
	og, logger, debug, accountActivities := b.og, b.logger, b.debug, b.in.AccountActivities
	usersByUsername, accountsByID, ref := b.usersByUsername, b.accountsByID, b.ref
	if len(accountActivities) == 0 {
		return
	}

	logger.Infof("Processing account activities for %d accounts...", len(accountActivities))
	activityEdgeCount := 0

	if debug {
		logger.Debug("=== CyberArk_UsedAccount Edge Creation Debug ===")
		logger.Debugf("Total accounts with activities: %d", len(accountActivities))
	}

	for accountID, activities := range accountActivities {
		accountNodeID := accountsByID[accountID]
		if accountNodeID == "" {
			accountNodeID = ref("CyberArk_Account", "caaccount", accountID, "")
		}

		if debug {
			logger.Debugf("Processing account: %s (activities: %d)", accountID, len(activities))
		}

		// Track unique users who used this account
		userActivity := make(map[string]map[string]interface{}) // username -> {lastUsedTime, lastAction, usageCount}

		for _, activity := range activities {
			username := activity.User
			action := activity.Action

			var activityDate float64
			switch v := activity.Date.(type) {
			case float64:
				activityDate = v
			case int:
				activityDate = float64(v)
			case int64:
				activityDate = float64(v)
			}

			// Convert Unix timestamp to ISO 8601
			var activityTime string
			if activityDate > 0 {
				activityTime = UnixToISO8601(activityDate)
			}

			if debug {
				logger.Debugf("  Activity: User=%s, Action=%s, Date=%.0f (converted to %s)",
					username, action, activityDate, activityTime)
			}

			if username == "" {
				if debug {
					logger.Debug("  Skipping activity - no username")
				}
				continue
			}

			// Track usage per user
			if _, exists := userActivity[username]; !exists {
				userActivity[username] = map[string]interface{}{
					"lastUsedTime": activityTime,
					"lastAction":   action,
					"usageCount":   0,
				}
				if debug {
					logger.Debugf("  New user tracked: %s", username)
				}
			}

			ua := userActivity[username]
			ua["usageCount"] = ua["usageCount"].(int) + 1
			if key := activityCountKey[classifyActivity(action)]; key != "" {
				n, _ := ua[key].(int)
				ua[key] = n + 1
			}

			// Update last used time and action if this is more recent
			if activityTime != "" {
				lastTime, _ := ua["lastUsedTime"].(string)
				if lastTime == "" || activityTime > lastTime {
					ua["lastUsedTime"] = activityTime
					ua["lastAction"] = action
					if debug {
						logger.Debugf("  Updated %s: lastTime=%s, lastAction=%s", username, activityTime, action)
					}
				}
			}
		}

		if debug {
			logger.Debugf("Account %s: %d unique users found", accountID, len(userActivity))
		}

		// Create ONE edge per user with their most recent activity
		for username, usageData := range userActivity {
			userNodeID := usersByUsername[username]
			if userNodeID == "" {
				userNodeID = ref("CyberArk_User", "causer", username, "")
			}

			if debug {
				userExists := usersByUsername[username] != ""
				logger.Debugf("Creating edge: %s -> %s (user_exists=%v, count=%v, lastTime=%s, lastAction=%s)",
					userNodeID, accountNodeID, userExists, usageData["usageCount"], usageData["lastUsedTime"], usageData["lastAction"])
			}

			retrieves, _ := usageData["retrieveCount"].(int)
			connects, _ := usageData["connectCount"].(int)
			cpmOps, _ := usageData["cpmCount"].(int)
			og.AddEdge("CyberArk_UsedAccount", userNodeID, accountNodeID,
				"id", "id", map[string]interface{}{
					"lastUsedTime": usageData["lastUsedTime"],
					"lastActivity": usageData["lastAction"],
					"usageCount":   usageData["usageCount"],
					// How the account was used: a person retrieving or connecting with
					// the credential, as opposed to the CPM managing it.
					"retrieveCount":    retrieves,
					"connectCount":     connects,
					"cpmCount":         cpmOps,
					"credentialAccess": retrieves+connects > 0,
					"inferred":         false,
				}, false)
			activityEdgeCount++
		}
	}

	logger.Infof("Created %d CyberArk_UsedAccount edges from activity data", activityEdgeCount)
	if debug {
		logger.Debug("===========================================")
	}
}

// addLinkedAccounts creates the CyberArk_LinkedTo edges and, from them, the
// reconcile-account hijack edges.
func (b *builder) addLinkedAccounts() {
	og, logger, linkedAccounts := b.og, b.logger, b.in.LinkedAccounts
	accountsByID, accountPlatformID, accountIDToSafe, ref := b.accountsByID, b.accountPlatformID, b.accountIDToSafe, b.ref
	platformLinkedTypes, safeManagers := b.platformLinkedTypes, b.safeManagers
	if len(linkedAccounts) == 0 {
		return
	}

	logger.Infof("Processing linked accounts for %d accounts...", len(linkedAccounts))
	linkedEdgeCount := 0

	for accountID, links := range linkedAccounts {
		sourceNodeID := accountsByID[accountID]
		if sourceNodeID == "" {
			sourceNodeID = ref("CyberArk_Account", "caaccount", accountID, "")
		}

		for _, link := range links {
			targetNodeID := accountsByID[link.AccountID]
			if targetNodeID == "" && link.AccountID != "" {
				targetNodeID = ref("CyberArk_Account", "caaccount", link.AccountID, link.Name)
			}
			if targetNodeID == "" {
				continue
			}

			// Resolve the link type from the source account's platform
			// metadata. Only ExtraPass1 (logon) and ExtraPass3 (reconcile)
			// are fixed roles; every other slot is a platform-defined
			// "additional" account whose real type name is looked up
			// positionally in Platform.linkedAccounts.
			linkType, linkTypeDisplay := resolveLinkedAccountType(
				link.ExtraPassID, platformLinkedTypes[accountPlatformID[sourceNodeID]])

			og.AddEdge("CyberArk_LinkedTo", sourceNodeID, targetNodeID,
				"id", "id", map[string]interface{}{
					"linkType":            linkType,
					"linkTypeDisplayName": linkTypeDisplay,
					"extraPassID":         link.ExtraPassID,
					"linkName":            link.Name,
					"safeName":            link.SafeName,
				}, false)
			linkedEdgeCount++
		}
	}

	logger.Infof("Created %d CyberArk_LinkedTo edges from linked account data", linkedEdgeCount)

	// Build CyberArk_CanHijackViaReconcile edges (Principal → reconcile account).
	//
	// Tradecraft reference: Marat Nigmatullin (FalconForce), SO-CON 2026 —
	// "Hijacking accounts under a platform with a Reconcile Account". When a
	// principal can introduce or control accounts in a safe (addAccounts /
	// manageSafe), and that safe holds accounts whose platform defines a
	// privileged reconcile account, the principal can create or redirect an
	// account so the CPM uses that reconcile account to reset a target of
	// their choosing. The reconcile account is the privileged credential being
	// wielded, so the edge points to it; its own downstream edges
	// (CyberArk_SyncsToADUser, etc.) bound the blast radius.
	reconcileHijackEdges := 0
	for accountID, links := range linkedAccounts {
		sourceSafe := accountIDToSafe[accountID]
		if sourceSafe == "" {
			continue
		}
		managers := safeManagers[strings.ToLower(sourceSafe)]
		if len(managers) == 0 {
			continue
		}
		for _, link := range links {
			if link.ExtraPassID != 3 { // only reconcile accounts
				continue
			}
			reconcileNodeID := accountsByID[link.AccountID]
			if reconcileNodeID == "" && link.AccountID != "" {
				reconcileNodeID = ref("CyberArk_Account", "caaccount", link.AccountID, link.Name)
			}
			if reconcileNodeID == "" {
				continue
			}
			for _, mgr := range managers {
				og.AddEdge("CyberArk_CanHijackViaReconcile", mgr.nodeID, reconcileNodeID,
					"id", "id", map[string]interface{}{
						"viaSafe":     sourceSafe,
						"permissions": mgr.perms,
						"linkType":    "reconcile",
						"linkName":    link.Name,
						"inferred":    true,
					}, false)
				reconcileHijackEdges++
			}
		}
	}
	if reconcileHijackEdges > 0 {
		logger.Infof("Created %d CyberArk_CanHijackViaReconcile edges", reconcileHijackEdges)
	}
}

// addPSMServers creates the PSM server nodes and the edges from the
// platforms and accounts routed through them.
func (b *builder) addPSMServers() {
	og, logger, pvwaTag, debug, psmServers := b.og, b.logger, b.pvwaTag, b.debug, b.in.PSMServers
	platformsByID, platformPSMServerID, accountPlatformID := b.platformsByID, b.platformPSMServerID, b.accountPlatformID
	if len(psmServers) == 0 {
		return
	}
	psmServersByID := make(map[string]string) // PSMServerID -> psmServerNodeID

	logger.Infof("Processing %d PSM servers...", len(psmServers))
	for _, ps := range psmServers {
		if ps.ID == "" {
			continue
		}
		psmNodeID := strings.ToUpper(fmt.Sprintf("capsmserver-%s-%s", ps.ID, pvwaTag))

		og.MergeNode(&Node{
			ID:    psmNodeID,
			Kinds: []string{"CyberArk_PSMServer", "CyberArkBase"},
			Properties: SanitizeProperties(map[string]interface{}{
				"id":          psmNodeID,
				"psmServerId": ps.ID,
				"name":        ps.Name,
				"address":     ps.Address,
			}),
		})

		psmServersByID[ps.ID] = psmNodeID
	}
	logger.Infof("Created %d CyberArk_PSMServer nodes", len(psmServersByID))

	// Create CyberArk_UsesPSMServer edges (Platform → PSM Server)
	psmEdgeCount := 0
	for platID, psmSrvID := range platformPSMServerID {
		platNodeID, ok := platformsByID[platID]
		if !ok {
			continue
		}
		psmNodeID, ok := psmServersByID[psmSrvID]
		if !ok {
			if debug {
				logger.Debugf("Platform %s references PSMServerID '%s' but no matching PSM server node found", platID, psmSrvID)
			}
			continue
		}
		og.AddEdge("CyberArk_UsesPSMServer", platNodeID, psmNodeID,
			"id", "id", nil, false)
		psmEdgeCount++
	}
	logger.Infof("Created %d CyberArk_UsesPSMServer edges", psmEdgeCount)

	// Create CyberArk_ManagedByPSM edges (Account → PSM Server)
	accountPSMEdgeCount := 0
	for accountNodeID, platID := range accountPlatformID {
		psmSrvID, ok := platformPSMServerID[platID]
		if !ok {
			continue
		}
		psmNodeID, ok := psmServersByID[psmSrvID]
		if !ok {
			continue
		}
		og.AddEdge("CyberArk_ManagedByPSM", accountNodeID, psmNodeID,
			"id", "id", nil, false)
		accountPSMEdgeCount++
	}
	logger.Infof("Created %d CyberArk_ManagedByPSM edges", accountPSMEdgeCount)

	// Create CyberArk_PSMServerHostedOn external edges (PSM Server → AD Computer)
	psmHostedOnCount := 0
	for _, ps := range psmServers {
		addr := strings.TrimSpace(ps.Address)
		if addr == "" {
			continue
		}
		psmNodeID, ok := psmServersByID[ps.ID]
		if !ok {
			continue
		}
		og.AddEdge("CyberArk_PSMServerHostedOn", psmNodeID, strings.ToUpper(addr),
			"id", "name", nil, true)
		psmHostedOnCount++
	}
	logger.Infof("Created %d CyberArk_PSMServerHostedOn edges", psmHostedOnCount)
}

// addConnectionComponents creates the connection component nodes and the
// edges from the platforms that enable them.
func (b *builder) addConnectionComponents() {
	og, logger, pvwaTag, debug, connectionComponents := b.og, b.logger, b.pvwaTag, b.debug, b.in.ConnectionComponents
	platformsByID, platformConnectors := b.platformsByID, b.in.PlatformConnectors
	if len(connectionComponents) == 0 {
		return
	}

	logger.Infof("Processing %d connection components...", len(connectionComponents))
	connCompNodeCount := 0
	connCompsByID := make(map[string]string) // connectorID (lowercase) -> connCompNodeID

	for _, cc := range connectionComponents {
		if cc.ID == "" {
			continue
		}
		connCompNodeID := strings.ToUpper(fmt.Sprintf("caconncomp-%s-%s", cc.ID, pvwaTag))

		og.MergeNode(&Node{
			ID:    connCompNodeID,
			Kinds: []string{"CyberArk_ConnectionComponent", "CyberArkBase"},
			Properties: SanitizeProperties(map[string]interface{}{
				"id":          connCompNodeID,
				"connectorId": cc.ID,
				"displayName": cc.DisplayName,
			}),
		})

		connCompsByID[strings.ToLower(cc.ID)] = connCompNodeID
		connCompNodeCount++
	}
	logger.Infof("Created %d CyberArk_ConnectionComponent nodes", connCompNodeCount)

	// Create CyberArk_HasConnectionComponent edges (Platform → Connection Component)
	if platformConnectors != nil {
		connCompEdgeCount := 0
		for platID, connectorIDs := range platformConnectors {
			platNodeID, ok := platformsByID[platID]
			if !ok {
				platNodeID, ok = platformsByID[strings.ToLower(platID)]
			}
			if !ok {
				if debug {
					logger.Debugf("Platform '%s' from platformConnectors not found in platformsByID", platID)
				}
				continue
			}
			for _, connID := range connectorIDs {
				connCompNodeID, ok := connCompsByID[strings.ToLower(connID)]
				if !ok {
					if debug {
						logger.Debugf("Platform %s references connector '%s' but no matching connection component node found", platID, connID)
					}
					continue
				}
				og.AddEdge("CyberArk_HasConnectionComponent", platNodeID, connCompNodeID,
					"id", "id", map[string]interface{}{"enabled": true}, false)
				connCompEdgeCount++
			}
		}
		logger.Infof("Created %d CyberArk_HasConnectionComponent edges", connCompEdgeCount)
	} else {
		logger.Infof("No platform-to-connector mapping available; skipping CyberArk_HasConnectionComponent edges")
	}
}

// addPlaceholders creates typed placeholder nodes for objects that edges
// reference but the collection did not return. BloodHound would otherwise
// create kind-less "?" nodes for them on ingest, which kind-based queries
// never match.
func (b *builder) addPlaceholders() {
	og, logger, pvwaTag, referenced := b.og, b.logger, b.pvwaTag, b.referenced

	placeholders := 0
	for _, edges := range [][]*Edge{og.InternalEdges, og.ExternalEdges} {
		for _, e := range edges {
			for _, end := range []EdgeRef{e.Start, e.End} {
				if end.MatchBy != "id" {
					continue
				}
				if _, exists := og.Nodes[end.Value]; exists {
					continue
				}
				r, ok := referenced[end.Value]
				if !ok {
					r = nodeRefFromID(end.Value, pvwaTag)
				}
				kinds := []string{r.kind, "CyberArkBase"}
				if r.kind == "CyberArkBase" {
					kinds = kinds[1:]
				}
				og.MergeNode(&Node{
					ID:    end.Value,
					Kinds: kinds,
					Properties: map[string]interface{}{
						"id":          end.Value,
						"name":        r.name,
						"placeholder": true,
					},
				})
				placeholders++
			}
		}
	}
	if placeholders > 0 {
		logger.Infof("Created %d placeholder nodes for objects referenced but not collected (placeholder=true)", placeholders)
	}
}

// Create the CyberArk_Instance environment root node and connect it to the
// bounded set of top-level configuration objects via CyberArk_InstanceContains.
//
// Users and Groups are intentionally NOT linked here. In LDAP/AD-integrated
// vaults they can number in the millions (every directory-synced principal
// becomes a node), so fanning out an InstanceContains edge to each one blows
// up the export (observed 3.3M+ edges) without adding navigational value —
// users and groups already attach to the graph through their membership and
// safe-permission edges (CyberArk_MemberOf, CyberArk_HasAccessTo,
// CyberArk_CanGrantAccessTo, CyberArk_CanApprove, CyberArk_Created, etc.).
//
// Accounts are likewise not linked here — they remain nested under their safe
// via CyberArk_Contains (Instance → Safe → Account), mirroring hierarchical
// containment.
func (b *builder) addInstance() {
	og, logger, pvwaTag := b.og, b.logger, b.pvwaTag

	instanceNodeID := strings.ToUpper(fmt.Sprintf("cainstance-%s", pvwaTag))
	og.MergeNode(&Node{
		ID:    instanceNodeID,
		Kinds: []string{"CyberArk_Instance", "CyberArkBase"},
		Properties: SanitizeProperties(map[string]interface{}{
			"id":      instanceNodeID,
			"name":    pvwaTag,
			"pvwaTag": pvwaTag,
		}),
	})

	instanceChildKinds := map[string]bool{
		"CyberArk_Safe":                true,
		"CyberArk_Platform":            true,
		"CyberArk_PSMServer":           true,
		"CyberArk_ConnectionComponent": true,
		"CyberArk_Application":         true,
	}
	instanceEdgeCount := 0
	for nodeID, node := range og.Nodes {
		if nodeID == instanceNodeID {
			continue
		}
		for _, k := range node.Kinds {
			if instanceChildKinds[k] {
				og.AddEdge("CyberArk_InstanceContains", instanceNodeID, nodeID,
					"id", "id", nil, false)
				instanceEdgeCount++
				break
			}
		}
	}
	logger.Infof("Created CyberArk_Instance node (%s) and %d CyberArk_InstanceContains edges", instanceNodeID, instanceEdgeCount)
}

// Activity categories, by who used the credential and how.
const (
	activityRetrieve = "retrieve" // a password was shown, copied or retrieved
	activityConnect  = "connect"  // a session was opened with the account
	activityCPM      = "cpm"      // the CPM verified, changed or reconciled it
	activityOther    = "other"
)

// activityCountKey names the per-category counter kept for each category
// that is reported on CyberArk_UsedAccount edges.
var activityCountKey = map[string]string{
	activityRetrieve: "retrieveCount",
	activityConnect:  "connectCount",
	activityCPM:      "cpmCount",
}

// classifyActivity sorts an account activity's action text ("Retrieve
// password", "PSM Connect", "CPM Verify Password", ...) into a category.
// Action texts vary between PVWA versions and languages, so anything not
// recognised is activityOther rather than guessed at.
func classifyActivity(action string) string {
	a := strings.ToLower(strings.TrimSpace(action))
	switch {
	case strings.HasPrefix(a, "cpm"):
		return activityCPM
	case strings.Contains(a, "retrieve"), strings.Contains(a, "show"), strings.Contains(a, "copy"):
		return activityRetrieve
	case strings.Contains(a, "connect"), strings.Contains(a, "psm"):
		return activityConnect
	}
	return activityOther
}

// adAccountName reduces a user name as CyberArk stores it to the bare
// account name BloodHound uses in AD principal names: the down-level form
// "CORP\jdoe" and the UPN form "jdoe@corp.local" both become "jdoe".
func adAccountName(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	return StripAfterAt(name)
}

// matchTargetDomain finds the target domain an (already lower-cased) address
// belongs to. An address equal to a target domain is that domain itself
// (isDomain); otherwise the most specific target domain the address is a host
// in wins, so "srv.emea.corp.local" belongs to "emea.corp.local" rather than
// "corp.local" when both are targets. It returns "" when nothing matches.
func matchTargetDomain(address string, domains []string) (domain string, isDomain bool) {
	for _, d := range domains {
		if strings.ToLower(d) == address {
			return d, true
		}
	}
	for _, d := range domains {
		if strings.HasSuffix(address, "."+strings.ToLower(d)) && len(d) > len(domain) {
			domain = d
		}
	}
	return domain, false
}

// nodeRef is the kind and display name of a referenced node.
type nodeRef struct {
	kind, name string
}

// nodeIDPrefixes maps node-ID prefixes to node kinds.
var nodeIDPrefixes = []struct {
	prefix, kind string
}{
	{"CAUSER-", "CyberArk_User"},
	{"CAGROUP-", "CyberArk_Group"},
	{"CASAFE-", "CyberArk_Safe"},
	{"CAACCOUNT-", "CyberArk_Account"},
	{"CAPLATFORM-", "CyberArk_Platform"},
	{"CAPSMSERVER-", "CyberArk_PSMServer"},
	{"CACONNCOMP-", "CyberArk_ConnectionComponent"},
	{"CAAPP-", "CyberArk_Application"},
}

// nodeRefFromID recovers the kind and (upper-cased) name from a node ID, for
// references the builder did not record.
func nodeRefFromID(id, pvwaTag string) nodeRef {
	name := strings.TrimSuffix(id, "-"+strings.ToUpper(pvwaTag))
	for _, p := range nodeIDPrefixes {
		if strings.HasPrefix(name, p.prefix) {
			return nodeRef{kind: p.kind, name: strings.TrimPrefix(name, p.prefix)}
		}
	}
	return nodeRef{kind: "CyberArkBase", name: name}
}

// NormalizeDomains trims whitespace and trailing dots from target domains and
// drops empty entries, so " corp.local" or "corp.local." produce the same AD
// names as "corp.local".
func NormalizeDomains(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		d = strings.TrimRight(strings.TrimSpace(d), ".")
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

// isWildcardAllowedSafes reports whether a platform's AllowedSafes restriction is
// effectively unrestricted (matches any safe). The talk by Marat Nigmatullin
// (SO-CON 2026) highlights AllowedSafes=.* as an over-permissive setting that
// lets a platform's reconcile/logon accounts be attached to unexpected safes.
// An empty value or one of the common "match everything" regular expressions is
// treated as a wildcard.
func isWildcardAllowedSafes(allowedSafes string) bool {
	s := strings.TrimSpace(allowedSafes)
	switch s {
	case "", ".*", ".*.", "^.*$", "(.*)", ".+":
		return true
	}
	return false
}

// resolveLinkedAccountType maps a linked account's ExtraPassID to a machine
// linkType and a human-readable display name.
//
// CyberArk only fixes two of the extra-password slots: ExtraPass1 is always the
// logon account and ExtraPass3 is always the reconcile account. Every other slot
// (ExtraPass2, ExtraPass4, …) is a platform-defined "additional" account whose
// real type is declared, in order, in Platform.linkedAccounts — for example a
// Unix JumpAccount or a Cisco EnablePassword. The slots line up positionally:
// linkedAccounts[0] describes ExtraPass1, linkedAccounts[1] describes ExtraPass2,
// and so on.
//
// When platform metadata is available we resolve the additional slot's true type
// name from it. When it is not (platforms weren't collected, or the platform
// declares fewer linked accounts than the ExtraPassID implies) we fall back to a
// generic "additional" label. Note this deliberately no longer labels ExtraPass2
// as "enable": that was only ever correct for Cisco-style platforms and
// mislabeled every other additional account.
func resolveLinkedAccountType(extraPassID int, platformTypes []models.PlatformLinkedAccountType) (linkType, displayName string) {
	switch extraPassID {
	case 1:
		return "logon", "Logon Account"
	case 3:
		return "reconcile", "Reconcile Account"
	}

	// Any other slot is a platform-defined additional account. Resolve its real
	// type name positionally from the platform's linkedAccounts metadata.
	if extraPassID >= 1 && extraPassID-1 < len(platformTypes) {
		la := platformTypes[extraPassID-1]
		if la.Name != "" {
			display := la.DisplayName
			if display == "" {
				display = la.Name
			}
			return la.Name, display
		}
	}

	return "additional", "Additional Account"
}

// looksLikeIP reports whether s is an IPv4/IPv6 literal (as opposed to a
// hostname/FQDN). Allowed Machines may be expressed as either; IP literals will
// not match a BloodHound Computer node by name, so callers can flag them.
func looksLikeIP(s string) bool {
	return net.ParseIP(strings.TrimSpace(s)) != nil
}

// asBool best-effort coerces a value that CyberArk may return as a bool, a
// string ("true"/"false", "yes"/"no", "1"/"0"), or a number into a boolean.
func asBool(v interface{}) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true", "yes", "1":
			return true
		}
		return false
	case float64:
		return t != 0
	case int:
		return t != 0
	default:
		return false
	}
}
