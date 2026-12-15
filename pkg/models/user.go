package models

import "encoding/json"

// Bool returns a pointer to b, for the optional flags on User.
func Bool(b bool) *bool { return &b }

// UnmarshalJSON decodes a PVWA user. PVWA names the LDAP DN
// distinguishedName; earlier releases of this tool decoded (and wrote into
// --save-raw snapshots) userDN instead, which is still read when
// distinguishedName is absent. Those snapshots also hold "enabled": false for
// every user, because PVWA never sends that key; it is deliberately not read,
// so such users stay unknown rather than disabled.
func (u *User) UnmarshalJSON(data []byte) error {
	type plain User
	var aux struct {
		plain
		LegacyUserDN string `json:"userDN"`
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*u = User(aux.plain)
	if u.UserDN == "" {
		u.UserDN = aux.LegacyUserDN
	}
	return nil
}

// StatusReported reports whether PVWA returned the user's enableUser flag.
// The Users list leaves it out, so a user without it needs the per-user
// details call before its enabled state is known.
func (u User) StatusReported() bool { return u.Enabled != nil }
