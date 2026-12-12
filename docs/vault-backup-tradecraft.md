# Vault backup and key-material tradecraft

How backup rights and the Vault's key files become a path to every credential, and what CyberArkHound can and cannot show of it.

[← Back to the README](../README.md)

> ⚠️ **Authorized testing only.** Copying Vault data and decrypting it offline gives access to every credential in it. Do it only within a sanctioned engagement, or in your own lab.

## Why this matters

Every other edge in the graph describes the Vault's **logical** access control: safe membership, permissions, dual control, CCP applications. All of it is enforced by the running Vault.

Synacktiv's [cyberark-vault-dissector](https://github.com/synacktiv/cyberark-vault-dissector) (from the talk *"CyberArk: Trusted by Many, Understood by Few"*) showed that this control can be stepped around entirely. Its README describes the Vault's on-disk format and crypto and shows how a copy of the Vault data decrypts offline, without a running Vault, given the right key material:

| What you hold | What decrypts |
|---|---|
| The safe files (`PrivateArk\Safes\`) + the **recovery private key** (`recprv.key`) | Every safe item: each item's key is also wrapped under the recovery public key |
| The safe files + **`server.key`** + the `vault_safes` table (InnoDB `.ibd` file or a SQL dump) | Every safe item, through the per-safe keys the server key wraps |
| A Vault backup (`dump.gz`) + **`server.key`** + **`Backup.key`** | The backup |
| `VaultUser.pass` / `ReplicationUser.pass`, `Server.pvk` + **`server.key`** | Those credential files |

The tool lists CyberArk PAM Self-Hosted v12.6 as tested; other versions may differ. Its README says a Disaster Recovery Vault copy works as input.

Once decrypted offline, nothing of the Vault's own control applies: no safe permission check, no dual-control approval, no entry in the Vault audit trail.

## What CyberArkHound maps

CyberArkHound collects through the PVWA REST API with read-only rights. It cannot see the Vault servers, their disks or the key files, so it cannot draw "who can read `recprv.key`". It can show **who is allowed to copy safe data out of the Vault**, which is the other half of the path:

- **`CyberArk_CanBackup`** (User → Safe, non-traversable) is drawn where a user can replicate the safe. Backups are made with the **PAReplicate** utility from the Vault Backup Utility package, and [CyberArk's documentation](https://docs.cyberark.com/pam-self-hosted/latest/en/content/pas%20inst/using-the-cyberark-backup-process.htm) requires both halves:

  > In order to be able to issue the replicate utility in a Safe, a user must have the 'Backup All Safes' user authorization and the 'Backup Safe' authorization in the Safe being replicated.

  CyberArkHound reads the authorization from each user's details (and marks the user `backupAllSafes: true`), and the `backupSafe` permission from safe membership, the user's own or any group's it belongs to, nested groups included. The edge records `direct` and `viaGroups` to show where the permission comes from.
- The **`BACKUP_PATH_EXPOSURE`** finding lists each user with at least one such edge, once.

According to the same documentation, PAReplicate exports both the safes' **Data** and the Vault's **Metadata** folders to the backup machine. That is the input the dissector's `server.key` path needs as well as its `recprv.key` path.

The edge is **non-traversable**: the copy that a backup produces is still encrypted, and the key material needed to read it is outside the graph. Marking it traversable would claim every backup operator owns every credential.

### Expected holders

CyberArk ships built-in principals for this work. According to CyberArk's community article on built-in users and groups, the **Backup Users** group carries the Backup Safe permission and the predefined **Backup** user is added to it automatically. Expect the Backup user in the finding: the point is to review **who else** appears, and where the backup and DR machines and key files are.

Built-in safe members are collected by default (`--include-predefined-members`). With it turned off, the Backup Users group's `backupSafe` memberships are missing and so are the edges they produce. The `Backup All Safes` authorization is read from each user's details, so it is missing for users whose details could not be loaded (listed in the run's INCOMPLETE report). If your Vault grants the authorization in a way PVWA does not report on the user, the edge is missing too: the group's `safePermissions` (`canBackupSafe`) still show the safe half.

## Validating a finding (authorized testing)

1. **Who can back up what:** run the [backup queries](queries.md#vault-backup-cyberark_canbackup). `viaGroups` on each edge names the groups that give the safe permission.
2. **Can a held principal replicate?** PAReplicate runs on Windows and needs network access to the Vault (TCP 1858) from an address the Vault accepts, and a logon the backup user is allowed:

   ```
   CreateCredFile.exe user.ini Password /Username <backupUser> /Password <password>
   PAReplicate.exe Vault.ini /LogonFromFile user.ini /FullBackup
   ```

3. **Can the copy be read?** Only with the key material. Check where `recprv.key` is kept (it should be kept offline, not on the Vault server), whether `server.key` sits on the Vault disk or in an HSM, and who can read the backup server's and DR Vault's disks. With authorization, decrypt a test item:

   ```bash
   arkdissector -r recprv.key -i "Safes/Data/<safe>/Root/<item>"
   ```

## Hardening

- Keep **`recprv.key`** offline. It is needed only for recovery and decrypts everything on its own.
- Protect **`server.key`** with an HSM where possible, and treat the Vault, **DR Vault** and **backup server** hosts, their disks, snapshots and backups as Tier 0.
- Treat **`Backup.key`** and the **`.pass` / `user.ini` credential files** on component, DR and backup servers as Tier-0 secrets.
- Give `Backup All Safes` only to the backup user, keep the membership of **Backup Users** minimal, and do not give `backupSafe` to individual users.
- Alert on replication from a host other than the known backup server, or outside its schedule.

## Tradecraft Reference

- Mehdi Elyassa (Synacktiv), *"CyberArk: Trusted by Many, Understood by Few"* — [synacktiv/cyberark-vault-dissector](https://github.com/synacktiv/cyberark-vault-dissector) (MIT).
- [Use the Backup Process](https://docs.cyberark.com/pam-self-hosted/latest/en/content/pas%20inst/using-the-cyberark-backup-process.htm) (CyberArk documentation): the authorizations PAReplicate needs and what it exports.
- [PAReplicate Configuration and Usage](https://live.paloaltonetworks.com/t5/pam-self-hosted-articles/pareplicate-configuration-and-usage/ta-p/1429571) (CyberArk community).
- [Built-In Users and Groups](https://live.paloaltonetworks.com/t5/pam-self-hosted-articles/built-in-users-and-groups/ta-p/1427665) (CyberArk community).
