# Operations and recovery

## Protect the server and clients

- Use encrypted underlying storage and encrypted backups. CLM stores all private keys, including ACME account and working keys, as standard PEM files. Disk encryption does not protect against a compromised running VM, privileged OS accounts or a compromised application.
- Keep `/opt/clm/config`, `/opt/clm/tls` and `/opt/clm/acme/instances` inaccessible to the API identity. Treat the whole ACME instance as sensitive, including working state, recovery journals and old keys. Keep each client's configuration and certificate storage under `/opt/clm-client/` private.
- The server certificate repository is owned by `clm:clm`. Its directories use mode `0700` and published files use mode `0600`. The systemd service mounts the repository read-only for the API. DNS credentials, ACME private keys and client credentials are owner-only. The API has a writable SQLite database for activity and audits, and a read-only certificate mount. Keep the API identity unique to CLM.
- Keep TLS certificate verification enabled and restrict network access with both Nginx allow rules and the host firewall. Review proxy and forwarding configuration before deploying a second proxy. Never add an access log format containing request credentials.
- Never enable native acme.sh cron, debug or upgrade jobs in CLM instances. Upgrade the pinned engine and patch together after reviewing upstream changes to supported flags, renewal and DNS cleanup.
- Limit every IAM credential to its exact hosted zones and TXT endpoints. Apply normal Debian security updates. Periodically inspect access assignments and rotate tokens and DNS credentials through a protected channel.

## Monitor and troubleshoot

The server renewal timer starts from 02:00 UTC with up to 30 minutes of random delay. The client update timer starts from 04:00 UTC with up to three hours of random delay. Both are persistent. Change schedules with systemd drop-ins.

Use `clm status --json` and `clm-client status --json` for Zabbix or another monitoring system. Check expiry, the last renewal or update attempt, recorded failures and repository inconsistencies. Use a privileged local collection method that exposes only the health information your monitor requires. Alert on failed units as well, which catches errors before CLM can write status. Server and client logs are in their `logs/` directories. Install logrotate on client hosts for automatic weekly rotation or configure local log rotation. systemd services also send output to the journal. The server database holds the audit trail, with download activity, authentication failures, access changes and certificate operations. Plan capacity and the retention of encrypted database backups.

| Problem | What to check |
|---|---|
| Missing or ambiguous delegation | Check the exact public `_acme-challenge` CNAME for the identifier and the final target against the alias configuration. The hostname's own record is required. |
| DNS provider or ACME failure | Check zone NS delegation, credentials and session expiry, scoped IAM or Cloudflare token permissions and CA rate limits. Supply the original account and alias configuration if a pending cleanup requires it. Check for external writers on shared endpoints. |
| Missing or expired local Nginx deployment | Run `clm tls` locally. Check `journalctl -u clm-nginx-check.service` and `nginx -t`. Preserve `tls/pending.json` until recovery completes. |
| HTTP 502 or 504 | Inspect the Nginx error log and `systemctl status clmd.socket clmd.service`. Check the socket path and access for the Nginx worker. |
| HTTP 503 on a CLM API endpoint | Check `journalctl -u clmd.service` for the route and failure code. For `EACCES`, check access to the SQLite database, publication lock and certificate generation as applicable to the failing endpoint. The published directories must be readable and traversable by `clm`, and published files must be readable by `clm`. |
| User authentication or grant fails | Confirm the user is enabled, the token is current and the certificate is granted and valid. Set the matching user name and token in `/opt/clm-client/config/client.yaml`. |
| Client hook fails | Check the executable under `/opt/clm-client/config/hooks.d/` and the service it calls. Re-run `/opt/clm-client/bin/clm-client update` after correcting the problem. |
| Interrupted publication | Run `clm check` to reconcile pending filesystem and database state. Inspect the existing files and use the consistent backup if reconciliation reports damage. The API reads complete versions from the database association. |
| Certificate cannot be revoked | Verify that the current published certificate is the one present in the configured ACME instance. If an imported certificate or an interrupted CA revocation cannot be confirmed by CLM, resolve it with its issuer using the original certificate and issuing account. |

For a DNS operation interrupted after a provider request, preserve the per-account `dns-operation.json` and its original alias configuration. Retry the original operation so CLM can reconcile the record. Check the DNS provider for other values before any manual remediation. The journal is sensitive and should not be pasted into tickets or logs.

## Client compromise

1. Immediately disable the affected client or revoke its grants. Rotate its token before enabling it again and investigate where the token may have been copied.
2. Identify every certificate and key the client could have obtained using assignments and server audit records. Disabling a token cannot invalidate existing private key copies.
3. Reissue each affected certificate with `clm cert rotate-key` and distribute the new generation to trusted clients. Revoke the compromised certificate at the CA. If the affected generation is still current and active, use `clm cert revoke` before rotating, and coordinate the resulting distribution gap. Otherwise use the issuer's procedure to revoke the prior generation. Verify the new serial and successful service reload on every client.
4. Protect and review retained past generations, logs and backups as part of the incident. If the CLM server or DNS credentials may have been compromised, rotate DNS credentials, review DNS changes and reissue every potentially affected certificate.

## Back up and restore

Establish your recovery point and recovery time objectives and routinely practise restoration on an isolated Debian 13 host. The archives contain live secrets. Create them with mode `0600` on encrypted backup storage, restrict who can restore them, and keep off-host copies according to policy.

For a consistent server backup, stop `clm-renew.timer`, allow any running renewal to finish, stop `clmd.socket` and `clmd.service`, and prevent manual commands during the snapshot. Copy `config`, `data`, `tls` and `acme/instances` together, preserving modes, ownership and symlinks. Include application logs and the system Nginx site, TLS material, firewall configuration and systemd drop-ins if needed for a full host recovery. For example, after quiescing the server:

```sh
umask 077
tar --acls --xattrs -C /opt/clm -cpf /path/on/encrypted-storage/clm-backup.tar \
    config data tls acme/instances
```

Start the socket and timer again after the archive completes. For clients, stop the update timer and allow any live update to finish. Archive `config`, `data` and `certificates` together. Back up the consuming service configuration separately.

To restore on a new host, install the reviewed release and stop its CLM units before moving data into place. Inspect the archive listing and unpack in an empty root-only directory on encrypted storage. Restore the directories as a matched set, keeping the fresh empty directories until verification succeeds. Map archived `clm` ownership to the destination `clm` UID and GID if they changed. Preserve the server data directory's sticky and setgid bits, private instance access and certificate ownership. Restore clients as root without dereferencing `current` links. Reconcile with `clm check`, check expiry and status, run `nginx -t`, and then start the server socket and timer. Verify an authorised client against HTTPS. For each client, verify the current paths and local service configuration before restarting its update timer.

An older server backup can leave clients ahead of the restored generation counter. The client rejects a lower generation. Recover a newer consistent server backup where possible. Otherwise coordinate with the service operator to detach and reinstall the certificate safely, retaining the existing working files until the replacement is ready.

## Upgrade and remove

Take a consistent backup before upgrading. For a 2.0 installation, omit the new `tls` directory from the pre-upgrade archive. Version 2.1 keeps schema 2 and the same API. New settings are optional. Before downgrading, remove the new settings, complete any pending deployment and restore a compatible backup if you used new provider state. Stop the relevant CLM services and timers, then run the appropriate installer. Installers preserve operator settings, credentials and certificate data. The server installer also preserves the ACME account state and updates the SQLite schema when required. It restarts a running distribution daemon after installation. If you stopped the distribution socket for maintenance, start it again after upgrading. On a client without systemd, restore the scheduled update job after verifying the upgrade.

If a code rollback is necessary, stop the CLM services and timers. Reinstall the previous reviewed checkout to restore matching system units and engine. If the database schema changed or the two components are incompatible, restore the pre-upgrade backup as a consistent set before restarting. Never downgrade the running database manually. The current SQLite schema is version 2. The server installer migrates version 1 in place and preserves accounts, token hashes and grants. Set `user` in each client configuration and deploy the updated server and client together.

To uninstall the server, disable and stop the renewal timer and API socket, stop any corresponding services, and remove the CLM unit links from `/etc/systemd/system/`, the logrotate entry and the Nginx site. Reload systemd and Nginx after validating Nginx configuration. To uninstall a client, disable its scheduled job and remove the corresponding command link from `/usr/local/bin/`. On systemd hosts, stop the update service and remove the CLM unit links. Remove the client's logrotate entry if present. Verify or migrate any consuming service before removing its certificate files. Both procedures leave the application tree and data available for recovery. Remove them separately only after confirming the backups and the impact on all deployments.

## Deployment checks

Use a clean Debian 13 server and clean Linux client hosts or VMs. Run fresh installs twice and then upgrade from the same data set. Compare credential modes, installed grants, certificate links and timer inventory. Confirm that `clm` can read published key files and that the systemd sandbox prevents writes to the certificate repository and access to DNS credentials and ACME account keys. Confirm the only backend listener is the Unix socket and that Nginx authorises the intended network ranges.

With designated administrator-controlled domains and authorised scoped DNS credentials, run the workflow in [specification §24](specification.md#24-deployment-verification). Verify the zone root, wildcard and exact hostname remain separate, two clients receive the same assigned wildcard, and a client cannot obtain an unassigned certificate. Exercise a second account of each provider, move a CNAME to a different configured account, and verify the new association after successful publication. Use a harmless TXT value at a test endpoint and verify that it and its TTL survive issuance and cleanup. Check a non-forced renewal and an explicitly authorised key rotation, and compare active serials and public keys.

For a client on a host without systemd, schedule a run using the local scheduler and inspect its output. On each client, exercise executable hooks after a certificate change and a deliberately failing hook to verify rollback. Confirm the expected time windows using `systemctl list-timers`. Finally, restore the test backups onto fresh hosts and repeat the authenticated download and service checks.

## Update dependencies

Update Python pins in `pyproject.toml`, regenerate the Python 3.13 server, client and build locks with hashes, then run the test suite and both dependency audits. Review transitive changes as well. For acme.sh, compare the release's help and source, review the patch against the new release, pin the commit and archive checksum, and repeat the offline engine and manual deployment checks before shipping.

Upstream references include the [acme.sh command documentation](https://github.com/acmesh-official/acme.sh/wiki/How-to-issue-a-cert), [challenge alias mode](https://github.com/acmesh-official/acme.sh/wiki/DNS-alias-mode), [pinned engine source](https://github.com/acmesh-official/acme.sh/tree/5567d7fe7298fd37aca53194885ba444c6678669), [Route 53 transactional changes](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html) and [AWS Signature Version 4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html).
