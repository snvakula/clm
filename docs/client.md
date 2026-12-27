# Linux client guide

Install Bash, Python 3.11 or later with `venv` and `ensurepip`, the OpenSSL command, system CA certificates, GNU coreutils and util-linux `flock` using your distribution's package manager. On Debian, Python's virtual environment support is supplied by `python3-venv`. The installer uses a dedicated virtual environment and verifies Python dependency hashes. Platforms without wheels for the pinned versions may need the packages' native build tools, including a C and Rust toolchain.

Run the installer from the repository and edit the live configuration as root.

```sh
sudo ./scripts/install-client-linux.sh
sudoedit /opt/clm-client/config/client.yaml
```

The installer links `/usr/local/bin/clm-client` to `/opt/clm-client/bin/clm-client`. If the name is already in use by another file or link, resolve the conflict before re-running the installer.

The certificate storage directory `/opt/clm-client/certificates/` and its subdirectories are root-owned with mode `0700`. Certificates, private keys and manifests use mode `0600`. Configure consuming services to read the files with the required local privileges.

Set the HTTPS address of your CLM server, the user name registered with `clm user add`, and the token issued for that user. Use the exact spelling and case of the user name. Keep the file owned by root and at mode `0600`.

```yaml
server: https://clm.example.com
user: 'git'
token: 'replace-with-your-user-token'
```

After rotating a user's token, update `client.yaml` with the replacement. The client uses the host CA store to verify both the server's HTTPS connection and the downloaded certificates.

```sh
sudo /opt/clm-client/bin/clm-client update
sudo /opt/clm-client/bin/clm-client status
```

`update` fetches all the certificates currently assigned to the authenticated user. It validates the entire batch before changing the local generation links and skips downloads for unchanged generations. Existing files remain available if the server is unreachable or withdraws a grant. `status` shows the configured user name, installed certificates, expiry dates, full certificate and private key paths, and the last update result. Use `status --json` for monitoring.

On hosts running systemd, the installer stores the timer and service files in `/opt/clm-client/systemd/`, links them from `/etc/systemd/system/`, and enables and starts the timer. The persistent timer checks daily between 04:00 and 07:00 UTC. Use `systemctl edit clm-client-update.timer` to adjust the schedule.

On other hosts, schedule `/opt/clm-client/bin/clm-client update` as root using the host scheduler. For example, a root crontab can run it once a day at 05:00 local time.

```cron
0 5 * * * /opt/clm-client/bin/clm-client update
```

The installer configures logrotate when it is installed. Otherwise, rotate `/opt/clm-client/logs/clm-client.log` with your host's logging tools.

## Local repair and validation

Run `sudo clm-client update` to restore missing or damaged local PEM files from the assigned generation. This requires the server to be reachable and the grant to remain valid. No CA request is made. CLM checks the identity, dates, chain, key pairing and manifest before activation. It reconstructs a damaged manifest from verified local PEMs without downloading or reloading. It also restores a missing generation directory or current link. Conflicting links, downgrades and a changed previously recorded manifest at the same version fail closed. If state is lost, an installed certificate can be adopted again when its validated manifest matches the server. Otherwise restore a consistent backup.

For same-version repairs CLM stages a private sibling directory, journals the original inode and uses Linux `renameat2(RENAME_EXCHANGE)` to swap complete directories. Use a local filesystem and libc that support this operation, such as Debian 13 on ext4. Failure leaves the old files available. If the current generation was damaged, rollback can select a retained valid previous generation. The recorded version still prevents downgrades. Correct failed hooks and retry `update` to reconcile an interrupted transaction. Keep the pending state and generation directories together.

For Nginx on systemd hosts, install the optional checks and reload hook from the reviewed checkout.

```sh
sudo install -m 0700 examples/client/validate.d/nginx /opt/clm-client/config/validate.d/nginx
sudo install -m 0700 examples/client/hooks.d/reload-nginx /opt/clm-client/config/hooks.d/reload-nginx
```

The client runs executable scripts in `config/validate.d` in filename order with event `validate` after switching the validated batch and before `hooks.d`. Keep validators read-only and use the same ownership and permissions as update hooks. A non-zero result restores the links and skips service hooks. The example reload hook tests the final configuration again after any snippet changes and reloads only an active Nginx. Choose one reload or restart strategy per service. On shared hosts, restrict hooks to the identifiers that the service consumes using `CLM_UPDATED_CERTIFICATES`.

## Certificate update hooks

Place executable root-owned scripts in `/opt/clm-client/config/hooks.d/` and give them mode `0700`. The client runs them by file name once per changed batch, after the new certificate and key paths are active. It skips hooks when the certificate material stays the same.

Example hooks are available in `examples/client/hooks.d/`. To enable the example that restarts running Apache and Nginx services, copy it into the client's hook directory.

```sh
sudo install -m 0700 examples/client/hooks.d/restart-web-servers \
    /opt/clm-client/config/hooks.d/restart-web-servers
```

A hook receives `CLM_CLIENT_ROOT`, `CLM_HOOK_EVENT` and `CLM_UPDATED_CERTIFICATES`. The last variable lists the changed DNS identifiers separated by newlines. The update event is `updated`. If a hook fails, CLM restores the previous certificate links and calls each attempted hook with `rollback`. Make hooks safe to retry. The client limits each run to 120 seconds and reports failures by script name. Keep script dependencies and any output under your own control. Configure services independently to consume the stable paths shown by `status`.

### Nginx certificate snippets

On an Nginx host, enable the optional hook from the checkout that supplied your client.

```sh
sudo install -m 0700 examples/client/hooks.d/nginx-snippets \
    /opt/clm-client/config/hooks.d/nginx-snippets
```

The hook writes `/etc/nginx/snippets/clm/example.com.conf` for either `example.com` or `*.example.com`. If both certificates are active, the wildcard certificate takes precedence. Check that the selected certificate covers the names in the Nginx server block. For example, `*.example.com` covers `www.example.com`; the zone root requires its own certificate.

The filename uses the domain's ASCII form, including Punycode where applicable. The hook checks the filesystem's filename limit. With a limit of 255 bytes, domains can be up to 250 bytes because `.conf` takes five. Longer names use `_sha256-<digest>.conf`, where the digest is the hexadecimal SHA-256 of the ASCII domain without the wildcard prefix.

Include the chosen snippet inside the Nginx `server` block.

```nginx
include snippets/clm/example.com.conf;
```

The snippet references the active certificate and private key through the client's stable `current` paths. On rollback, the hook selects from the restored certificates and removes its snippet if neither certificate remains active. When both example hooks are enabled, `nginx-snippets` runs before `restart-web-servers`.

For a certificate the client already has, generate its snippet once before adding the Nginx include. Use the identifier from `clm-client status`.

```sh
sudo env CLM_CLIENT_ROOT=/opt/clm-client CLM_HOOK_EVENT=updated \
    CLM_UPDATED_CERTIFICATES=example.com /opt/clm-client/config/hooks.d/nginx-snippets
```

After editing the Nginx configuration, check it with `sudo nginx -t` and reload Nginx through your service manager.
