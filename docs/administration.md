# Administrator guide

## Install the server

Use a Debian 13 host with encrypted underlying storage mounted at `/opt/clm` or covering it. Assign an operator-controlled FQDN and choose CLM-managed TLS or supply a publicly trusted certificate for the Nginx HTTPS endpoint. Allow HTTPS access only from authorised networks or VPN clients. Outbound HTTPS is required for Let's Encrypt, your DNS providers and Google Public DNS over HTTPS. Installation downloads packages and a checksum-verified acme.sh source archive. It does not issue certificates or contact the configured DNS providers.

Run the installer as root from the reviewed checkout.

```sh
sudo ./scripts/install-server.sh
```

The installer places the working configuration in `/opt/clm/config/`. Set the ACME contact email in `clm.yaml` and configure DNS as described below. The Route 53 file includes the mapping layout for two AWS accounts in comments. Re-running the installer preserves configured files.

The installer links `clm` and `clmd` from `/usr/local/bin/` to the launchers in `/opt/clm/bin/`. If either name is already in use by another file or link, resolve the conflict before re-running the installer.

Edit `/etc/nginx/sites-available/clm`. Set `server_name`, TLS paths and explicit IPv4 and IPv6 network allow rules before `deny all`. Apply corresponding firewall rules. Enable the site using a link in `/etc/nginx/sites-enabled/`, then run `nginx -t` and `systemctl reload nginx`. For CLM-managed TLS, complete the local bootstrap below before enabling the site. Debian's default Nginx site can be disabled if this host does not serve it.

The installer stores the CLM units in `/opt/clm/systemd/`, links them from `/etc/systemd/system/`, and enables and starts the renewal timer. It restarts `clmd.service` if the daemon is already running. Enable the distribution socket when the host configuration is ready.

```sh
sudo systemctl enable --now clmd.socket
```

The socket at `/opt/clm/run/clmd.sock` is accessible to the standard Debian Nginx group `www-data`. There is no application TCP listener.

The installed server package is in `/opt/clm/app`. The Python interpreter and dependencies use a single standard virtual environment at `/opt/clm/venv`. The shared acme.sh executable is at `/opt/clm/acme/acme.sh`, and each DNS account keeps its own working state under `/opt/clm/acme/instances/`.

## DNS zones and Cloudflare

Keep existing Route 53 accounts and aliases in `route53.yaml`. For direct validation or zone-based delegation, edit `/opt/clm/config/dns.yaml`. The installer supplies empty mappings. An absent file on a legacy installation also leaves the original behaviour intact. See the [mixed account example](../examples/server/dns.yaml).

```yaml
accounts:
  public:
    provider: cloudflare
    credentials_profile: primary
zones:
  example.com:
    account: public
    hosted_zone_id: '11111111111111111111111111111111'
```

Replace the ID with the active Cloudflare zone's 32-character lowercase hexadecimal Zone ID. Create a custom API Token restricted to this zone with **Zone / Zone / Read** and **Zone / DNS / Edit**. Use a separate profile for each account. Enter the token in `/opt/clm/config/cloudflare/credentials` under the matching section as shown in the [credentials template](../examples/server/cloudflare-credentials). Keep provider directories root-owned with mode `0700` and files root-owned with mode `0600`. Never put credentials in YAML, command arguments, a shared default section or shell startup files. Rotate a token by replacing its value in the private profile.

For Route 53, reference an account already in `route53.yaml` or define one with `provider: route53`, an AWS credentials profile and the public hosted zone ID. Account labels must be unique across both files. Profiles must be distinct within a provider. Keep account labels stable when rotating credentials. A different account should receive a new label. AWS instance names are unchanged. Cloudflare instances use `cloudflare.<label>`.

CLM looks up the exact public challenge name, following any CNAME chain. A legacy alias matches only an explicit delegation. Otherwise CLM selects the most specific configured zone containing the final challenge name, matching whole DNS labels. For example, a challenge at `_acme-challenge.git.sub.example.com` uses `sub.example.com` ahead of `example.com`. Without a CNAME, an explicit zone authorises direct validation. An unknown destination fails closed. Configure separately delegated child zones explicitly. The selected provider must confirm the zone and its public nameservers before writing.

The pinned acme.sh engine loads CLM's `dns_cf` hook. The stock hook persists tokens and accepts duplicate values. CLM instead uses the [Cloudflare DNS Records API](https://developers.cloudflare.com/api/resources/dns/subresources/records/) over verified HTTPS. It journals a unique record comment before creation and checks the comment, TXT value, name and zone before deleting by record ID. Avoid concurrent external edits to CLM records. Cloudflare provides no atomic compare-and-delete. If cleanup fails, keep the journal and restore the original account mapping before retrying. Do not copy ACME instances, tokens or journals between installations.

## Manage the server's own HTTPS certificate

This is optional. Existing deployments can retain their current TLS arrangements. Configure DNS first. Set the exact public hostname in `/opt/clm/config/clm.yaml` alongside the contact email.

```yaml
account_email: operator@example.com
server_tls: clm.example.com
```

Run `sudo clm check` and `sudo clm tls` before enabling a new Nginx site. The latter is a production issuance command when no usable certificate exists. Configure the following directives inside the supplied site, set the hostname and allow rules, enable the socket and site, test and reload Nginx.

```nginx
ssl_certificate /opt/clm/tls/current/fullchain.pem;
ssl_certificate_key /opt/clm/tls/current/privkey.pem;
```

The root-only deployment has its own atomic link and rollback journal. CLM validates local repository material, switches both files together, runs `nginx -t` via `clm-nginx-check.service` and uses `systemctl reload-or-restart nginx.service` on a change. This can start a stopped Nginx. Fix validation errors before retrying. The check runs separately so the renewal unit can retain its read-only system mount. A failed change restores the old link. A published certificate remains available for local retry without another issuance.

The existing server timer runs `clm cert renew --all`. It includes a missing configured hostname and redeploys after renewal checks even when renewal is not due. Revoked and deleted rows remain excluded. Imported certificates still require explicit ACME enrolment as described below. Run `sudo clm tls` to repair a missing or expired deployment immediately, including while the site or API is down. The server never calls its own HTTPS endpoint for this work. A fresh issuance still needs public DNS and outbound CA and provider access. No client grant is created.

The client and server can run on one host. Keep their separate roots, credentials, jobs and links. Use the server's local path for the distribution site. Give the client only the grants for its other services and use the normal verified HTTPS URL.

## Configure Route 53 and ACME

Set the operator contact email in `/opt/clm/config/clm.yaml`. CLM passes `account_email` to acme.sh as the contact for the Let’s Encrypt account. Fill in `/opt/clm/config/route53.yaml` using the [two-account example](../examples/server/route53.yaml). Each account has one unique static credentials profile. Each configured alias maps to a single account and public hosted zone. Several aliases can refer to the same account or zone. The initial `{}` values are empty YAML mappings. Replace them with your account and alias mappings.

Enter the access key ID and secret in `/opt/clm/config/aws/credentials` using the [profile example](../examples/server/credentials). Set `aws_session_token` for temporary AWS credentials and replace the credentials before they expire. Keep the directory private and credentials mode `0600`. Use narrowly scoped IAM permissions per account and hosted zone. The [IAM example](../examples/server/iam-policy.json) grants reads on one hosted zone and permits atomic `CREATE` and `DELETE` operations only at one named TXT endpoint. Repeat the scoped policy for additional endpoints. Protect shared challenge endpoints from other automatic writers.

The alias is specified without the `_acme-challenge.` prefix in CLM. Create CNAME records from the exact challenge names in the domains you wish to validate. The zone root and wildcard under the same domain share the challenge record but remain distinct certificates. Subdomains need their own CNAME.

```dns
_acme-challenge.example.com.     CNAME _acme-challenge.acme.example.com.
_acme-challenge.git.example.com. CNAME _acme-challenge.acme.example.com.
_acme-challenge.example.net.     CNAME _acme-challenge.acme.example.org.
```

The target must terminate in the public hosted zone named in the configuration. CLM checks the public NS delegation against Route 53 and rejects an endpoint below a more specific zone. Existing simple TXT values and their TTL are preserved. Routing-policy TXT record sets are rejected. Route 53 applies the conditional deletion of the exact old record set and creation of the replacement in a single change batch. If another writer changes the record set between the read and the transaction, the change fails safely.

Run `sudo /opt/clm/bin/clm check` after configuration. The check validates local configuration, credential permissions, the database and active repository contents. Issuance validates the live public DNS delegation and Route 53 zone. The pinned engine is installed without invoking the native installer or enabling native renewal.

## Administrative CLI

Run the administrative executable at `/opt/clm/bin/clm` as root. Quote wildcard identifiers in the shell. Commands show progress on stderr during DNS lookup, issuance, validation and publication. Inspection commands display labelled records by default and keep JSON on stdout when requested. Successful operations return zero. Usage errors return two. A failed operation returns one.

| Command | Behaviour |
|---|---|
| `clm tls` | Issues or restores the configured local Nginx certificate. |
| `clm cert issue DNS_NAME [--key ALGORITHM]` | Issues or repairs one certificate. Reuses a valid existing certificate. |
| `clm cert list [--json]`, `clm cert show DNS_NAME [--json]` | Reports identity, status, generation, validity and account metadata. |
| `clm cert renew DNS_NAME [--force]`, `clm cert renew --all [--force]` | Lets acme.sh determine eligibility. Force only for an explicitly authorised reissuance. A failed certificate does not stop the batch. |
| `clm cert rotate-key DNS_NAME [--key ALGORITHM]` | Forces reissuance with a new private key. Allows an explicit algorithm change. |
| `clm cert revoke DNS_NAME` | Revokes the matching current ACME-managed certificate and stops distribution. Preserves repository files. |
| `clm cert delete DNS_NAME [--force]` | Deletes stored generations and assignments. Active assignments require `--force`. This command does not request CA revocation. |
| `clm cert import DNS_NAME DIRECTORY` | Validates the four standard PEM files and publishes a generation. |
| `clm user add USER`, `clm user rotate-token USER` | Prints a new random bearer token once to stdout. Rotation invalidates the prior token. |
| `clm user grant USER DNS_NAME`, `clm user deny USER DNS_NAME` | Grants after obtaining valid material or removes a grant immediately. |
| `clm user disable USER`, `clm user enable USER`, `clm user delete USER` | Changes access immediately. Deleting a user removes all its grants. |
| `clm user list [--json]`, `clm user show USER [--json]` | Shows user names, access and activity without token hashes. |
| `clm status [--json]` | Reports certificate expiry, renewal attempts and repository inconsistencies. |
| `clm check`, `clm version` | Runs local checks or prints the application version. |

Supported key algorithms are `ec-256` (default), `ec-384`, `rsa-2048`, `rsa-3072` and `rsa-4096`. When acme.sh reports that renewal is not due, CLM keeps the current generation and skips export unless it is recovering an interrupted renewal. Avoid forced retries during CA rate limiting.

## Import existing certificates

Prepare a root-only directory on encrypted storage containing `cert.pem`, `chain.pem`, `fullchain.pem` and `privkey.pem` in standard PEM format. Keep the private key mode `0600`. The leaf must have exactly the requested DNS SAN and chain to the system trust store.

```sh
sudo /opt/clm/bin/clm cert import git.example.com /path/to/protected/migration
sudo /opt/clm/bin/clm user grant git git.example.com
```

The imported generation is available through existing grants. To enrol it for automatic renewal, configure DNS and credentials, then explicitly run `sudo /opt/clm/bin/clm cert renew git.example.com` and check the account and generation using `clm cert show`. A newly issued, validated ACME generation establishes the account's renewal state. Remove the protected migration copies once the transition is verified.

## Distribution API

Send both `X-CLM-User: USER` and `Authorization: Bearer TOKEN` on each protected request over HTTPS. The user name and token must belong to the same enabled account. The API never uses query parameters for credentials. All API responses carry `Cache-Control: no-store`.

| Request | Response |
|---|---|
| `GET /v1/health` | Minimal JSON health response. |
| `GET /v1/user` | Authenticated user name. |
| `GET /v1/certificates` | JSON with only assigned, valid certificates. Each entry contains `certificate_id`, URL-safe `id`, `version` and `not_after`. |
| `GET /v1/certificates/{id}/manifest` | Current manifest containing exact DNS identity, version, certificate metadata and SHA-256 checksums. |
| `GET /v1/certificates/{id}/versions/{version}/bundle` | An uncompressed ZIP containing only `cert.pem`, `chain.pem`, `fullchain.pem`, `privkey.pem` and `manifest.json`. |

Fetch the manifest first and use its generation to download the immutable bundle. Each manifest grants the authenticated user a five-minute lease for that generation, so an authorised download can finish across a publication. Grant removal, disablement or token rotation invalidates access immediately. A missing or unassigned resource returns `404`. Invalid credentials return `401`, excessive attempts return `429` and an unavailable repository returns `503`.
