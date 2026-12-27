# Changelog

## 2.1.0 (unreleased)

- Added explicit DNS zones, longest matching zone selection and isolated Cloudflare API Token accounts alongside existing Route 53 accounts. Public CNAME delegation and legacy Route 53 configuration remain supported.
- Added opt-in local Nginx deployment with `server_tls`, `clm tls`, automatic renewal, configuration validation and recovery without the distribution API.
- Added Linux client validation hooks, an optional Nginx reload hook and atomic repair of existing generations. Recorded a manifest digest to reject changed content at the same version.
- Preserved SQLite schema 2, the v1 distribution API, client authentication, certificate paths and timer schedules. Re-run the existing installers. No new Python dependencies are required.
