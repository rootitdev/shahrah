# Device management and owner API access

The reseller panel uses the existing signed session and checks the current account owner before listing or removing a device. The device handle is scoped to the reseller, user, registration and account creation time. Removing a registration frees a slot. It does not revoke a subscription link or invalidate configurations already imported.

## Deployment

- Back up the current Caddyfile, service files, configuration, application code and databases. Use the SQLite backup interface for live databases.
- Install the panel modules with the existing installer or update the files in the service working directory. Install settle-owner.service under /etc/systemd/system and enable it after daemon-reload. The unit expects PasarGuard on loopback port 8000, the local guard on 8797 and the standard settlement data directory. Keep both internal ports private.
- Load owner.caddy once as top-level snippets. Import owner_api inside the panel site alongside the existing panel handlers and before its catch-all proxy. On the subscription site, import subscription_backend inside the existing /sub/* handler in place of its original proxy. Preserve the path, schemes, hostnames and existing fallback. Do not mount the guard on the settlement login.
- The owner uses the regular username and password form. The management API authenticates owner ID 1 via the local PasarGuard API. Non-owner sessions are denied even if issued earlier. The public gate does not expose separate mini-app or passkey login flows. Internal services that use local PasarGuard authentication are independent of this gate.
- Validate the candidate Caddy configuration and check the owner API, reseller logins and subscription clients before switching. Use a graceful reload and keep the previous route available during application maintenance. Restore the prior Caddy configuration and reload before stopping the guard for rollback.

## Alerts

The panel shows alerts for the last 24 hours on opening or refreshing the customer list. A rejected subscription request with an unfamiliar HWID is checked against the local subscription metadata and registered slots. The observer handles explicit positive per-user limits and counts at most one event per account per five minutes. Its queue is in memory and bounded. Old entries are pruned on the next verified event. No subscription tokens, IPs or HWID values are stored in the alert table.

The default is DEVICE_AUTO_SUSPEND=0. Only an explicit value of 1 in the settlement configuration enables suspension in the guard process after restart. The third counted rejection in a series triggers a fresh account and quota check. The series expires after 24 hours without a counted rejection. Automatic suspension can affect existing clients and requires manual reactivation. Keep it disabled unless the operator approves. The guard does not change PasarGuard's HWID requirement. A client without a device header can still receive configurations when the corresponding policy permits it.
