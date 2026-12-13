# FortiGate Manager: architecture

Scope: FortiGate 60E, 60F, 40F (FortiWiFi variants accepted) on FortiOS 7.2.x, 7.4.x and 7.6.x.

## Stack

| Layer | Choice | Why |
|---|---|---|
| Web app | Python 3.13, FastAPI, Jinja2 server-rendered pages | One language for SSH, REST and UI; no JS build step |
| SSH | asyncssh, interactive FortiOS CLI session | FortiOS has no shell to `exec` into; we drive the CLI prompt |
| REST | httpx, bearer token | Token in `Authorization` header works on every tree (URL tokens are off by default from 7.4.5 / 7.6.1 and gone in 8.0) |
| Database | PostgreSQL 17 (SQLite in tests) via SQLAlchemy 2 | Stored configs are JSON per CMDB path |
| Packaging | Docker Compose: `app` + `db` | |

## Data model (`app/models.py`)

```
DeviceGroup 1───* Device 1───* StoredSection   (manager's copy of one CMDB path per device)
     │                 └───* ConfigSnapshot   (full-text backups: onboard / pull / pre-push / post-push)
     └───* GroupObject                       (objects + policies shared by all members)
GlobalObject *──* (DeviceGroup | Device) via ObjectAssignment   (library, used on demand)
OnboardingJob, AuditLog, User
```

Ownership rules from the spec:
* **Shared** (group or library): `firewall/address` (subnets, ranges, FQDNs), `firewall/addrgrp`,
  `firewall.service/custom`, `firewall.service/group`, `firewall/policy`.
* **Per device only**: `system/interface`, `system/dns`, `system/admin`.

## Onboarding (`app/fortios/provision.py`, `app/services/onboarding.py`)

1. Wizard takes IP, SSH port, admin username and password (plus optional name, group, trusted host).
2. SSH in; `get system status` gives model, firmware, serial, hostname, VDOM mode. Unsupported model or tree is refused before anything is changed.
3. Multi-VDOM: `config global` first.
4. `get system global | grep admin-sport` finds the HTTPS admin port.
5. Trusted host: the wizard value, else `FGTMGR_TRUSTHOST`, else the source IP the FortiGate reports for our session (`get system info admin status`). The FortiGate's own view is used because a container's socket address is a Docker-internal IP.
6. Creates the REST API admin:
   ```
   config system api-user
   edit "fgtmgr-api"
   set accprofile "super_admin"
   set vdom "root"
   config trusthost
   edit 1
   set ipv4-trusthost <manager-ip> <mask>
   ...
   execute api-user generate-key "fgtmgr-api"
   ```
   `super_admin` is only assignable to an API user from the CLI, and is the one profile that can manage local admins.
7. Pins the SSH host key and the HTTPS certificate SHA-256 (trust on first use), checks the token with `GET /api/v2/monitor/system/status`, takes a full backup, and stores every managed CMDB path as the baseline.

Secrets: the admin password lives only in memory for that SSH session. The API token is Fernet-encrypted with `FGTMGR_MASTER_KEY`. Rerunning the wizard on the same serial updates the device and issues a fresh key.

## Drift and sync (`app/services/sync.py`)

* **Check drift**: GET each managed path, strip volatile keys (`q_origin_key`, …), compare entry by entry with `StoredSection`. Reports entries only on the FortiGate, only in the manager, changed, and policy order changes.
* **Pull**: backup, then overwrite `StoredSection` with the running config.
* **Push**: preview first; then backup, POST missing entries, PUT changed ones, optionally DELETE extras (reverse dependency order), backup again. Masked secret fields (`password`, `psksecret`, …) are never sent back.

## Firmware differences handled in `app/fortios/rest.py`

| | 7.2 | 7.4 | 7.6 |
|---|---|---|---|
| Token in URL (`access_token=`) | works | off by default from 7.4.5 | off by default from 7.6.1 |
| Full backup `/monitor/system/config/backup` | GET | GET | POST (GET → 405) |
| generate-key expiry argument | no | no | optional |

We always send the bearer header, so the URL change does not affect us.

## Not built yet (next slices)

1. Group/library push: render `GroupObject` + assigned `GlobalObject` into each member's `StoredSection` before push, with conflict detection when a device already has a same-named object.
2. Policy ordering on push (`PUT …/firewall/policy/<id>?action=move&before=<id>`).
3. Per-device editors for interfaces, DNS and local admins.
4. Scheduled drift checks and a drift badge on the dashboard.
5. Alembic migrations (tables are created at start-up for now), multiple manager users and roles, CSRF tokens (cookies are SameSite=Strict today).
6. Verification on real hardware for each model and tree: the CLI and REST calls follow Fortinet docs and are tested against a fake FortiGate only.
