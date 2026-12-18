# Architecture

## Stack

- **Backend:** Python 3.13, FastAPI, SQLAlchemy 2.
  - The database is SQLite, kept in the `/data` volume. Any SQLAlchemy URL works via
    `FMAN_DATABASE_URL`, so Postgres is an option later.
  - SSH uses `asyncssh`. The FortiOS REST API is reached with `httpx`.
- **GUI:** plain JavaScript ES modules and CSS in `app/static`, with no build step and
  no CDN. A strict Content-Security-Policy is set: no inline scripts or styles.
- **Packaging:** one Docker image. `docker-compose.yml` runs the app and, under the
  `sim` profile, two simulated FortiGates.

## Data model (`app/db.py`)

| Table | Holds |
| --- | --- |
| `devices` | Connection details, model/firmware, encrypted API token, pinned TLS fingerprint, `group_id` (one group at most), interface-role map |
| `groups` | Name, description, interface roles |
| `objects` | **The stored (staged) config.** One row per policy, object, profile or per-device setting, with its `scope` (`global` / `group` / `device`) and data. Deleting marks a tombstone until it is removed from every firewall. |
| `deployments` | What FMan last pushed to (or imported from) each firewall for each object: remote key (policy ID), a hash, and the data. |
| `drift` | Differences found by the last drift check |
| `commits`, `audit` | History |
| `users` | GUI admin. `role` is ready for RBAC. |

## How a commit is planned (`app/services/commit.py`)

For each firewall:

1. **Effective config** (`services/render.py`): the firewall's own objects, plus its
   group's objects, plus every global-library object those reference. Group policies
   have their interface roles replaced with the firewall's mapped ports. Objects the
   firmware or model can't take (`fortios/capabilities.py`) are marked with a problem.
2. **Compare** with that firewall's `deployments`:
   - not deployed: **create**
   - hash differs: **update**
   - policy position changed: **move**
   - deployed but no longer wanted: **delete**
   - has a problem: **skip** (shown with the reason)
3. The popup regroups these per object, so each line lists the firewalls it goes to.
4. **Push** runs, per firewall:
   - deletes in reverse dependency order
   - creates with dependencies first (addresses before groups before policies)
   - updates and moves
   - a policy re-order pass: group policies on top, then local policies
   - after each successful step, the deployment row is updated
5. After a push, the firewall's config checksum is saved, so FMan's own change doesn't
   show up as drift.

Because the plan is always "stored config vs. what was deployed", group membership
changes take care of themselves. A firewall that joins a group gets the group's
objects at the next commit. One that leaves either keeps them as local copies
(default) or has them removed.

## Drift (`app/services/sync.py`)

1. Read `monitor/system/ha-checksums`. If the checksum equals the one saved at the
   last sync, stop.
2. Otherwise read every managed table and compare **only the attributes FMan manages**
   with the deployment data. Extra default attributes on the firewall are ignored.
   CIDR is normalised to FortiOS's `ip mask` form.
3. Each difference is listed as **changed**, **deleted** or **added on the firewall**,
   with **Pull** and **Push** options. Push stages a change, so it still goes through
   the commit popup.

## Security notes

- The onboarding password is used for one SSH session and is never stored or logged.
- The API token is encrypted with Fernet. The key comes from `secret.key` in the data
   volume, or from `FMAN_SECRET_KEY` if set.
- The HTTPS certificate fingerprint is pinned at onboarding (trust on first use).
  If the certificate changes, connections are refused until you choose **Re-pin
  certificate**.
- The API admin's trusted host is the manager's IP only.
- The GUI session is a signed, HttpOnly, SameSite=Strict cookie. Changing the password
  invalidates existing sessions. State-changing calls need the `X-FMan-Request` header
  as CSRF protection.
- Write-only secrets (local admin passwords) are encrypted while staged and deleted
  once pushed.

## Adding a screen or a table

1. Add the table to `app/fortios/schema.py`: CMDB path, key, managed fields, scopes,
   references.
2. Add form fields and list columns to `app/static/js/tables.js`, and a menu entry to
   `NAV` in `app/static/js/app.js`.
3. If it depends on firmware, add a `Feature` and a gate in
   `app/fortios/capabilities.py`. The GUI greys it out automatically.
4. Teach the simulator about the path (`simulator/fakegate.py`) and add a test.
