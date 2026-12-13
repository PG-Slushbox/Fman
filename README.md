# FortiGate Manager

Web app, in Docker, for managing FortiGate 60E / 60F / 40F firewalls on FortiOS 7.2, 7.4 and 7.6.
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

What works today:
* Onboarding wizard: SSH in with an admin account, create a REST API admin (`super_admin`, trusted host = this manager), generate its key, pin SSH host key + TLS cert, import the running config as the baseline.
* Device list and detail, groups (membership), global object library (subnets, ranges, FQDNs, TCP/UDP services).
* Drift check of addresses, address groups, services, service groups, policies, interfaces, DNS and admins.
* Sync either way: pull the running config into the manager, or preview and push the stored config to the FortiGate. Full backups before and after each sync, downloadable.

## Run

```bash
cp .env.example .env        # then fill in the keys and passwords (commands are in the file)
docker compose up -d --build
# open http://<host>:8000 and sign in with FGTMGR_ADMIN_USER / FGTMGR_ADMIN_PASSWORD
```

If a value in `.env` contains `$`, `#`, spaces or quotes, wrap it in single quotes.
The admin login is created from `.env` only on the first start. To reset it later:

```bash
docker compose exec app python -m app.manage reset-password
```

Plain `http://<host-ip>:8000` works out of the box. For real use put it behind an HTTPS reverse proxy
and set `FGTMGR_TRUSTED_PROXIES` to the proxy's IP; the login cookie is then marked Secure automatically.
Back up `FGTMGR_MASTER_KEY`: without it the stored API tokens cannot be decrypted.

FortiGate prerequisites: SSH and HTTPS admin access enabled on the interface the manager reaches, and an admin account that can create API users (a `super_admin` account).

## Tests

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

The tests run the wizard against a fake FortiGate (an SSH server that answers like the FortiOS CLI, and an in-memory REST API) for 7.2, 7.4, 7.6 and multi-VDOM.
