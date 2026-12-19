# FMan: FortiGate Manager

A self-hosted web app (Docker) to manage FortiGate firewalls (tested models: 40F, 60E,
60F; firmware trains 7.2, 7.4 and 7.6). The GUI follows the FortiOS 7.6 layout: a top
bar, a collapsible left menu tree, a widget dashboard and list tables. It uses its own
styling and no Fortinet logos or artwork.

> **Status: first version, tested only against the bundled simulated FortiGate.** It
> has not touched real hardware yet. See [Testing on real hardware](#testing-on-real-hardware)
> before pointing it at a production firewall.

![Commit popup](docs/screenshots/commit-popup.png)

More screenshots: [fleet dashboard](docs/screenshots/fleet-dashboard.png),
[device dashboard](docs/screenshots/device-dashboard.png),
[policy list](docs/screenshots/device-policies.png), [policy form](docs/screenshots/policy-form.png),
[firewall group](docs/screenshots/group.png). These were taken against simulated FortiGates.

## What it does

- **Onboarding (Configure → Onboard FortiGate):** you give an IP address, user name and
  password. FMan signs in over SSH and creates a REST API admin called `fman-api`. That
  admin gets the `super_admin` profile and accepts connections only from the manager's
  IP (its trusted host). FMan then generates the admin's API token and imports the
  current configuration. The password is used once and never stored. The token is
  stored encrypted, and the HTTPS certificate is pinned.
- **Scope selector (top bar):** pick the *Global library*, a *firewall group* or a single
  *firewall*. The menus show what can be managed in that scope. Anything else is greyed
  out, and hovering over it shows why.
- **Firewall groups:** a group's firewall policies, security profiles (AntiVirus,
  Web Filter, IPS, Application Control) and objects (addresses, address groups,
  services, service groups, schedules) are pushed to every member.
  - A firewall can be in **one group at most**.
  - Group policies are placed **above** each firewall's own policies.
  - Group policies use **interface roles** such as `WAN` and `LAN`. Each member maps a
    role to its own ports, because a 40F's `wan` is a 60F's `wan1`.
  - A group can mix firmware versions. A setting an older member can't take is greyed
    out in the group and skipped for that member at commit, with a note.
- **Global library:** objects and profiles that any group or firewall can use. A global
  object is pushed only to the firewalls that actually reference it.
- **Per-firewall only:** interface IPs and admin access, DNS, and local administrators.
- **Staged edits and Commit:** edits are saved in FMan's database only. The **Commit**
  button opens a summary of every change (create, update, move or delete), what it
  belongs to, and the firewalls it goes to. Nothing is sent until you press **Push**.
  If a change fails on a firewall, it stays pending and is listed in the result.
- **Config drift:** FMan keeps what it last pushed to or imported from each firewall.
  A check (automatic every 15 minutes, or on demand) first reads the config checksum
  (`GET /api/v2/monitor/system/ha-checksums`). It compares the full config only when
  the checksum changed. For each difference you choose:
  - **Pull:** keep the firewall's value in FMan.
  - **Push:** stage FMan's value for the next commit.
- **Version awareness:** for example, proxy-based inspection is greyed out on 2 GB RAM
  models (40F, 60F) from FortiOS 7.4.4 onward, and DNS over QUIC/HTTP3 is greyed out
  before 7.4.1. The rules live in `app/fortios/capabilities.py`.

Screens in this version: Dashboard, Network (Interfaces, DNS), Policy & Objects,
Security Profiles, System (Administrators, Firmware & Features) and the Configure area.
Logs and VPN come later. There is a single GUI admin. The `users.role` column is
already in place for RBAC later.

## Install / run

On the Docker host (e.g. `Kuma-uptime`), as root or a docker-group user:

```bash
git clone https://github.com/PG-Slushbox/Fman.git
cd Fman
docker compose up -d --build
```

Open `http://<host>:8000`. On the first visit you create the GUI admin account in the
browser. Any characters work in the password, `$` and `#` included, because it never
passes through `.env`.

**No `.env` file is needed.** Copy `.env.example` to `.env` only to change a default
(port, drift interval, trusted host, HTTPS cookies). If you ever put a value containing
`$`, `#` or spaces in `.env`, wrap it in single quotes: `FMAN_TRUSTHOST='10.0.0.5'`.
FMan also strips quotes that survive into the value.

Data (SQLite database and the generated encryption key `secret.key`) lives in the
`fman-data` Docker volume. **Back up that volume.** Without `secret.key`, the stored API
tokens can't be decrypted, and each firewall would have to be onboarded again.

```bash
docker compose logs -f fman                                       # logs
docker compose exec fman python -m app.manage reset-password      # forgot the GUI password
git pull && docker compose up -d --build                         # update
```

### Try it without hardware

```bash
docker compose --profile sim up -d --build
```

This also starts two simulated FortiGates. Onboard them with:

| Setting | Simulator A | Simulator B |
| --- | --- | --- |
| Host | `fgt-sim-a` | `fgt-sim-b` |
| Model and firmware | 60F, 7.6.1 | 40F, 7.4.4 |
| SSH port | 2222 | 2222 |
| HTTPS port | 8443 | 8443 |
| User | `admin` | `admin` |
| Password | `admin123` | `admin123` |

## Testing on real hardware

Suggested first run, on a lab or low-risk unit:

1. FortiGate: SSH and HTTPS admin access enabled on the interface the manager reaches.
   If the admin HTTPS port is not 443, enter it under *Advanced* in the wizard.
2. Onboard it. If the manager reaches the firewall through NAT, fill in *Manager IP*
   with the address the firewall sees.
3. Check that the import looks right (Network → Interfaces, Policy & Objects), and that
   **Commit shows 0 changes**. If it shows changes right after onboarding, please send
   me what it lists. That points to a field the real FortiOS formats differently from
   the simulator.
4. Run **Config Drift → Check**. It should report nothing.
5. Make one small change (e.g. an address object), commit it, and check it on the
   firewall.

If onboarding fails:

- *"no CLI prompt … after 60s"*: the FortiGate is slow to log in or answer. Raise
  `FMAN_SSH_TIMEOUT` (login and first prompt) or `FMAN_SSH_COMMAND_TIMEOUT` (each
  command) in `.env`, then `docker compose up -d`.
- *"SSH login failed"*: wrong user or password, or the account isn't allowed SSH
  from the manager's IP (check the admin's trusted hosts on the FortiGate).
- *"SSH worked but HTTPS port … is not reachable"*: HTTPS admin access is off on that
  interface, or the admin port isn't 443 (set it under *Advanced*).
- Running onboarding again on the same FortiGate is safe. It reuses the `fman-api`
  admin, resets its trusted host and issues a new token (the old one stops working).

Known gaps to verify on hardware: the exact SSH prompt and paging behaviour, the
`ha-checksums` output on a standalone unit, policy move ordering, and whether FortiOS
7.6 still supports the 60E (I could not confirm it from the release notes).

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest                      # end-to-end tests against simulated FortiGates
FMAN_DATA_DIR=./data uvicorn app.main:app --reload
python -m simulator.fakegate --https-port 8443 --ssh-port 2222   # a simulated firewall
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the parts fit together.
