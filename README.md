# linux-server-init

**Idempotent hardening and initial setup for freshly installed Debian and Ubuntu servers.**

One Bash script that takes a new server from "just installed" to a sensible, secure baseline:
an nftables firewall that plays well with Docker, key-only SSH, authenticated time sync,
automatic updates, an optional Docker live-restore switch, swap, BBR and more. Pick the parts you want in an interactive
menu, or run everything unattended. Running it again is safe: anything that already complies
is left alone.

| Supported | Versions |
|---|---|
| Debian | 12 (bookworm), 13 (trixie) |
| Ubuntu | 22.04, 24.04, 26.04 LTS |

Any other distribution or version exits immediately without changing anything.

> [!WARNING]
> The `users` module **deletes every regular user account (and its home directory)** and keeps
> only `root`. This is intended for fresh servers. Read the plan the script shows before you
> confirm, or skip the module with `--skip users`.

## Quick start

```bash
curl -fsSLO https://raw.githubusercontent.com/jd82k/linux-server-init/main/server-init.sh
sudo bash server-init.sh            # interactive menu
```

Unattended, with every default module:

```bash
sudo bash server-init.sh --all -y
```

Check what would change, without changing anything:

```bash
sudo bash server-init.sh --check
```

Read the script before running it as root on a server you care about, and try it on a
snapshot or a throwaway VM first.

## What it does

Modules run in this order. Every module first checks the current state and only changes what
differs. Leaving a module out means "do not touch it", never "undo it": the script does not
remove a firewall, re-enable password login or turn off updates because you skipped a module.

| Module | What it does |
|---|---|
| `swap` | Creates `/swapfile` sized from RAM if no swap exists. Existing swap is kept and never resized. Supports ext2/3/4 and XFS; skipped in containers. |
| `time` | Sets the timezone (default `UTC`) and uses **chrony** with **NTS** (authenticated time). Adds public NTS servers where the distribution does not ship them, keeping its NTP pool as a fallback. Replaces systemd-timesyncd. |
| `locale` | Generates and sets the system locale (default `en_US.UTF-8`). |
| `hostname` | Sets the hostname and `/etc/hosts` entry (only when `--hostname` is given). |
| `firewall` | Installs an **nftables** firewall (see [Firewall](#firewall)). Removes ufw, firewalld and iptables-persistent, and clears leftover iptables INPUT rules (e.g. on Oracle Cloud images). |
| `ssh` | Key-only login: password and keyboard-interactive auth off, `PermitRootLogin prohibit-password`, X11 forwarding off. Validated with `sshd -t` and `sshd -T`, rolled back automatically on any failure. |
| `users` | Deletes all regular users (UID 1000–60000) and keeps only `root`. Create the accounts you need afterwards. |
| `autoupdate` | Enables **unattended-upgrades** (all APT sources by default, or security updates only) and **needrestart** in automatic mode, with an optional automatic reboot time. |
| `docker` | Turns Docker **live-restore** on, off, or leaves it as it is (`--live-restore yes\|no\|keep`, default `keep`) in `/etc/docker/daemon.json`, keeping other settings. Applied with a reload, never a restart, so containers keep running either way. See [Docker live-restore](#docker-live-restore). |
| `bbr` | Enables BBR congestion control with `fq` and sizes network buffers by RAM. |
| `update` | Upgrades all packages and restarts services still using outdated libraries. |

## Usage

```
sudo bash server-init.sh                      Interactive: pick modules and set options
sudo bash server-init.sh --all [-y]           Run all default modules
sudo bash server-init.sh --only ssh,firewall  Run only the listed modules
sudo bash server-init.sh --all --skip swap    Run everything except some modules
sudo bash server-init.sh --check              Check only; change nothing
```

### Interactive mode

Run the script without arguments in a terminal. It uses `whiptail` dialogs when available and
falls back to plain-text prompts otherwise.

- Choose modules from a checklist, then set each option on its own screen.
- Every screen has a **Back** button (plain-text mode: enter `<`), and the final confirmation
  screen can go back too. Values you already entered are kept.
- Nothing is changed until you confirm the plan.

### Options

| Option | Default | Description |
|---|---|---|
| `-a`, `--all` | | Run all default modules (`hostname` only when a hostname is set) |
| `--only LIST` | | Run only these modules (comma-separated) |
| `--skip LIST` | | Skip these modules |
| `-y`, `--yes` | | Do not ask for confirmation (required without a terminal) |
| `--check`, `--dry-run` | | Report the current state only |
| `--config FILE` | | Read settings from a `KEY=VALUE` file |
| `--timezone TZ` | `UTC` | Any name from `timedatectl list-timezones` |
| `--locale LOCALE` | `en_US.UTF-8` | e.g. `C.UTF-8` |
| `--hostname NAME` | unchanged | Hostname or FQDN |
| `--ssh-port PORT` | current port | See [Changing the SSH port](#changing-the-ssh-port) |
| `--close-old-ssh-port` | | Close the old SSH port after a port change |
| `--tcp-ports LIST` | `80,443` | Public TCP ports; ranges like `8000-8100`; `none` |
| `--udp-ports LIST` | `443` | Public UDP ports (443 = HTTP/3) |
| `--docker-ports LIST` | none | Docker-published host ports reachable from outside: a list, `all` or `none` |
| `--ssh-allow-from LIST` | anywhere | Allow SSH only from these IPs/CIDRs (IPv4 and IPv6) |
| `--ssh-rate-limit yes\|no` | `yes` | Ban a source for 5 minutes after >15 new SSH connections per minute |
| `--swap-size SIZE` | `auto` | Size of a new swap file in MiB, or `auto` |
| `--auto-update MODE` | `all` | `all` (every APT source) or `security` (distribution-default security updates only) |
| `--live-restore MODE` | `keep` | Docker live-restore `yes`, `no`, or `keep` (leave as it is); see [Docker live-restore](#docker-live-restore) |
| `--auto-reboot TIME` | `off` | Reboot at `HH:MM` when an update requires it |
| `--root-key KEY` | | Add a public key for root (repeatable) |
| `--allow-empty-root-key` | | Continue even if root has no key (console access only!) |
| `--list-modules`, `-h`, `-V` | | List modules, help, version |

Full help: `bash server-init.sh --help`

### Saved settings and config files

Settings that were applied successfully are saved to `/etc/server-init.conf` and become the
defaults of the next run, so a plain rerun keeps your choices instead of reverting them.
Precedence: built-in defaults < `/etc/server-init.conf` < `--config FILE` < command line.

The file is parsed as plain `KEY=VALUE` lines and never executed:

```ini
TIMEZONE=UTC
SSH_PORT=2222
TCP_PORTS=80,443,8080
DOCKER_PORTS=8443
SSH_ALLOW_FROM=203.0.113.10/32
```

Keys: `TIMEZONE LOCALE HOST_NAME SSH_PORT TCP_PORTS UDP_PORTS DOCKER_PORTS SSH_ALLOW_FROM
SSH_RATE_LIMIT SWAP_SIZE AUTO_UPDATE AUTO_REBOOT LIVE_RESTORE`

### Check mode

`--check` prints, per module, what complies and what would change. Exit codes:
`0` = everything complies, `2` = changes needed, `1` = check errors. Useful in monitoring or CI.

## Firewall

- Manages **only** the nftables table `inet filter` in `/etc/nftables.conf`. It never runs
  `flush ruleset`, and a systemd drop-in makes stopping nftables delete only that table, so
  **Docker's own rules survive** reloads and restarts.
- Inbound: drop by default; loopback, established connections, essential ICMP/ICMPv6
  (PMTU, NDP, MLD), DHCP and DHCPv6 clients, SSH, and the ports you list.
- SSH: open to all with a per-source rate limit, or restricted to `--ssh-allow-from`.
- Forward: containers can reach the internet and each other; forwarding from VMs and VPNs
  (`virbr*`, `vnet*`, `lxdbr*`, `wg*`, `tailscale*`, `tun*`) is allowed.
- **Docker published ports** (`docker run -p`) bypass the input chain, so the forward chain
  decides which are reachable from outside. By default **none** are; open them with
  `--docker-ports 8080,8443` (or `all`). The script warns you, and pre-fills the interactive
  default, when running containers already publish ports. Ports published as
  `127.0.0.1:PORT` stay local either way.

## Docker live-restore

With live-restore, containers keep running while the Docker daemon stops, restarts or gets a
**patch** upgrade (for example 29.9.0 → 29.9.1). Docker has it **off by default**, and the script
leaves the current state alone unless you choose otherwise:

- `--live-restore keep` (default) changes nothing; `yes` sets `"live-restore": true`; `no` sets
  `"live-restore": false`, which also turns off a live-restore enabled earlier. In interactive
  mode, the `docker` module shows the same three choices along with the current state. Your
  choice is saved and kept on later runs.
- Both directions are applied with `systemctl reload docker`. The daemon is never restarted and
  running containers are not touched.
- If live-restore is set as a dockerd flag or environment variable (unit file or
  `/etc/default/docker`), the script does not edit `daemon.json` (Docker refuses to start when
  both are set) and tells you where to change it.
- Skipped when Docker is not installed, for the Docker snap, and when enabling in Swarm mode,
  which does not support live-restore.

**Why it is off by default.** Live-restore does not cover minor or major upgrades
(29.9 → 29.10). After such an upgrade, containers that kept running may no longer be managed by
Docker and have to be stopped and started by hand. With the default `--auto-update all`, Docker CE
from Docker's repository is upgraded automatically, minor versions included, so the script warns
when live-restore and `all` are both in effect. Without live-restore, an upgrade stops the
containers and Docker starts them again according to their restart policy, so give long-running
containers `--restart unless-stopped` (or `restart: unless-stopped` in Compose).

## Safety

The script is designed so that you cannot lock yourself out of a remote server:

- **Root keys first.** SSH hardening and user deletion refuse to run unless root has a usable
  public key. Cloud images often put a `command="echo 'Please login as the user ...'"` line in
  root's `authorized_keys`; the script detects it, comments it out and copies your login
  user's keys to root.
- **SSH changes are a transaction.** The new configuration is validated with `sshd -t` and the
  effective values with `sshd -T`; the script checks that sshd really listens, and restores the
  previous files on any failure, Ctrl-C or lost connection.
- **Login test.** In interactive mode, when the login method, root's keys or the port change,
  the script asks you to log in from a second terminal before it commits. No answer within
  5 minutes means rollback.
- **Root login is verified before users are deleted** (`PermitRootLogin`, `AllowUsers`,
  `DenyUsers`, `AllowGroups`, `DenyGroups`, `AuthenticationMethods`). The account running the
  script keeps its session alive.
- **Network drops are harmless.** Once changes start, a hangup does not kill the script in the
  middle of `apt` or an SSH change.
- **Backups.** Every file is copied to `/var/backups/server-init/<timestamp>/` before its first
  change. The log is `/var/log/server-init.log`.

### Changing the SSH port

Changing the port is a two-step process so a blocked new port can never lock you out:

1. `sudo bash server-init.sh --only ssh,firewall --ssh-port 2222`
   sshd listens on **both** the old and the new port, and the firewall opens both.
2. Log in on the new port (`ssh -p 2222 root@server`). Remember to allow it in your cloud
   provider's security group too. Then close the old port:
   `sudo bash server-init.sh --only ssh,firewall --close-old-ssh-port -y`
   (an interactive rerun also offers to close it).

Ubuntu's socket-activated `ssh.socket` (22.10 and later) is handled.

## Files it manages

| Path | Purpose |
|---|---|
| `/etc/server-init.conf` | Saved settings |
| `/etc/nftables.conf` | Firewall rules (regenerated on every run) |
| `/etc/systemd/system/nftables.service.d/keep-docker.conf` | Stop deletes only this firewall's table |
| `/etc/ssh/sshd_config.d/zz-server-init-hardening.conf` | SSH hardening |
| `/etc/chrony/sources.d/server-init-nts.sources` | NTS time servers (when the distribution has none) |
| `/etc/apt/apt.conf.d/20auto-upgrades`, `52server-init-unattended-upgrades` | Automatic updates |
| `/etc/needrestart/conf.d/50-server-init.conf` | needrestart automatic mode |
| `/etc/docker/daemon.json` | `"live-restore"` set to `true` or `false` when you choose (other keys kept) |
| `/etc/sysctl.d/99-server-init-network.conf` | BBR and network buffers |
| `/swapfile` | Swap file (when created) |
| `/var/backups/server-init/` | Backups of changed files |
| `/var/log/server-init.log` | Log |

Conflicting settings in other `sshd_config.d` or `sysctl.d` files are commented out (prefixed
with `# [server-init]`), not deleted.

## Requirements

- Root, systemd as init, APT.
- Network access to the distribution's package mirrors.
- In containers (LXC, Docker), swap, firewall, BBR and time sync are skipped because the
  host manages them.

## Contributing

Issues and pull requests are welcome. Please run `shellcheck -S warning server-init.sh`
before submitting, and test changes on a snapshot or VM of a supported release.

## License

[MIT](LICENSE)
