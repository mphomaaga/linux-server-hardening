# Linux Server Hardening

Automated security hardening for Ubuntu Server 24.04 LTS, aligned with CIS Benchmark recommendations and verified using Lynis.

## What This Project Does

A modular Bash script that takes a fresh Ubuntu Server install and applies 10 categories of security controls, bringing the Lynis hardening index from 62 to 75. Every function is idempotent — the script can be run multiple times without causing errors or duplicate configurations.

## Why I Built This

I wanted to prove I can do more than "use Linux." This project demonstrates that I can read a real security benchmark, translate it into working automation, measure the results with an industry-standard tool, and document every decision clearly enough for another engineer to pick it up.

## Results

| Metric | Before | After |
|--------|--------|-------|
| Lynis hardening index | 62/100 | 75/100 |
| Lynis suggestions | 41 | 24 |
| SSH options at OK | 12 | 19 |
| Kernel sysctl checks passing | 26/36 | 34/36 |
| Firewall | Inactive | Active (default-deny) |
| Malware scanner | Not found | rkhunter installed |
| Audit logging | Not configured | auditd with custom rules |
| Login banners | Weak | Configured |

Full Lynis reports (before and after) are in the `/evidence/` directory.

## What The Script Hardens

| # | Function | What It Does |
|---|----------|-------------|
| 1 | SSH Hardening | Disables root login, limits auth attempts to 3, disables X11 forwarding, sets idle timeout to 5 minutes, enforces Protocol 2 |
| 2 | Firewall (UFW) | Enables UFW with default-deny incoming, allows only SSH (port 22) |
| 3 | Password Policies | Enforces 12-character minimum, requires uppercase/lowercase/digit/special character, sets 90-day expiration |
| 4 | Audit Logging | Installs auditd, monitors /etc/passwd, /etc/shadow, /etc/ssh/sshd_config, sudoers, and auth logs for changes |
| 5 | Disable Services | Stops and disables unnecessary services (avahi, cups, bluetooth, ModemManager) |
| 6 | Kernel Hardening | Applies 18 sysctl parameters: IP spoofing protection, SYN flood defense, restricted kernel pointers, disabled core dumps |
| 7 | Login Banners | Sets legal warning banners on /etc/issue and /etc/issue.net |
| 8 | Additional SSH | Disables TCP/agent forwarding, sets VERBOSE logging, limits sessions to 2 |
| 9 | Extra Controls | Installs fail2ban, libpam-tmpdir, process accounting, disables USB storage, blocks uncommon network protocols, restricts cron permissions |
| 10 | Malware Scanner | Installs and configures rkhunter for rootkit detection |

## Lab Environment

- **OS**: Ubuntu Server 24.04.4 LTS
- **Hypervisor**: VirtualBox 7.x
- **Networking**: NAT (internet) + Host-Only (SSH access from Windows host at 192.168.56.10)
- **Purpose**: Disposable VM for testing — never run untested hardening scripts on a system you can't rebuild

## How To Run

```bash
# Clone the repo
git clone https://github.com/mphomaaga/linux-server-hardening.git
cd linux-server-hardening

# Run the hardening script (requires root)
sudo bash scripts/harden.sh

# Verify with Lynis
sudo lynis audit system --quick
```

The script is designed for a fresh Ubuntu Server 24.04 install. Running it on an already-configured system won't break anything (idempotent checks throughout), but results may vary.

## What I Learned

- **Idempotency matters.** Writing a script that can run safely multiple times is harder than writing one that works once. Every function checks state before making changes — backups only happen once, firewall rules don't duplicate, packages don't reinstall.
- **`sed` is powerful but unforgiving.** A wrong regex silently corrupts a config file. I learned to back up before editing and verify after every change.
- **Security is about layers.** No single control makes a system secure. SSH hardening means nothing without a firewall. A firewall means nothing without audit logging. Each function addresses a different attack vector.
- **CIS Benchmarks are a starting point, not a finish line.** The remaining 25 Lynis points require architectural decisions (separate partitions, GRUB passwords, external log servers) that go beyond what a single script can automate on an existing install.
- **`set -euo pipefail` is non-negotiable.** This one line caught three bugs during development that would have silently corrupted configurations.

## Project Structure

linux-server-hardening/
├── scripts/
│   └── harden.sh          # Main hardening script (10 functions)
├── evidence/
│   ├── lynis-baseline.log  # Pre-hardening Lynis scan
│   ├── lynis-baseline.dat
│   ├── lynis-hardened.log  # Post-hardening Lynis scan
│   └── lynis-hardened.dat
├── docs/                   # Design notes (future)
└── README.md

## Status

Complete. The script covers the core hardening controls achievable on a single-VM lab environment. Future improvements could include SSH key-based authentication enforcement, GRUB boot loader password, and separate partition hardening on a fresh install.
