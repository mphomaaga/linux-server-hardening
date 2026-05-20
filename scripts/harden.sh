#!/bin/bash
# Linux Server Hardening Script
# Aligned with CIS Benchmark recommendations for Ubuntu Server 24.04 LTS
# Author: Mpho Maaga
# Repository: github.com/mphomaaga/linux-server-hardening

set -euo pipefail

# ---------------------------------------------------------------------------
# Colors for output
# ---------------------------------------------------------------------------
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

log_info()  { echo -e "${GREEN}[INFO]${NC}  $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# ---------------------------------------------------------------------------
# Pre-flight checks
# ---------------------------------------------------------------------------
preflight() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This script must be run as root (use sudo)."
        exit 1
    fi
    log_info "Running as root. Starting hardening..."
}

# ---------------------------------------------------------------------------
# 1. SSH Hardening
# Why: SSH is the primary remote access method. A misconfigured SSH server
#      is one of the most common entry points for attackers. These changes
#      reduce the attack surface by disabling dangerous defaults.
# CIS Benchmark: 5.2.x (SSH Server Configuration)
# ---------------------------------------------------------------------------
harden_ssh() {
    log_info "Hardening SSH configuration..."

    local sshd_config="/etc/ssh/sshd_config"

    # Back up the original config before making changes
    if [[ ! -f "${sshd_config}.bak" ]]; then
        cp "$sshd_config" "${sshd_config}.bak"
        log_info "Backed up original sshd_config"
    fi

    # Disable root login over SSH
    # Why: If an attacker knows the username is 'root', they only need to
    #      guess the password. Disabling root login forces them to guess
    #      both a username and a password, then escalate privileges separately.
    sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' "$sshd_config"

    # Disable password authentication (key-based auth only)
    # Why: Passwords can be brute-forced. SSH keys are practically impossible
    #      to brute-force. This is the single biggest SSH security improvement.
    # NOTE: Make sure you have a working SSH key before enabling this in
    #       production. For this lab, we keep it commented out so we don't
    #       lock ourselves out.
    # sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' "$sshd_config"

    # Set max authentication attempts to 3
    # Why: Limits brute-force attempts per connection. After 3 failures,
    #      the connection is dropped and the attacker must reconnect.
    sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 3/' "$sshd_config"

    # Disable empty passwords
    # Why: Some accounts may have no password set. This ensures SSH
    #      rejects login attempts with blank passwords.
    sed -i 's/^#*PermitEmptyPasswords.*/PermitEmptyPasswords no/' "$sshd_config"

    # Set login grace time to 60 seconds
    # Why: Reduces the window an unauthenticated connection can stay open.
    #      Default is 120 seconds, which is unnecessarily long.
    sed -i 's/^#*LoginGraceTime.*/LoginGraceTime 60/' "$sshd_config"

    # Disable X11 forwarding
    # Why: X11 forwarding allows GUI applications over SSH. On a server,
    #      there's no reason for this, and it increases attack surface.
    sed -i 's/^#*X11Forwarding.*/X11Forwarding no/' "$sshd_config"

    # Set SSH protocol to 2 only
    # Why: SSH protocol 1 has known vulnerabilities. Protocol 2 is the
    #      current standard. Most modern systems default to 2, but we
    #      make it explicit.
    if ! grep -q "^Protocol 2" "$sshd_config"; then
        echo "Protocol 2" >> "$sshd_config"
    fi

    # Set idle timeout to 300 seconds (5 minutes)
    # Why: Unattended SSH sessions are a security risk. If someone walks
    #      away from a terminal, the session closes after 5 minutes.
    sed -i 's/^#*ClientAliveInterval.*/ClientAliveInterval 300/' "$sshd_config"
    sed -i 's/^#*ClientAliveCountMax.*/ClientAliveCountMax 0/' "$sshd_config"

    # Restart SSH to apply changes
    systemctl restart ssh
    log_info "SSH hardening complete."
}

# ---------------------------------------------------------------------------
# 2. Firewall Configuration (UFW)
# Why: A host-based firewall is the most fundamental network security control.
#      Default-deny means only traffic you explicitly allow gets through.
#      Without this, every listening service is exposed to the network.
# CIS Benchmark: 3.5.x (Firewall Configuration)
# ---------------------------------------------------------------------------
harden_firewall() {
    log_info "Configuring UFW firewall..."

    # Install UFW if not present
    if ! command -v ufw &> /dev/null; then
        apt-get install -y ufw > /dev/null 2>&1
        log_info "Installed UFW"
    fi

    # Set default policies: deny all incoming, allow all outgoing
    # Why: This is the principle of least privilege applied to networking.
    #      Nothing gets in unless you explicitly open the door.
    #      Outgoing is allowed because the server needs to reach the internet
    #      for updates, DNS resolution, etc.
    ufw default deny incoming
    ufw default allow outgoing

    # Allow SSH (port 22)
    # Why: If we block SSH without allowing it first, we lock ourselves out
    #      of the server. This must come before enabling the firewall.
    ufw allow 22/tcp

    # Enable the firewall (--force skips the confirmation prompt)
    # Why: UFW is installed but inactive by default on Ubuntu. It does
    #      nothing until you explicitly enable it.
    ufw --force enable

    log_info "UFW firewall enabled. Default: deny incoming, allow outgoing. SSH allowed."
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    preflight
    harden_ssh
    harden_firewall
    log_info "Hardening complete. Review changes and run Lynis to verify."
}

main "$@"
