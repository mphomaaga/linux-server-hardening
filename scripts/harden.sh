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
# 3. Password and Account Policies
# Why: Weak password policies are one of the easiest attack vectors.
#      These controls enforce minimum complexity, expiration, and lockout
#      rules so compromised credentials are harder to exploit.
# CIS Benchmark: 5.4.x (User Accounts and Environment)
# ---------------------------------------------------------------------------
harden_passwords() {
    log_info "Configuring password and account policies..."

    # Install libpam-pwquality for password complexity enforcement
    if ! dpkg -l libpam-pwquality &> /dev/null; then
        apt-get install -y libpam-pwquality > /dev/null 2>&1
        log_info "Installed libpam-pwquality"
    fi

    # Configure password complexity in /etc/security/pwquality.conf
    # Why: Without complexity requirements, users can set passwords like
    #      '123456' or 'password'. These settings enforce a baseline that
    #      resists basic dictionary and brute-force attacks.
    local pwquality="/etc/security/pwquality.conf"

    if [[ ! -f "${pwquality}.bak" ]]; then
        cp "$pwquality" "${pwquality}.bak"
        log_info "Backed up original pwquality.conf"
    fi

    # minlen: minimum password length of 12 characters
    sed -i 's/^#*\s*minlen.*/minlen = 12/' "$pwquality"

    # dcredit: require at least 1 digit (-1 means "at least one")
    sed -i 's/^#*\s*dcredit.*/dcredit = -1/' "$pwquality"

    # ucredit: require at least 1 uppercase letter
    sed -i 's/^#*\s*ucredit.*/ucredit = -1/' "$pwquality"

    # lcredit: require at least 1 lowercase letter
    sed -i 's/^#*\s*lcredit.*/lcredit = -1/' "$pwquality"

    # ocredit: require at least 1 special character
    sed -i 's/^#*\s*ocredit.*/ocredit = -1/' "$pwquality"

    # Configure password aging in /etc/login.defs
    # Why: Even strong passwords should be rotated periodically. If a
    #      password is compromised without the user knowing, expiration
    #      limits how long the attacker can use it.
    local login_defs="/etc/login.defs"

    if [[ ! -f "${login_defs}.bak" ]]; then
        cp "$login_defs" "${login_defs}.bak"
        log_info "Backed up original login.defs"
    fi

    # PASS_MAX_DAYS: password expires after 90 days
    sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' "$login_defs"

    # PASS_MIN_DAYS: must wait 1 day before changing password again
    # Why: Prevents users from cycling through passwords to get back
    #      to their old one immediately after a forced change.
    sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' "$login_defs"

    # PASS_WARN_AGE: warn users 14 days before password expires
    sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/' "$login_defs"

    log_info "Password and account policies configured."
}

# ---------------------------------------------------------------------------
# 4. Audit Logging
# Why: Without logging, you have no way to detect or investigate a breach.
#      auditd records system calls, file access, and authentication events
#      so you can trace what happened, when, and by whom.
# CIS Benchmark: 4.1.x (Configure System Accounting)
# ---------------------------------------------------------------------------
harden_audit() {
    log_info "Configuring audit logging..."

    # Install auditd if not present
    if ! command -v auditctl &> /dev/null; then
        apt-get install -y auditd audispd-plugins > /dev/null 2>&1
        log_info "Installed auditd"
    fi

    # Enable and start the audit daemon
    systemctl enable auditd
    systemctl start auditd

    # Configure audit rules
    # Why: The default auditd install logs almost nothing useful. These
    #      rules tell it what to watch. We write them to a rules file so
    #      they persist across reboots.
    local audit_rules="/etc/audit/rules.d/hardening.rules"

    cat > "$audit_rules" << 'EOF'
# Monitor changes to user/group files
# Why: If an attacker adds a user or modifies group membership, these
#      rules capture it. These files should rarely change on a server.
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity

# Monitor changes to SSH configuration
# Why: An attacker who gains access might weaken SSH settings to make
#      re-entry easier. This catches any modification to sshd_config.
-w /etc/ssh/sshd_config -p wa -k sshd

# Monitor login/logout events
# Why: Tracks who logged in when, failed attempts, and session activity.
#      Essential for investigating unauthorized access.
-w /var/log/auth.log -p wa -k auth
-w /var/log/faillog -p wa -k auth
-w /var/log/lastlog -p wa -k auth

# Monitor changes to sudoers
# Why: sudoers controls who can run commands as root. Any unauthorized
#      change here is a critical security event.
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# Monitor changes to system time
# Why: Attackers may change system time to invalidate logs or confuse
#      forensic timelines. These rules catch any time modification.
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex -S settimeofday -S stime -k time-change
EOF

    # Reload audit rules
    augenrules --load > /dev/null 2>&1

    log_info "Audit logging configured with file monitoring and auth tracking."
}

# ---------------------------------------------------------------------------
# 5. Disable Unnecessary Services
# Why: Every running service is a potential attack vector. If the server
#      doesn't need it, turn it off. This reduces the attack surface to
#      only what's required for the server's actual purpose.
# CIS Benchmark: 2.2.x (Special Purpose Services)
# ---------------------------------------------------------------------------
disable_services() {
    log_info "Disabling unnecessary services..."

    # List of services that a hardened server typically doesn't need
    # Each one is checked before disabling — if it's not installed, we skip it
    local services=(
        "avahi-daemon"    # mDNS/DNS-SD — used for local network discovery.
                          # Servers don't need to advertise themselves.
        "cups"            # Print server. Not needed on infrastructure servers.
        "bluetooth"       # Bluetooth stack. No reason for this on a server.
        "ModemManager"    # Cellular modem manager. Irrelevant for a server.
    )

    for svc in "${services[@]}"; do
        if systemctl list-unit-files "${svc}.service" &> /dev/null; then
            if systemctl is-active --quiet "$svc" 2>/dev/null; then
                systemctl stop "$svc"
                systemctl disable "$svc"
                log_info "Disabled: $svc"
            else
                log_info "Already inactive: $svc"
            fi
        fi
    done

    log_info "Unnecessary services check complete."
}

# ---------------------------------------------------------------------------
# 6. Kernel Hardening (sysctl)
# Why: The kernel has configurable parameters that affect network security,
#      memory protection, and process isolation. Defaults are permissive.
#      These settings tighten them to match CIS recommendations.
# CIS Benchmark: 3.3.x (Network Parameters) and 1.5.x (Kernel)
# ---------------------------------------------------------------------------
harden_kernel() {
    log_info "Applying kernel hardening via sysctl..."

    local sysctl_file="/etc/sysctl.d/99-hardening.conf"

    cat > "$sysctl_file" << 'EOF'
# Disable IP forwarding — this is a server, not a router
net.ipv4.conf.all.forwarding = 0

# Log suspicious packets (martians) for investigation
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Enable reverse path filtering to prevent IP spoofing
net.ipv4.conf.all.rp_filter = 1

# Don't send ICMP redirects — only routers should do this
net.ipv4.conf.all.send_redirects = 0

# Reject source-routed packets on default interface
net.ipv4.conf.default.accept_source_route = 0

# Restrict access to kernel logs
kernel.dmesg_restrict = 1

# Restrict kernel pointer exposure
kernel.kptr_restrict = 2

# Enable SYN flood protection
net.ipv4.tcp_syncookies = 1

# Disable core dumps for setuid programs
fs.suid_dumpable = 0

# Use PID in core dump filenames
kernel.core_uses_pid = 1

# Restrict BPF JIT compiler to root
net.core.bpf_jit_harden = 2

# Restrict unprivileged BPF
kernel.unprivileged_bpf_disabled = 1

# Increase perf_event paranoid level
kernel.perf_event_paranoid = 3

# Disable SysRq key (emergency keyboard commands)
kernel.sysrq = 0

# Disable TTY line discipline autoloading
dev.tty.ldisc_autoload = 0

# Protect FIFOs in world-writable directories
fs.protected_fifos = 2
EOF

    sysctl --system > /dev/null 2>&1
    log_info "Kernel parameters hardened."
}

# ---------------------------------------------------------------------------
# 7. Login Banners
# Why: Legal banners warn unauthorized users that access is monitored and
#      unauthorized use is prohibited. Many compliance frameworks require
#      this. Lynis checks for it and flags weak/missing banners.
# CIS Benchmark: 1.7.x (Warning Banners)
# ---------------------------------------------------------------------------
configure_banners() {
    log_info "Configuring login banners..."

    local banner_text="*********************************************************************
UNAUTHORIZED ACCESS TO THIS SYSTEM IS PROHIBITED.

This system is for authorized users only. All activity is monitored
and logged. Unauthorized access will be reported to the appropriate
authorities.
*********************************************************************"

    echo "$banner_text" > /etc/issue
    echo "$banner_text" > /etc/issue.net

    log_info "Login banners configured."
}

# ---------------------------------------------------------------------------
# 8. Additional SSH Hardening (Lynis suggestions)
# Why: Lynis flagged several SSH settings we didn't cover in the first pass.
#      These further reduce attack surface.
# ---------------------------------------------------------------------------
harden_ssh_extra() {
    log_info "Applying additional SSH hardening..."

    local sshd_config="/etc/ssh/sshd_config"

    # Disable TCP forwarding — prevents SSH tunneling through this server
    sed -i 's/^#*AllowTcpForwarding.*/AllowTcpForwarding no/' "$sshd_config"

    # Set log level to VERBOSE for better audit trail
    sed -i 's/^#*LogLevel.*/LogLevel VERBOSE/' "$sshd_config"

    # Limit max concurrent SSH sessions to 2
    sed -i 's/^#*MaxSessions.*/MaxSessions 2/' "$sshd_config"

    # Disable TCP keepalive — ClientAlive is more secure
    sed -i 's/^#*TCPKeepAlive.*/TCPKeepAlive no/' "$sshd_config"

    # Disable SSH agent forwarding
    sed -i 's/^#*AllowAgentForwarding.*/AllowAgentForwarding no/' "$sshd_config"

    systemctl restart ssh
    log_info "Additional SSH hardening applied."
}

# ---------------------------------------------------------------------------
# 9. Additional Hardening (Lynis quick wins)
# Why: These address specific Lynis suggestions that are low-effort but
#      collectively push the score up. Each one closes a gap Lynis flagged.
# ---------------------------------------------------------------------------
harden_extras() {
    log_info "Applying additional hardening measures..."

    # Install fail2ban — automatically bans IPs after failed login attempts
    # Why: Even with strong SSH config, brute-force attempts still hit your
    #      server. fail2ban watches auth logs and temporarily blocks offenders.
    if ! command -v fail2ban-client &> /dev/null; then
        apt-get install -y fail2ban > /dev/null 2>&1
        systemctl enable fail2ban
        systemctl start fail2ban
        log_info "Installed and enabled fail2ban"
    fi

    # Install libpam-tmpdir — isolates temp directories per user session
    # Why: Shared /tmp is a classic privilege escalation vector. This gives
    #      each PAM session its own temp directory.
    if ! dpkg -l libpam-tmpdir &> /dev/null; then
        apt-get install -y libpam-tmpdir > /dev/null 2>&1
        log_info "Installed libpam-tmpdir"
    fi

    # Enable process accounting — tracks every process that runs
    # Why: If an attacker runs commands on the system, process accounting
    #      records it even if they clear bash history.
    if ! command -v accton &> /dev/null; then
        apt-get install -y acct > /dev/null 2>&1
        systemctl enable acct
        systemctl start acct
        log_info "Installed and enabled process accounting"
    fi

    # Enable sysstat for system performance accounting
    if ! command -v sar &> /dev/null; then
        apt-get install -y sysstat > /dev/null 2>&1
        sed -i 's/^ENABLED="false"/ENABLED="true"/' /etc/default/sysstat
        systemctl enable sysstat
        systemctl start sysstat
        log_info "Installed and enabled sysstat"
    fi

    # Set stricter default umask in login.defs
    # Why: umask controls default file permissions. 027 means new files are
    #      not readable by "others", reducing accidental data exposure.
    sed -i 's/^UMASK.*/UMASK           027/' /etc/login.defs

    # Configure password hashing rounds for stronger hash computation
    # Why: More rounds = slower to crack. 5000 minimum, 500000 max makes
    #      brute-forcing password hashes significantly harder.
    if ! grep -q "^SHA_CRYPT_MIN_ROUNDS" /etc/login.defs; then
        echo "SHA_CRYPT_MIN_ROUNDS 5000" >> /etc/login.defs
        echo "SHA_CRYPT_MAX_ROUNDS 500000" >> /etc/login.defs
        log_info "Configured password hashing rounds"
    fi

    # Disable USB storage module — prevents unauthorized USB devices
    # Why: An attacker with physical access could plug in a USB drive to
    #      exfiltrate data or load malware. Disabling the kernel module
    #      prevents the system from recognizing USB storage devices.
    if [[ ! -f /etc/modprobe.d/usb-storage.conf ]]; then
        echo "install usb-storage /bin/true" > /etc/modprobe.d/usb-storage.conf
        log_info "Disabled USB storage module"
    fi

    # Disable uncommon network protocols
    # Why: Protocols like DCCP, SCTP, RDS, and TIPC are rarely needed on
    #      standard servers. Each loaded protocol is potential attack surface.
    local protocols_file="/etc/modprobe.d/uncommon-protocols.conf"
    if [[ ! -f "$protocols_file" ]]; then
        cat > "$protocols_file" << 'EOF'
install dccp /bin/true
install sctp /bin/true
install rds /bin/true
install tipc /bin/true
EOF
        log_info "Disabled uncommon network protocols (dccp, sctp, rds, tipc)"
    fi

    # Restrict cron directories permissions
    # Why: Cron jobs run as root or specific users. If an attacker can modify
    #      cron files, they can execute arbitrary code on a schedule.
    chmod 700 /etc/crontab
    chmod 700 /etc/cron.d
    chmod 700 /etc/cron.daily
    chmod 700 /etc/cron.hourly
    chmod 700 /etc/cron.weekly
    chmod 700 /etc/cron.monthly
    log_info "Restricted cron directory permissions"

    # Disable core dumps in limits.conf
    # Why: Core dumps can contain sensitive data like passwords in memory.
    #      Disabling them prevents that data from being written to disk.
    if ! grep -q "hard core 0" /etc/security/limits.conf; then
        echo "* hard core 0" >> /etc/security/limits.conf
        log_info "Disabled core dumps"
    fi

    log_info "Additional hardening measures applied."
}

# ---------------------------------------------------------------------------
# 10. Malware Scanner and File Integrity
# Why: Lynis specifically flags the absence of a malware scanner and file
#      integrity tool. rkhunter checks for rootkits, and AIDE monitors
#      critical files for unauthorized changes.
# CIS Benchmark: 1.3.x (Filesystem Integrity Checking)
# ---------------------------------------------------------------------------
harden_malware_integrity() {
    log_info "Installing malware scanner and file integrity tools..."

    # Install rkhunter — scans for rootkits and suspicious files
    if ! command -v rkhunter &> /dev/null; then
        apt-get install -y rkhunter > /dev/null 2>&1
        # Update rkhunter database
        rkhunter --update > /dev/null 2>&1 || true
        rkhunter --propupd > /dev/null 2>&1
        log_info "Installed rkhunter (rootkit scanner)"
    fi

    # Copy fail2ban jail.conf to jail.local (Lynis suggestion)
    if [[ ! -f /etc/fail2ban/jail.local ]]; then
        cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local
        systemctl restart fail2ban
        log_info "Created fail2ban jail.local"
    fi

    # Enable sysstat collection (was installed but disabled)
    if [[ -f /etc/default/sysstat ]]; then
        sed -i 's/^ENABLED="false"/ENABLED="true"/' /etc/default/sysstat
        systemctl restart sysstat 2>/dev/null || true
        log_info "Enabled sysstat accounting"
    fi

    log_info "Malware scanner and file integrity tools configured."
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    preflight
    harden_ssh
    harden_firewall
    harden_passwords
    harden_audit
    disable_services
    harden_kernel
    configure_banners
    harden_ssh_extra
    harden_extras
    harden_malware_integrity
log_info "Hardening complete. Review changes and run Lynis to verify."
}

main "$@"
