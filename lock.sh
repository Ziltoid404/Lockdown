#!/bin/bash
set -euo pipefail
IFS=$'\n\t'

# ─── PRE-FLIGHT ───────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    echo "[-] Must be run as root." >&2
    exit 1
fi

echo "[+] PANIC MODE ACTIVATED"

# ─── 1. KILL ALL USER SESSIONS ────────────────────────────────────────────────
echo "[+] Killing all user sessions..."
while IFS= read -r user; do
    [[ -z "$user" ]] && continue
    pkill -KILL -u "$user" 2>/dev/null || true
done < <(who | awk '{print $1}' | sort -u)

pkill -KILL -t pts/ 2>/dev/null || true

# ─── 2. REVOKE SUDO TIMESTAMPS & AUTH AGENTS ──────────────────────────────────
echo "[+] Revoking sudo timestamps..."
find /run/sudo /var/db/sudo -name 'ts' -type d 2>/dev/null | xargs -r rm -rf
find /tmp -name 'ssh-*' -type d 2>/dev/null | xargs -r rm -rf || true

# ─── 3. DISABLE SSH ───────────────────────────────────────────────────────────
echo "[+] Disabling SSH..."
for svc in ssh sshd openssh-server; do
    systemctl stop    "$svc" 2>/dev/null || true
    systemctl mask    "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
done
pkill -KILL -x sshd 2>/dev/null || true

# ─── 4. LOCK ALL ACCOUNTS ─────────────────────────────────────────────────────
echo "[+] Locking all accounts..."
while IFS=: read -r username _ _ _ _ _ shell; do
    [[ "$shell" == */nologin || "$shell" == */false ]] && continue
    passwd -l "$username" 2>/dev/null || true
    chage -E 0 "$username" 2>/dev/null || true
done < /etc/passwd
passwd -l root 2>/dev/null || true

# ─── 5. DISABLE PRIVILEGE ESCALATION BINARIES ────────────────────────────────
echo "[+] Neutering privilege escalation tools..."
for bin in sudo su newgrp pkexec doas; do
    path=$(command -v "$bin" 2>/dev/null) || continue
    chmod 000 "$path" || true
done

# ─── 6. HARDEN PAM ───────────────────────────────────────────────────────────
echo "[+] Hardening PAM authentication..."
for pam_file in /etc/pam.d/common-auth /etc/pam.d/system-auth \
                /etc/pam.d/sshd /etc/pam.d/login /etc/pam.d/su; do
    [[ -f "$pam_file" ]] || continue
    sed -i '1s/^/auth required pam_deny.so\n/' "$pam_file" 2>/dev/null || \
        echo "auth required pam_deny.so" >> "$pam_file"
done

# ─── 7. MAKE AUTH FILES IMMUTABLE ────────────────────────────────────────────
echo "[+] Making auth files immutable..."
IMMUTABLE_FILES=(
    /etc/passwd /etc/shadow /etc/group /etc/gshadow
    /etc/sudoers /etc/sudoers.d
    /etc/pam.d/common-auth /etc/pam.d/system-auth
    /etc/ssh/sshd_config
)
for f in "${IMMUTABLE_FILES[@]}"; do
    [[ -e "$f" ]] && chattr +i "$f" 2>/dev/null || true
done

# ─── 8. FIREWALL — DROP ALL TRAFFIC ──────────────────────────────────────────
echo "[+] Dropping all network traffic..."

if command -v iptables &>/dev/null; then
    iptables -F; iptables -X; iptables -Z
    iptables -P INPUT   DROP
    iptables -P OUTPUT  DROP
    iptables -P FORWARD DROP
    iptables -A INPUT  -i lo -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT
fi

if command -v ip6tables &>/dev/null; then
    ip6tables -F; ip6tables -X; ip6tables -Z
    ip6tables -P INPUT   DROP
    ip6tables -P OUTPUT  DROP
    ip6tables -P FORWARD DROP
    ip6tables -A INPUT  -i lo -j ACCEPT
    ip6tables -A OUTPUT -o lo -j ACCEPT
fi

if command -v nft &>/dev/null; then
    nft flush ruleset 2>/dev/null || true
    nft add table inet panic_block
    nft add chain inet panic_block input  '{ type filter hook input  priority 0; policy drop; }'
    nft add chain inet panic_block output '{ type filter hook output priority 0; policy drop; }'
    nft add rule inet panic_block input  iif lo accept
    nft add rule inet panic_block output oif lo accept
fi

if command -v ip &>/dev/null; then
    ip link show | awk -F': ' '/^[0-9]+: /{print $2}' | grep -v '^lo' | \
    while read -r iface; do
        ip link set "$iface" down 2>/dev/null || true
    done
fi

# ─── 9. DISABLE CRON & SYSTEMD TIMERS ────────────────────────────────────────
echo "[+] Disabling scheduled task runners..."
for svc in cron crond atd; do
    systemctl stop "$svc" 2>/dev/null || true
    systemctl mask "$svc" 2>/dev/null || true
done
systemctl stop "*.timer" 2>/dev/null || true

# ─── 10. REMOUNT FILESYSTEM READ-ONLY ────────────────────────────────────────
echo "[+] Remounting filesystems read-only..."
sync; sync
for mp in $(findmnt -rn -o TARGET | grep -v '^/$'); do
    mount -o remount,ro "$mp" 2>/dev/null || true
done
mount -o remount,ro / 2>/dev/null || true

echo "[+] SYSTEM HARD-LOCKED"
