#!/usr/bin/env bash
# ==============================================================================
# CT 131: Setup & Hardening Script for Proxmox Orchestrator (192.168.200.20)
# Restricts port 5050 strictly to CT 118 (core-backend) via UFW + DOCKER-USER.
# ==============================================================================

set -euo pipefail

echo "=========================================================="
echo " Setting up CT 131 (proxmox-orchestrator) on Proxmox VE"
echo "=========================================================="

if [ "$EUID" -ne 0 ]; then
  echo "[!] Please run with root privileges (sudo bash setup-proxmox-orchestrator.sh)"
  exit 1
fi

CORE_BACKEND_IP="${1:-192.168.200.13}"
if ! [[ "$CORE_BACKEND_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "[!] Invalid IPv4 address for CORE_BACKEND_IP: $CORE_BACKEND_IP"
  exit 1
fi

echo "[+] Ensuring prerequisites are installed..."
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y curl git ufw jq iptables iptables-persistent

if ! command -v docker &> /dev/null; then
  echo "[+] Installing Docker Engine..."
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker
else
  echo "[+] Docker is already installed."
fi

echo "[+] Configuring UFW (allow SSH and port 5050 ONLY from $CORE_BACKEND_IP)..."
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH Access'
ufw allow from "$CORE_BACKEND_IP" to any port 5050 proto tcp comment 'Proxmox Orchestrator API from CT 118'
echo "y" | ufw enable || true

echo "[+] Configuring DOCKER-USER iptables/ip6tables rules for port 5050..."
# Docker bypasses UFW's INPUT chain for published ports, so enforce in DOCKER-USER.
iptables -N DOCKER-USER 2>/dev/null || true
iptables -F DOCKER-USER
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A DOCKER-USER -p tcp -s "$CORE_BACKEND_IP" --dport 5050 -j RETURN
iptables -A DOCKER-USER -p tcp --dport 5050 -j DROP
iptables -A DOCKER-USER -j RETURN

if command -v ip6tables &> /dev/null; then
  ip6tables -N DOCKER-USER 2>/dev/null || true
  ip6tables -F DOCKER-USER
  ip6tables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  ip6tables -A DOCKER-USER -p tcp --dport 5050 -j DROP
  ip6tables -A DOCKER-USER -j RETURN
fi

# Ruaj rregullat iptables/ip6tables në mënyrë persistente që të mos humbasin pas reboot-it.
echo "[+] Persisting DOCKER-USER rules across reboots..."
mkdir -p /etc/iptables
if command -v netfilter-persistent &> /dev/null; then
  netfilter-persistent save
else
  iptables-save > /etc/iptables/rules.v4
  if command -v ip6tables-save &> /dev/null; then
    ip6tables-save > /etc/iptables/rules.v6
  fi
fi

if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
  echo "[!] Created proxmox-orchestrator/.env from .env.example — fill PROXMOX_ORCHESTRATOR_SECRET and Proxmox token before starting."
fi

echo "=========================================================="
echo " CT 131 Setup Complete!"
echo " DOCKER-USER rules saved persistently (/etc/iptables/)."
echo " Next:"
echo "   1. Edit .env (remove all CHANGE_ME placeholders)"
echo "   2. Start service: docker compose up -d --build"
echo "=========================================================="
