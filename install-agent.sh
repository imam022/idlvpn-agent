#!/bin/bash
CYAN='\033[0;36m'
GOLD='\033[1;33m'
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

REPO_RAW="https://raw.githubusercontent.com/imam022/idlvpn-agent/main"
MY_IP=$(curl -s ipv4.icanhazip.com)

echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GOLD}     MEMERIKSA IZIN LISENSI IDLVPN AGENT    ${NC}"
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e " IP VPS Terdeteksi : ${GREEN}${MY_IP}${NC}"

ALLOWED_DATA=$(curl -fsSL "${REPO_RAW}/allowed_ips.txt?t=$(date +%s)" 2>/dev/null)
if [ -z "$ALLOWED_DATA" ]; then
    echo -e "${RED}[ERROR] Gagal terhubung ke server lisensi GitHub.${NC}"
    exit 1
fi

MATCH_LINE=$(echo "$ALLOWED_DATA" | grep -E "^[[:space:]]*${MY_IP}[[:space:]]*\|" | head -n 1)
if [ -z "$MATCH_LINE" ]; then
    echo -e "${RED}[AKSES DITOLAK] IP ${MY_IP} belum terdaftar di allowed_ips.txt!${NC}"
    echo -e "${GOLD}Silakan daftarkan IP VPS ini terlebih dahulu ke Admin IDLVPN.${NC}"
    exit 1
fi

CLIENT_NAME=$(echo "$MATCH_LINE" | awk -F'|' '{print $2}' | xargs)
EXP_DATE=$(echo "$MATCH_LINE" | awk -F'|' '{print $3}' | xargs | tr '[:lower:]' '[:upper:]')

if [ "$EXP_DATE" != "LIFETIME" ]; then
    TODAY_SEC=$(date +%s)
    EXP_SEC=$(date -d "$EXP_DATE" +%s 2>/dev/null || echo 0)
    if [ "$EXP_SEC" -lt "$TODAY_SEC" ]; then
        echo -e "${RED}[MASA AKTIF HABIS] Izin untuk ${CLIENT_NAME} (${MY_IP}) berakhir pada ${EXP_DATE}.${NC}"
        exit 1
    fi
fi

echo -e "${GREEN}[IZIN VALID] Client: ${CLIENT_NAME} | Expired: ${EXP_DATE}${NC}"
echo -e "${CYAN}Memasang komponen IDLVPN Panel Agent...${NC}"

if ! command -v python3 >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y -qq python3
fi

mkdir -p /etc/idlvpn
CONF="/etc/idlvpn/agent.conf"

if [ -f "$CONF" ]; then
    source "$CONF"
fi
PORT=${PORT:-8449}
if [ -z "$TOKEN" ]; then
    TOKEN="IDL-$(tr -dc 'A-Z0-9' </dev/urandom | head -c 7)"
fi

cat <<CONF_EOF > "$CONF"
PORT=${PORT}
TOKEN=${TOKEN}
CLIENT=${CLIENT_NAME}
CONF_EOF

wget -qO /usr/local/sbin/idlvpn-agent.py "${REPO_RAW}/idlvpn-agent.py?t=$(date +%s)"
wget -qO /usr/local/sbin/agent "${REPO_RAW}/agent-menu?t=$(date +%s)"
chmod +x /usr/local/sbin/idlvpn-agent.py /usr/local/sbin/agent
ln -sf /usr/local/sbin/agent /usr/local/sbin/panel-agent

cat <<SVC_EOF > /etc/systemd/system/idlvpn-agent.service
[Unit]
Description=IDLVPN Universal Panel Agent
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/sbin/idlvpn-agent.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
SVC_EOF

ufw allow "${PORT}/tcp" 2>/dev/null || true
iptables -I INPUT -p tcp --dport "${PORT}" -j ACCEPT 2>/dev/null || true


# Auto-konfigurasi Reverse Proxy Nginx Port 80 -> 127.0.0.1:8449
if command -v nginx >/dev/null 2>&1; then
    python3 - <<'NGX_PY'
import os, re
proxy_block = """
    location ^~ /api/ {
        proxy_pass http://127.0.0.1:8449;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
"""
for root_dir in ["/etc/nginx/conf.d", "/etc/nginx/sites-enabled"]:
    if not os.path.isdir(root_dir):
        continue
    for fn in os.listdir(root_dir):
        fp = os.path.join(root_dir, fn)
        if not os.path.isfile(fp):
            continue
        txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
        if "listen 80" in txt and "127.0.0.1:8449" not in txt:
            new_txt, n = re.subn(r'(listen\s+80[^;]*;)', r'\1\n' + proxy_block, txt, count=1)
            if n > 0:
                open(fp, "w", encoding="utf-8").write(new_txt)
NGX_PY
    nginx -t >/dev/null 2>&1 && systemctl reload nginx >/dev/null 2>&1 || true
fi

systemctl daemon-reload
systemctl enable idlvpn-agent >/dev/null 2>&1
systemctl restart idlvpn-agent

DOMAIN=$(cat /etc/xray/domain 2>/dev/null || cat /etc/v2ray/domain 2>/dev/null || echo "$MY_IP")
clear
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}   IDLVPN PANEL AGENT BERHASIL TERPASANG!   ${NC}"
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e " Client     : ${GOLD}${CLIENT_NAME} (${EXP_DATE})${NC}"
echo -e " Host/Domain: ${GREEN}${DOMAIN}${NC}"
echo -e " IP VPS     : ${GREEN}${MY_IP}${NC}"
echo -e " Port Agent : ${GOLD}${PORT}${NC}"
echo -e " Token API  : ${CYAN}${TOKEN}${NC}"
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e " Ketik ${GOLD}agent${NC} atau ${GOLD}panel-agent${NC} untuk membuka menu."
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
