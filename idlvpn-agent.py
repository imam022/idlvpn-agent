#!/usr/bin/env python3
import base64
import datetime
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
import uuid
import zipfile
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

CONF_PATH = "/etc/idlvpn/agent.conf"
REPO_ALLOWED_URL = "https://raw.githubusercontent.com/imam022/idlvpn-agent/main/allowed_ips.txt"

def load_conf():
    cfg = {"PORT": "8449", "TOKEN": "", "REPO_AUTH": ""}
    if os.path.exists(CONF_PATH):
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            for line in f:
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.strip().split("=", 1)
                    cfg[k.strip()] = v.strip()
    return cfg

def get_public_ip():
    for url in ["https://ipv4.icanhazip.com", "https://api.ipify.org"]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/7.81.0"})
            with urllib.request.urlopen(req, timeout=5) as r:
                ip = r.read().decode().strip()
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                    return ip
        except Exception:
            pass
    try:
        out = subprocess.check_output(["hostname", "-I"], timeout=3).decode().split()
        for ip in out:
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return ""

def check_license_valid():
    cfg = load_conf()
    my_ip = get_public_ip()
    if not my_ip:
        return True, "LOCAL", "LIFETIME"
    try:
        ts = int(datetime.datetime.now().timestamp())
        req = urllib.request.Request(f"{REPO_ALLOWED_URL}?t={ts}", headers={"User-Agent": "IDLVPN-Agent/2.0"})
        if cfg.get("REPO_AUTH"):
            req.add_header("Authorization", f"token {cfg['REPO_AUTH']}")
        with urllib.request.urlopen(req, timeout=6) as r:
            content = r.read().decode("utf-8", errors="ignore")
        today = datetime.date.today()
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            if parts[0] == my_ip:
                client_name = parts[1] if len(parts) > 1 else "Client"
                exp_str = parts[2].upper() if len(parts) > 2 else "LIFETIME"
                if exp_str == "LIFETIME":
                    return True, client_name, "LIFETIME"
                exp_d = datetime.datetime.strptime(exp_str, "%Y-%m-%d").date()
                if exp_d >= today:
                    return True, client_name, exp_str
                return False, client_name, f"EXPIRED ({exp_str})"
        return False, my_ip, "NOT_REGISTERED"
    except Exception:
        # Jika GitHub sedang tidak terjangkau sementara, tetap izinkan server yang sudah terpasang
        return True, "CACHED", "ACTIVE"

def resolve_xray_target(proto):
    # Tipe A: File JSON terpisah (/etc/xray/vmess.json, dll)
    sep_map = {
        "vmess": ("/etc/xray/vmess.json", ["#vmess"], ["vmess", "xray"]),
        "vless": ("/etc/xray/vless.json", ["#vless"], ["vless", "xray"]),
        "trojan": ("/etc/xray/trojan.json", ["#trojan"], ["trojan", "xray"]),
    }
    cfg_path, markers, services = sep_map[proto]
    if os.path.exists(cfg_path):
        return cfg_path, markers, services

    # Tipe B: File JSON gabungan (/etc/xray/config.json atau /etc/v2ray/config.json)
    tag_candidates = {
        "vmess": ["#vmess", "#vms"],
        "vless": ["#vless", "#vls"],
        "trojan": ["#trojan", "#tr"],
    }[proto]
    for combined in ["/etc/xray/config.json", "/etc/v2ray/config.json"]:
        if os.path.exists(combined):
            return combined, tag_candidates, ["xray", "v2ray"]
    return None, [], []

def restart_xray_services(services):
    for svc in services:
        res = subprocess.run(["systemctl", "is-active", "--quiet", svc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            subprocess.run(["systemctl", "restart", svc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def detect_xray_paths():
    paths = {"vmess_ws": "/vmess", "vmess_grpc": "vmess-grpc", "vless_ws": "/vless", "vless_grpc": "vless-grpc", "trojan_ws": "/trojan-ws", "trojan_grpc": "trojan-grpc"}
    for cfg in ["/etc/xray/vmess.json", "/etc/xray/vless.json", "/etc/xray/trojan.json", "/etc/xray/config.json", "/etc/v2ray/config.json"]:
        if not os.path.exists(cfg):
            continue
        try:
            raw = open(cfg, "r", encoding="utf-8", errors="ignore").read()
            for p in re.findall(r'"path"\s*:\s*"([^"]+)"', raw):
                pl = p.lower()
                if "vmess" in pl:
                    paths["vmess_ws"] = p
                elif "vless" in pl:
                    paths["vless_ws"] = p
                elif "trojan" in pl:
                    paths["trojan_ws"] = p
            for s in re.findall(r'"serviceName"\s*:\s*"([^"]+)"', raw):
                sl = s.lower()
                if "vmess" in sl:
                    paths["vmess_grpc"] = s
                elif "vless" in sl:
                    paths["vless_grpc"] = s
                elif "trojan" in sl:
                    paths["trojan_grpc"] = s
        except Exception:
            pass
    return paths

def get_domain():
    for p in ["/etc/xray/domain", "/etc/v2ray/domain", "/root/domain"]:
        if os.path.exists(p):
            d = open(p, "r", encoding="utf-8").read().strip()
            if d:
                return d
    ip = get_public_ip()
    return ip if ip else "localhost"

def get_slowdns_info(domain):
    ns_domain = ""
    if os.path.exists("/etc/idl-slowdns.conf"):
        try:
            for line in open("/etc/idl-slowdns.conf", "r", encoding="utf-8"):
                if line.startswith("IDL_DOMAIN="):
                    ns_domain = line.strip().split("=", 1)[1].strip()
                    break
        except Exception:
            pass
    if not ns_domain and os.path.exists("/etc/slowdns/nsdomain"):
        try:
            ns_domain = open("/etc/slowdns/nsdomain", "r", encoding="utf-8").read().strip()
        except Exception:
            pass
    if not ns_domain:
        ns_domain = "-"

    pub_key = "-"
    for p in ["/etc/slowdns/server.pub", "/var/lib/slowdnshc/server.pub", "/root/slowdns/server.pub"]:
        if os.path.exists(p):
            try:
                val = open(p, "r", encoding="utf-8").read().strip()
                if val:
                    pub_key = val
                    break
            except Exception:
                pass
    return ns_domain, pub_key

def is_service_active(names):
    for svc in names:
        try:
            res = subprocess.run(["systemctl", "is-active", "--quiet", svc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if res.returncode == 0:
                return True
        except Exception:
            pass
    return False

def get_services_status():
    return {
        "ssh": is_service_active(["ssh", "sshd"]),
        "xray": is_service_active(["vmess", "vless", "trojan", "xray", "v2ray"]),
        "nginx": is_service_active(["nginx"]),
        "haproxy": is_service_active(["haproxy"]),
        "ws": is_service_active(["ws", "ws-epro", "epro", "edu-proxy"]),
        "dropbear": is_service_active(["dropbear"]),
        "udp": is_service_active(["udp-custom", "udp-mini-1", "udp-mini-2", "udp-mini-3"]),
        "noobz": is_service_active(["noobzvpns"])
    }

def count_proto_users(proto):
    seen = set()
    db_path = f"/etc/{proto}/.{proto}.db"
    if os.path.exists(db_path):
        for line in open(db_path, "r", encoding="utf-8", errors="ignore"):
            if line.startswith("### "):
                parts = line.strip().split()
                if len(parts) >= 2:
                    seen.add(parts[1])
    cfg_path, _, _ = resolve_xray_target(proto)
    if cfg_path and os.path.exists(cfg_path):
        raw = open(cfg_path, "r", encoding="utf-8", errors="ignore").read()
        if cfg_path.endswith(f"{proto}.json"):
            for m in re.findall(r"^###\s+([a-zA-Z0-9_-]+)\s+", raw, flags=re.M):
                seen.add(m)
    return len(seen)

def get_metrics():
    ram_str = "-"
    try:
        for line in subprocess.check_output(["free", "-m"]).decode().splitlines():
            if line.startswith("Mem:"):
                parts = line.split()
                ram_str = f"{parts[2]}/{parts[1]}MB"
                break
    except Exception:
        pass

    cpu_str = "-"
    try:
        load1 = os.getloadavg()[0]
        cores = os.cpu_count() or 1
        cpu_str = f"{round((load1 / cores) * 100, 1)}%"
    except Exception:
        pass

    uptime_str = "-"
    try:
        uptime_str = subprocess.check_output(["uptime", "-p"]).decode().replace("up ", "").strip()
    except Exception:
        pass

    ssh_cnt = 0
    try:
        with open("/etc/passwd", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 3 and parts[0] != "nobody" and int(parts[2]) >= 1000:
                    ssh_cnt += 1
    except Exception:
        pass

    return {
        "status": "online",
        "ram": ram_str,
        "cpu": cpu_str,
        "uptime": uptime_str,
        "ssh": ssh_cnt,
        "vmess": count_proto_users("vmess"),
        "vless": count_proto_users("vless"),
        "trojan": count_proto_users("trojan"),
        "services": get_services_status()
    }

def inject_xray_client(proto, user, uid, exp_iso):
    cfg_path, markers, services = resolve_xray_target(proto)
    if not cfg_path or not os.path.exists(cfg_path):
        return False
    lines = open(cfg_path, "r", encoding="utf-8").read().splitlines()
    out = []
    injected = False
    for line in lines:
        sline = line.strip()
        if not injected and any(sline.startswith(m) for m in markers):
            out.append(f"### {user} {exp_iso}")
            if proto == "vmess":
                out.append(f'}},{{"id": "{uid}","alterId": 0,"email": "{user}"')
            elif proto == "vless":
                out.append(f'}},{{"id": "{uid}","email": "{user}"')
            elif proto == "trojan":
                out.append(f'}},{{"password": "{uid}","email": "{user}"')
            injected = True
        out.append(line)
    if injected:
        open(cfg_path, "w", encoding="utf-8").write("\n".join(out) + "\n")
        restart_xray_services(services)
    return injected

def remove_xray_client(proto, username):
    cfg_path, _, services = resolve_xray_target(proto)
    if not cfg_path or not os.path.exists(cfg_path):
        return False
    lines = open(cfg_path, "r", encoding="utf-8").read().splitlines()
    out = []
    skip_next = False
    modified = False
    for line in lines:
        if skip_next:
            skip_next = False
            modified = True
            continue
        if line.strip().startswith(f"### {username} "):
            skip_next = True
            modified = True
            continue
        if f'"email": "{username}"' in line or f'"email":"{username}"' in line:
            modified = True
            continue
        out.append(line)
    if modified:
        open(cfg_path, "w", encoding="utf-8").write("\n".join(out) + "\n")
        restart_xray_services(services)
    return modified

def is_account_locked(proto, username):
    if proto == "ssh":
        try:
            with open("/etc/shadow", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith(f"{username}:"):
                        return line.split(":", 2)[1].startswith("!")
        except Exception:
            pass
        return False
    cfg_path, _, _ = resolve_xray_target(proto)
    if cfg_path and os.path.exists(cfg_path):
        try:
            for line in open(cfg_path, "r", encoding="utf-8"):
                if f'"email": "{username}"' in line or f'"email":"{username}"' in line:
                    return line.strip().startswith("##LOCKED##")
        except Exception:
            pass
    return False

def kill_ssh_sessions(username):
    try:
        ps_out = subprocess.check_output(["ps", "-eo", "pid,comm,args"], stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
        db_pids = set()
        for line in ps_out.splitlines():
            parts = line.strip().split(None, 2)
            if len(parts) < 3:
                continue
            pid, comm, args = parts[0], parts[1], parts[2]
            if f"sshd: {username}" in args:
                subprocess.run(["kill", "-9", pid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if comm == "dropbear" or "dropbear" in args:
                db_pids.add(pid)
                if re.search(rf"dropbear.+?\s{re.escape(username)}$", args):
                    subprocess.run(["kill", "-9", pid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if db_pids and os.path.exists("/var/log/auth.log"):
            auth_tail = subprocess.check_output(["bash", "-c", "grep 'dropbear\\[' /var/log/auth.log | tail -n 800"], stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
            for line in auth_tail.splitlines():
                m_ok = re.search(rf"dropbear\[(\d+)\]:\s+(?:Password|Pubkey)\s+auth\s+succeeded\s+for\s+'{re.escape(username)}'", line)
                if m_ok and m_ok.group(1) in db_pids:
                    subprocess.run(["kill", "-9", m_ok.group(1)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

def set_account_lock(data):
    proto = str(data.get("protocol", "")).lower().strip()
    user = re.sub(r"[^a-zA-Z0-9_-]", "", str(data.get("username", "")).strip())
    lock_state = bool(data.get("locked", True))
    if not proto or not user:
        return {"status": "error", "message": "Protokol dan username wajib diisi"}

    if proto == "ssh":
        flag = "-L" if lock_state else "-U"
        res = subprocess.run(["usermod", flag, user], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if res.returncode != 0:
            return {"status": "error", "message": f"Gagal mengubah status SSH {user}"}
        if lock_state:
            kill_ssh_sessions(user)
        status_txt = "dikunci (LOCKED) & sesi aktif diputus" if lock_state else "dibuka kembali (UNLOCKED)"
        return {"status": "success", "locked": lock_state, "message": f"Akun SSH {user} berhasil {status_txt}"}

    cfg_path, _, services = resolve_xray_target(proto)
    if cfg_path and os.path.exists(cfg_path):
        lines = open(cfg_path, "r", encoding="utf-8").read().splitlines()
        out = []
        modified = False
        for line in lines:
            if f'"email": "{user}"' in line or f'"email":"{user}"' in line:
                stripped = line.lstrip()
                indent = line[:len(line) - len(stripped)]
                if lock_state:
                    if not stripped.startswith("##LOCKED##"):
                        line = f"{indent}##LOCKED##{stripped}"
                    modified = True
                else:
                    if stripped.startswith("##LOCKED##"):
                        line = f"{indent}{stripped[len('##LOCKED##'):]}"
                    modified = True
            out.append(line)
        if not modified:
            return {"status": "error", "message": f"Akun {proto.upper()} {user} tidak ditemukan di config"}
        open(cfg_path, "w", encoding="utf-8").write("\n".join(out) + "\n")
        restart_xray_services(services)
        status_txt = "dikunci (LOCKED)" if lock_state else "dibuka kembali (UNLOCKED)"
        return {"status": "success", "locked": lock_state, "message": f"Akun {proto.upper()} {user} berhasil {status_txt}"}

    return {"status": "error", "message": "Config protokol tidak ditemukan"}

def format_account_bundle(proto, domain, user, password_or_uid, days, quota, iplimit, created_human, exp_human):
    ns_domain, pub_key = get_slowdns_info(domain)
    paths = detect_xray_paths()
    slowdns_block = ""
    if ns_domain != "-" or pub_key != "-":
        slowdns_block = (
            f"━━━ SLOWDNS SPEC ━━━\n"
            f"Name Server : {ns_domain}\n"
            f"Public Key  : {pub_key}\n"
        )

    if proto == "ssh":
        formatted = (
            f"━━━ IDLVPN SSH ACCOUNT ━━━\n"
            f"Host / IP   : {domain}\n"
            f"Username    : {user}\n"
            f"Password    : {password_or_uid}\n"
            f"Limit IP    : {iplimit} IP\n"
            f"{slowdns_block}"
            f"━━━ PORTS & SPEC ━━━\n"
            f"• OpenSSH   : 22\n"
            f"• Dropbear  : 109, 143\n"
            f"• WS TLS    : 443, 8443\n"
            f"• WS Non-TLS: 80, 8080\n"
            f"• UDP Custom: 1-65535\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"Masa Aktif  : {days} Hari\n"
            f"Dibuat Pada : {created_human}\n"
            f"Berakhir    : {exp_human}\n"
            f"Powered by Idlvpn Premium"
        )
        return formatted, f"{domain}:443@{user}:{password_or_uid}"

    uid = password_or_uid
    if proto == "vmess":
        ws_path = paths["vmess_ws"]
        grpc_svc = paths["vmess_grpc"]
        def make_vmess(ps, port, net, path_or_svc, tls_val):
            payload = {
                "v": "2", "ps": ps, "add": domain, "port": str(port),
                "id": uid, "aid": "0", "net": net, "path": path_or_svc,
                "type": "none", "host": domain, "tls": tls_val
            }
            return "vmess://" + base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()

        link_tls = make_vmess(f"{user}-TLS", 443, "ws", ws_path, "tls")
        link_ntls = make_vmess(f"{user}-NTLS", 80, "ws", ws_path, "none")
        link_grpc = make_vmess(f"{user}-gRPC", 443, "grpc", grpc_svc, "tls")
        formatted = (
            f"━━━ IDLVPN XRAY VMESS ACCOUNT ━━━\n"
            f"Remarks     : {user}\n"
            f"Domain      : {domain}\n"
            f"User Quota  : {quota} GB\n"
            f"Limit IP    : {iplimit} IP\n"
            f"UUID        : {uid}\n"
            f"{slowdns_block}"
            f"━━━ PORTS & NETWORK SPEC ━━━\n"
            f"• Port TLS      : 443, 8443, 2087, 2096\n"
            f"• Port Non-TLS  : 80, 8080, 8880, 2082\n"
            f"• Network / Path: ws ({ws_path}) | gRPC ({grpc_svc})\n"
            f"━━━ CONFIG & VMESS LINKS ━━━\n"
            f"Link WS TLS :\n{link_tls}\n\n"
            f"Link WS Non-TLS :\n{link_ntls}\n\n"
            f"Link gRPC :\n{link_grpc}\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"Masa Aktif  : {days} Hari\n"
            f"Dibuat Pada : {created_human}\n"
            f"Berakhir    : {exp_human}\n"
            f"Powered by Idlvpn Premium"
        )
        return formatted, link_tls

    if proto == "vless":
        ws_path = paths["vless_ws"]
        grpc_svc = paths["vless_grpc"]
        enc_path = urllib.parse.quote(ws_path, safe="") if hasattr(urllib, "parse") else ws_path.replace("/", "%2F")
        link_tls = f"vless://{uid}@{domain}:443?path={enc_path}&security=tls&encryption=none&host={domain}&type=ws&sni={domain}#{user}-TLS"
        link_ntls = f"vless://{uid}@{domain}:80?path={enc_path}&security=none&encryption=none&host={domain}&type=ws#{user}-NTLS"
        link_grpc = f"vless://{uid}@{domain}:443?mode=gun&security=tls&encryption=none&type=grpc&serviceName={grpc_svc}&sni={domain}#{user}-gRPC"
        formatted = (
            f"━━━ IDLVPN XRAY VLESS ACCOUNT ━━━\n"
            f"Remarks     : {user}\n"
            f"Domain      : {domain}\n"
            f"User Quota  : {quota} GB\n"
            f"Limit IP    : {iplimit} IP\n"
            f"UUID        : {uid}\n"
            f"{slowdns_block}"
            f"━━━ PORTS & NETWORK SPEC ━━━\n"
            f"• Port TLS      : 443, 8443, 2087, 2096\n"
            f"• Port Non-TLS  : 80, 8080, 8880, 2082\n"
            f"• Network / Path: ws ({ws_path}) | gRPC ({grpc_svc})\n"
            f"━━━ CONFIG & VLESS LINKS ━━━\n"
            f"Link WS TLS :\n{link_tls}\n\n"
            f"Link WS Non-TLS :\n{link_ntls}\n\n"
            f"Link gRPC :\n{link_grpc}\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"Masa Aktif  : {days} Hari\n"
            f"Dibuat Pada : {created_human}\n"
            f"Berakhir    : {exp_human}\n"
            f"Powered by Idlvpn Premium"
        )
        return formatted, link_tls

    if proto == "trojan":
        ws_path = paths["trojan_ws"]
        grpc_svc = paths["trojan_grpc"]
        enc_path = ws_path.replace("/", "%2F")
        link_tls = f"trojan://{uid}@{domain}:443?path={enc_path}&security=tls&host={domain}&type=ws&sni={domain}#{user}-TLS"
        link_grpc = f"trojan://{uid}@{domain}:443?mode=gun&security=tls&type=grpc&serviceName={grpc_svc}&sni={domain}#{user}-gRPC"
        formatted = (
            f"━━━ IDLVPN XRAY TROJAN ACCOUNT ━━━\n"
            f"Remarks     : {user}\n"
            f"Domain      : {domain}\n"
            f"User Quota  : {quota} GB\n"
            f"Limit IP    : {iplimit} IP\n"
            f"Key / Pass  : {uid}\n"
            f"{slowdns_block}"
            f"━━━ PORTS & NETWORK SPEC ━━━\n"
            f"• Port TLS      : 443, 8443, 2087, 2096\n"
            f"• Network / Path: ws ({ws_path}) | gRPC ({grpc_svc})\n"
            f"━━━ CONFIG & TROJAN LINKS ━━━\n"
            f"Link WS TLS :\n{link_tls}\n\n"
            f"Link gRPC :\n{link_grpc}\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"Masa Aktif  : {days} Hari\n"
            f"Dibuat Pada : {created_human}\n"
            f"Berakhir    : {exp_human}\n"
            f"Powered by Idlvpn Premium"
        )
        return formatted, link_tls
    return "", ""

def save_ip_limit(proto, user, iplimit):
    written = False
    for base in ["/etc/klmpk/limit", "/etc/kyt/limit", "/etc/idlvpn/limit"]:
        if os.path.exists(base) or base == "/etc/idlvpn/limit":
            d = os.path.join(base, proto, "ip")
            os.makedirs(d, exist_ok=True)
            open(os.path.join(d, user), "w", encoding="utf-8").write(str(iplimit))
            written = True
    return written

def create_account(data):
    proto = str(data.get("protocol", "")).lower().strip()
    user = re.sub(r"[^a-zA-Z0-9_-]", "", str(data.get("username", "")).strip())
    password = str(data.get("password", "")).strip()
    days = int(data.get("days", 30))
    quota = int(data.get("quota", 500))
    iplimit = int(data.get("iplimit", 2))

    if not user:
        return {"status": "error", "message": "Username tidak valid"}

    domain = get_domain()
    ns_domain, pub_key = get_slowdns_info(domain)
    now = datetime.date.today()
    exp_date = now + datetime.timedelta(days=days)
    exp_iso = exp_date.strftime("%Y-%m-%d")
    exp_human = exp_date.strftime("%d %b, %Y")
    created_human = now.strftime("%d %b, %Y")

    if proto == "ssh":
        if not password:
            return {"status": "error", "message": "Password SSH wajib diisi"}
        subprocess.run(["userdel", "-f", user], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        res = subprocess.run(["useradd", "-e", exp_iso, "-s", "/bin/false", "-M", user], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if res.returncode != 0:
            return {"status": "error", "message": res.stderr.decode().strip() or "Gagal useradd"}
        p = subprocess.Popen(["passwd", user], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p.communicate(input=f"{password}\n{password}\n".encode())

        os.makedirs("/etc/xray/ssh", exist_ok=True)
        open(f"/etc/xray/ssh/{user}", "w", encoding="utf-8").write(f"{iplimit}|{password}")
        save_ip_limit("ssh", user, iplimit)
        os.makedirs("/etc/ssh", exist_ok=True)
        open("/etc/ssh/.ssh.db", "a", encoding="utf-8").write(f"#ssh# {user} {password} {quota} {iplimit} {exp_human}\n")

        formatted, primary_link = format_account_bundle("ssh", domain, user, password, days, quota, iplimit, created_human, exp_human)
        return {"status": "success", "formatted_text": formatted, "primary_link": primary_link, "nameserver": ns_domain, "pubkey": pub_key}

    if proto in ["vmess", "vless", "trojan"]:
        uid = str(uuid.uuid4())
        os.makedirs(f"/etc/{proto}", exist_ok=True)
        if quota > 0:
            open(f"/etc/{proto}/{user}", "w", encoding="utf-8").write(str(quota * 1024 * 1024 * 1024))
        save_ip_limit(proto, user, iplimit)
        open(f"/etc/{proto}/.{proto}.db", "a", encoding="utf-8").write(f"### {user} {exp_iso} {uid} {quota} {iplimit}\n")

        ok = inject_xray_client(proto, user, uid, exp_iso)
        if not ok:
            return {"status": "error", "message": f"Tag injeksi {proto.upper()} tidak ditemukan di konfigurasi Xray VPS"}
        formatted, link_tls = format_account_bundle(proto, domain, user, uid, days, quota, iplimit, created_human, exp_human)
        return {"status": "success", "formatted_text": formatted, "primary_link": link_tls, "nameserver": ns_domain, "pubkey": pub_key}

    return {"status": "error", "message": "Protokol tidak dikenali"}

def get_online_counts():
    ssh_counts = Counter()
    xray_ips = {}
    try:
        ps_out = subprocess.check_output(["ps", "-eo", "pid,comm,args"], stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
        db_pids = set()
        counted_pids = set()
        for line in ps_out.splitlines():
            parts = line.strip().split(None, 2)
            if len(parts) < 3:
                continue
            pid, comm, args = parts[0], parts[1], parts[2]
            m_sshd = re.search(r"sshd:\s+([a-zA-Z0-9_-]+)(?:@|\s|$)", args)
            if m_sshd and m_sshd.group(1) not in ("root", "[priv]", "[net]", "sshd", "unknown"):
                if "[priv]" not in args and "[net]" not in args:
                    ssh_counts[m_sshd.group(1)] += 1
                    counted_pids.add(pid)
            if comm == "dropbear" or "dropbear" in args:
                db_pids.add(pid)
                m_db = re.search(r"dropbear.+?\s([a-zA-Z0-9_-]+)$", args)
                if m_db and m_db.group(1) != "root" and pid not in counted_pids:
                    ssh_counts[m_db.group(1)] += 1
                    counted_pids.add(pid)

        if db_pids and os.path.exists("/var/log/auth.log"):
            auth_tail = subprocess.check_output(["bash", "-c", "grep 'dropbear\\[' /var/log/auth.log | tail -n 800"], stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
            pid_user = {}
            for line in auth_tail.splitlines():
                m_ok = re.search(r"dropbear\[(\d+)\]:\s+(?:Password|Pubkey)\s+auth\s+succeeded\s+for\s+'([^']+)'", line)
                if m_ok:
                    pid_user[m_ok.group(1)] = m_ok.group(2)
                m_exit = re.search(r"dropbear\[(\d+)\]:\s+Exit", line)
                if m_exit and m_exit.group(1) in pid_user:
                    del pid_user[m_exit.group(1)]
            for pid, uname in pid_user.items():
                if pid in db_pids and pid not in counted_pids and uname != "root":
                    ssh_counts[uname] += 1
    except Exception:
        pass

    for access_log in ["/var/log/xray/vmess/access.log", "/var/log/xray/vless/access.log", "/var/log/xray/trojan/access.log", "/var/log/xray/access.log", "/var/log/xray/access-vmess.log", "/var/log/xray/access-vless.log", "/var/log/xray/access-trojan.log"]:
        if os.path.exists(access_log):
            try:
                tail_out = subprocess.check_output(["tail", "-n", "400", access_log], stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
                now_dt = datetime.datetime.now()
                for line in tail_out.splitlines():
                    m_email = re.search(r"email:\s+([a-zA-Z0-9_-]+)", line)
                    if not m_email:
                        continue
                    uname = m_email.group(1)
                    m_ts = re.match(r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})", line)
                    is_recent = True
                    if m_ts:
                        try:
                            log_dt = datetime.datetime.strptime(m_ts.group(1), "%Y/%m/%d %H:%M:%S")
                            is_recent = abs((now_dt - log_dt).total_seconds()) <= 180
                        except Exception:
                            pass
                    if is_recent:
                        m_ip = re.search(r"from\s+(?:tcp:|udp:)?(\d+\.\d+\.\d+\.\d+):", line)
                        ip_val = m_ip.group(1) if m_ip else "default"
                        xray_ips.setdefault(uname, set()).add(ip_val)
            except Exception:
                pass

    return ssh_counts, Counter({u: len(ips) for u, ips in xray_ips.items()})

def get_ip_limit(proto, uname):
    for base in ["/etc/klmpk/limit", "/etc/kyt/limit", "/etc/idlvpn/limit"]:
        p = os.path.join(base, proto, "ip", uname)
        if os.path.exists(p):
            try:
                return int(open(p, "r", encoding="utf-8").read().strip())
            except Exception:
                pass
    return 2

def list_accounts():
    accounts = []
    domain = get_domain()
    today = datetime.date.today()
    ssh_counts, xray_counts = get_online_counts()

    ssh_db_pass = {}
    if os.path.exists("/etc/ssh/.ssh.db"):
        for l in open("/etc/ssh/.ssh.db", encoding="utf-8", errors="ignore"):
            p = l.strip().split()
            if len(p) >= 3 and p[0] == "#ssh#":
                ssh_db_pass[p[1]] = p[2]

    try:
        with open("/etc/passwd", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 3 and parts[0] != "nobody" and int(parts[2]) >= 1000:
                    uname = parts[0]
                    exp_str, days_left = "-", 30
                    try:
                        out = subprocess.check_output(["chage", "-l", uname], stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
                        for l in out.splitlines():
                            if "Account expires" in l:
                                val = l.split(":", 1)[1].strip()
                                if val.lower() != "never":
                                    parsed_d = datetime.datetime.strptime(val, "%b %d, %Y").date()
                                    exp_str = parsed_d.strftime("%Y-%m-%d")
                                    days_left = max(0, (parsed_d - today).days)
                                break
                    except Exception:
                        pass

                    iplimit = get_ip_limit("ssh", uname)
                    saved_pass = ssh_db_pass.get(uname, "(Buat ulang / ganti pass agar tersalin)")
                    lim_file = f"/etc/xray/ssh/{uname}"
                    if os.path.exists(lim_file):
                        try:
                            raw_lim = open(lim_file, "r", encoding="utf-8").read().strip()
                            if "|" in raw_lim:
                                lim_p, pass_p = raw_lim.split("|", 1)
                                iplimit = int(lim_p)
                                if pass_p:
                                    saved_pass = pass_p
                        except Exception:
                            pass

                    cnt = ssh_counts.get(uname, 0)
                    locked = is_account_locked("ssh", uname)
                    formatted, primary_link = format_account_bundle("ssh", domain, uname, saved_pass, days_left, 0, iplimit, "-", exp_str)
                    accounts.append({
                        "protocol": "ssh", "username": uname, "expired": exp_str,
                        "online": cnt > 0, "online_count": cnt, "locked": locked,
                        "iplimit": iplimit, "formatted_text": formatted, "primary_link": primary_link
                    })
    except Exception:
        pass

    for proto in ["vmess", "vless", "trojan"]:
        seen_users = set()
        db_path = f"/etc/{proto}/.{proto}.db"
        if os.path.exists(db_path):
            for line in open(db_path, "r", encoding="utf-8", errors="ignore"):
                if line.startswith("### "):
                    parts = line.strip().split()
                    if len(parts) >= 3:
                        uname, exp_iso = parts[1], parts[2]
                        if uname in seen_users:
                            continue
                        seen_users.add(uname)
                        acc_uuid = parts[3] if len(parts) >= 4 else ""
                        quota = int(parts[4]) if len(parts) >= 5 and parts[4].isdigit() else 500
                        iplimit = int(parts[5]) if len(parts) >= 6 and parts[5].isdigit() else get_ip_limit(proto, uname)
                        days_left = 30
                        try:
                            parsed_d = datetime.datetime.strptime(exp_iso, "%Y-%m-%d").date()
                            days_left = max(0, (parsed_d - today).days)
                        except Exception:
                            pass
                        cnt = xray_counts.get(uname, 0)
                        locked = is_account_locked(proto, uname)
                        formatted, primary_link = format_account_bundle(proto, domain, uname, acc_uuid, days_left, quota, iplimit, "-", exp_iso)
                        accounts.append({
                            "protocol": proto, "username": uname, "expired": exp_iso,
                            "online": cnt > 0, "online_count": cnt, "locked": locked,
                            "iplimit": iplimit, "formatted_text": formatted, "primary_link": primary_link
                        })

        # Fallback: baca langsung dari file JSON Xray jika akun dibuat lewat CLI tanpa .db
        cfg_path, _, _ = resolve_xray_target(proto)
        if cfg_path and os.path.exists(cfg_path):
            lines = open(cfg_path, "r", encoding="utf-8", errors="ignore").read().splitlines()
            for idx, ln in enumerate(lines):
                m = re.match(r"^###\s+([a-zA-Z0-9_-]+)\s+(\d{4}-\d{2}-\d{2})", ln.strip())
                if m and idx + 1 < len(lines):
                    uname, exp_iso = m.group(1), m.group(2)
                    nxt = lines[idx + 1]
                    is_match = (proto == "vmess" and '"alterId"' in nxt) or (proto == "vless" and '"id"' in nxt and '"alterId"' not in nxt) or (proto == "trojan" and '"password"' in nxt)
                    if is_match and uname not in seen_users:
                        seen_users.add(uname)
                        m_id = re.search(r'"(?:id|password)"\s*:\s*"([^"]+)"', nxt)
                        acc_uuid = m_id.group(1) if m_id else ""
                        iplimit = get_ip_limit(proto, uname)
                        days_left = 30
                        try:
                            parsed_d = datetime.datetime.strptime(exp_iso, "%Y-%m-%d").date()
                            days_left = max(0, (parsed_d - today).days)
                        except Exception:
                            pass
                        cnt = xray_counts.get(uname, 0)
                        locked = is_account_locked(proto, uname)
                        formatted, primary_link = format_account_bundle(proto, domain, uname, acc_uuid, days_left, 500, iplimit, "-", exp_iso)
                        accounts.append({
                            "protocol": proto, "username": uname, "expired": exp_iso,
                            "online": cnt > 0, "online_count": cnt, "locked": locked,
                            "iplimit": iplimit, "formatted_text": formatted, "primary_link": primary_link
                        })

    return {"status": "success", "total_online": sum(a.get("online_count", 0) for a in accounts), "accounts": accounts}

def delete_account(data):
    proto = str(data.get("protocol", "")).lower().strip()
    user = re.sub(r"[^a-zA-Z0-9_-]", "", str(data.get("username", "")).strip())
    if not proto or not user:
        return {"status": "error", "message": "Protokol dan username wajib diisi"}

    if proto == "ssh":
        subprocess.run(["userdel", "-f", user], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for p in [f"/etc/xray/ssh/{user}", f"/etc/klmpk/limit/ssh/ip/{user}", f"/etc/kyt/limit/ssh/ip/{user}", f"/etc/idlvpn/limit/ssh/ip/{user}"]:
            if os.path.exists(p):
                os.remove(p)
        if os.path.exists("/etc/ssh/.ssh.db"):
            lines = [l for l in open("/etc/ssh/.ssh.db") if not l.startswith(f"#ssh# {user} ")]
            open("/etc/ssh/.ssh.db", "w").writelines(lines)
        return {"status": "success", "message": f"Akun SSH {user} berhasil dihapus"}

    if proto in ["vmess", "vless", "trojan"]:
        db_file = f"/etc/{proto}/.{proto}.db"
        if os.path.exists(db_file):
            lines = [l for l in open(db_file, "r", encoding="utf-8") if not l.startswith(f"### {user} ")]
            open(db_file, "w", encoding="utf-8").writelines(lines)
        for p in [f"/etc/{proto}/{user}", f"/etc/klmpk/limit/{proto}/ip/{user}", f"/etc/kyt/limit/{proto}/ip/{user}", f"/etc/idlvpn/limit/{proto}/ip/{user}"]:
            if os.path.exists(p):
                os.remove(p)
        remove_xray_client(proto, user)
        return {"status": "success", "message": f"Akun {proto.upper()} {user} berhasil dihapus"}

    return {"status": "error", "message": "Protokol tidak dikenali"}

def purge_expired_accounts():
    today = datetime.date.today()
    removed_ssh, removed_xray = 0, 0
    try:
        for line in open("/etc/passwd", "r", encoding="utf-8"):
            parts = line.strip().split(":")
            if len(parts) >= 3 and parts[0] != "nobody" and int(parts[2]) >= 1000:
                uname = parts[0]
                try:
                    out = subprocess.check_output(["chage", "-l", uname], stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
                    for l in out.splitlines():
                        if "Account expires" in l:
                            val = l.split(":", 1)[1].strip()
                            if val.lower() != "never" and datetime.datetime.strptime(val, "%b %d, %Y").date() < today:
                                delete_account({"protocol": "ssh", "username": uname})
                                removed_ssh += 1
                            break
                except Exception:
                    pass
    except Exception:
        pass

    for proto in ["vmess", "vless", "trojan"]:
        db_path = f"/etc/{proto}/.{proto}.db"
        if os.path.exists(db_path):
            for l in list(open(db_path, "r", encoding="utf-8")):
                if l.startswith("### "):
                    parts = l.strip().split()
                    if len(parts) >= 3:
                        try:
                            if datetime.datetime.strptime(parts[2], "%Y-%m-%d").date() < today:
                                delete_account({"protocol": proto, "username": parts[1]})
                                removed_xray += 1
                        except Exception:
                            pass

    total = removed_ssh + removed_xray
    return {"status": "success", "removed_total": total, "message": f"Pembersihan selesai: {total} akun expired dihapus (SSH: {removed_ssh}, Xray: {removed_xray})"}

def renew_account(data):
    proto = str(data.get("protocol", "")).lower().strip()
    user = re.sub(r"[^a-zA-Z0-9_-]", "", str(data.get("username", "")).strip())
    days = int(data.get("days", 30))
    if not proto or not user or days <= 0:
        return {"status": "error", "message": "Data perpanjangan tidak valid"}

    today = datetime.date.today()
    if proto == "ssh":
        base_date = today
        try:
            out = subprocess.check_output(["chage", "-l", user], stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
            for l in out.splitlines():
                if "Account expires" in l:
                    val = l.split(":", 1)[1].strip()
                    if val.lower() != "never":
                        parsed = datetime.datetime.strptime(val, "%b %d, %Y").date()
                        if parsed > today:
                            base_date = parsed
                    break
        except Exception:
            pass
        new_exp = (base_date + datetime.timedelta(days=days)).strftime("%Y-%m-%d")
        res = subprocess.run(["chage", "-E", new_exp, user], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if res.returncode != 0:
            return {"status": "error", "message": f"User SSH {user} tidak ditemukan"}
        return {"status": "success", "message": f"SSH {user} diperpanjang s/d {new_exp}", "expired": new_exp}

    if proto in ["vmess", "vless", "trojan"]:
        new_exp_iso = (today + datetime.timedelta(days=days)).strftime("%Y-%m-%d")
        updated = False
        db_file = f"/etc/{proto}/.{proto}.db"
        if os.path.exists(db_file):
            lines = open(db_file, "r", encoding="utf-8").readlines()
            updated_lines = []
            for l in lines:
                if l.startswith(f"### {user} "):
                    parts = l.strip().split()
                    base_date = today
                    try:
                        old_d = datetime.datetime.strptime(parts[2], "%Y-%m-%d").date()
                        if old_d > today:
                            base_date = old_d
                    except Exception:
                        pass
                    new_exp_iso = (base_date + datetime.timedelta(days=days)).strftime("%Y-%m-%d")
                    parts[2] = new_exp_iso
                    updated_lines.append(" ".join(parts) + "\n")
                    updated = True
                else:
                    updated_lines.append(l)
            if updated:
                open(db_file, "w", encoding="utf-8").writelines(updated_lines)

        cfg_path, _, _ = resolve_xray_target(proto)
        if cfg_path and os.path.exists(cfg_path):
            clines = open(cfg_path, "r", encoding="utf-8").read().splitlines()
            cout = []
            for l in clines:
                if l.strip().startswith(f"### {user} "):
                    cout.append(f"### {user} {new_exp_iso}")
                    updated = True
                else:
                    cout.append(l)
            if updated:
                open(cfg_path, "w", encoding="utf-8").write("\n".join(cout) + "\n")

        if not updated:
            return {"status": "error", "message": f"Akun {proto.upper()} {user} tidak ditemukan"}
        return {"status": "success", "message": f"{proto.upper()} {user} diperpanjang s/d {new_exp_iso}", "expired": new_exp_iso}

    return {"status": "error", "message": "Protokol tidak dikenali"}

def build_backup_zip():
    buf = io.BytesIO()
    targets = ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/crontab", "/etc/xray", "/etc/v2ray", "/etc/vmess", "/etc/vless", "/etc/trojan", "/etc/ssh", "/etc/klmpk/limit", "/etc/kyt/limit", "/etc/idlvpn/limit"]
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in targets:
            if not os.path.exists(item):
                continue
            if os.path.isfile(item):
                zf.write(item, arcname=os.path.basename(item))
            elif os.path.isdir(item):
                base_name = os.path.basename(item)
                for root, _, files in os.walk(item):
                    for fn in files:
                        full_p = os.path.join(root, fn)
                        zf.write(full_p, arcname=os.path.join(base_name, os.path.relpath(full_p, item)))
    return buf.getvalue()

def restore_from_zip(raw_bytes):
    tmp_dir = tempfile.mkdtemp(prefix="idlvpn_rstr_")
    try:
        zip_path = os.path.join(tmp_dir, "backup.zip")
        open(zip_path, "wb").write(raw_bytes)
        if not zipfile.is_zipfile(zip_path):
            return False, "File yang diunggah bukan backup.zip valid"
        extract_dir = os.path.join(tmp_dir, "extracted")
        os.makedirs(extract_dir, exist_ok=True)
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)
        for fname in ["passwd", "group", "shadow", "gshadow", "crontab"]:
            src = os.path.join(extract_dir, fname)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join("/etc", fname))
        for dname in ["xray", "v2ray", "vmess", "vless", "trojan", "ssh"]:
            src_d = os.path.join(extract_dir, dname)
            if os.path.isdir(src_d):
                shutil.copytree(src_d, os.path.join("/etc", dname), dirs_exist_ok=True)
        subprocess.run(["systemctl", "restart", "xray", "v2ray", "vmess", "vless", "trojan", "ssh", "dropbear", "cron"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, "Database akun berhasil di-restore & layanan di-restart!"
    except Exception as e:
        return False, f"Gagal ekstrak/restore: {str(e)}"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

class AgentHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self):
        cfg = load_conf()
        expected = cfg.get("TOKEN", "")
        provided = self.headers.get("X-Auth-Token", "").strip()
        if not expected or provided != expected:
            self._send_json(401, {"status": "error", "message": "Token VPS tidak valid"})
            return False
        ok_lic, client_name, lic_status = check_license_valid()
        if not ok_lic:
            self._send_json(403, {"status": "error", "message": f"Izin IP ditolak ({client_name}: {lic_status}). Hubungi Admin IDLVPN."})
            return False
        return True

    def do_GET(self):
        if not self._check_auth():
            return
        if self.path == "/api/status":
            self._send_json(200, get_metrics())
        elif self.path == "/api/accounts":
            self._send_json(200, list_accounts())
        elif self.path == "/api/backup":
            data = build_backup_zip()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", 'attachment; filename="backup.zip"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self._send_json(404, {"status": "error", "message": "Endpoint tidak ditemukan"})

    def do_POST(self):
        if not self._check_auth():
            return
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length > 0 else b""
        if self.path == "/api/create":
            try:
                res = create_account(json.loads(raw.decode("utf-8")))
                self._send_json(200 if res.get("status") == "success" else 400, res)
            except Exception as e:
                self._send_json(400, {"status": "error", "message": str(e)})
        elif self.path == "/api/restore":
            ok, msg = restore_from_zip(raw)
            self._send_json(200 if ok else 400, {"status": "success" if ok else "error", "message": msg})
        elif self.path == "/api/delete":
            try:
                res = delete_account(json.loads(raw.decode("utf-8")))
                self._send_json(200 if res.get("status") == "success" else 400, res)
            except Exception as e:
                self._send_json(400, {"status": "error", "message": str(e)})
        elif self.path == "/api/renew":
            try:
                res = renew_account(json.loads(raw.decode("utf-8")))
                self._send_json(200 if res.get("status") == "success" else 400, res)
            except Exception as e:
                self._send_json(400, {"status": "error", "message": str(e)})
        elif self.path == "/api/lock":
            try:
                res = set_account_lock(json.loads(raw.decode("utf-8")))
                self._send_json(200 if res.get("status") == "success" else 400, res)
            except Exception as e:
                self._send_json(400, {"status": "error", "message": str(e)})
        elif self.path == "/api/purge-expired":
            try:
                self._send_json(200, purge_expired_accounts())
            except Exception as e:
                self._send_json(500, {"status": "error", "message": str(e)})
        elif self.path == "/api/restart-services":
            subprocess.Popen(["sh", "-c", "systemctl restart xray v2ray vmess vless trojan haproxy nginx ws dropbear 2>/dev/null"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self._send_json(200, {"status": "success", "message": "Layanan Xray, HAProxy, Nginx, WS & Dropbear sedang di-restart!"})
        elif self.path == "/api/reboot":
            self._send_json(200, {"status": "success", "message": "Perintah reboot dikirim! VPS akan restart dalam 2 detik."})
            subprocess.Popen(["sh", "-c", "sleep 2 && reboot"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            self._send_json(404, {"status": "error", "message": "Endpoint tidak ditemukan"})

if __name__ == "__main__":
    cfg = load_conf()
    listen_port = int(cfg.get("PORT", "8449"))
    server = ThreadedHTTPServer(("0.0.0.0", listen_port), AgentHandler)
    server.serve_forever()
