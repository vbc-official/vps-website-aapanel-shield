# VPS Website aaPanel Shield (`vps-website-aapanel-shield`)

> **Zero-Dependency Security Suite for aaPanel & Linux Web VPS**
>
> **Bộ công cụ bảo mật VPS & Website aaPanel không phụ thuộc bên ngoài (Zero-Dependency)**

`vps-website-aapanel-shield` is the 36th VBC Flagship Suite designed to audit, harden, monitor, and defend Linux web servers running **aaPanel**, **Nginx**, **PHP-FPM / Node.js / WordPress**, **MySQL/MariaDB**, **SSH**, and **Cloudflare** without installing third-party `pip` or `npm` packages.

`vps-website-aapanel-shield` là bộ công cụ chuẩn VBC giúp kiểm toán cấu hình aaPanel/VPS, phát hiện webshell và giám sát toàn vẹn tệp (FIM), sinh cấu hình Nginx Layer-7 Anti-CC/WAF kèm khóa Origin IP Cloudflare, và phân tích log truy cập để chặn IP tấn công an toàn.

---

## Key Capabilities / Tính năng cốt lõi

1. **aaPanel & VPS Security Auditor (`scripts/aapanel_vps_auditor.py`)**
   - Evaluates **36+ security controls** across SSH, aaPanel panel port/SSL/BasicAuth/IP bind, UFW/Firewalld, Fail2Ban, Nginx headers/TLS, PHP `disable_functions`, MySQL/MariaDB bind-address, Redis auth, and automated backups.
   - Outputs a **Shield Score (0-100)**, severity-ranked findings (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and remediation steps in Markdown or JSON.
2. **Webshell, Backdoor & File Integrity Scanner (`scripts/webshell_malware_scanner.py`)**
   - Scans PHP, JavaScript, and Python webroots for obfuscated eval/exec webshells, hidden backdoors, and exposed sensitive files (`.env`, `.sql`, `.git/config`, `wp-config.php.bak`).
   - Supports **SHA-256 File Integrity Monitoring (FIM)** via `--init-baseline` and `--verify-baseline`.
3. **Nginx Layer-7 WAF & Cloudflare Origin Lock Builder (`scripts/nginx_waf_config_builder.ts`)**
   - Native Node v26 TypeScript ESM generator producing stack-specific (`nodejs`, `php`, `wordpress`, `static`) Nginx `limit_req` Anti-CC zones, SQLi/XSS/scanner location blocks, security headers, `--cloudflare-lock` authenticated origin allowlists, and Fail2Ban jail definitions.
4. **Access Log Threat Analyzer (`scripts/access_log_threat_analyzer.js`)**
   - Parses Nginx/aaPanel access logs to identify CC flooders, 404 directory scanners, and SQLi/XSS probes.
   - Automatically excludes RFC 1918 private networks, localhost (`127.0.0.1`, `::1`), and Cloudflare proxy ranges before emitting safe `blocklist-ips.conf` and `ufw` hints.

---

## Zero-Lockout Safety Gate / Cổng an toàn chống khóa máy chủ

Before modifying SSH ports, aaPanel panel ports, panel IP bindings, or firewall (`ufw` / `iptables` / `nftables`) rules on a live VPS:

1. **Verify active SSH key authentication** (`~/.ssh/authorized_keys`) and keep your current SSH session open in a second terminal.
2. **Allowlist the new SSH & aaPanel ports in UFW/Firewalld BEFORE** restarting `sshd` or changing `bt` panel settings.
3. **Test Nginx configuration (`nginx -t`) BEFORE** reloading Nginx with new WAF or Cloudflare Origin Lock rules.
4. **Never block RFC 1918, loopback, or active CDN/reverse-proxy IPs** when applying log-derived blocklists.

---

## Quickstart / Hướng dẫn nhanh

```bash
# 1. Audit an aaPanel/VPS snapshot (Markdown or JSON)
python scripts/aapanel_vps_auditor.py --input templates/sample-aapanel-snapshot.json

# 2. Scan a webroot for webshells/exposed files & verify SHA-256 baseline
python scripts/webshell_malware_scanner.py --init-baseline ./webroot --baseline baseline.json
python scripts/webshell_malware_scanner.py --verify-baseline ./webroot --baseline baseline.json
python scripts/webshell_malware_scanner.py --scan ./webroot

# 3. Generate Nginx Layer-7 WAF + Cloudflare Origin Lock + Fail2Ban config
node scripts/nginx_waf_config_builder.ts --stack nodejs --domain example.vn --cloudflare-lock

# 4. Analyze Nginx access logs for CC floods, 404 scanners, and SQLi/XSS probes
node scripts/access_log_threat_analyzer.js --input templates/sample-attack-access.log
```

Unified wrappers are also provided for Linux/macOS (`scripts/run_vps_shield.sh`) and Windows PowerShell (`scripts/Invoke-VpsAaPanelShield.ps1`).

---

## Repository Architecture / Cấu trúc thư mục

```text
vps-website-aapanel-shield/
├── .gitattributes
├── .gitignore
├── LICENSE
├── README.md
├── SKILL.md
├── plugin.json
├── assets/
│   └── icon.svg
├── references/
│   ├── aapanel-vps-hardening-playbook.md
│   └── nginx-waf-cloudflare-origin-lock.md
├── scripts/
│   ├── Invoke-VpsAaPanelShield.ps1
│   ├── aapanel_vps_auditor.py
│   ├── access_log_threat_analyzer.js
│   ├── nginx_waf_config_builder.ts
│   ├── run_vps_shield.sh
│   └── webshell_malware_scanner.py
├── skills/
│   └── vps-website-aapanel-shield/
│       └── SKILL.md
└── templates/
    ├── sample-aapanel-snapshot.json
    ├── sample-attack-access.log
    └── sample-webroot-fixture.txt
```

---

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
