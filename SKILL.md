---
name: vps-website-aapanel-shield
description: "Audit aaPanel & Linux VPS security (35+ checks), scan webroots for webshells/exposed files with SHA-256 FIM, build Nginx Layer-7 Anti-CC/WAF & Cloudflare Origin Lock configs, and analyze access logs. | Kiểm toán bảo mật VPS & aaPanel, quét webshell/FIM SHA-256, tạo cấu hình WAF Nginx chống CC/khóa Origin Cloudflare và phân tích log tấn công."
---

> **Language Rule / Quy tắc ngôn ngữ:** Always respond in the same language as the user's request (English or Vietnamese). Keep technical identifiers, commands, and file paths exact. / Luôn trả lời cùng ngôn ngữ với yêu cầu của người dùng (Tiếng Anh hoặc Tiếng Việt). Giữ nguyên tên lệnh, tham số và đường dẫn tệp.

# VPS Website aaPanel Shield

Use this skill when auditing, hardening, monitoring, or defending a Linux VPS running **aaPanel (BT Panel)**, **Nginx**, **PHP-FPM / WordPress / Node.js**, **MySQL/MariaDB**, **SSH**, and **Cloudflare**. All bundled scripts have **zero external dependencies** (`pip`/`npm` = 0).

---

## Zero-Lockout Safety Gate (Mandatory)

Before recommending or applying any change to SSH ports, aaPanel panel ports, panel IP bindings, or firewall (`ufw` / `firewalld` / `iptables`) rules:

1. **Keep an active SSH session open** in a secondary terminal while testing new SSH or firewall rules.
2. **Verify SSH key authentication** works before disabling `PasswordAuthentication` or `PermitRootLogin`.
3. **Open the new SSH port and aaPanel port in the firewall BEFORE** restarting `sshd` or changing `bt` panel settings.
4. **Always run `nginx -t` BEFORE `nginx -s reload`** after deploying generated WAF or Cloudflare Origin Lock snippets.
5. **Never block RFC 1918 private IPs, loopback (`127.0.0.1`, `::1`), or Cloudflare proxy ranges** when applying log-derived IP blocklists.

---

## Exact Script Usage

### 1. aaPanel & VPS Security Auditor (Python 3.12+)

Evaluates 36 security controls across SSH, aaPanel, Firewall/Fail2Ban, Nginx, PHP, MySQL/MariaDB, Redis, and Backups, producing a Shield Score (0-100) and Zero-Lockout Safety Gate warnings.

```bash
python scripts/aapanel_vps_auditor.py --input templates/sample-aapanel-snapshot.json
python scripts/aapanel_vps_auditor.py --input templates/sample-aapanel-snapshot.json --json
python scripts/aapanel_vps_auditor.py --input templates/sample-aapanel-snapshot.json --markdown
```

### 2. Webshell, Exposed Secret & SHA-256 FIM Scanner (Python 3.12+)

Detects suspicious obfuscated PHP/JS/Python patterns, exposed `.env`/`.sql`/`.git` artifacts, and tracks file integrity via SHA-256 baselines.

```bash
# Initialize SHA-256 baseline
python scripts/webshell_malware_scanner.py --init-baseline /www/wwwroot/example.vn --baseline baseline.json

# Verify baseline integrity (modified, added, deleted files)
python scripts/webshell_malware_scanner.py --verify-baseline /www/wwwroot/example.vn --baseline baseline.json

# Scan webroot for webshells and exposed sensitive files
python scripts/webshell_malware_scanner.py --scan /www/wwwroot/example.vn
python scripts/webshell_malware_scanner.py --scan /www/wwwroot/example.vn --json
```

### 3. Nginx Layer-7 WAF & Cloudflare Origin Lock Builder (Node v26+ Native TypeScript)

Generates stack-aware (`nodejs`, `php`, `wordpress`, `static`) Nginx `limit_req` Anti-CC zones, WAF rules, security headers, `--cloudflare-lock` Origin IP allowlists, and Fail2Ban jail definitions.

```bash
node scripts/nginx_waf_config_builder.ts --stack nodejs --domain example.vn --cloudflare-lock
node scripts/nginx_waf_config_builder.ts --stack wordpress --domain example.vn --json
```

### 4. Access Log Threat Analyzer (Node.js)

Detects CC flooders, 404 scanners, and SQLi/XSS probes while safely excluding RFC 1918, localhost, and Cloudflare proxy IPs. Outputs safe `blocklist-ips.conf` and `ufw` hints.

```bash
node scripts/access_log_threat_analyzer.js --input templates/sample-attack-access.log
node scripts/access_log_threat_analyzer.js --input templates/sample-attack-access.log --json
```

### 5. Unified Shell Runners

```bash
# Linux / macOS Bash
bash scripts/run_vps_shield.sh --audit templates/sample-aapanel-snapshot.json
bash scripts/run_vps_shield.sh --waf nodejs --cloudflare-lock
bash scripts/run_vps_shield.sh --logs templates/sample-attack-access.log
```

```powershell
# Windows PowerShell
.\scripts\Invoke-VpsAaPanelShield.ps1 -Mode Audit -InputPath templates\sample-aapanel-snapshot.json
.\scripts\Invoke-VpsAaPanelShield.ps1 -Mode Waf -Stack nodejs -CloudflareLock
.\scripts\Invoke-VpsAaPanelShield.ps1 -Mode Logs -InputPath templates\sample-attack-access.log
```

---

## References

- [aaPanel & VPS Hardening Playbook](references/aapanel-vps-hardening-playbook.md)
- [Nginx WAF & Cloudflare Origin Lock Guide](references/nginx-waf-cloudflare-origin-lock.md)
