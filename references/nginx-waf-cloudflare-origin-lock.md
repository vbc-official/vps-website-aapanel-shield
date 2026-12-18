# Nginx Layer-7 WAF & Cloudflare Origin Lock Guide

## 1. Why Origin Lock Matters

Attackers frequently bypass Cloudflare WAF by scanning IPv4 space for your origin VPS IP and sending HTTP/HTTPS floods directly to ports `80` and `443`. Locking the origin ensures only Cloudflare edge IPs (or your admin VPN) can reach the web server.

## 2. Three-Layer Defense Architecture

1. **Network / Firewall Layer (UFW / Cloud Security Group)**
   - Allow `80/tcp` and `443/tcp` ONLY from Cloudflare published IPv4/IPv6 CIDR ranges (plus your static admin IP if needed).
   - Keep SSH (`2222/tcp`) and aaPanel (`28888/tcp`) restricted to admin IPs.
2. **Nginx Layer (`ngx_http_realip_module` + `allow`/`deny`)**
   - Restore real visitor IP via `set_real_ip_from` + `real_ip_header CF-Connecting-IP;`.
   - Enforce `limit_req_zone $binary_remote_addr zone=cc_zone:10m rate=15r/s;` with `burst=30 nodelay;`.
   - Block SQLi/XSS query patterns, bad user-agents, and sensitive dotfile paths (`.env`, `.git`, `.sql`).
3. **Fail2Ban Layer**
   - Monitor `/www/wwwlogs/*.log` for repeated `403`, `429`, and `444` responses from non-Cloudflare, non-RFC1918 IPs.
   - Apply progressive bans (`bantime = 3600`, `findtime = 600`, `maxretry = 20`).

## 3. Safe Rollout Workflow

1. Generate config using `node scripts/nginx_waf_config_builder.ts --stack <stack> --cloudflare-lock`.
2. Place `limit_req_zone` directives in `/www/server/nginx/conf/nginx.conf` (`http {}` block).
3. Include server-level WAF snippets in `/www/server/panel/vhost/nginx/<domain>.conf`.
4. Run `nginx -t` to confirm syntax validity before `nginx -s reload`.
5. Verify site health via `curl -I https://example.vn` and confirm direct origin IP access returns `403` when `--cloudflare-lock` is active.
