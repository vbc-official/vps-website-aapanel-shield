# aaPanel & Linux VPS Hardening Playbook

## 1. Zero-Lockout Pre-Flight Checklist

Before modifying any port, bind address, or firewall rule on a production VPS:

1. Open a secondary SSH session and keep it connected as a rollback channel.
2. Confirm `~/.ssh/authorized_keys` is readable (`chmod 700 ~/.ssh`, `chmod 600 ~/.ssh/authorized_keys`) and key login succeeds.
3. Add the new SSH port and aaPanel port to UFW/Firewalld **before** restarting `sshd` or running `bt` port change commands.
4. Never remove port 22 until you have verified a new SSH connection on the custom port.

## 2. SSH Hardening (`/etc/ssh/sshd_config`)

- Move SSH off default port `22` to a high port (e.g., `2222` or `22022`).
- Set `PermitRootLogin prohibit-password` (or `no` with a `sudo` user).
- Set `PasswordAuthentication no` once SSH keys are verified.
- Enable `PubkeyAuthentication yes`, `MaxAuthTries 3`, `X11Forwarding no`, and `AllowAgentForwarding no`.
- Validate with `sshd -t` before `systemctl reload sshd`.

## 3. aaPanel (BT Panel) Hardening

- **Non-default port**: Change panel port away from `7800` / `8888`.
- **Panel SSL**: Enable HTTPS on the panel (`bt 23` or Panel Settings -> Panel SSL) with a valid domain/certificate.
- **Security Entrance**: Set a non-trivial URL entrance path (e.g. `/vbc-admin-gate`), never leave `/` or `/login` exposed.
- **BasicAuth & IP Allowlist**: Enable Panel BasicAuth and restrict `Limit IP` to office/VPN static IPs (e.g., `198.51.100.10`).
- **2FA (Google Authenticator)**: Require TOTP 2FA for all panel admins.
- **Disable unused services**: Turn off Pure-FTPd if SFTP is used; disable phpMyAdmin public exposure when not actively needed.

## 4. Database & Cache Isolation

- **MySQL / MariaDB**: Bind to `127.0.0.1`, remove anonymous users, disable `LOCAL INFILE`, and never expose port `3306` publicly in UFW.
- **Redis**: Bind to `127.0.0.1`, set a strong `requirepass`, and rename dangerous commands (`FLUSHALL`, `CONFIG`, `EVAL`) if shared.

## 5. Webroot & PHP Hardening

- Run sites under non-root `www` user with `750` directories and `640` files (avoid `777`).
- Disable dangerous PHP functions in `php.ini`: `exec,passthru,shell_exec,system,proc_open,popen,curl_multi_exec,show_source`.
- Set `expose_php = Off`, `allow_url_include = Off`, and `open_basedir` per site.
- Block direct HTTP access to `.env`, `.git`, `.sql`, `.bak`, and `wp-config.php`.
