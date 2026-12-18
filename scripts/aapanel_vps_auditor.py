#!/usr/bin/env python3
"""aaPanel & Linux VPS Security Auditor (Zero-Dependency)."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


SEVERITY_WEIGHTS = {
    "CRITICAL": 5,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


@dataclass
class CheckResult:
    """Single security control evaluation result."""

    check_id: str
    category: str
    title: str
    passed: bool
    severity: str
    current_value: str
    remediation: str
    lockout_sensitive: bool = False


def _get(data: dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = data
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def evaluate_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Run 40+ aaPanel, SSH, Firewall, Nginx, PHP, DB, and Backup checks."""
    checks: list[CheckResult] = []

    def add(
        check_id: str,
        category: str,
        title: str,
        passed: bool,
        severity: str,
        current_value: Any,
        remediation: str,
        lockout_sensitive: bool = False,
    ) -> None:
        checks.append(
            CheckResult(
                check_id=check_id,
                category=category,
                title=title,
                passed=bool(passed),
                severity=severity,
                current_value=str(current_value),
                remediation=remediation,
                lockout_sensitive=lockout_sensitive,
            )
        )

    # --- 1. SSH Hardening (7 checks) ---
    ssh_port = _get(snapshot, "ssh", "port", default=22)
    add(
        "SSH-01",
        "SSH",
        "Non-default SSH port configured",
        ssh_port != 22,
        "MEDIUM",
        ssh_port,
        "Move SSH off port 22 (e.g. 2222) after opening the new port in UFW/Firewalld.",
        lockout_sensitive=True,
    )
    permit_root = str(_get(snapshot, "ssh", "permit_root_login", default="yes")).lower()
    add(
        "SSH-02",
        "SSH",
        "PermitRootLogin restricted",
        permit_root in ("no", "prohibit-password", "forced-commands-only"),
        "HIGH",
        permit_root,
        "Set PermitRootLogin prohibit-password (or no) in /etc/ssh/sshd_config.",
        lockout_sensitive=True,
    )
    pwd_auth = _get(snapshot, "ssh", "password_authentication", default=True)
    add(
        "SSH-03",
        "SSH",
        "SSH PasswordAuthentication disabled",
        pwd_auth is False,
        "CRITICAL",
        pwd_auth,
        "Verify SSH key login works in a second terminal, then set PasswordAuthentication no.",
        lockout_sensitive=True,
    )
    pubkey_auth = _get(snapshot, "ssh", "pubkey_authentication", default=False)
    add(
        "SSH-04",
        "SSH",
        "SSH PubkeyAuthentication enabled",
        pubkey_auth is True,
        "HIGH",
        pubkey_auth,
        "Enable PubkeyAuthentication yes in /etc/ssh/sshd_config.",
    )
    max_tries = _get(snapshot, "ssh", "max_auth_tries", default=6)
    add(
        "SSH-05",
        "SSH",
        "SSH MaxAuthTries <= 3",
        isinstance(max_tries, int) and max_tries <= 3,
        "LOW",
        max_tries,
        "Set MaxAuthTries 3 in /etc/ssh/sshd_config.",
    )
    x11 = _get(snapshot, "ssh", "x11_forwarding", default=True)
    add(
        "SSH-06",
        "SSH",
        "SSH X11Forwarding disabled",
        x11 is False,
        "LOW",
        x11,
        "Set X11Forwarding no in /etc/ssh/sshd_config.",
    )
    f2b_ssh = _get(snapshot, "ssh", "fail2ban_ssh_enabled", default=False)
    add(
        "SSH-07",
        "SSH",
        "Fail2Ban sshd jail enabled",
        f2b_ssh is True,
        "HIGH",
        f2b_ssh,
        "Enable [sshd] jail in /etc/fail2ban/jail.local.",
    )

    # --- 2. aaPanel Hardening (10 checks) ---
    panel_port = _get(snapshot, "aapanel", "port", default=7800)
    add(
        "AAP-01",
        "aaPanel",
        "aaPanel non-default port configured",
        panel_port not in (7800, 8888),
        "HIGH",
        panel_port,
        "Change aaPanel port away from 7800/8888 after allowlisting the new port in firewall.",
        lockout_sensitive=True,
    )
    panel_ssl = _get(snapshot, "aapanel", "ssl_enabled", default=False)
    add(
        "AAP-02",
        "aaPanel",
        "aaPanel Panel SSL (HTTPS) enabled",
        panel_ssl is True,
        "CRITICAL",
        panel_ssl,
        "Enable Panel SSL in aaPanel Settings -> Security.",
    )
    entrance = str(_get(snapshot, "aapanel", "security_entrance", default="/"))
    add(
        "AAP-03",
        "aaPanel",
        "aaPanel custom security entrance configured",
        entrance not in ("", "/", "/login"),
        "HIGH",
        entrance,
        "Set a non-trivial Security Entrance path (e.g. /vbc-panel-gate).",
        lockout_sensitive=True,
    )
    basic_auth = _get(snapshot, "aapanel", "basic_auth_enabled", default=False)
    add(
        "AAP-04",
        "aaPanel",
        "aaPanel BasicAuth enabled",
        basic_auth is True,
        "MEDIUM",
        basic_auth,
        "Enable Panel BasicAuth in aaPanel Security settings.",
    )
    two_fa = _get(snapshot, "aapanel", "two_factor_enabled", default=False)
    add(
        "AAP-05",
        "aaPanel",
        "aaPanel Two-Factor Authentication (2FA) enabled",
        two_fa is True,
        "CRITICAL",
        two_fa,
        "Enable Google Authenticator 2FA for aaPanel admin login.",
    )
    limit_ip = _get(snapshot, "aapanel", "limit_ip_enabled", default=False)
    add(
        "AAP-06",
        "aaPanel",
        "aaPanel Limit IP allowlist enabled",
        limit_ip is True,
        "HIGH",
        limit_ip,
        "Restrict aaPanel access to trusted static admin/VPN IPs.",
        lockout_sensitive=True,
    )
    bind_ip = str(_get(snapshot, "aapanel", "bind_ip", default="0.0.0.0"))
    add(
        "AAP-07",
        "aaPanel",
        "aaPanel not bound to wildcard 0.0.0.0 without restriction",
        bind_ip != "0.0.0.0" or limit_ip is True,
        "MEDIUM",
        bind_ip,
        "Bind aaPanel to VPN/internal IP or enforce Limit IP allowlist.",
        lockout_sensitive=True,
    )
    api_enabled = _get(snapshot, "aapanel", "api_enabled", default=False)
    api_wl = _get(snapshot, "aapanel", "api_whitelist_ips", default=[])
    add(
        "AAP-08",
        "aaPanel",
        "aaPanel API disabled or IP-whitelisted",
        (not api_enabled) or (isinstance(api_wl, list) and len(api_wl) > 0),
        "HIGH",
        f"enabled={api_enabled}, whitelist={len(api_wl) if isinstance(api_wl, list) else 0}",
        "Disable aaPanel API if unused, or populate API IP whitelist.",
    )
    pma_public = _get(snapshot, "aapanel", "phpmyadmin_public", default=True)
    add(
        "AAP-09",
        "aaPanel",
        "phpMyAdmin not publicly exposed",
        pma_public is False,
        "HIGH",
        pma_public,
        "Disable public phpMyAdmin access or restrict via IP/SSH tunnel.",
    )
    ftp_running = _get(snapshot, "aapanel", "pure_ftpd_running", default=False)
    add(
        "AAP-10",
        "aaPanel",
        "Legacy Pure-FTPd service disabled when using SFTP",
        ftp_running is False,
        "LOW",
        ftp_running,
        "Stop Pure-FTPd and use SFTP over SSH keys.",
    )

    # --- 3. Firewall & Edge Defense (6 checks) ---
    ufw_enabled = _get(snapshot, "firewall", "ufw_enabled", default=False)
    add(
        "FW-01",
        "Firewall",
        "Host firewall (UFW/Firewalld) active",
        ufw_enabled is True,
        "CRITICAL",
        ufw_enabled,
        "Enable UFW after explicitly allowing SSH and aaPanel ports.",
        lockout_sensitive=True,
    )
    default_in = str(_get(snapshot, "firewall", "default_incoming_policy", default="allow")).lower()
    add(
        "FW-02",
        "Firewall",
        "Default incoming firewall policy set to deny/drop",
        default_in in ("deny", "drop", "reject"),
        "CRITICAL",
        default_in,
        "Run 'ufw default deny incoming' after verifying SSH allow rules.",
        lockout_sensitive=True,
    )
    f2b_running = _get(snapshot, "firewall", "fail2ban_running", default=False)
    add(
        "FW-03",
        "Firewall",
        "Fail2Ban service active",
        f2b_running is True,
        "HIGH",
        f2b_running,
        "Install and start fail2ban with sshd and nginx jails.",
    )
    nginx_waf = _get(snapshot, "firewall", "nginx_waf_enabled", default=False)
    add(
        "FW-04",
        "Firewall",
        "Nginx Layer-7 WAF / Anti-CC active",
        nginx_waf is True,
        "HIGH",
        nginx_waf,
        "Deploy Layer-7 Anti-CC limit_req and WAF rules via nginx_waf_config_builder.ts.",
    )
    cf_lock = _get(snapshot, "firewall", "cloudflare_origin_lock", default=False)
    add(
        "FW-05",
        "Firewall",
        "Cloudflare Origin IP lock enforced",
        cf_lock is True,
        "MEDIUM",
        cf_lock,
        "Restrict ports 80/443 to Cloudflare edge CIDRs when behind Cloudflare.",
    )
    open_ports = set(_get(snapshot, "firewall", "open_ports", default=[]))
    exposed_internal = sorted(open_ports.intersection({3306, 6379, 27017, 9200, 888}))
    add(
        "FW-06",
        "Firewall",
        "Internal DB/admin ports (3306, 6379, 888) closed to public",
        len(exposed_internal) == 0,
        "CRITICAL",
        exposed_internal if exposed_internal else "none",
        "Close public firewall access to 3306, 6379, 27017, 9200, and 888.",
    )

    # --- 4. Nginx Hardening (6 checks) ---
    srv_tokens = _get(snapshot, "nginx", "server_tokens", default=True)
    add(
        "NGX-01",
        "Nginx",
        "Nginx server_tokens disabled",
        srv_tokens is False,
        "LOW",
        srv_tokens,
        "Set 'server_tokens off;' in nginx.conf http block.",
    )
    tls_protos = _get(snapshot, "nginx", "tls_protocols", default=[])
    legacy_tls = [p for p in tls_protos if p in ("SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")]
    add(
        "NGX-02",
        "Nginx",
        "Legacy TLSv1.0/TLSv1.1 disabled",
        len(legacy_tls) == 0 and len(tls_protos) > 0,
        "HIGH",
        tls_protos,
        "Set 'ssl_protocols TLSv1.2 TLSv1.3;' in Nginx vhosts.",
    )
    hsts = _get(snapshot, "nginx", "hsts_enabled", default=False)
    add(
        "NGX-03",
        "Nginx",
        "HTTP Strict-Transport-Security (HSTS) enabled",
        hsts is True,
        "MEDIUM",
        hsts,
        "Add Strict-Transport-Security header for HTTPS sites.",
    )
    sec_headers = _get(snapshot, "nginx", "security_headers", default={})
    all_hdrs = all(
        bool(sec_headers.get(k))
        for k in ("x_frame_options", "x_content_type_options", "referrer_policy")
    )
    add(
        "NGX-04",
        "Nginx",
        "Core security headers enabled (X-Frame, X-Content-Type, Referrer-Policy)",
        all_hdrs,
        "MEDIUM",
        sec_headers,
        "Include X-Frame-Options, X-Content-Type-Options, and Referrer-Policy headers.",
    )
    rate_limit = _get(snapshot, "nginx", "rate_limit_enabled", default=False)
    add(
        "NGX-05",
        "Nginx",
        "Nginx limit_req Anti-CC rate limiting enabled",
        rate_limit is True,
        "HIGH",
        rate_limit,
        "Configure limit_req_zone and limit_req burst protection in Nginx.",
    )
    dotfiles = _get(snapshot, "nginx", "dotfiles_blocked", default=False)
    add(
        "NGX-06",
        "Nginx",
        "Direct HTTP access to dotfiles (.env, .git) blocked",
        dotfiles is True,
        "CRITICAL",
        dotfiles,
        "Add location ~ /\\.(env|git|svn|ht) { deny all; return 403; }.",
    )

    # --- 5. PHP Hardening (5 checks) ---
    expose_php = _get(snapshot, "php", "expose_php", default=True)
    add(
        "PHP-01",
        "PHP",
        "PHP expose_php disabled",
        expose_php is False,
        "LOW",
        expose_php,
        "Set expose_php = Off in php.ini.",
    )
    allow_url_inc = _get(snapshot, "php", "allow_url_include", default=True)
    add(
        "PHP-02",
        "PHP",
        "PHP allow_url_include disabled",
        allow_url_inc is False,
        "CRITICAL",
        allow_url_inc,
        "Set allow_url_include = Off in php.ini.",
    )
    display_err = _get(snapshot, "php", "display_errors", default=True)
    add(
        "PHP-03",
        "PHP",
        "PHP display_errors disabled in production",
        display_err is False,
        "MEDIUM",
        display_err,
        "Set display_errors = Off in php.ini.",
    )
    open_basedir = _get(snapshot, "php", "open_basedir_enabled", default=False)
    add(
        "PHP-04",
        "PHP",
        "PHP open_basedir site isolation enabled",
        open_basedir is True,
        "HIGH",
        open_basedir,
        "Enable Anti-XSS / open_basedir isolation per site in aaPanel.",
    )
    disabled_funcs = set(_get(snapshot, "php", "disable_functions", default=[]))
    required_disabled = {"exec", "shell_exec", "system", "proc_open", "popen"}
    missing_funcs = sorted(required_disabled - disabled_funcs)
    add(
        "PHP-05",
        "PHP",
        "Dangerous PHP execution functions disabled",
        len(missing_funcs) == 0,
        "HIGH",
        f"missing={missing_funcs}" if missing_funcs else "all_disabled",
        "Disable exec, shell_exec, system, proc_open, popen in php.ini disable_functions.",
    )

    # --- 6. Database & Cache Hardening (5 checks) ---
    mysql_bind = str(_get(snapshot, "database", "mysql_bind_address", default="0.0.0.0"))
    add(
        "DB-01",
        "Database",
        "MySQL/MariaDB bound to localhost only",
        mysql_bind in ("127.0.0.1", "::1", "localhost"),
        "CRITICAL",
        mysql_bind,
        "Set bind-address = 127.0.0.1 in /etc/my.cnf.",
    )
    mysql_root_remote = _get(snapshot, "database", "mysql_root_remote_login", default=True)
    add(
        "DB-02",
        "Database",
        "MySQL root remote login disabled",
        mysql_root_remote is False,
        "CRITICAL",
        mysql_root_remote,
        "Restrict MySQL root user to localhost only.",
    )
    mysql_infile = _get(snapshot, "database", "mysql_local_infile", default=True)
    add(
        "DB-03",
        "Database",
        "MySQL local_infile disabled",
        mysql_infile is False,
        "MEDIUM",
        mysql_infile,
        "Set local_infile = 0 in /etc/my.cnf.",
    )
    redis_bind = str(_get(snapshot, "database", "redis_bind_address", default="0.0.0.0"))
    add(
        "DB-04",
        "Database",
        "Redis bound to localhost only",
        redis_bind in ("127.0.0.1", "::1", "localhost"),
        "CRITICAL",
        redis_bind,
        "Set bind 127.0.0.1 ::1 in redis.conf.",
    )
    redis_pass = _get(snapshot, "database", "redis_requirepass", default=False)
    add(
        "DB-05",
        "Database",
        "Redis requirepass authentication enabled",
        redis_pass is True,
        "HIGH",
        redis_pass,
        "Configure a strong requirepass in redis.conf.",
    )

    # --- 7. Backup & Integrity Monitoring (3 checks) ---
    auto_bkp = _get(snapshot, "backup_and_monitoring", "auto_backup_enabled", default=False)
    add(
        "BKP-01",
        "Backup",
        "Automated site and DB backups enabled",
        auto_bkp is True,
        "HIGH",
        auto_bkp,
        "Schedule daily automated DB and webroot backups in aaPanel Cron.",
    )
    offsite_bkp = _get(snapshot, "backup_and_monitoring", "offsite_backup_enabled", default=False)
    add(
        "BKP-02",
        "Backup",
        "Offsite backup replication enabled",
        offsite_bkp is True,
        "MEDIUM",
        offsite_bkp,
        "Sync encrypted backups to S3/R2/remote storage.",
    )
    fim_exists = _get(snapshot, "backup_and_monitoring", "fim_baseline_exists", default=False)
    add(
        "BKP-03",
        "Backup",
        "SHA-256 File Integrity Monitoring (FIM) baseline present",
        fim_exists is True,
        "MEDIUM",
        fim_exists,
        "Run webshell_malware_scanner.py --init-baseline on production webroots.",
    )

    total_weight = sum(SEVERITY_WEIGHTS[c.severity] for c in checks)
    earned_weight = sum(SEVERITY_WEIGHTS[c.severity] for c in checks if c.passed)
    shield_score = round((earned_weight / total_weight) * 100) if total_weight else 0

    failed_checks = [c for c in checks if not c.passed]
    lockout_warnings = [
        f"[{c.check_id}] {c.title}: {c.remediation}"
        for c in failed_checks
        if c.lockout_sensitive
    ]

    summary_by_severity = {
        sev: sum(1 for c in failed_checks if c.severity == sev)
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }

    return {
        "metadata": snapshot.get("metadata", {}),
        "shield_score": shield_score,
        "total_checks": len(checks),
        "passed_checks": len(checks) - len(failed_checks),
        "failed_checks_count": len(failed_checks),
        "failed_by_severity": summary_by_severity,
        "zero_lockout_safety_gate": {
            "triggered": len(lockout_warnings) > 0,
            "mandatory_steps": [
                "Keep a second SSH session open before changing SSH, aaPanel, or firewall settings.",
                "Verify SSH key authentication works before disabling password auth.",
                "Allowlist new SSH/aaPanel ports in UFW BEFORE restarting sshd or changing bt port.",
            ],
            "sensitive_findings": lockout_warnings,
        },
        "checks": [asdict(c) for c in checks],
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Format audit report as readable Markdown."""
    meta = report.get("metadata", {})
    lines = [
        "# aaPanel & VPS Shield Audit Report",
        "",
        f"- **Host**: `{meta.get('hostname', 'unknown')}` ({meta.get('os', 'unknown')})",
        f"- **aaPanel Version**: `{meta.get('aapanel_version', 'unknown')}`",
        f"- **Shield Score**: **{report['shield_score']}/100** "
        f"({report['passed_checks']}/{report['total_checks']} checks passed)",
        f"- **Failed Breakdown**: CRITICAL={report['failed_by_severity']['CRITICAL']}, "
        f"HIGH={report['failed_by_severity']['HIGH']}, "
        f"MEDIUM={report['failed_by_severity']['MEDIUM']}, "
        f"LOW={report['failed_by_severity']['LOW']}",
        "",
    ]

    gate = report["zero_lockout_safety_gate"]
    if gate["triggered"]:
        lines.append("## Zero-Lockout Safety Gate Warnings")
        lines.append("")
        for step in gate["mandatory_steps"]:
            lines.append(f"- [MANDATORY] {step}")
        lines.append("")
        for item in gate["sensitive_findings"]:
            lines.append(f"- {item}")
        lines.append("")

    lines.append("## Failed Controls & Remediations")
    lines.append("")
    lines.append("| ID | Severity | Category | Control | Current | Remediation |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for c in report["checks"]:
        if not c["passed"]:
            lines.append(
                f"| `{c['check_id']}` | **{c['severity']}** | {c['category']} | "
                f"{c['title']} | `{c['current_value']}` | {c['remediation']} |"
            )

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit aaPanel & Linux VPS security snapshot (35+ checks, Shield Score 0-100)."
    )
    parser.add_argument("--input", required=True, help="Path to aaPanel/VPS snapshot JSON.")
    parser.add_argument("--json", action="store_true", help="Output JSON report.")
    parser.add_argument("--markdown", action="store_true", help="Output Markdown report (default).")
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"Error: Snapshot file not found: {input_path}", file=sys.stderr)
        return 1

    with input_path.open("r", encoding="utf-8") as fh:
        snapshot = json.load(fh)

    report = evaluate_snapshot(snapshot)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
