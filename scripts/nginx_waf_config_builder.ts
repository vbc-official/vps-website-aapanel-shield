#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";

type StackType = "nodejs" | "php" | "wordpress" | "static";

interface BuilderOptions {
  stack: StackType;
  domain: string;
  cloudflareLock: boolean;
  ratePerSec: number;
  burst: number;
  json: boolean;
}

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const SCRIPT_DIR = path.dirname(SCRIPT_PATH);

const CLOUDFLARE_IPV4_CIDRS: readonly string[] = [
  "173.245.48.0/20",
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "141.101.64.0/18",
  "108.162.192.0/18",
  "190.93.240.0/20",
  "188.114.96.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "162.158.0.0/15",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
];

const CLOUDFLARE_IPV6_CIDRS: readonly string[] = [
  "2400:cb00::/32",
  "2606:4700::/32",
  "2803:f800::/32",
  "2405:b500::/32",
  "2405:8100::/32",
  "2a06:98c0::/29",
  "2c0f:f248::/32",
];

function parseArgs(argv: string[]): BuilderOptions {
  let stack: StackType = "nodejs";
  let domain = "example.vn";
  let cloudflareLock = false;
  let ratePerSec = 15;
  let burst = 30;
  let json = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--stack" && argv[i + 1]) {
      const val = argv[i + 1].toLowerCase();
      if (val === "nodejs" || val === "php" || val === "wordpress" || val === "static") {
        stack = val;
      } else {
        throw new Error(`Unsupported stack '${argv[i + 1]}'. Use nodejs|php|wordpress|static.`);
      }
      i += 1;
    } else if (arg === "--domain" && argv[i + 1]) {
      domain = argv[i + 1];
      i += 1;
    } else if (arg === "--cloudflare-lock") {
      cloudflareLock = true;
    } else if (arg === "--rate" && argv[i + 1]) {
      ratePerSec = Math.max(1, Number.parseInt(argv[i + 1], 10) || 15);
      i += 1;
    } else if (arg === "--burst" && argv[i + 1]) {
      burst = Math.max(1, Number.parseInt(argv[i + 1], 10) || 30);
      i += 1;
    } else if (arg === "--json") {
      json = true;
    }
  }

  return { stack, domain, cloudflareLock, ratePerSec, burst, json };
}

function buildHttpZoneSnippet(opts: BuilderOptions): string {
  const safeZone = opts.domain.replace(/[^a-zA-Z0-9]/g, "_");
  return [
    "# Place inside /www/server/nginx/conf/nginx.conf -> http { ... }",
    `limit_req_zone $binary_remote_addr zone=cc_${safeZone}:10m rate=${opts.ratePerSec}r/s;`,
    `limit_req_zone $binary_remote_addr zone=auth_${safeZone}:10m rate=2r/s;`,
    `limit_conn_zone $binary_remote_addr zone=conn_${safeZone}:10m;`,
    "limit_req_status 429;",
    "limit_conn_status 429;",
  ].join("\n");
}

function buildCloudflareOriginLock(enabled: boolean): string {
  if (!enabled) {
    return "# Cloudflare Origin Lock not enabled (pass --cloudflare-lock to generate origin allowlist)";
  }
  const lines: string[] = [
    "# Cloudflare Real-IP Restoration & Origin Lock",
    "real_ip_header CF-Connecting-IP;",
    "real_ip_recursive on;",
  ];
  for (const cidr of CLOUDFLARE_IPV4_CIDRS) {
    lines.push(`set_real_ip_from ${cidr};`);
  }
  for (const cidr of CLOUDFLARE_IPV6_CIDRS) {
    lines.push(`set_real_ip_from ${cidr};`);
  }
  lines.push("");
  lines.push("# Allow only Cloudflare edge ranges + localhost");
  lines.push("allow 127.0.0.1;");
  lines.push("allow ::1;");
  for (const cidr of CLOUDFLARE_IPV4_CIDRS) {
    lines.push(`allow ${cidr};`);
  }
  for (const cidr of CLOUDFLARE_IPV6_CIDRS) {
    lines.push(`allow ${cidr};`);
  }
  lines.push("deny all;");
  return lines.join("\n");
}

function buildStackWafSnippet(opts: BuilderOptions): string {
  const safeZone = opts.domain.replace(/[^a-zA-Z0-9]/g, "_");
  const common = [
    `# Layer-7 Anti-CC & WAF for ${opts.domain} (stack=${opts.stack})`,
    "server_tokens off;",
    "add_header X-Frame-Options \"SAMEORIGIN\" always;",
    "add_header X-Content-Type-Options \"nosniff\" always;",
    "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
    "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
    "",
    "# Block dotfiles, VCS metadata, and backup artifacts",
    "location ~ /\\.(env|git|svn|ht|DS_Store) {",
    "    deny all;",
    "    return 403;",
    "}",
    "location ~* \\.(sql|bak|old|orig|swp)$ {",
    "    deny all;",
    "    return 403;",
    "}",
    "",
    "# Layer-7 SQLi / XSS / Path Traversal query guard",
    "if ($query_string ~* \"(union.*select|concat\\(|<script|%3cscript|\\.\\./\\.\\./)\") {",
    "    return 403;",
    "}",
    "",
    "# Bad scanner User-Agent guard",
    "if ($http_user_agent ~* \"(sqlmap|nikto|acunetix|masscan|nmap)\") {",
    "    return 403;",
    "}",
    "",
    `limit_conn conn_${safeZone} 25;`,
  ];

  if (opts.stack === "nodejs") {
    common.push(
      "",
      "location / {",
      `    limit_req zone=cc_${safeZone} burst=${opts.burst} nodelay;`,
      "    proxy_pass http://127.0.0.1:3000;",
      "    proxy_http_version 1.1;",
      "    proxy_set_header Host $host;",
      "    proxy_set_header X-Real-IP $remote_addr;",
      "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
      "    proxy_set_header X-Forwarded-Proto $scheme;",
      "}"
    );
  } else if (opts.stack === "wordpress") {
    common.push(
      "",
      "# WordPress strict login & xmlrpc protection",
      "location = /xmlrpc.php {",
      "    deny all;",
      "    return 403;",
      "}",
      "location = /wp-login.php {",
      `    limit_req zone=auth_${safeZone} burst=5 nodelay;`,
      "    include enable-php-82.conf;",
      "}",
      "location / {",
      `    limit_req zone=cc_${safeZone} burst=${opts.burst} nodelay;`,
      "    try_files $uri $uri/ /index.php?$args;",
      "}"
    );
  } else if (opts.stack === "php") {
    common.push(
      "",
      "# Disable PHP execution inside uploads",
      "location ~* /(uploads|storage)/.*\\.php$ {",
      "    deny all;",
      "    return 403;",
      "}",
      "location / {",
      `    limit_req zone=cc_${safeZone} burst=${opts.burst} nodelay;`,
      "    try_files $uri $uri/ /index.php?$query_string;",
      "}"
    );
  } else {
    common.push(
      "",
      "location / {",
      `    limit_req zone=cc_${safeZone} burst=${opts.burst} nodelay;`,
      "    try_files $uri $uri/ =404;",
      "}"
    );
  }

  return common.join("\n");
}

function buildFail2BanJail(opts: BuilderOptions): string {
  return [
    "# /etc/fail2ban/jail.d/aapanel-nginx-shield.local",
    "[nginx-aapanel-waf]",
    "enabled  = true",
    "port     = http,https",
    "filter   = nginx-botsearch",
    `logpath  = /www/wwwlogs/${opts.domain}.log`,
    "maxretry = 15",
    "findtime = 300",
    "bantime  = 3600",
    "",
    "[nginx-limit-req]",
    "enabled  = true",
    "port     = http,https",
    "filter   = nginx-limit-req",
    `logpath  = /www/wwwlogs/${opts.domain}.error.log`,
    "maxretry = 10",
    "findtime = 120",
    "bantime  = 3600",
  ].join("\n");
}

function main(): void {
  const opts = parseArgs(process.argv.slice(2));
  const payload = {
    generator: path.basename(SCRIPT_DIR) + "/nginx_waf_config_builder.ts",
    domain: opts.domain,
    stack: opts.stack,
    cloudflare_lock: opts.cloudflareLock,
    http_zone_config: buildHttpZoneSnippet(opts),
    cloudflare_origin_lock_config: buildCloudflareOriginLock(opts.cloudflareLock),
    server_waf_config: buildStackWafSnippet(opts),
    fail2ban_jail_config: buildFail2BanJail(opts),
  };

  if (opts.json) {
    console.log(JSON.stringify(payload, null, 2));
    return;
  }

  console.log(`=== Nginx Layer-7 WAF & Anti-CC Config (${opts.stack} | ${opts.domain}) ===`);
  console.log("\n--- 1. HTTP Zone Config ---\n" + payload.http_zone_config);
  console.log("\n--- 2. Cloudflare Origin Lock ---\n" + payload.cloudflare_origin_lock_config);
  console.log("\n--- 3. Server WAF Config ---\n" + payload.server_waf_config);
  console.log("\n--- 4. Fail2Ban Jail Config ---\n" + payload.fail2ban_jail_config);
  console.log("\n[Safety Gate] Run 'nginx -t' before 'nginx -s reload'.");
}

main();
