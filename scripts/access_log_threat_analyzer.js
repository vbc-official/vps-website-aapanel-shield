#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");

const CLOUDFLARE_IPV4_CIDRS = [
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

const LOG_REGEX =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)(?:\s+HTTP\/[0-9.]+)?"\s+(\d{3})\s+(\d+|-)\s+"([^"]*)"\s+"([^"]*)"/;

const ATTACK_REGEX =
  /(union(\+|%20|\s)+select|<script|%3cscript|\.\.\/\.\.\/|\/\.env|\/\.git|eval-stdin\.php|sqlmap|nikto)/i;

function ipv4ToInt(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) + octet;
  }
  return num >>> 0;
}

function inCidr(ip, cidr) {
  const [net, bitsStr] = cidr.split("/");
  const ipInt = ipv4ToInt(ip);
  const netInt = ipv4ToInt(net);
  if (ipInt === null || netInt === null) return false;
  const bits = Number(bitsStr);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

function isProtectedIp(ip) {
  if (ip === "127.0.0.1" || ip === "::1" || ip === "localhost") {
    return { protected: true, reason: "loopback" };
  }
  if (
    inCidr(ip, "10.0.0.0/8") ||
    inCidr(ip, "172.16.0.0/12") ||
    inCidr(ip, "192.168.0.0/16") ||
    inCidr(ip, "169.254.0.0/16")
  ) {
    return { protected: true, reason: "rfc1918_private" };
  }
  for (const cidr of CLOUDFLARE_IPV4_CIDRS) {
    if (inCidr(ip, cidr)) {
      return { protected: true, reason: "cloudflare_proxy" };
    }
  }
  return { protected: false, reason: null };
}

function parseArgs(argv) {
  let inputPath = "";
  let ccThreshold = 15;
  let scan404Threshold = 5;
  let json = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--input" && argv[i + 1]) {
      inputPath = argv[i + 1];
      i += 1;
    } else if (arg === "--cc-threshold" && argv[i + 1]) {
      ccThreshold = Math.max(2, Number.parseInt(argv[i + 1], 10) || 15);
      i += 1;
    } else if (arg === "--404-threshold" && argv[i + 1]) {
      scan404Threshold = Math.max(2, Number.parseInt(argv[i + 1], 10) || 5);
      i += 1;
    } else if (arg === "--json") {
      json = true;
    }
  }

  if (!inputPath) {
    throw new Error("Missing required --input <access.log> argument.");
  }
  return { inputPath, ccThreshold, scan404Threshold, json };
}

function analyzeLog(content, ccThreshold, scan404Threshold) {
  const stats = new Map();
  let totalLines = 0;
  let parsedLines = 0;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    totalLines += 1;

    const match = LOG_REGEX.exec(line);
    if (!match) continue;
    parsedLines += 1;

    const ip = match[1];
    const reqPath = match[4];
    const status = Number(match[5]);
    const userAgent = match[9];

    if (!stats.has(ip)) {
      stats.set(ip, {
        ip,
        requests: 0,
        status404: 0,
        status403: 0,
        attackProbes: 0,
        samplePaths: [],
      });
    }
    const entry = stats.get(ip);
    entry.requests += 1;
    if (status === 404) entry.status404 += 1;
    if (status === 403) entry.status403 += 1;

    if (ATTACK_REGEX.test(reqPath) || ATTACK_REGEX.test(userAgent)) {
      entry.attackProbes += 1;
      if (entry.samplePaths.length < 3) entry.samplePaths.push(reqPath);
    }
  }

  const blockCandidates = [];
  const skippedProtected = [];

  for (const entry of stats.values()) {
    const reasons = [];
    if (entry.requests >= ccThreshold) reasons.push(`CC_FLOOD(${entry.requests} reqs)`);
    if (entry.status404 >= scan404Threshold) reasons.push(`404_SCANNER(${entry.status404}x404)`);
    if (entry.attackProbes >= 1) reasons.push(`SQLI_XSS_PROBE(${entry.attackProbes} hits)`);

    if (reasons.length === 0) continue;

    const protection = isProtectedIp(entry.ip);
    if (protection.protected) {
      skippedProtected.push({
        ip: entry.ip,
        reason: protection.reason,
        requests: entry.requests,
      });
    } else {
      blockCandidates.push({
        ip: entry.ip,
        reasons,
        requests: entry.requests,
        status404: entry.status404,
        attackProbes: entry.attackProbes,
        samplePaths: entry.samplePaths,
      });
    }
  }

  blockCandidates.sort((a, b) => b.requests - a.requests);

  const nginxBlocklist = blockCandidates.map((c) => `deny ${c.ip}; # ${c.reasons.join(", ")}`);
  const ufwHints = blockCandidates.map(
    (c) => `sudo ufw insert 1 deny from ${c.ip} to any comment "vbc-shield: ${c.reasons.join("+")}"`
  );

  return {
    totalLines,
    parsedLines,
    uniqueIps: stats.size,
    blockCandidates,
    skippedProtected,
    nginxBlocklist,
    ufwHints,
  };
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const resolved = path.resolve(opts.inputPath);
  if (!fs.existsSync(resolved)) {
    console.error(`Error: Log file not found: ${resolved}`);
    process.exit(1);
  }

  const content = fs.readFileSync(resolved, "utf8");
  const result = analyzeLog(content, opts.ccThreshold, opts.scan404Threshold);

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log(`=== Access Log Threat Analysis (${path.basename(resolved)}) ===`);
  console.log(
    `Lines: ${result.parsedLines}/${result.totalLines} | Unique IPs: ${result.uniqueIps} | Block Candidates: ${result.blockCandidates.length}`
  );
  console.log("\n[Detected Malicious IPs]");
  for (const item of result.blockCandidates) {
    console.log(` - ${item.ip} -> ${item.reasons.join(", ")} (reqs=${item.requests})`);
  }

  if (result.skippedProtected.length > 0) {
    console.log("\n[Protected IPs Excluded (Zero-Lockout Guard)]");
    for (const item of result.skippedProtected) {
      console.log(` - ${item.ip} (${item.reason})`);
    }
  }

  console.log("\n[Safe Nginx blocklist-ips.conf]");
  console.log(result.nginxBlocklist.join("\n") || "# None");

  console.log("\n[Safe UFW Commands]");
  console.log(result.ufwHints.join("\n") || "# None");
}

main();
