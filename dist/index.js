#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const IGNORE_DIRS = new Set([
  "node_modules", ".git", ".next", "dist", "build", "out", "coverage", ".vercel", ".turbo", "vendor"
]);

const TEXT_EXTS = new Set([
  ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".sql", ".env", ".local", ".json", ".yml", ".yaml", ".toml", ".md", ".py", ".go", ".rb", ".php",
  ".sh", ".bash", ".zsh", ".tf", ".tfvars", ".txt", ".properties", ".ini", ".cfg", ".conf", ".xml", ".ps1",
  ".pem", ".key", ".p8"
]);
const SPECIAL_NAMES = new Set(["dockerfile", "containerfile", "makefile", "procfile", "jenkinsfile", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]);

const SECRET_RULES = [
  { id: "STRIPE_LIVE_SECRET", severity: "critical", title: "Stripe Live Secret Key exposed", regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g, fix: "Revoke key in Stripe Dashboard immediately and move to server-only environment variables." },
  { id: "SUPABASE_SERVICE_ROLE_PUBLIC", severity: "critical", title: "Supabase service_role key exposed in NEXT_PUBLIC_/VITE_ variable", regex: /(?:NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*\s*=\s*["']?eyJ[A-Za-z0-9_-]{20,}/g, fix: "Never expose service_role in client bundles; remove NEXT_PUBLIC_/VITE_ prefix and rotate the key." },
  { id: "AWS_ACCESS_KEY", severity: "critical", title: "AWS Access Key ID hardcoded", regex: /\bAKIA[0-9A-Z]{16}\b/g, fix: "Rotate AWS credentials in IAM and load via OIDC / GitHub Secrets." },
  { id: "OPENAI_API_KEY", severity: "critical", title: "OpenAI API Key hardcoded", regex: /\bsk-(?:proj-)?(?!ant-)[A-Za-z0-9_-]{32,}\b/g, fix: "Revoke key and store in server-side secret manager." },
  { id: "GITHUB_PAT", severity: "critical", title: "GitHub Personal Access Token hardcoded", regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b/g, fix: "Revoke token in GitHub Settings -> Developer settings." },
  { id: "PRIVATE_KEY_PEM", severity: "critical", title: "Private key PEM block committed", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, fix: "Remove private key from git history and rotate immediately." },
  { id: "DANGEROUS_HTML", severity: "warning", title: "Unescaped dangerouslySetInnerHTML usage", regex: /dangerouslySetInnerHTML\s*=\s*\{\{/g, fix: "Sanitize HTML with DOMPurify or avoid raw HTML injection." },
  { id: "STRIPE_RESTRICTED_LIVE", severity: "critical", title: "Stripe live restricted key exposed", regex: /\brk_live_[0-9a-zA-Z]{16,}\b/g, fix: "Roll the restricted key in Stripe Dashboard and keep it server-side only." },
  { id: "SLACK_TOKEN", severity: "critical", title: "Slack token exposed", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, fix: "Revoke the Slack token and load it from CI secrets." },
  { id: "GOOGLE_API_KEY", severity: "warning", title: "Google API key hardcoded", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, fix: "Restrict the key by API and referrer/IP, or move it server-side if it grants sensitive access." },
  { id: "NPM_TOKEN", severity: "critical", title: "npm access token exposed", regex: /\bnpm_[A-Za-z0-9]{36}\b/g, fix: "Revoke the npm token and use granular automation tokens in CI secrets." },
  { id: "SENDGRID_API_KEY", severity: "critical", title: "SendGrid API key exposed", regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, fix: "Revoke the SendGrid key and store it in a secret manager." },
  { id: "SUPABASE_SECRET_KEY", severity: "critical", title: "Supabase secret API key (sb_secret_) exposed", regex: /\bsb_secret_[A-Za-z0-9_-]{20,}\b/g, fix: "Rotate the Supabase secret key; never ship it to the browser or commit it." },
  { id: "ANTHROPIC_API_KEY", severity: "critical", title: "Anthropic API key exposed", regex: /\bsk-ant-[A-Za-z0-9_-]{32,}\b/g, fix: "Revoke the Anthropic key and load it from server-side environment variables." },
  { id: "DB_URL_WITH_PASSWORD", severity: "critical", title: "Database connection string with embedded password committed", regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s:@\/"'\`<>]{1,64}:(?!\$|\{|<|\[|password\b|pass\b|your[_-]?password\b|PASSWORD\b|postgres\b)[^\s@\/"'\`<>]{4,}@[^\s\/"'\`<>]+/g, fix: "Rotate the database password, remove the connection string from git history, and load it from server-side environment variables or CI secrets." },
  { id: "GITLAB_PAT", severity: "critical", title: "GitLab personal access token exposed", regex: /\bglpat-[A-Za-z0-9_-]{20}\b/g, fix: "Revoke the GitLab token and store it in CI secrets." },
  { id: "HUGGINGFACE_TOKEN", severity: "critical", title: "Hugging Face access token exposed", regex: /\bhf_[A-Za-z0-9]{34}\b/g, fix: "Revoke the Hugging Face token and load it from secrets." },
  { id: "RESEND_API_KEY", severity: "critical", title: "Resend API key exposed", regex: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24,}\b/g, fix: "Revoke the key at resend.com/api-keys and load it from server-side environment variables." },
  { id: "GROQ_API_KEY", severity: "critical", title: "Groq API key exposed", regex: /\bgsk_[A-Za-z0-9]{52}\b/g, fix: "Revoke the Groq key in the Groq console and load it from server-side secrets." },
  { id: "DIGITALOCEAN_TOKEN", severity: "critical", title: "DigitalOcean access token exposed", regex: /\b(?:dop|doo|dor)_v1_[a-f0-9]{64}\b/g, fix: "Revoke the DigitalOcean token (API -> Tokens) and use short-lived credentials in CI." },
  { id: "LINEAR_API_KEY", severity: "critical", title: "Linear API key exposed", regex: /\blin_api_[A-Za-z0-9]{40}\b/g, fix: "Revoke the Linear personal API key in Settings -> Security & access." },
  { id: "NOTION_API_TOKEN", severity: "critical", title: "Notion integration token exposed", regex: /\bntn_[0-9]{11}[A-Za-z0-9]{35}\b/g, fix: "Rotate the Notion integration secret and keep it server-side only." },
  { id: "SHOPIFY_TOKEN", severity: "critical", title: "Shopify access token or shared secret exposed", regex: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, fix: "Rotate the Shopify app credentials in the Shopify admin / Partner dashboard." },
  { id: "PYPI_UPLOAD_TOKEN", severity: "critical", title: "PyPI upload token exposed", regex: /\bpypi-AgEIcHlwaS5vcmc[\w-]{50,}/g, fix: "Revoke the PyPI token and switch publishing to PyPI Trusted Publishing (OIDC)." },
  { id: "PERPLEXITY_API_KEY", severity: "critical", title: "Perplexity API key exposed", regex: /\bpplx-[A-Za-z0-9]{48}\b/g, fix: "Revoke the Perplexity API key and load it from server-side secrets." },
  { id: "GOOGLE_OAUTH_CLIENT_SECRET", severity: "critical", title: "Google OAuth client secret exposed", regex: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g, fix: "Reset the OAuth client secret in Google Cloud Console -> Credentials." },
  { id: "STRIPE_WEBHOOK_SECRET", severity: "critical", title: "Stripe webhook signing secret exposed", regex: /\bwhsec_[A-Za-z0-9]{32,}\b/g, fix: "Roll the webhook signing secret in Stripe Dashboard -> Developers -> Webhooks." },
  { id: "XAI_API_KEY", severity: "critical", title: "xAI API key exposed", regex: /\bxai-[A-Za-z0-9]{32,}\b/g, fix: "Revoke the xAI API key in the xAI console and load it from server-side secrets." },
  { id: "TELEGRAM_BOT_TOKEN", severity: "critical", title: "Telegram bot token exposed", regex: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g, fix: "Revoke the bot token with BotFather (/revoke) and store the new token in CI secrets." },
  { id: "SLACK_WEBHOOK_URL", severity: "critical", title: "Slack incoming webhook URL exposed", regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}/g, fix: "Revoke the webhook in the Slack app settings and store the URL in CI secrets." },
  { id: "DISCORD_WEBHOOK_URL", severity: "critical", title: "Discord webhook URL exposed", regex: /https:\/\/(?:discord|discordapp)\.com\/api\/webhooks\/\d{15,}\/[A-Za-z0-9_-]{50,}/g, fix: "Delete the webhook in Discord channel settings and store the URL in CI secrets." }
];

const PLACEHOLDER_WORDS = /(example|sample|dummy|placeholder|redacted|changeme|change_me|your[_-]|xxxx|<|\$\{|process\.env)/i;

function decodeJwtPayload(token) {
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(Buffer.from(part, "base64").toString("utf8"));
  } catch {
    return null;
  }
}

function walk(dir, results = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return results;
  }
  for (const entry of entries) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, results);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      const baseLower = entry.name.toLowerCase();
      if (TEXT_EXTS.has(ext) || entry.name.startsWith(".env") || entry.name === ".npmrc" || entry.name === ".pypirc" || entry.name === ".netrc" || entry.name === ".dev.vars" || entry.name === ".envrc" || SPECIAL_NAMES.has(baseLower) || baseLower.startsWith("dockerfile.")) {
        results.push(full);
      }
    }
  }
  return results;
}

function scanSqlFile(relPath, content, findings) {
  const createRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["`]?([a-zA-Z0-9_]+)["`]?/gi;
  const tables = new Set();
  let m;
  while ((m = createRegex.exec(content)) !== null) {
    tables.add(m[1].toLowerCase());
  }
  for (const table of tables) {
    const rlsRegex = new RegExp(`ALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?(?:public\\.)?["\`]?${table}["\`]?\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`, "i");
    if (!rlsRegex.test(content)) {
      findings.push({
        id: "SUPABASE_MISSING_RLS",
        severity: "critical",
        file: relPath,
        line: 1,
        title: `Table "${table}" created without ENABLE ROW LEVEL SECURITY`,
        fix: `Add: ALTER TABLE public.${table} ENABLE ROW LEVEL SECURITY;`
      });
    }
  }
  const disableRegex = /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:public\.)?["\`]?([a-zA-Z0-9_]+)["\`]?\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
  while ((m = disableRegex.exec(content)) !== null) {
    const line = content.slice(0, m.index).split("\n").length;
    findings.push({
      id: "SUPABASE_RLS_DISABLED",
      severity: "critical",
      file: relPath,
      line,
      title: "Row Level Security explicitly disabled on \"" + m[1] + "\"",
      fix: "Re-enable with: ALTER TABLE public." + m[1] + " ENABLE ROW LEVEL SECURITY; and add scoped policies."
    });
  }
  const openPolicyRegex = /CREATE\s+POLICY\s+[\s\S]{0,240}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
  while ((m = openPolicyRegex.exec(content)) !== null) {
    const line = content.slice(0, m.index).split("\n").length;
    findings.push({
      id: "SUPABASE_OPEN_RLS_POLICY",
      severity: "warning",
      file: relPath,
      line,
      title: "Permissive RLS policy with USING (true) or WITH CHECK (true)",
      fix: "Scope policy to auth.uid() = user_id or explicit role check."
    });
  }
}

function scanFile(rootDir, fullPath, findings) {
  const relPath = path.relative(rootDir, fullPath);
  const base = path.basename(fullPath);

  const baseLower = base.toLowerCase();
  const extLower = path.extname(base).toLowerCase();
  const privateKeyName = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"].includes(baseLower) || extLower === ".p8";

  if (privateKeyName) {
    findings.push({
      id: "COMMITTED_PRIVATE_KEY_FILE",
      severity: "critical",
      file: relPath,
      line: 1,
      title: "Committed private key file (" + base + ")",
      fix: "Remove the key file from git history, rotate the key, and load it from CI secrets or a secret manager."
    });
  }

  if ((/^\.env(\..+)?$/.test(base) && !/^\.env\.(example|sample|template)$/i.test(base)) || base === ".dev.vars" || base === ".envrc") {
    findings.push({
      id: "COMMITTED_ENV_FILE",
      severity: "critical",
      file: relPath,
      line: 1,
      title: `Committed environment file (${base})`,
      fix: "Add .env* to .gitignore, remove from repo, and rotate any contained secrets."
    });
  }

  let content;
  try {
    const stat = fs.statSync(fullPath);
    if (stat.size > 512 * 1024) return;
    content = fs.readFileSync(fullPath, "utf8");
  } catch {
    return;
  }

  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(content)) !== null) {
      if (rule.id === "DB_URL_WITH_PASSWORD" && (PLACEHOLDER_WORDS.test(m[0]) || /@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal|db|postgres|database)(?::|\/|$)/i.test(m[0]))) continue;
      const line = content.slice(0, m.index).split("\n").length;
      findings.push({
        id: rule.id,
        severity: rule.severity,
        file: relPath,
        line,
        title: rule.title,
        fix: rule.fix
      });
    }
  }

  const jwtRegex = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
  let jm;
  while ((jm = jwtRegex.exec(content)) !== null) {
    const payload = decodeJwtPayload(jm[0]);
    if (payload && payload.role === "service_role") {
      const line = content.slice(0, jm.index).split("\n").length;
      findings.push({
        id: "SUPABASE_SERVICE_ROLE_JWT",
        severity: "critical",
        file: relPath,
        line,
        title: "Supabase service_role JWT committed (bypasses all Row Level Security)",
        fix: "Rotate the service_role key in Supabase (Project Settings -> API), remove it from git history, and keep it server-side only."
      });
    }
  }

  if (fullPath.endsWith(".sql")) {
    scanSqlFile(relPath, content, findings);
  }
}

function main() {
  const scanPath = process.env["INPUT_SCAN-PATH"] || ".";
  const failOnCritical = (process.env["INPUT_FAIL-ON-CRITICAL"] || "true").toLowerCase() === "true";
  const rootDir = path.resolve(process.cwd(), scanPath);
  const files = walk(rootDir);
  const findings = [];

  for (const f of files) {
    scanFile(rootDir, f, findings);
  }

  const critical = findings.filter((f) => f.severity === "critical");
  const warnings = findings.filter((f) => f.severity === "warning");

  console.log(`ShipShield scanned ${files.length} files: ${critical.length} critical, ${warnings.length} warnings.`);
  for (const f of findings) {
    const level = f.severity === "critical" ? "error" : "warning";
    console.log(`::${level} file=${f.file},line=${f.line}::[${f.id}] ${f.title} — ${f.fix}`);
  }

  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  const md = [
    `## ShipShield CI Security Report`,
    `- **Files scanned:** ${files.length}`,
    `- **Critical:** ${critical.length}`,
    `- **Warnings:** ${warnings.length}`,
    "",
    findings.length === 0
      ? "No security issues detected."
      : "| Severity | Rule | File | Issue |\n|---|---|---|---|",
    ...findings.map((f) => `| ${f.severity.toUpperCase()} | \`${f.id}\` | \`${f.file}:${f.line}\` | ${f.title} |`),
    "",
    "---",
    "Need automated Supabase RLS fix migrations, custom CI rules, and private-repo team licensing? Get the **[ShipShield CI Team License ($149)](https://buy.stripe.com/cNi8wP1py1Uf9ZJgzobMQ04)** or run a free scan at **[ShipShield](https://shipshield.apps.grok.bot)**."
  ].join("\n");

  if (summaryPath) {
    fs.appendFileSync(summaryPath, md + "\n", "utf8");
  }

  const ghOutput = process.env.GITHUB_OUTPUT;
  if (ghOutput) {
    fs.appendFileSync(ghOutput, `critical-count=${critical.length}\nwarning-count=${warnings.length}\n`, "utf8");
  }

  if (failOnCritical && critical.length > 0) {
    process.exitCode = 1;
  }
}

main();
