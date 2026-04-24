#!/usr/bin/env node
/**
 * shai-check — scan a Node.js project for packages compromised in the
 * Shai-Hulud supply chain attack and similar npm incidents.
 */

import { Command } from 'commander';
import chalk from 'chalk';
import ora, { Ora } from 'ora';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import * as https from 'https';
import semver from 'semver';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

// eslint-disable-next-line @typescript-eslint/no-var-requires
const pkgJson: { version: string; name: string } = require('../package.json');

const CACHE_PATH = path.join(os.homedir(), '.shai-check-cache.json');
const CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour

/**
 * Known Shai-Hulud IOCs. This is a conservative, hard-coded list used as a
 * floor of coverage when the network feeds are unreachable. It is not
 * exhaustive — always prefer the live advisory feed when available.
 *
 * Sources: GitHub Security Lab advisories, Socket.dev write-ups, and the
 * original Shai-Hulud disclosures (Sep 2025 npm worm).
 */
const KNOWN_COMPROMISED: CompromisedEntry[] = [
  { name: '@ctrl/tinycolor', versions: ['4.1.1', '4.1.2'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: '@ctrl/deluge', versions: ['1.2.0'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'angulartics2', versions: ['14.1.1', '14.1.2'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'ngx-bootstrap', versions: ['18.1.4', '19.0.3', '19.0.4', '20.0.3', '20.0.4', '20.0.5'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'encounter-playground', versions: ['0.0.5'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'json-rules-engine-simplified', versions: ['0.2.4', '0.2.1'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'koa2-swagger-ui', versions: ['5.11.2', '5.11.1'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: '@nativescript-community/gesturehandler', versions: ['2.0.35'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: '@nativescript-community/sentry', versions: ['4.6.43'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: '@nativescript-community/text', versions: ['1.6.9', '1.6.10', '1.6.11'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: '@nativescript-community/ui-collectionview', versions: ['6.0.6'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: '@nativescript-community/ui-drawer', versions: ['0.1.30'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: '@nativescript-community/ui-material-bottomsheet', versions: ['7.2.72'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: '@nativescript-community/ui-material-core', versions: ['7.2.72', '7.2.73', '7.2.74', '7.2.75', '7.2.76'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'rxnt-authentication', versions: ['0.0.3', '0.0.4', '0.0.5', '0.0.6'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'rxnt-healthchecks-nestjs', versions: ['1.0.2', '1.0.3', '1.0.4', '1.0.5'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'rxnt-kue', versions: ['1.0.4', '1.0.5', '1.0.6', '1.0.7'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'swc-plugin-component-annotate', versions: ['1.9.1', '1.9.2'], advisory: 'Shai-Hulud worm (Sep 2025)' },
  { name: 'ts-gaussian', versions: ['3.0.5', '3.0.6'], advisory: 'Shai-Hulud worm (Sep 2025)' },
];

interface SecretPattern {
  name: string;
  pattern: RegExp;
  advice: string;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    name: 'AWS Access Key',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    advice: 'Rotate in AWS IAM → Users → Security credentials. Delete the leaked key immediately.',
  },
  {
    name: 'GitHub Personal Access Token',
    pattern: /\bghp_[A-Za-z0-9]{36,}\b/g,
    advice: 'Revoke at https://github.com/settings/tokens and audit recent activity.',
  },
  {
    name: 'GitHub OAuth Token',
    pattern: /\bgho_[A-Za-z0-9]{36,}\b/g,
    advice: 'Revoke the OAuth grant at https://github.com/settings/applications.',
  },
  {
    name: 'GitHub Fine-grained PAT',
    pattern: /\bgithub_pat_[A-Za-z0-9_]{70,}\b/g,
    advice: 'Revoke at https://github.com/settings/tokens?type=beta.',
  },
  {
    name: 'npm Token',
    pattern: /\bnpm_[A-Za-z0-9]{36,}\b/g,
    advice: 'Revoke at https://www.npmjs.com/settings/~/tokens and regenerate.',
  },
  {
    name: 'OpenAI/Anthropic-style secret key',
    pattern: /\bsk-[A-Za-z0-9_\-]{20,}\b/g,
    advice: 'Revoke in the issuing provider dashboard and rotate any services using it.',
  },
  {
    name: 'Stripe Live Secret Key',
    pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g,
    advice: 'Roll immediately in the Stripe dashboard — this key can charge real cards.',
  },
  {
    name: 'Stripe Publishable Live Key',
    pattern: /\bpk_live_[A-Za-z0-9]{20,}\b/g,
    advice: 'Rotate in the Stripe dashboard even though publishable keys are lower-risk.',
  },
  {
    name: 'Twilio Account SID',
    pattern: /\bAC[a-f0-9]{32}\b/g,
    advice: 'If paired with an auth token, rotate the auth token in the Twilio console.',
  },
  {
    name: 'Slack Token',
    pattern: /\bxox[abpors]-[A-Za-z0-9-]{10,}\b/g,
    advice: 'Revoke at https://api.slack.com/apps and rotate the bot/user token.',
  },
  {
    name: 'Google API Key',
    pattern: /\bAIza[0-9A-Za-z_\-]{35}\b/g,
    advice: 'Delete in Google Cloud Console → APIs & Services → Credentials.',
  },
  {
    name: 'Generic Bearer Token',
    pattern: /\bBearer\s+[A-Za-z0-9_\-\.=]{20,}\b/g,
    advice: 'Identify the issuing service and rotate the credential.',
  },
];

const SECRET_FILES = [
  '.env',
  '.env.local',
  '.env.production',
  '.env.development',
  '.env.staging',
  '.env.test',
  'config/secrets.json',
  'config/production.json',
  'firebase.json',
];

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface CompromisedEntry {
  name: string;
  versions: string[]; // may contain exact versions or semver ranges
  advisory?: string;
  url?: string;
  severity?: 'low' | 'medium' | 'high' | 'critical';
}

interface InstalledPackage {
  name: string;
  version: string;
  source: 'package-lock' | 'node_modules';
}

interface CompromiseMatch {
  pkg: InstalledPackage;
  entry: CompromisedEntry;
}

interface SecretHit {
  file: string;
  line: number;
  patternName: string;
  redacted: string;
  advice: string;
}

interface CacheShape {
  fetchedAt: number;
  advisories: CompromisedEntry[];
}

interface ReportData {
  path: string;
  packagesScanned: number;
  compromised: CompromiseMatch[];
  secrets: SecretHit[];
  severity: 'LOW' | 'MEDIUM' | 'CRITICAL';
  offline: boolean;
  feedSource: 'socket' | 'github-advisories' | 'cache' | 'builtin-only';
  fixCommands?: string[];
}

// ---------------------------------------------------------------------------
// Package discovery
// ---------------------------------------------------------------------------

function readPackageLock(projectDir: string): InstalledPackage[] | null {
  const lockPath = path.join(projectDir, 'package-lock.json');
  if (!fs.existsSync(lockPath)) return null;

  let raw: string;
  try {
    raw = fs.readFileSync(lockPath, 'utf8');
  } catch {
    return null;
  }
  let data: any;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }

  const out: InstalledPackage[] = [];
  // lockfileVersion 2/3: packages map keyed by node_modules path
  if (data.packages && typeof data.packages === 'object') {
    for (const [key, val] of Object.entries<any>(data.packages)) {
      if (!key || key === '') continue; // root
      if (!val || typeof val !== 'object') continue;
      // Derive name: from explicit name, else from last node_modules segment
      let name: string | undefined = val.name;
      if (!name) {
        const idx = key.lastIndexOf('node_modules/');
        if (idx >= 0) name = key.slice(idx + 'node_modules/'.length);
      }
      if (!name) continue;
      if (typeof val.version !== 'string') continue;
      out.push({ name, version: val.version, source: 'package-lock' });
    }
  }

  // lockfileVersion 1: dependencies tree
  if (out.length === 0 && data.dependencies && typeof data.dependencies === 'object') {
    const walk = (deps: Record<string, any>) => {
      for (const [name, val] of Object.entries<any>(deps)) {
        if (val && typeof val.version === 'string') {
          out.push({ name, version: val.version, source: 'package-lock' });
        }
        if (val && val.dependencies) walk(val.dependencies);
      }
    };
    walk(data.dependencies);
  }

  return out;
}

function readNodeModules(projectDir: string): InstalledPackage[] | null {
  const nmPath = path.join(projectDir, 'node_modules');
  if (!fs.existsSync(nmPath)) return null;

  const out: InstalledPackage[] = [];
  const entries = safeReaddir(nmPath);
  for (const entry of entries) {
    if (entry.startsWith('.')) continue;
    const full = path.join(nmPath, entry);
    if (entry.startsWith('@')) {
      // scoped packages
      for (const sub of safeReaddir(full)) {
        if (sub.startsWith('.')) continue;
        readModuleInto(path.join(full, sub), `${entry}/${sub}`, out);
      }
    } else {
      readModuleInto(full, entry, out);
    }
  }
  return out;
}

function safeReaddir(p: string): string[] {
  try {
    return fs.readdirSync(p);
  } catch {
    return [];
  }
}

function readModuleInto(dir: string, name: string, out: InstalledPackage[]): void {
  const pj = path.join(dir, 'package.json');
  if (!fs.existsSync(pj)) return;
  try {
    const parsed = JSON.parse(fs.readFileSync(pj, 'utf8'));
    if (typeof parsed.version === 'string') {
      out.push({ name: parsed.name || name, version: parsed.version, source: 'node_modules' });
    }
  } catch {
    // ignore malformed
  }
}

function dedupe(pkgs: InstalledPackage[]): InstalledPackage[] {
  const seen = new Set<string>();
  const out: InstalledPackage[] = [];
  for (const p of pkgs) {
    const key = `${p.name}@${p.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Compromise feed
// ---------------------------------------------------------------------------

function readCache(): CacheShape | null {
  if (!fs.existsSync(CACHE_PATH)) return null;
  try {
    const data = JSON.parse(fs.readFileSync(CACHE_PATH, 'utf8'));
    if (typeof data.fetchedAt !== 'number' || !Array.isArray(data.advisories)) return null;
    if (Date.now() - data.fetchedAt > CACHE_TTL_MS) return null;
    return data as CacheShape;
  } catch {
    return null;
  }
}

function writeCache(entries: CompromisedEntry[]): void {
  try {
    const payload: CacheShape = { fetchedAt: Date.now(), advisories: entries };
    fs.writeFileSync(CACHE_PATH, JSON.stringify(payload, null, 2), 'utf8');
  } catch {
    // non-fatal
  }
}

function httpGetJson(url: string, headers: Record<string, string> = {}, timeoutMs = 8000): Promise<any> {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        headers: {
          'user-agent': `shai-check/${pkgJson.version}`,
          accept: 'application/json',
          ...headers,
        },
      },
      (res) => {
        if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          httpGetJson(res.headers.location, headers, timeoutMs).then(resolve, reject);
          return;
        }
        if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
          res.resume();
          reject(new Error(`HTTP ${res.statusCode} for ${url}`));
          return;
        }
        let buf = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => (buf += chunk));
        res.on('end', () => {
          try {
            resolve(JSON.parse(buf));
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`Timeout after ${timeoutMs}ms fetching ${url}`));
    });
  });
}

async function fetchSocket(token: string): Promise<CompromisedEntry[]> {
  // Socket alerts endpoint — documented at https://docs.socket.dev/reference
  // We ask for npm malware advisories. Socket's schema varies by endpoint;
  // we tolerate both "alerts" and "advisories" shapes.
  const url = 'https://api.socket.dev/v0/npm/malware-advisories';
  const auth = 'Basic ' + Buffer.from(`${token}:`).toString('base64');
  const data = await httpGetJson(url, { authorization: auth });
  const rows: any[] = Array.isArray(data) ? data : data.advisories || data.alerts || [];
  const out: CompromisedEntry[] = [];
  for (const row of rows) {
    const name: string | undefined = row.package || row.name || row.pkg;
    if (!name) continue;
    const versions: string[] = row.versions || (row.version ? [row.version] : ['*']);
    out.push({
      name,
      versions,
      advisory: row.title || row.id || 'Socket malware advisory',
      url: row.url || row.reference,
      severity: (row.severity || 'critical').toLowerCase(),
    });
  }
  return out;
}

async function fetchGithubAdvisories(): Promise<CompromisedEntry[]> {
  // GitHub advisories API — malware-type advisories for npm.
  const url = 'https://api.github.com/advisories?ecosystem=npm&type=malware&per_page=100';
  const data = await httpGetJson(url, { accept: 'application/vnd.github+json' });
  if (!Array.isArray(data)) return [];
  const out: CompromisedEntry[] = [];
  for (const adv of data) {
    const vulns: any[] = adv.vulnerabilities || [];
    for (const v of vulns) {
      const name = v?.package?.name;
      if (!name) continue;
      const range = v.vulnerable_version_range || '*';
      out.push({
        name,
        versions: [range],
        advisory: adv.summary || adv.ghsa_id,
        url: adv.html_url,
        severity: (adv.severity || 'high').toLowerCase(),
      });
    }
  }
  return out;
}

async function loadCompromisedFeed(
  spinner: Ora | null,
  socketToken: string | undefined,
): Promise<{ entries: CompromisedEntry[]; source: ReportData['feedSource']; offline: boolean }> {
  const cached = readCache();
  if (cached) {
    return { entries: mergeFeeds(cached.advisories, KNOWN_COMPROMISED), source: 'cache', offline: false };
  }

  if (socketToken) {
    try {
      if (spinner) spinner.text = 'Querying Socket Security API…';
      const rows = await fetchSocket(socketToken);
      const merged = mergeFeeds(rows, KNOWN_COMPROMISED);
      writeCache(merged);
      return { entries: merged, source: 'socket', offline: false };
    } catch {
      // fall through
    }
  }

  try {
    if (spinner) spinner.text = 'Querying GitHub Advisory Database…';
    const rows = await fetchGithubAdvisories();
    const merged = mergeFeeds(rows, KNOWN_COMPROMISED);
    writeCache(merged);
    return { entries: merged, source: 'github-advisories', offline: false };
  } catch {
    return { entries: KNOWN_COMPROMISED, source: 'builtin-only', offline: true };
  }
}

function mergeFeeds(a: CompromisedEntry[], b: CompromisedEntry[]): CompromisedEntry[] {
  const map = new Map<string, CompromisedEntry>();
  for (const entry of [...a, ...b]) {
    const existing = map.get(entry.name);
    if (!existing) {
      map.set(entry.name, { ...entry, versions: [...entry.versions] });
    } else {
      const versions = new Set([...existing.versions, ...entry.versions]);
      existing.versions = Array.from(versions);
      if (!existing.advisory && entry.advisory) existing.advisory = entry.advisory;
      if (!existing.url && entry.url) existing.url = entry.url;
      if (!existing.severity && entry.severity) existing.severity = entry.severity;
    }
  }
  return Array.from(map.values());
}

function matchCompromised(pkgs: InstalledPackage[], feed: CompromisedEntry[]): CompromiseMatch[] {
  const byName = new Map<string, CompromisedEntry>();
  for (const e of feed) byName.set(e.name, e);
  const hits: CompromiseMatch[] = [];
  for (const pkg of pkgs) {
    const entry = byName.get(pkg.name);
    if (!entry) continue;
    if (versionAffected(pkg.version, entry.versions)) {
      hits.push({ pkg, entry });
    }
  }
  return hits;
}

function versionAffected(version: string, affected: string[]): boolean {
  const cleaned = semver.valid(semver.coerce(version) || version);
  for (const v of affected) {
    if (!v || v === '*') return true;
    if (v === version) return true;
    if (cleaned && semver.validRange(v) && semver.satisfies(cleaned, v)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Secret scanning
// ---------------------------------------------------------------------------

function scanSecrets(projectDir: string): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const rel of SECRET_FILES) {
    const full = path.join(projectDir, rel);
    if (!fs.existsSync(full)) continue;
    let stat: fs.Stats;
    try {
      stat = fs.statSync(full);
    } catch {
      continue;
    }
    if (!stat.isFile()) continue;
    if (stat.size > 1024 * 1024) continue; // skip >1MB
    let content: string;
    try {
      content = fs.readFileSync(full, 'utf8');
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    lines.forEach((line, idx) => {
      for (const pat of SECRET_PATTERNS) {
        pat.pattern.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = pat.pattern.exec(line)) !== null) {
          hits.push({
            file: rel,
            line: idx + 1,
            patternName: pat.name,
            redacted: redact(m[0]),
            advice: pat.advice,
          });
          if (!pat.pattern.global) break;
        }
      }
    });
  }
  return hits;
}

function redact(value: string): string {
  if (value.length <= 8) return '*'.repeat(value.length);
  return value.slice(0, 4) + '*'.repeat(Math.min(value.length - 8, 20)) + value.slice(-4);
}

// ---------------------------------------------------------------------------
// Severity
// ---------------------------------------------------------------------------

function computeSeverity(
  compromised: CompromiseMatch[],
  secrets: SecretHit[],
): ReportData['severity'] {
  if (compromised.length > 0 && secrets.length > 0) return 'CRITICAL';
  if (compromised.length > 0) return 'CRITICAL';
  if (secrets.length >= 2) return 'MEDIUM';
  if (secrets.length === 1) return 'LOW';
  return 'LOW';
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

function buildFixCommands(compromised: CompromiseMatch[], secrets: SecretHit[]): string[] {
  const cmds: string[] = [];
  if (compromised.length) {
    const names = Array.from(new Set(compromised.map((c) => c.pkg.name)));
    cmds.push(`npm uninstall ${names.join(' ')}`);
    cmds.push('rm -rf node_modules package-lock.json');
    cmds.push('npm install');
  }
  for (const s of secrets) {
    cmds.push(`# Rotate ${s.patternName} leaked in ${s.file}:${s.line}`);
  }
  return cmds;
}

function printBanner(): void {
  const bar = '━'.repeat(52);
  console.log();
  console.log(chalk.bold.red('  ░██████╗██╗░░██╗░█████╗░██╗  ░█████╗░██╗░░██╗'));
  console.log(chalk.bold.red('  ██╔════╝██║░░██║██╔══██╗██║  ██╔══██╗██║░██╔╝'));
  console.log(chalk.bold.red('  ╚█████╗░███████║███████║██║  ██║░░╚═╝█████═╝░'));
  console.log(chalk.bold.red('  ░╚═══██╗██╔══██║██╔══██║██║  ██║░░██╗██╔═██╗░'));
  console.log(chalk.bold.red('  ██████╔╝██║░░██║██║░░██║██║  ╚█████╔╝██║░╚██╗'));
  console.log(chalk.bold.red('  ╚═════╝░╚═╝░░╚═╝╚═╝░░╚═╝╚═╝  ░╚════╝░╚═╝░░╚═╝'));
  console.log(chalk.dim(`  npm supply-chain triage — v${pkgJson.version}`));
  console.log(chalk.dim(`  ${bar}`));
}

function severityColor(sev: ReportData['severity']): (s: string) => string {
  if (sev === 'CRITICAL') return chalk.bgRed.whiteBright.bold;
  if (sev === 'MEDIUM') return chalk.bgYellow.black.bold;
  return chalk.bgGreen.black.bold;
}

function printPretty(report: ReportData, fixMode: boolean): void {
  const bar = '━'.repeat(52);
  console.log(chalk.bold(`  SHAI-CHECK REPORT — ${report.path}`));
  console.log(chalk.dim(`  ${bar}`));
  console.log(`  Packages scanned: ${chalk.bold(report.packagesScanned.toString())}`);
  console.log(`  Feed source:      ${chalk.dim(report.feedSource)}`);

  if (report.offline) {
    console.log(
      chalk.yellow(
        '  ⚠  Internet unavailable — only the built-in IOC list was checked. Review manually.',
      ),
    );
  }

  if (report.compromised.length === 0) {
    console.log('  ' + chalk.green('✅ No compromised packages detected.'));
  } else {
    const tags = report.compromised
      .map((m) => chalk.red.bold(`${m.pkg.name}@${m.pkg.version}`))
      .join(', ');
    console.log(`  ${chalk.red('⚠️  COMPROMISED')}: ${tags}`);
    for (const m of report.compromised) {
      const adv = m.entry.advisory ? ` — ${m.entry.advisory}` : '';
      const link = m.entry.url ? chalk.dim(` ${m.entry.url}`) : '';
      console.log(
        `      ${chalk.red('•')} ${m.pkg.name}@${m.pkg.version}${chalk.dim(adv)}${link}`,
      );
    }
  }

  if (report.secrets.length === 0) {
    console.log('  ' + chalk.green('✅ No secrets found in scanned config files.'));
  } else {
    const files = Array.from(new Set(report.secrets.map((s) => s.file)));
    console.log(
      `  ${chalk.yellow('🔑 SECRETS FOUND')}: ${files.join(', ')} ` +
        chalk.dim(`(${report.secrets.length} patterns — rotate immediately)`),
    );
    for (const s of report.secrets) {
      console.log(
        `      ${chalk.yellow('•')} ${s.file}:${s.line} ${chalk.bold(s.patternName)} ${chalk.dim(s.redacted)}`,
      );
    }
  }

  console.log(chalk.dim(`  ${bar}`));
  const sevColor = severityColor(report.severity);
  console.log(`  SEVERITY: ${sevColor(' ' + report.severity + ' ')}`);
  console.log();

  if (report.compromised.length === 0 && report.secrets.length === 0) {
    console.log(chalk.green('  All clear. Keep your lockfile up to date and re-run after each install.'));
    console.log();
    return;
  }

  console.log(chalk.bold('  Next steps:'));
  let step = 1;
  if (report.compromised.length > 0) {
    const names = Array.from(new Set(report.compromised.map((c) => c.pkg.name)));
    console.log(`   ${step++}. ${chalk.cyan(`npm uninstall ${names.join(' ')}`)}`);
    console.log(`   ${step++}. ${chalk.cyan('rm -rf node_modules package-lock.json && npm install')}`);
  }
  for (const s of report.secrets) {
    console.log(
      `   ${step++}. Rotate ${chalk.bold(s.patternName)} found in ${chalk.bold(s.file)} — ${s.advice}`,
    );
  }

  if (fixMode && report.fixCommands && report.fixCommands.length) {
    console.log();
    console.log(chalk.bold('  --fix commands (copy/paste):'));
    for (const c of report.fixCommands) console.log('   ' + chalk.cyan(c));
  }
  console.log();
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

interface CliOptions {
  path: string;
  json?: boolean;
  secrets: boolean;
  fix?: boolean;
}

async function run(opts: CliOptions): Promise<number> {
  const projectDir = path.resolve(opts.path);
  if (!fs.existsSync(projectDir)) {
    console.error(chalk.red(`Directory not found: ${projectDir}`));
    return 2;
  }

  const useJson = !!opts.json;
  const spinner = useJson
    ? null
    : ora({ text: 'Discovering installed packages…', color: 'red' }).start();

  let pkgs = readPackageLock(projectDir);
  if (!pkgs || pkgs.length === 0) pkgs = readNodeModules(projectDir);
  pkgs = dedupe(pkgs || []);

  if (spinner) spinner.text = 'Loading compromised package feed…';
  const socketToken = process.env.SOCKET_API_TOKEN || process.env.SOCKET_TOKEN;
  const { entries: feed, source, offline } = await loadCompromisedFeed(spinner, socketToken);
  const compromised = matchCompromised(pkgs, feed);

  if (spinner) spinner.text = 'Scanning config files for secrets…';
  const secrets = opts.secrets ? scanSecrets(projectDir) : [];

  const severity = computeSeverity(compromised, secrets);
  const report: ReportData = {
    path: projectDir,
    packagesScanned: pkgs.length,
    compromised,
    secrets,
    severity,
    offline,
    feedSource: source,
    fixCommands: opts.fix ? buildFixCommands(compromised, secrets) : undefined,
  };

  if (spinner) spinner.stop();

  if (useJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printBanner();
    printPretty(report, !!opts.fix);
  }

  if (severity === 'CRITICAL') return 1;
  return 0;
}

function main(): void {
  const program = new Command();
  program
    .name('shai-check')
    .description(
      'Scan a Node.js project for npm packages compromised in the Shai-Hulud supply chain attack and similar incidents.',
    )
    .version(pkgJson.version, '-v, --version', 'print version and exit')
    .option('--path <dir>', 'path to scan', process.cwd())
    .option('--json', 'output results as JSON instead of pretty-print', false)
    .option('--no-secrets', 'skip secret scanning')
    .option('--fix', 'print exact commands to remove compromised packages', false)
    .action(async (opts: CliOptions) => {
      try {
        const code = await run(opts);
        process.exit(code);
      } catch (err) {
        console.error(chalk.red('shai-check: unexpected error'));
        console.error(err instanceof Error ? err.message : err);
        process.exit(3);
      }
    });

  program.parseAsync(process.argv).catch((err) => {
    console.error(err);
    process.exit(3);
  });
}

main();
