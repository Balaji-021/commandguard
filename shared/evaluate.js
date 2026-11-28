'use strict';

// Single source of truth: server, tests, and the OpenCode plugin all use this.
// Pure text matching only. This module NEVER executes command strings.
const fs = require('node:fs');
const path = require('node:path');

const RULES_PATH = path.join(__dirname, 'rules.json');
const RULES = JSON.parse(fs.readFileSync(RULES_PATH, 'utf8'));

function mediumIsWarnOnly() {
  const v = String(process.env.WARN_ONLY_MEDIUM || '').toLowerCase();
  return v === '1' || v === 'true' || v === 'yes';
}

function segmentAfter(match, text) {
  return text.slice(match.index + match[0].length).split(/[\r\n]|&&|\|\||[;|&]/)[0];
}

// Tiny tokenizer for inspection only: handles quotes and backslash escapes,
// but performs no expansion, substitution, or execution.
function tokenize(input) {
  const out = [];
  let cur = '';
  let quote = null;
  let escape = false;
  for (const ch of input) {
    if (escape) { cur += ch; escape = false; continue; }
    if (ch === '\\') { escape = true; continue; }
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (/\s/.test(ch)) {
      if (cur) { out.push(cur); cur = ''; }
      continue;
    }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

function isAllowedRmTarget(target, allowTargets) {
  const t = String(target || '');
  if (!t) return false;
  if (t === '/' || t === '~' || t.startsWith('~/') || t === '..' || t.startsWith('../') || t.includes('/..')) return false;
  if (/^[A-Za-z]:[\\/]/.test(t) || path.isAbsolute(t)) return false; // absolute paths are never assumed to be in-project
  if (/[*?\[\]{}]/.test(t) || t.startsWith('$') || t.includes('$')) return false;
  const normalized = t.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
  const segments = normalized.split('/').filter(Boolean);
  if (!segments.length || segments.some((s) => s === '.' || s === '..')) return false;
  return allowTargets.includes(segments[segments.length - 1]);
}

// Returns true when an rm match is a recursive+force delete worth blocking.
function isDangerousRm(text, match, allowTargets) {
  const tokens = tokenize(segmentAfter(match, text));
  let recursive = false;
  let force = false;
  let flagsDone = false;
  const targets = [];
  for (const token of tokens) {
    if (!flagsDone && token === '--') { flagsDone = true; continue; }
    if (!flagsDone && token.startsWith('-') && token !== '-') {
      if (/^--recursive(?:[=].*)?$/i.test(token)) recursive = true;
      else if (/^--force(?:[=].*)?$/i.test(token)) force = true;
      else if (/^-[A-Za-z-]+$/.test(token)) {
        const letters = token.slice(1).toLowerCase();
        if (letters.includes('r')) recursive = true;
        if (letters.includes('f')) force = true;
      }
      continue;
    }
    targets.push(token);
  }
  if (!recursive || !force) return false;
  if (!targets.length) return true;
  return !targets.every((target) => isAllowedRmTarget(target, allowTargets));
}

function evaluate(command) {
  const allowed = { action: 'allowed', rule: null, why: null, severity: null };
  if (typeof command !== 'string' || command.length === 0) return allowed;

  for (const rule of RULES) {
    let re;
    try {
      re = new RegExp(rule.pattern, rule.flags || '');
    } catch {
      continue; // a malformed rule must never crash the agent
    }
    const found = re.exec(command);
    if (!found) continue;

    if ((rule.id === 'rm-rf' || rule.id === 'sudo-rm') && rule.allowTargets) {
      if (!isDangerousRm(command, found, rule.allowTargets)) continue;
    }

    const severity = rule.severity === 'medium' ? 'medium' : 'high';
    const action = severity === 'medium' && mediumIsWarnOnly() ? 'warned' : 'blocked';
    return { action, rule: rule.id, why: rule.why, severity };
  }
  return allowed;
}

module.exports = { evaluate, rules: RULES, tokenize, isAllowedRmTarget };
