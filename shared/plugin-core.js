'use strict';

// Shared logic used by the OpenCode plugin. Pure text inspection only:
// there is no exec/spawn/eval and no command is ever run by this module.
const fs = require('node:fs');
const path = require('node:path');
const defaultEvaluate = require('./evaluate.js').evaluate;

const MAX_LOG_CHARS = 500;

const REDACTIONS = [
  [/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]'],
  [/\bsk-[A-Za-z0-9]{20,}\b/g, '[REDACTED_API_KEY]'],
  [/\bghp_[A-Za-z0-9]{30,}\b/g, '[REDACTED_GITHUB_TOKEN]'],
  [/\b(password|passwd|pwd|secret|token|api[_-]?key)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s;&|]+)/gi, '$1=[REDACTED]'],
];

function redact(text) {
  let out = String(text || '');
  for (const [pattern, replacement] of REDACTIONS) out = out.replace(pattern, replacement);
  return out.slice(0, MAX_LOG_CHARS);
}

function normalizeTool(value) {
  if (typeof value === 'string') return value.toLowerCase();
  if (value && typeof value === 'object') return String(value.name || value.id || '').toLowerCase();
  return '';
}

function extractCommand(input, output) {
  const v2 = input && typeof input.input === 'object' && input.input ? input.input : null;
  const args = (output && output.args) || v2 || (input && input.args) || {};
  if (typeof args.command === 'string') return args.command;
  if (typeof (input && input.command) === 'string') return input.command;
  return '';
}

function extractSession(input, output) {
  const args = (output && output.args) || (input && input.input) || (input && input.args) || {};
  for (const value of [input && input.sessionID, args.sessionID, input && input.input && input.input.sessionID]) {
    if (typeof value === 'string' && value) return value;
  }
  return 'unknown';
}

function createBashGuard(options = {}) {
  const deps = options.deps || {};
  const evaluate = options.evaluate || deps.evaluate || defaultEvaluate;
  const activeEnv = deps.env || options.env || process.env;

  return async function bashGuard(input, output) {
    const tool = normalizeTool((input && input.tool) || (output && output.tool));
    if (tool !== 'bash' && tool !== 'shell') return;

    const command = extractCommand(input, output);
    if (!command) return;

    // Evaluation always uses the raw command; only the audit record is redacted.
    const verdict = evaluate(command);
    const record = {
      ts: new Date().toISOString(),
      session: extractSession(input, output),
      command: redact(command),
      action: verdict.action,
      rule: verdict.rule || null,
      severity: verdict.severity || null,
    };

    try {
      const line = JSON.stringify(record) + '\n';
      if (typeof deps.writeLine === 'function') deps.writeLine(line);
      else {
        const dir = deps.dir || options.dir || process.cwd();
        const file = deps.logPath || options.logPath || path.join(dir, 'command_guard.jsonl');
        await fs.promises.appendFile(file, line, 'utf8');
      }
    } catch {
      // Local logging must never block the agent either.
    }

    const url = activeEnv.COMMANDGUARD_URL;
    if (url && typeof url === 'string') {
      try {
        const post = deps.post || (typeof fetch === 'function' ? fetch : null);
        if (post) {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 2000);
          const promise = post(url + '/api/ingest', {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'x-api-key': String(activeEnv.COMMANDGUARD_KEY || ''),
            },
            body: JSON.stringify(record),
            signal: controller.signal,
          });
          if (promise && typeof promise.catch === 'function') promise.catch(() => {}).finally(() => clearTimeout(timer));
          else clearTimeout(timer);
        }
      } catch {
        // Network problems must never break the agent.
      }
    }

    if (verdict.action === 'blocked') {
      throw new Error(
        `Blocked by CommandGuard (${verdict.rule}): ${verdict.why}. Use a safer alternative or ask the user to run it manually.`
      );
    }
  };
}

module.exports = { createBashGuard, redact, extractCommand, MAX_LOG_CHARS };
