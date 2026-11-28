// CommandGuard OpenCode plugin (V1 + V2 compatible).
// Loads the exact same evaluator the server and tests use, so rules cannot drift.
// This file inspects command strings only; it never executes them.
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const localRequire = createRequire(import.meta.url);

function loadCore() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../../shared/plugin-core.js'),
    path.resolve(process.cwd(), 'shared/plugin-core.js'),
  ];
  for (const candidate of candidates) {
    try { return localRequire(candidate); } catch { /* try next */ }
  }
  throw new Error('CommandGuard could not load shared/plugin-core.js from the project root.');
}

const { createBashGuard } = loadCore();
const guard = createBashGuard();

const definition = {
  id: 'commandguard',

  // OpenCode V2: ctx.tool.hook("execute.before", ...) receives one event.
  async setup(ctx) {
    await ctx.tool.hook('execute.before', (event) => guard(event));
  },

  // OpenCode V1: a returned hook map receives (input, output).
  // Kept for older OpenCode releases; V2 ignores this field.
  async server() {
    return {
      'tool.execute.before': async (input, output) => guard(input, output),
    };
  },
};

// A plain definition object (id + setup) is accepted by V2; `server()` keeps
// compatibility with V1 installations. No extra @opencode dependency required.
export default definition;
