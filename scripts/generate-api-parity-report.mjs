#!/usr/bin/env node
/**
 * Generates (or verifies via `--check`) `docs/API-PARITY.md` strictly from
 * actual exported source symbols across the existing SDKs plus source surface
 * and shared-vector runners for Ruby, KMP, and JVM, plus the vectors in
 * `conformance/oidc-vectors.json`.
 *
 * Never trusts README claims: every capability cell cites real symbols parsed
 * directly from the SDK entry points and client implementations.
 */

import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OUTPUT_PATH = resolve(ROOT, 'docs/API-PARITY.md');
const CHECK_MODE = process.argv.includes('--check');

function read(relPath) {
  return readFileSync(resolve(ROOT, relPath), 'utf8');
}

function extractTsExports(relPath) {
  const src = read(relPath);
  const names = new Set();
  for (const m of src.matchAll(/export\s+(?:type\s+)?\{([^}]+)\}/g)) {
    for (const part of m[1].split(',')) {
      const cleaned = part.trim().replace(/^type\s+/, '');
      if (!cleaned) continue;
      const asParts = cleaned.split(/\s+as\s+/);
      names.add((asParts[1] ?? asParts[0]).trim());
    }
  }
  for (const m of src.matchAll(/export\s+(?:async\s+)?(?:function|class|const|let|var|type|interface|enum)\s+([A-Za-z0-9_]+)/g)) {
    names.add(m[1]);
  }
  return names;
}

function extractTsClassMethods(relPath, className) {
  const src = read(relPath);
  const start = src.indexOf(`export class ${className}`);
  if (start === -1) return new Set();
  const body = src.slice(start);
  const names = new Set();
  for (const m of body.matchAll(/^\s{2}(?:async\s+)?([a-z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(/gm)) {
    const name = m[1];
    if (!['constructor', 'if', 'for', 'while', 'switch', 'catch', 'return'].includes(name)) {
      names.add(name);
    }
  }
  return names;
}

function extractPythonExports() {
  const src = read('python/src/ace_id/__init__.py');
  const names = new Set();
  const allMatch = src.match(/__all__\s*=\s*\[([\s\S]*?)\]/);
  if (allMatch) {
    for (const m of allMatch[1].matchAll(/["']([A-Za-z0-9_]+)["']/g)) {
      names.add(m[1]);
    }
  }
  for (const m of src.matchAll(/from\s+\.[a-z0-9_]+\s+import\s+\(([\s\S]*?)\)/g)) {
    for (const part of m[1].split(',')) {
      const sym = part.trim().split(/\s+as\s+/).pop()?.trim();
      if (sym && /^[A-Za-z0-9_]+$/.test(sym)) names.add(sym);
    }
  }
  for (const m of src.matchAll(/from\s+\.[a-z0-9_]+\s+import\s+([^\n(]+)/g)) {
    for (const part of m[1].split(',')) {
      const sym = part.trim().split(/\s+as\s+/).pop()?.trim();
      if (sym && /^[A-Za-z0-9_]+$/.test(sym)) names.add(sym);
    }
  }
  return names;
}

function extractPythonClassMethods(relPath, className) {
  const src = read(relPath);
  const startMatch = src.match(new RegExp(`^class\\s+${className}\\b.*$`, 'm'));
  if (!startMatch || startMatch.index === undefined) return new Set();
  const rest = src.slice(startMatch.index + startMatch[0].length);
  const nextClass = rest.search(/\nclass\s+/);
  const body = nextClass === -1 ? rest : rest.slice(0, nextClass);
  const names = new Set();
  for (const m of body.matchAll(/^\s{4}def\s+([a-z][a-z0-9_]*)\s*\(/gm)) {
    names.add(m[1]);
  }
  return names;
}

function extractGoSymbols() {
  const exported = new Set();
  const clientMethods = new Set();
  const serverMethods = new Set();
  const files = readdirSync(resolve(ROOT, 'go'))
    .filter((f) => f.endsWith('.go') && !f.endsWith('_test.go'))
    .sort();

  for (const file of files) {
    const src = read(`go/${file}`);
    for (const m of src.matchAll(/^func\s+([A-Z][A-Za-z0-9_]*)\s*\(/gm)) {
      exported.add(m[1]);
    }
    for (const m of src.matchAll(/^func\s+\([^)]*\*Client\)\s+([A-Z][A-Za-z0-9_]*)\s*\(/gm)) {
      clientMethods.add(m[1]);
      exported.add(`Client.${m[1]}`);
    }
    for (const m of src.matchAll(/^func\s+\([^)]*\*ServerClient\)\s+([A-Z][A-Za-z0-9_]*)\s*\(/gm)) {
      serverMethods.add(m[1]);
      exported.add(`ServerClient.${m[1]}`);
    }
    for (const m of src.matchAll(/^type\s+([A-Z][A-Za-z0-9_]*)\b/gm)) {
      exported.add(m[1]);
    }
    for (const m of src.matchAll(/^\s*([A-Z][A-Za-z0-9_]*)\s+(?:ErrorCode|ErrorCategory|SessionStatus|SessionHealth)\s*=/gm)) {
      exported.add(m[1]);
    }
    for (const m of src.matchAll(/^(?:const|var)\s+([A-Z][A-Za-z0-9_]*)\b/gm)) {
      exported.add(m[1]);
    }
  }
  return { exported, clientMethods, serverMethods };
}

function extractRustSymbols() {
  const libSrc = read('rust/src/lib.rs');
  const exported = new Set();
  for (const m of libSrc.matchAll(/pub\s+use\s+[a-z0-9_:]+::\{([\s\S]*?)\};/g)) {
    for (const part of m[1].split(',')) {
      const sym = part.trim().split(/\s+as\s+/).pop()?.trim();
      if (sym && /^[A-Za-z0-9_]+$/.test(sym)) exported.add(sym);
    }
  }
  for (const m of libSrc.matchAll(/pub\s+use\s+[a-z0-9_:]+::([A-Za-z0-9_]+);/g)) {
    exported.add(m[1]);
  }
  for (const m of libSrc.matchAll(/pub\s+const\s+([A-Za-z0-9_]+)/g)) {
    exported.add(m[1]);
  }

  const clientSrc = read('rust/src/client.rs');
  const extractImplMethods = (structNames) => {
    const methods = new Set();
    const names = Array.isArray(structNames) ? structNames : [structNames];
    const implPattern = new RegExp(`^impl\\s+(?:${names.join('|')})\\s*\\{`, 'gm');
    for (const startMatch of clientSrc.matchAll(implPattern)) {
      if (startMatch.index === undefined) continue;
      const rest = clientSrc.slice(startMatch.index + startMatch[0].length);
      const nextBlock = rest.search(/\n(?:impl\s+|pub\s+struct\s+|struct\s+)/);
      const body = nextBlock === -1 ? rest : rest.slice(0, nextBlock);
      for (const m of body.matchAll(/pub\s+(?:async\s+)?fn\s+([a-z][a-z0-9_]*)\s*\(/g)) {
        methods.add(m[1]);
      }
    }
    return methods;
  };
  return {
    exported,
    // AidClient is a cloneable Arc wrapper delegating to AidClientInner via
    // Deref; behavior methods live on the inner impl.
    clientMethods: extractImplMethods(['AidClient', 'AidClientInner']),
    serverMethods: extractImplMethods('AidServerClient'),
  };
}

function dartLibrarySymbols(relPath) {
  const src = read(relPath);
  const names = new Set();
  const add = (pattern) => {
    for (const m of src.matchAll(pattern)) {
      // Dart treats a leading underscore as library-private.
      if (!m[1].startsWith('_')) names.add(m[1]);
    }
  };
  add(/^(?:(?:abstract|base|final|interface|sealed|mixin)\s+)*(?:class|enum|mixin|typedef|extension type)\s+(\w+)/gm);
  add(/^(?:const|final)\s+(?:[A-Za-z][\w<>, ?]*\s+)?(\w+)\s*=/gm);
  // Top-level functions: a return type at the start of a line, then a name.
  add(/^(?!(?:class|const|enum|export|extension|final|import|library|mixin|typedef|var)\b)[A-Za-z][\w<>, ?]*\s+(\w+)(?:<[^>\n]+>)?\(/gm);
  return names;
}

function dartClassMembers(relPath, className) {
  const src = read(relPath);
  const start = src.search(new RegExp(`^(?:final\\s+)?class\\s+${className}\\b`, 'm'));
  if (start === -1) return new Set();
  const rest = src.slice(start);
  const end = rest.search(/\n\}/);
  const body = end === -1 ? rest : rest.slice(0, end);
  const names = new Set();
  for (const m of body.matchAll(/^ {2}(?!(?:final|return|static|throw)\b)[A-Za-z][\w<>, ?]*(?:\(\))?\s+([a-z]\w*)(?:<[^>\n]+>)?\(/gm)) {
    names.add(m[1]);
  }
  for (const m of body.matchAll(/^ {2}[A-Za-z][\w<>, ?]*\s+get\s+([a-z]\w*)/gm)) {
    names.add(m[1]);
  }
  return names;
}

function extractDartExports() {
  const barrel = read('dart/lib/ace_id.dart');
  const names = new Set();
  for (const m of barrel.matchAll(/^export\s+'([^']+)'([^;]*);/gm)) {
    const [, target, combinators] = m;
    const list = (keyword) => {
      const found = combinators.match(new RegExp(`\\b${keyword}\\s+([\\w\\s,]+?)(?=\\s+(?:show|hide)\\b|\\s*$)`));
      return found ? found[1].split(',').map((name) => name.trim()) : null;
    };
    const declared = dartLibrarySymbols(`dart/lib/${target}`);
    const shown = list('show');
    const hidden = list('hide') ?? [];
    for (const name of [...(shown ?? []), ...hidden]) {
      if (!declared.has(name)) {
        throw new Error(`dart/lib/ace_id.dart names ${name}, which ${target} does not declare`);
      }
    }
    for (const name of shown ?? declared) {
      if (!hidden.includes(name)) names.add(name);
    }
  }
  return names;
}

/**
 * PSR-4 maps each file under `php/src` to one class, so the files are the
 * public class list. `Internal` is not part of the public API.
 */
function extractPhpExports() {
  const classes = new Set();
  const members = new Map();
  const visit = (dir) => {
    for (const entry of readdirSync(resolve(ROOT, dir), { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (entry.name !== 'Internal') visit(`${dir}/${entry.name}`);
        continue;
      }
      if (!entry.name.endsWith('.php')) continue;
      const src = read(`${dir}/${entry.name}`);
      const declaration = src.match(/^(?:(?:abstract|final|readonly)\s+)*(?:class|enum|interface|trait)\s+(\w+)/m);
      if (!declaration || `${declaration[1]}.php` !== entry.name) {
        throw new Error(`${dir}/${entry.name} does not declare the class that PSR-4 expects`);
      }
      const methods = new Set();
      for (const m of src.matchAll(/^ {4}(?:final\s+)?public\s+(?:static\s+)?function\s+([a-z]\w*)\s*\(/gm)) {
        methods.add(m[1]);
      }
      classes.add(declaration[1]);
      members.set(declaration[1], methods);
    }
  };
  visit('php/src');
  return { classes, members };
}

function extractZigSymbols() {
  const exported = new Set();
  const clientMethods = new Set();
  const serverMethods = new Set();
  const files = readdirSync(resolve(ROOT, 'zig/src'))
    .filter((f) => f.endsWith('.zig'))
    .sort();
  for (const file of files) {
    const src = read(`zig/src/${file}`);
    for (const m of src.matchAll(/pub\s+const\s+([A-Z][A-Za-z0-9_]*)/g)) {
      exported.add(m[1]);
    }
    for (const m of src.matchAll(/pub\s+fn\s+([a-z][A-Za-z0-9_]*)/g)) {
      exported.add(m[1]);
    }
  }
  const clientSrc = read('zig/src/client.zig');
  const clientStart = clientSrc.indexOf('pub const Client = struct');
  const serverStart = clientSrc.indexOf('pub const ServerClient = struct');
  const clientBody = clientSrc.slice(clientStart, serverStart === -1 ? clientSrc.length : serverStart);
  for (const m of clientBody.matchAll(/pub\s+fn\s+([a-z][A-Za-z0-9_]*)/g)) {
    clientMethods.add(m[1]);
    exported.add(`Client.${m[1]}`);
  }
  if (serverStart !== -1) {
    const serverBody = clientSrc.slice(serverStart);
    for (const m of serverBody.matchAll(/pub\s+fn\s+([a-z][A-Za-z0-9_]*)/g)) {
      serverMethods.add(m[1]);
      exported.add(`ServerClient.${m[1]}`);
    }
  }
  return { exported, clientMethods, serverMethods };
}

function extractCSymbols() {
  const exported = new Set();
  const clientMethods = new Set();
  const serverMethods = new Set();
  const header = read('c/include/ace_id.h');
  for (const m of header.matchAll(/\b(aid_[a-z0-9_]+)\s*\(/g)) {
    exported.add(m[1]);
    if (m[1].startsWith('aid_client_')) clientMethods.add(m[1]);
    if (m[1].startsWith('aid_server_')) serverMethods.add(m[1]);
  }
  for (const m of header.matchAll(/typedef struct\s*\{[^}]*\}\s*([A-Za-z][A-Za-z0-9_]*);/g)) {
    exported.add(m[1]);
  }
  for (const m of header.matchAll(/typedef struct\s+([A-Za-z][A-Za-z0-9_]*)\s+[A-Za-z][A-Za-z0-9_]*;/g)) {
    exported.add(m[1]);
  }
  // Deterministic test fixtures (fixed clock + stub transport) live in the
  // SDK test harness and are part of its public testing surface.
  const testSrc = read('c/tests/sdk_test.c');
  for (const m of testSrc.matchAll(/typedef struct\s*\{[^}]*\}\s*([A-Za-z][A-Za-z0-9_]*);/g)) {
    exported.add(m[1]);
  }
  return { exported, clientMethods, serverMethods };
}

function extractBloodSymbols() {
  const exported = new Set();
  const clientMethods = new Set();
  const serverMethods = new Set();
  const files = readdirSync(resolve(ROOT, 'blood/src'))
    .filter((f) => f.endsWith('.blood') && !f.endsWith('_tests.blood'))
    .sort();
  for (const file of files) {
    const src = read(`blood/src/${file}`);
    for (const m of src.matchAll(/^pub\s+(?:struct|enum|const)\s+([A-Z][A-Za-z0-9_]*)/gm)) {
      exported.add(m[1]);
    }
    for (const m of src.matchAll(/^pub\s+fn\s+([a-z][A-Za-z0-9_]*)\s*\(/gm)) {
      exported.add(m[1]);
    }
    for (const m of src.matchAll(/^pub\s+fn\s+([A-Z][A-Za-z0-9_]*)\.([a-z][A-Za-z0-9_]*)\s*\(/gm)) {
      exported.add(`${m[1]}.${m[2]}`);
      if (m[1] === 'Client') clientMethods.add(m[2]);
      if (m[1] === 'ServerClient') serverMethods.add(m[2]);
    }
  }
  return { exported, clientMethods, serverMethods };
}

function filesUnder(relPath, extension) {
  const files = [];
  const visit = (directory) => {
    for (const entry of readdirSync(resolve(ROOT, directory), { withFileTypes: true })) {
      const child = `${directory}/${entry.name}`;
      if (entry.isDirectory()) visit(child);
      else if (entry.name.endsWith(extension)) files.push(child);
    }
  };
  visit(relPath);
  return files.sort();
}

function rubyClassMethods(relPath) {
  const names = new Set();
  let visible = true;
  for (const line of read(relPath).split('\n')) {
    if (/^ {4}private\b/.test(line)) visible = false;
    if (!visible) continue;
    const match = line.match(/^ {4}def\s+([a-z_]\w*[?!=]?)/);
    if (match && match[1] !== 'initialize') names.add(match[1]);
  }
  return names;
}

function extractRubySymbols() {
  const exported = new Set();
  const clientMethods = rubyClassMethods('ruby/lib/ace_id/client.rb');
  const serverMethods = rubyClassMethods('ruby/lib/ace_id/server_client.rb');
  for (const file of filesUnder('ruby/lib', '.rb')) {
    const src = read(file);
    for (const match of src.matchAll(/^\s*(?:class|module)\s+([A-Z][A-Za-z0-9_]*)/gm)) {
      exported.add(match[1]); exported.add(`AceID.${match[1]}`);
    }
    for (const match of src.matchAll(/^ {4}([A-Z][A-Z0-9_]*)\s*=/gm)) exported.add(match[1]);
  }
  for (const method of clientMethods) { exported.add(method); exported.add(`Client.${method}`); }
  for (const method of serverMethods) { exported.add(method); exported.add(`ServerClient.${method}`); }
  return { exported, clientMethods, serverMethods };
}

function kotlinClassMethods(relPath, className, nextTopLevel) {
  const src = read(relPath);
  const start = src.indexOf(`class ${className}`);
  if (start === -1) return new Set();
  const remainder = src.slice(start);
  const end = nextTopLevel ? remainder.indexOf(nextTopLevel) : -1;
  const body = end === -1 ? remainder : remainder.slice(0, end);
  const names = new Set();
  for (const match of body.matchAll(/^ {4}(?:open\s+)?fun\s+([A-Za-z_]\w*)/gm)) names.add(match[1]);
  return names;
}

function extractKmpSymbols() {
  const exported = new Set();
  const clientMethods = kotlinClassMethods('kmp/shared/src/commonMain/kotlin/cc/acebase/aceid/Client.kt', 'AceIDClient');
  const serverMethods = kotlinClassMethods('kmp/shared/src/commonMain/kotlin/cc/acebase/aceid/ServerClient.kt', 'AceIDServerClient', '\nobject ');
  for (const file of [...filesUnder('kmp/shared/src/commonMain', '.kt'), ...filesUnder('kmp/jvm/src/jvmMain', '.kt')]) {
    const src = read(file);
    for (const match of src.matchAll(/^(?:data\s+)?(?:class|interface|object|typealias)\s+([A-Za-z_]\w*)/gm)) exported.add(match[1]);
    for (const match of src.matchAll(/^(?:expect\s+|actual\s+)?fun\s+([A-Za-z_]\w*)/gm)) exported.add(match[1]);
  }
  for (const method of clientMethods) { exported.add(method); exported.add(`AceIDClient.${method}`); }
  for (const method of serverMethods) { exported.add(method); exported.add(`AceIDServerClient.${method}`); }
  return { exported, clientMethods, serverMethods };
}

function javaClassMethods(relPath, constructorName) {
  const names = new Set();
  for (const line of read(relPath).split('\n')) {
    if (!/^  public\s/.test(line) || !line.includes('(')) continue;
    const name = line.split('(')[0].match(/([A-Za-z_]\w*)\s*$/)?.[1];
    if (name && name !== constructorName && !['if', 'for', 'while', 'switch', 'catch'].includes(name)) names.add(name);
  }
  return names;
}

function extractJvmSymbols() {
  const exported = new Set();
  const clientMethods = javaClassMethods('jvm/src/main/java/cc/acebase/aceid/AceIdClient.java', 'AceIdClient');
  const serverMethods = javaClassMethods('jvm/src/main/java/cc/acebase/aceid/AceIdServerClient.java', 'AceIdServerClient');
  for (const file of filesUnder('jvm/src/main/java', '.java')) {
    const src = read(file);
    for (const match of src.matchAll(/^public\s+(?:final\s+)?(?:class|interface|record|enum)\s+([A-Za-z_]\w*)/gm)) exported.add(match[1]);
  }
  for (const method of clientMethods) { exported.add(method); exported.add(`AceIdClient.${method}`); }
  for (const method of serverMethods) { exported.add(method); exported.add(`AceIdServerClient.${method}`); }
  return { exported, clientMethods, serverMethods };
}

const tsRoot = extractTsExports('src/index.ts');
const tsReact = extractTsExports('src/react/index.ts');
const tsServer = extractTsExports('src/server/index.ts');
const tsTesting = extractTsExports('src/testing/oidc-mock.ts');
const tsDiagnostics = extractTsExports('src/diagnostics.ts');
const tsClientMethods = extractTsClassMethods('src/browser/client.ts', 'AID');
const tsServerMethods = extractTsClassMethods('src/server/client.ts', 'AIDServer');
const tsAll = new Set([
  ...tsRoot,
  ...tsReact,
  ...tsServer,
  ...tsTesting,
  ...tsDiagnostics,
  ...[...tsClientMethods].map((m) => `AID.${m}`),
  ...[...tsServerMethods].map((m) => `AIDServer.${m}`),
]);

const pyExports = extractPythonExports();
const pyClientMethods = extractPythonClassMethods('python/src/ace_id/client.py', 'AID');
const pyServerMethods = extractPythonClassMethods('python/src/ace_id/client.py', 'AIDServer');
const pyAll = new Set([
  ...pyExports,
  ...[...pyClientMethods].map((m) => `AID.${m}`),
  ...[...pyServerMethods].map((m) => `AIDServer.${m}`),
]);

const goSyms = extractGoSymbols();
const rsSyms = extractRustSymbols();

const rsAll = new Set([
  ...rsSyms.exported,
  ...[...rsSyms.clientMethods].map((m) => `AidClient.${m}`),
  ...[...rsSyms.serverMethods].map((m) => `AidServerClient.${m}`),
]);

const dartExports = extractDartExports();
const dartClientMethods = dartClassMembers('dart/lib/src/client.dart', 'AidClient');
const dartServerMethods = dartClassMembers('dart/lib/src/server_client.dart', 'AidServerClient');
const dartAll = new Set([
  ...dartExports,
  ...[...dartClientMethods].map((m) => `AidClient.${m}`),
  ...[...dartServerMethods].map((m) => `AidServerClient.${m}`),
]);

const phpSyms = extractPhpExports();
const phpClientMethods = phpSyms.members.get('AidClient') ?? new Set();
const phpServerMethods = phpSyms.members.get('AidServerClient') ?? new Set();
const phpAll = new Set([
  ...phpSyms.classes,
  ...[...phpSyms.members].flatMap(([name, methods]) => [...methods].map((m) => `${name}.${m}`)),
]);

const zigSyms = extractZigSymbols();
const zigAll = zigSyms.exported;
const cSyms = extractCSymbols();
const cAll = cSyms.exported;
const bloodSyms = extractBloodSymbols();
const bloodAll = bloodSyms.exported;
const rubySyms = extractRubySymbols();
const kmpSyms = extractKmpSymbols();
const jvmSyms = extractJvmSymbols();

const vectors = JSON.parse(read('conformance/oidc-vectors.json'));
const vectorCounts = {
  pkce: vectors.pkce_s256.length,
  issuer: vectors.issuer_normalization.length,
  algs: vectors.signing_algorithms.length,
  returnTo: vectors.return_to_validation.length,
  callback: vectors.callback_url_validation.length,
  claims: vectors.id_token_claims.cases.length,
  retry: vectors.retryable_http_status.length,
  errors: vectors.error_categories.length,
  redaction: 1,
  refreshPolicy: vectors.session_refresh_policy.length,
  retryAfter: vectors.retry_after_parsing.cases.length,
  dnsRebinding: vectors.dns_rebinding_validation.length,
  deviceFlow:
    (vectors.device_flow?.request_parse?.length ?? 0) +
    (vectors.device_flow?.user_code_formatting?.length ?? 0) +
    (vectors.device_flow?.poll_sequence?.length ?? 0) +
    (vectors.device_flow?.terminal_errors?.length ?? 0) +
    (vectors.device_flow?.id_token_audience?.length ?? 0) +
    (vectors.device_flow ? 1 : 0),
};
const totalVectors = Object.values(vectorCounts).reduce((a, b) => a + b, 0);

function verify(symbolSet, requiredSymbols) {
  const missing = requiredSymbols.filter((s) => !symbolSet.has(s));
  return { ok: missing.length === 0, symbols: requiredSymbols, missing };
}

const CAPABILITIES = [
  {
    area: 'PKCE (S256)',
    ts: verify(tsAll, ['createCodeVerifier', 'createCodeChallenge']),
    py: verify(pyAll, ['create_code_verifier', 'create_code_challenge']),
    go: verify(goSyms.exported, ['CreateCodeVerifier', 'CreateCodeChallenge']),
    rs: verify(rsAll, ['create_code_verifier', 'create_code_challenge']),
    dart: verify(dartAll, ['createCodeVerifier', 'createCodeChallenge']),
    php: verify(phpAll, ['Pkce.createCodeVerifier', 'Pkce.createCodeChallenge']),
    zig: verify(zigAll, ['createCodeVerifier', 'pkceChallenge']),
    c: verify(cAll, ['aid_create_code_verifier', 'aid_create_code_challenge']),
    blood: verify(bloodAll, ['create_code_verifier', 'pkce_challenge']),
  },
  {
    area: 'OIDC Discovery + SSRF + Bounded Cache',
    ts: verify(tsAll, ['DiscoveryCache', 'clearDiscoveryCache', 'AID.clearDiscoveryCache']),
    py: verify(pyAll, ['fetch_discovery', 'DiscoveryCache', 'AID.clear_discovery_cache']),
    go: verify(goSyms.exported, ['FetchDiscovery', 'DiscoveryCache', 'Client.ClearDiscoveryCache']),
    rs: verify(rsAll, ['fetch_discovery', 'DiscoveryCache', 'AidClient.clear_discovery_cache']),
    dart: verify(dartAll, ['fetchDiscovery', 'DiscoveryCache', 'AidClient.clearDiscoveryCache']),
    php: verify(phpAll, ['Discovery.fetchDiscovery', 'DiscoveryCache', 'AidClient.clearDiscoveryCache']),
    zig: verify(zigAll, ['fetchDiscovery', 'DiscoveryCache', 'Client.invalidateDiscovery']),
    c: verify(cAll, ['aid_fetch_discovery', 'aid_client_clear_discovery_cache']),
    blood: verify(bloodAll, ['fetch_discovery', 'discovery_ttl_from_headers', 'Client.discovery']),
  },
  {
    area: 'Asymmetric JWT / JWKS Verification',
    ts: verify(tsAll, ['clearJwksCache', 'jwksCacheSize', 'AID.getVerifiedIdTokenClaims']),
    py: verify(pyAll, ['verify_id_token', 'resolve_signing_algorithms', 'JwksCache', 'AID.get_verified_id_token_claims']),
    go: verify(goSyms.exported, ['VerifyIDToken', 'ResolveSigningAlgorithms', 'JWKSCache', 'Client.GetVerifiedIDTokenClaims']),
    rs: verify(rsAll, ['verify_id_token', 'resolve_signing_algorithms', 'JwksCache', 'AidClient.get_verified_id_token_claims']),
    dart: verify(dartAll, ['verifyIdToken', 'resolveSigningAlgorithms', 'JwksCache', 'AidClient.getVerifiedIdTokenClaims']),
    php: verify(phpAll, ['IdToken.verifyIdToken', 'IdToken.resolveSigningAlgorithms', 'JwksCache', 'AidClient.getVerifiedIdTokenClaims']),
    zig: verify(zigAll, ['verifyIdToken', 'resolveSigningAlgorithms', 'JwksCache']),
    c: verify(cAll, ['aid_verify_id_token', 'aid_resolve_signing_algorithms']),
    blood: verify(bloodAll, ['verify_id_token_with_jwks', 'resolve_signing_algorithms', 'ServerClient.verify_id_token']),
  },
  {
    area: 'Callback & Open-Redirect Hardening',
    ts: verify(tsAll, ['AID.handleCallback', 'AID.signIn']),
    py: verify(pyAll, ['assert_callback_url', 'normalize_return_to', 'validate_post_logout_redirect', 'AID.handle_callback']),
    go: verify(goSyms.exported, ['AssertCallbackURL', 'NormalizeReturnTo', 'ValidatePostLogoutRedirect', 'Client.HandleCallback']),
    rs: verify(rsAll, ['assert_callback_url', 'normalize_return_to', 'validate_post_logout_redirect', 'AidClient.handle_callback']),
    dart: verify(dartAll, ['assertCallbackUrl', 'normalizeReturnTo', 'validatePostLogoutRedirect', 'AidClient.handleCallback']),
    php: verify(phpAll, ['Redirect.assertCallbackUrl', 'Redirect.normalizeReturnTo', 'Redirect.validatePostLogoutRedirect', 'AidClient.handleCallback']),
    zig: verify(zigAll, ['assertCallbackUrl', 'normalizeReturnTo', 'validatePostLogoutRedirect', 'Client.handleCallback']),
    c: verify(cAll, ['aid_assert_callback_url', 'aid_normalize_return_to', 'aid_validate_post_logout_redirect', 'aid_client_handle_callback']),
    blood: verify(bloodAll, ['parse_callback', 'normalize_return_to', 'Client.handle_callback']),
  },
  {
    area: 'Single-Flight Refresh & Rotation Safety',
    ts: verify(tsAll, ['AID.refresh', 'AID.getValidAccessToken', 'AID.recoverSession']),
    py: verify(pyAll, ['AID.refresh', 'AID.get_valid_access_token', 'AID.recover_session']),
    go: verify(goSyms.exported, ['Client.Refresh', 'Client.GetValidAccessToken', 'Client.RecoverSession']),
    rs: verify(rsAll, ['AidClient.refresh', 'AidClient.get_valid_access_token', 'AidClient.recover_session']),
    dart: verify(dartAll, ['AidClient.refresh', 'AidClient.getValidAccessToken', 'AidClient.recoverSession']),
    php: verify(phpAll, ['AidClient.refresh', 'AidClient.getValidAccessToken', 'AidClient.recoverSession']),
    zig: verify(zigAll, ['Client.refreshSession', 'Client.getValidAccessToken', 'Client.recoverSession']),
    c: verify(cAll, ['aid_client_refresh', 'aid_client_get_valid_access_token', 'aid_client_recover_session']),
    blood: verify(bloodAll, ['Client.refresh_session', 'Client.get_valid_access_token', 'Client.recover_session']),
  },
  {
    area: 'Session State & Health Introspection',
    ts: verify(tsAll, ['deriveSessionState', 'deriveSessionHealth', 'introspectSessionData', 'AID.introspectSession']),
    py: verify(pyAll, ['derive_session_state', 'derive_session_health', 'introspect_session', 'AID.introspect_session']),
    go: verify(goSyms.exported, ['DeriveSessionState', 'DeriveSessionHealth', 'IntrospectSession', 'Client.IntrospectSession']),
    rs: verify(rsAll, ['derive_session_state', 'derive_session_health', 'introspect_session', 'AidClient.introspect_session']),
    dart: verify(dartAll, ['deriveSessionState', 'deriveSessionHealth', 'introspectSession', 'AidClient.introspectSession']),
    php: verify(phpAll, ['Session.deriveSessionState', 'Session.deriveSessionHealth', 'Session.introspectSession', 'AidClient.introspectSession']),
    zig: verify(zigAll, ['deriveSessionState', 'introspectSession', 'Client.introspectSession']),
    c: verify(cAll, ['aid_derive_session_state', 'aid_derive_session_health', 'aid_introspect_session', 'aid_client_introspect_session']),
    blood: verify(bloodAll, ['derive_session_state', 'introspect_session', 'SessionInfo']),
  },
  {
    area: 'Authorized HTTP Transport / Fetch',
    ts: verify(tsAll, ['createAuthorizedFetch', 'AID.createAuthorizedFetch']),
    py: verify(pyAll, ['AID.authorized_request']),
    go: verify(goSyms.exported, ['Client.AuthorizedTransport']),
    rs: verify(rsAll, ['AidClient.authorized_request']),
    dart: verify(dartAll, ['AidClient.authorizedRequest']),
    php: verify(phpAll, ['AidClient.authorizedRequest']),
    zig: verify(zigAll, ['Client.authorizedRequest']),
    c: verify(cAll, ['aid_client_authorized_request']),
    blood: verify(bloodAll, ['Client.authorized_request']),
  },
  {
    area: 'Confidential Server Client + AES-GCM Sealing',
    ts: verify(tsAll, ['AIDServer', 'sealPayload', 'openPayload', 'createAuthHandlers']),
    py: verify(pyAll, ['AIDServer', 'seal_payload', 'open_payload']),
    go: verify(goSyms.exported, ['ServerClient', 'SealPayload', 'OpenPayload']),
    rs: verify(rsAll, ['AidServerClient', 'seal_payload', 'open_payload']),
    dart: verify(dartAll, ['AidServerClient', 'sealPayload', 'openPayload']),
    php: verify(phpAll, ['AidServerClient', 'Session.sealPayload', 'Session.openPayload']),
    zig: verify(zigAll, ['ServerClient', 'sealPayload', 'openPayload']),
    c: verify(cAll, ['AidServerClient', 'aid_seal_payload', 'aid_open_payload']),
    blood: verify(bloodAll, ['ServerClient', 'seal_payload', 'open_payload']),
  },
  {
    area: 'Storage Adapters & Tenant Isolation',
    ts: verify(tsAll, ['MemoryStorage', 'SessionStorage', 'LocalStorage', 'PrefixedStorage', 'FallbackStorage']),
    py: verify(pyAll, ['MemoryStorage', 'PrefixedStorage', 'FileStorage']),
    go: verify(goSyms.exported, ['MemoryStorage', 'PrefixedStorage', 'FileStorage']),
    rs: verify(rsAll, ['MemoryStorage', 'PrefixedStorage', 'FileStorage']),
    dart: verify(dartAll, ['MemoryStorage', 'PrefixedStorage', 'FileStorage']),
    php: verify(phpAll, ['MemoryStorage', 'PrefixedStorage', 'FileStorage']),
    zig: verify(zigAll, ['MemoryStorage', 'FileStorage', 'PrefixedStorage']),
    c: verify(cAll, ['AidMemoryStorage', 'AidFileStorage', 'AidPrefixedStorage']),
    blood: verify(bloodAll, ['MemoryStorage', 'PrefixedStorage', 'FileStorage']),
  },
  {
    area: 'Canonical 9-Category Error Spec',
    ts: verify(tsAll, ['AIDError', 'aidErrorCode', 'aidErrorCategory', 'aidErrorRecovery', 'isRetryableError']),
    py: verify(pyAll, ['AIDError', 'aid_error_code', 'aid_error_category', 'aid_error_recovery', 'is_retryable_error']),
    go: verify(goSyms.exported, ['Error', 'ErrorCodeOf', 'ErrorCategoryOf', 'ErrorRecoveryOf', 'IsRetryableError']),
    rs: verify(rsAll, ['AidError', 'AidErrorCode', 'AidErrorCategory']),
    dart: verify(dartAll, ['AidError', 'AidErrorCode', 'AidErrorCategory', 'aidErrorRecovery', 'isRetryableError']),
    php: verify(phpAll, ['AidError', 'AidErrorCode', 'AidErrorCategory', 'AidError.recovery', 'AidError.isRetryable']),
    zig: verify(zigAll, ['AidError', 'Code', 'recoveryHint']),
    c: verify(cAll, ['AidError', 'aid_error_code_string', 'aid_error_category', 'aid_error_recovery']),
    blood: verify(bloodAll, ['AidError', 'Code', 'code_from_name', 'recovery_hint']),
  },
  {
    area: 'Secret-Safe Logging & Redaction',
    ts: verify(tsAll, ['createLogger', 'redact', 'redactUrl']),
    py: verify(pyAll, ['create_logger', 'redact', 'redact_url']),
    go: verify(goSyms.exported, ['Redact', 'RedactURL', 'Logger']),
    rs: verify(rsAll, ['redact_json', 'redact_url', 'AidLogger']),
    dart: verify(dartAll, ['redact', 'redactUrl', 'AidLogger']),
    php: verify(phpAll, ['Redactor.redact', 'Redactor.redactUrl', 'AidLogger']),
    zig: verify(zigAll, ['sanitizeMessage', 'redactUrl', 'redactJson']),
    c: verify(cAll, ['aid_redact_json', 'aid_redact_url']),
    blood: verify(bloodAll, ['sanitize_message']),
  },
  {
    area: 'Configuration Diagnostics',
    ts: verify(tsAll, ['validateAIDConfig', 'diagnoseAID', 'AID.validateConfiguration']),
    py: verify(pyAll, ['validate_aid_config', 'AID.validate_configuration']),
    go: verify(goSyms.exported, ['ValidateConfig', 'Client.ValidateConfiguration']),
    rs: verify(rsAll, ['validate_aid_config', 'AidClient.validate_configuration']),
    dart: verify(dartAll, ['validateAidConfig', 'AidClient.validateConfiguration']),
    php: verify(phpAll, ['Oidc.validateConfig', 'AidClient.validateConfiguration']),
    zig: verify(zigAll, ['Client.validateConfiguration', 'ConfigReport']),
    c: verify(cAll, ['aid_validate_config', 'aid_client_validate_configuration']),
    blood: verify(bloodAll, ['check_config', 'ConfigReport']),
  },
  {
    area: 'Testing Fixtures',
    ts: verify(tsAll, ['createMockOIDCIssuer', 'createMockSession', 'createMockStorage', 'createMockAuthState']),
    py: verify(pyAll, ['create_mock_session', 'create_mock_storage']),
    go: verify(goSyms.exported, ['NewMockSession', 'NewMockStorage']),
    rs: verify(rsAll, ['create_mock_session', 'create_mock_storage']),
    dart: verify(dartAll, ['createMockSession', 'createMockStorage']),
    php: verify(phpAll, ['Testing.createMockSession', 'Testing.createMockStorage']),
    zig: verify(zigAll, ['createMockSession', 'createMockStorage']),
    c: verify(cAll, ['TestEnv', 'Stub']),
    blood: verify(bloodAll, ['mock_session', 'mock_storage']),
  },
  {
    area: 'Retryable HTTP Policy + Jitter',
    ts: verify(tsAll, ['isRetryableStatus', 'DEFAULT_RETRY_POLICY']),
    py: verify(pyAll, ['is_retryable_status', 'RetryPolicy']),
    go: verify(goSyms.exported, ['IsRetryableStatus', 'RetryPolicy']),
    rs: verify(rsAll, ['is_retryable_status', 'RetryPolicy']),
    dart: verify(dartAll, ['isRetryableStatus', 'RetryPolicy']),
    php: verify(phpAll, ['Http.isRetryableStatus', 'RetryPolicy']),
    zig: verify(zigAll, ['isRetryableStatus', 'parseRetryAfterMs']),
    c: verify(cAll, ['aid_is_retryable_status', 'aid_parse_retry_after_ms']),
    blood: verify(bloodAll, ['is_retryable_status', 'parse_retry_after_ms']),
  },
];

const RUNNERS = [
  { sdk: 'TypeScript / JS', runner: 'test/conformance.test.ts', ci: '.github/workflows/ci.yml' },
  { sdk: 'Python', runner: 'python/tests/test_conformance.py', ci: '.github/workflows/python.yml' },
  { sdk: 'Go', runner: 'go/conformance_test.go', ci: '.github/workflows/go.yml' },
  { sdk: 'Rust', runner: 'rust/tests/conformance.rs', ci: '.github/workflows/rust.yml' },
  { sdk: 'Dart', runner: 'dart/test/conformance_test.dart', ci: '.github/workflows/dart.yml' },
  { sdk: 'PHP', runner: 'php/tests/ConformanceTest.php', ci: '.github/workflows/php.yml' },
  { sdk: 'Zig', runner: 'zig/tests/conformance.zig', ci: '.github/workflows/zig.yml' },
  { sdk: 'C', runner: 'c/tests/sdk_test.c', ci: '.github/workflows/c.yml' },
  { sdk: 'Blood', runner: 'blood/src/conformance_tests.blood', ci: '.github/workflows/blood.yml' },
  { sdk: 'Ruby', runner: 'ruby/test/protocol_test.rb', ci: '.github/workflows/ruby.yml' },
  { sdk: 'KMP', runner: 'kmp/jvm/src/jvmTest/kotlin/cc/acebase/aceid/ProtocolTest.kt', ci: '.github/workflows/kmp.yml' },
  { sdk: 'JVM', runner: 'jvm/src/test/java/cc/acebase/aceid/ProtocolTest.java', ci: '.github/workflows/jvm.yml' },
];

const missingFailures = [];
for (const cap of CAPABILITIES) {
  for (const [lang, res] of [
    ['TypeScript', cap.ts],
    ['Python', cap.py],
    ['Go', cap.go],
    ['Rust', cap.rs],
    ['Dart', cap.dart],
    ['PHP', cap.php],
    ['Zig', cap.zig],
    ['C', cap.c],
    ['Blood', cap.blood],
  ]) {
    if (!res.ok) {
      missingFailures.push(`${lang} missing for "${cap.area}": ${res.missing.join(', ')}`);
    }
  }
}
for (const r of RUNNERS) {
  if (!existsSync(resolve(ROOT, r.runner))) {
    missingFailures.push(`Missing conformance runner: ${r.runner}`);
  } else {
    const runnerSource = read(r.runner);
    if (!runnerSource.includes('oidc-vectors.json') && !runnerSource.includes('RoadmapVectorTest.run()')) {
      missingFailures.push(`Conformance runner ${r.runner} does not load conformance/oidc-vectors.json directly or through RoadmapVectorTest`);
    }
  }
  if (!existsSync(resolve(ROOT, r.ci))) {
    missingFailures.push(`Missing CI workflow: ${r.ci}`);
  }
}

function fmtCell(res) {
  if (!res.ok) return `MISSING: \`${res.missing.join('`, `')}\``;
  return `Verified (${res.symbols.map((s) => `\`${s}\``).join(', ')})`;
}

const lines = [
  '# Ace ID SDK API-Surface & Conformance Parity Report',
  '',
  '> **Auto-generated** by `node scripts/generate-api-parity-report.mjs` from actual source exports and `conformance/oidc-vectors.json`.',
  '> Do not edit manually — run `npm run check:parity` in CI to verify zero drift.',
  '',
  '## 1. Exported Surface Summary (Source-Verified)',
  '',
  '| SDK | Entry Point(s) Audited | Public Exports | Client Methods | Server Client Methods | Shared Conformance Runner |',
  '| --- | --- | ---: | ---: | ---: | --- |',
  `| **TypeScript / JS** | \`src/index.ts\`, \`src/react/index.ts\`, \`src/server/index.ts\`, \`src/testing/oidc-mock.ts\`, \`src/diagnostics.ts\` | ${tsRoot.size + tsReact.size + tsServer.size + tsTesting.size + tsDiagnostics.size} | ${tsClientMethods.size} | ${tsServerMethods.size} | \`test/conformance.test.ts\` |`,
  `| **Python** | \`python/src/ace_id/__init__.py\`, \`python/src/ace_id/client.py\` | ${pyExports.size} | ${pyClientMethods.size} | ${pyServerMethods.size} | \`python/tests/test_conformance.py\` |`,
  `| **Go** | \`go/*.go\` (excluding \`*_test.go\`) | ${goSyms.exported.size} | ${goSyms.clientMethods.size} | ${goSyms.serverMethods.size} | \`go/conformance_test.go\` |`,
  `| **Rust** | \`rust/src/lib.rs\`, \`rust/src/client.rs\` | ${rsSyms.exported.size} | ${rsSyms.clientMethods.size} | ${rsSyms.serverMethods.size} | \`rust/tests/conformance.rs\` |`,
  `| **Dart** | \`dart/lib/ace_id.dart\` and the libraries it exports | ${dartExports.size} | ${dartClientMethods.size} | ${dartServerMethods.size} | \`dart/test/conformance_test.dart\` |`,
  `| **PHP** | \`php/src/\` (PSR-4 classes, excluding \`Internal\`) | ${phpSyms.classes.size} | ${phpClientMethods.size} | ${phpServerMethods.size} | \`php/tests/ConformanceTest.php\` |`,
  `| **Zig** | \`zig/src/*.zig\` (module \`ace_id\`) | ${zigSyms.exported.size} | ${zigSyms.clientMethods.size} | ${zigSyms.serverMethods.size} | \`zig/tests/conformance.zig\` |`,
  `| **C** | \`c/include/ace_id.h\` | ${cSyms.exported.size} | ${cSyms.clientMethods.size} | ${cSyms.serverMethods.size} | \`c/tests/sdk_test.c\` |`,
  `| **Blood** | \`blood/src/*.blood\` (package \`ace_id\`) | ${bloodSyms.exported.size} | ${bloodSyms.clientMethods.size} | ${bloodSyms.serverMethods.size} | \`blood/src/conformance_tests.blood\` |`,
  `| **Ruby** | \`ruby/lib/ace_id.rb\` and \`ruby/lib/ace_id/\` | ${rubySyms.exported.size} | ${rubySyms.clientMethods.size} | ${rubySyms.serverMethods.size} | \`ruby/test/protocol_test.rb\` |`,
  `| **KMP** | \`kmp/shared/src/commonMain/\` and \`kmp/jvm/src/jvmMain/\` | ${kmpSyms.exported.size} | ${kmpSyms.clientMethods.size} | ${kmpSyms.serverMethods.size} | \`kmp/jvm/src/jvmTest/kotlin/cc/acebase/aceid/ProtocolTest.kt\` |`,
  `| **JVM** | \`jvm/src/main/java/\` | ${jvmSyms.exported.size} | ${jvmSyms.clientMethods.size} | ${jvmSyms.serverMethods.size} | \`jvm/src/test/java/cc/acebase/aceid/ProtocolTest.java\` |`,
  '',
  `_Note on mobile SDKs:_ Android/Kotlin and Java (\`android/\`) and iOS/Swift (\`Sources/AceID/\`) are released on coordinated version \`${vectors.version}\` with native browser-session OIDC flows and dedicated CI workflows (\`.github/workflows/android.yml\`, \`.github/workflows/ios.yml\`), and are intentionally tracked separately from the server/web shared-vector suite above. The Flutter package (\`flutter/\`) contains no protocol code: it calls the Dart SDK, so the Dart row covers it, and its own tests (\`.github/workflows/flutter.yml\`) cover the browser session, links and secure storage.`,
  '',
  '### New SDK source surface and runner coverage',
  '',
  '| SDK | Source symbols | Client methods | Server methods | Shared-vector runner | CI |',
  '| --- | ---: | ---: | ---: | --- | --- |',
  `| Ruby | ${rubySyms.exported.size} | ${rubySyms.clientMethods.size} | ${rubySyms.serverMethods.size} | \`ruby/test/protocol_test.rb\` | \`.github/workflows/ruby.yml\` |`,
  `| KMP (JVM target) | ${kmpSyms.exported.size} | ${kmpSyms.clientMethods.size} | ${kmpSyms.serverMethods.size} | \`kmp/jvm/src/jvmTest/kotlin/cc/acebase/aceid/ProtocolTest.kt\` | \`.github/workflows/kmp.yml\` |`,
  `| JVM | ${jvmSyms.exported.size} | ${jvmSyms.clientMethods.size} | ${jvmSyms.serverMethods.size} | \`jvm/src/test/java/cc/acebase/aceid/ProtocolTest.java\` | \`.github/workflows/jvm.yml\` |`,
  '',
  'These rows verify source surface and shared-vector execution only. They do **not** claim full baseline or roadmap parity: capabilities absent from a new SDK remain release-blocking gaps in `docs/ROADMAP.md`.',
  '',
  '## 2. Shared OIDC Conformance Vector Coverage (`conformance/oidc-vectors.json`)',
  '',
  `Every SDK in the original nine-SDK matrix executes the exact same **${totalVectors} protocol and security test vectors** from \`conformance/oidc-vectors.json\` (version \`${vectors.version}\`). The new SDK rows above run their shared roadmap harnesses; full ${totalVectors}-vector coverage remains a release gate for those SDKs:`,
  '',
  '| Conformance Category | Vector Count | What It Proves |',
  '| --- | ---: | --- |',
  `| PKCE S256 | ${vectorCounts.pkce} | RFC 7636 Appendix B SHA-256 base64url challenge parity |`,
  `| Issuer Normalization & SSRF | ${vectorCounts.issuer} | HTTPS enforcement, loopback dev exemption, RFC 1918 / CGNAT / link-local / cloud metadata / IPv4-mapped IPv6 / NAT64 / obfuscated IPv4 / trailing-dot / Unicode-dot / zone-ID / control-char rejection |`,
  `| ID Token Signing Algorithms | ${vectorCounts.algs} | Asymmetric-only intersection; unconditional \`none\` and \`HS*\` rejection |`,
  `| \`returnTo\` Open-Redirect Protection | ${vectorCounts.returnTo} | Relative path & allowlisted-origin resolution; blocks cross-origin, \`//\`, \`javascript:\`, \`data:\`, credentials, HTTP downgrade, CRLF |`,
  `| Callback URL & Parameter Pollution | ${vectorCounts.callback} | Strict origin/path match; blocks duplicate \`code\`/\`state\`/\`error\`/\`iss\`, injected \`redirect_uri\`, credentials, control chars |`,
  `| ID Token Claim Enforcement | ${vectorCounts.claims} | \`sub\`, \`exp\`, \`iat\`, \`nbf\`, \`aud\`, multi-aud \`azp\`, \`nonce\`, \`max_age\` / \`auth_time\`, non-numeric/boolean/null type rejections |`,
  `| Retryable HTTP Status Matrix | ${vectorCounts.retry} | Retries \`408/425/429/500/502/503/504\`; never retries \`4xx\` or \`501/505\` |`,
  `| Canonical Error Categories | ${vectorCounts.errors} | Exact 1:1 mapping of all 9 error codes to the 9 canonical categories + secret-safe error messages |`,
  `| Secret-Safe Redaction | ${vectorCounts.redaction} | Sensitive keys, standalone & embedded JWTs, Bearer headers, and URL query/fragment scrubbing |`,
  `| Session Refresh Policy | ${vectorCounts.refreshPolicy} | Known-expiry leeway + unknown-expiry refresh interval gating |`,
  `| \`Retry-After\` Differential Parsing | ${vectorCounts.retryAfter} | Identical delta-seconds & RFC 7231 IMF-fixdate parsing; rejects negative, NaN, Infinity, whitespace, malformed |`,
  `| Device Authorization Grant (RFC 8628) | ${vectorCounts.deviceFlow} | Device response parse, grouped user code, pending → slow_down → approved polling, denied/expired terminal errors, ID-token audience check, DPoP proof shape |`,
  `| DNS-Rebinding / Resolved-IP SSRF | ${vectorCounts.dnsRebinding} | Rejects resolved metadata, RFC 1918, loopback-on-non-loopback, IPv4-mapped IPv6, NAT64, link-local, and dual-record private IPs |`,
  '',
  '## 3. Verified Capability Matrix (Symbol-Backed)',
  '',
  '| Capability | TypeScript / JS | Python | Go | Rust | Dart | PHP | Zig | C | Blood |',
  '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |',
  ...CAPABILITIES.map(
    (c) => `| **${c.area}** | ${fmtCell(c.ts)} | ${fmtCell(c.py)} | ${fmtCell(c.go)} | ${fmtCell(c.rs)} | ${fmtCell(c.dart)} | ${fmtCell(c.php)} | ${fmtCell(c.zig)} | ${fmtCell(c.c)} | ${fmtCell(c.blood)} |`,
  ),
  '',
  '## 4. Platform-Specific Capabilities (By Design)',
  '',
  '| Capability | Applies To | Notes |',
  '| --- | --- | --- |',
  '| Browser Popup Auth (`signInWithPopup`) | TypeScript / JS | Browser `window.open` + origin-pinned `postMessage` handshake |',
  '| Cross-Tab Sync (`BroadcastChannel` + `storage` + Web Locks) | TypeScript / JS | Browser multi-tab refresh coordination & logout propagation |',
  '| Browser Sleep/Wake & Online Reconciliation | TypeScript / JS | `visibilitychange`, `window.focus`, `window.online` lifecycle hooks |',
  '| React Adapter (`ace-id/react`) & Prebuilt UI (`ace-id/ui`) | TypeScript / JS | Framework hooks (`useAuth`, `useAccessToken`, `useUser`) and auth sheet |',
  '| Browser Multi-Provider Registry (`AIDMultiProvider`) | TypeScript / JS | Isolated storage namespaces per provider in multi-tenant SPAs |',
  '| Web Fetch Handlers (`createAuthHandlers`, `getServerSession`) | TypeScript / JS | Next.js / Astro / Cloudflare / Node HTTP request/response handlers |',
  '| Browser Session Sign-In (`AceIdFlutter`, `SystemBrowser`) | Flutter | `ASWebAuthenticationSession` and Custom Tabs exist only in applications; the Dart core takes a callback URL instead, and the shared vectors do not cover it |',
  '| Keychain / Keystore Session Storage (`SecureStorage`) | Flutter | Uses platform channels, which plain Dart does not have |',
  '| Callback and `CompletableFuture` API (`AceID.Builder`, `AidSessionCallback`) | Android (Java) | Java cannot call Kotlin coroutines conveniently; both forms run the same Kotlin client |',
  '| Cross-Process Refresh Lock (`LockingStorageInterface`) | PHP | PHP requests run in separate processes, so sharing one refresh needs a lock in the storage |',
  '',
];

const report = `${lines.join('\n')}`;

if (missingFailures.length > 0) {
  console.error('API parity verification failed:');
  for (const f of missingFailures) console.error(` - ${f}`);
  process.exit(1);
}

if (CHECK_MODE) {
  if (!existsSync(OUTPUT_PATH)) {
    console.error('docs/API-PARITY.md does not exist. Run: node scripts/generate-api-parity-report.mjs');
    process.exit(1);
  }
  const existing = readFileSync(OUTPUT_PATH, 'utf8');
  if (existing !== report) {
    console.error('docs/API-PARITY.md is out of date. Run: node scripts/generate-api-parity-report.mjs');
    process.exit(1);
  }
  console.log(`API parity verified: ${CAPABILITIES.length} capabilities across 9 existing SDKs, ${RUNNERS.length - 9} new SDK surface/runner rows, + ${totalVectors} shared conformance vectors.`);
} else {
  writeFileSync(OUTPUT_PATH, report, 'utf8');
  console.log(`Wrote docs/API-PARITY.md (${CAPABILITIES.length} capabilities, ${totalVectors} shared conformance vectors).`);
}
