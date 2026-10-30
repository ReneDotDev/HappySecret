import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { once } from 'node:events';
import { encryptSecret, decodeKey, fromBase64, additionalData } from '../client/crypto.mjs';
import { createDecipheriv } from 'node:crypto';

const binary = resolve('dist', process.platform === 'win32' ? 'happysecret.exe' : 'happysecret');
function runNpx(args, input, cwd) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.platform === 'win32' ? 'npx.cmd' : 'npx', ['--yes', '--cache', join(cwd, 'npm-cache'), ...args], {
      cwd, env: { ...process.env, npm_config_update_notifier: 'false', npm_config_audit: 'false', npm_config_fund: 'false' },
      stdio: ['pipe', 'pipe', 'pipe'], timeout: 60000,
    });
    let stdout = '', stderr = '';
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.on('error', reject);
    child.on('close', code => resolve({ code, stdout, stderr }));
    child.stdin.end(input);
  });
}

test('a standalone binary serves an npx package that creates and reveals secrets', { timeout: 120000 }, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'happysecret-e2e-'));
  let server;
  t.after(async () => {
    if (server && server.exitCode === null) { server.kill('SIGTERM'); await once(server, 'exit'); }
    await rm(dir, { recursive: true, force: true });
  });
  // Start outside the checkout to prove there are no runtime source-file dependencies.
  server = spawn(binary, ['-addr', '127.0.0.1:0', '-data', join(dir, 'data')], { cwd: dir, stdio: ['ignore', 'ignore', 'pipe'] });
  const origin = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Server startup timed out')), 10000);
    server.on('error', err => { clearTimeout(timeout); reject(err); });
    server.stderr.on('data', data => {
      const match = /listening on (127\.0\.0\.1:\d+)/.exec(data.toString());
      if (match) { clearTimeout(timeout); resolve(`http://${match[1]}`); }
    });
    server.once('exit', code => { clearTimeout(timeout); reject(new Error(`Server exited: ${code}`)); });
  });
  const page = await fetch(origin);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /Create secret link/);
  const { packagePath } = await (await fetch(origin + '/client.json')).json();
  const prefix = [`--package=${origin}${packagePath}`, 'happysecret'];
  const plaintext = 'Test password 🔐\nwith a second line\n';
  const created = await runNpx([...prefix, 'create', '--server', origin, '--expires', '1h', '--views', '1'], plaintext, dir);
  assert.equal(created.code, 0, created.stderr);
  const link = created.stdout.trim();
  assert.match(link, /^http:\/\/127\.0\.0\.1:\d+\/s\/[a-f0-9]{64}#[A-Za-z0-9_-]{43}$/);
  assert.equal(created.stdout.includes(plaintext), false);
  assert.equal((await fetch(link)).status, 200); // Opening alone must not use the view.
  const received = await runNpx([...prefix, 'get', link], undefined, dir);
  assert.equal(received.code, 0, received.stderr);
  assert.equal(received.stdout, plaintext);
  const spent = await runNpx([...prefix, 'get', link], undefined, dir);
  assert.equal(spent.code, 1);
  assert.match(spent.stderr, /410/);
  assert.equal(spent.stdout, '');

  // Validate the fragment before POST: an invalid key must not burn a valid secret.
  const secret = await encryptSecret('browser-compatible', { expiresAt: new Date(Date.now() + 60000).toISOString(), maxViews: 1 });
  const endpoint = `${origin}/api/v1/secrets/${secret.id}`;
  assert.equal((await fetch(endpoint, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(secret.envelope) })).status, 201);
  const canonical = secret.key;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const invalid = canonical.slice(0, -1) + alphabet[alphabet.indexOf(canonical.at(-1)) + 1];
  const rejected = await runNpx([...prefix, 'get', `${origin}/s/${secret.id}#${invalid}`], undefined, dir);
  assert.equal(rejected.code, 1);
  assert.match(rejected.stderr, /invalid/);
  const response = await fetch(endpoint + '/consume', { method: 'POST' });
  assert.equal(response.status, 200);
  const envelope = await response.json();
  const packed = fromBase64(envelope.ciphertext);
  const decipher = createDecipheriv('aes-256-gcm', decodeKey(canonical), fromBase64(envelope.nonce));
  decipher.setAAD(additionalData(secret.id, envelope)); decipher.setAuthTag(packed.slice(-16));
  assert.equal(Buffer.concat([decipher.update(packed.slice(0, -16)), decipher.final()]).toString(), 'browser-compatible');
  const record = await readFile(join(dir, 'data', `${secret.id}.json`), 'utf8');
  assert.equal(record.includes(envelope.ciphertext), false);
});
