import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { once } from 'node:events';

const binary = resolve('dist', process.platform === 'win32' ? 'happysecret.exe' : 'happysecret');

function runNode(script, env, input) {
  return spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    input, encoding: 'utf8', env: { ...process.env, ...env }, timeout: 30000,
  });
}

test('llms.txt copy-paste commands post and receive secrets end-to-end', { timeout: 60000 }, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'happysecret-llms-'));
  let server;
  t.after(async () => {
    if (server && server.exitCode === null) { server.kill('SIGTERM'); await once(server, 'exit'); }
    await rm(dir, { recursive: true, force: true });
  });
  server = spawn(binary, ['-addr', '127.0.0.1:0', '-data', join(dir, 'data')], { cwd: dir, stdio: ['ignore', 'ignore', 'pipe'] });
  const origin = await new Promise((resolveOrigin, reject) => {
    const timeout = setTimeout(() => reject(new Error('Server startup timed out')), 10000);
    server.on('error', error => { clearTimeout(timeout); reject(error); });
    server.stderr.on('data', data => {
      const match = /listening on (127\.0\.0\.1:\d+)/.exec(data.toString());
      if (match) { clearTimeout(timeout); resolveOrigin(`http://${match[1]}`); }
    });
    server.once('exit', code => { clearTimeout(timeout); reject(new Error(`Server exited: ${code}`)); });
  });

  const doc = await (await fetch(origin + '/llms.txt')).text();
  assert.equal(await (await fetch(origin + '/llm.txt')).text(), doc);
  const nodeBlocks = [...doc.matchAll(/node --input-type=module -e '\n([\s\S]*?)\n'/g)].map(match => match[1]);
  const pythonBlocks = [...doc.matchAll(/python3 -c '\n([\s\S]*?)\n'/g)].map(match => match[1]);
  assert.equal(nodeBlocks.length, 2);
  assert.equal(pythonBlocks.length, 2);
  for (const block of [...nodeBlocks, ...pythonBlocks]) assert.equal(block.includes("'"), false, 'command block must survive single-quoted shell strings');

  // Python blocks are not executed here (the cryptography package is optional), but check syntax when python3 exists.
  for (const block of pythonBlocks) {
    const check = spawnSync('python3', ['-c', 'import sys; compile(sys.argv[1], "llms-block", "exec")', block], { encoding: 'utf8' });
    if (check.error?.code === 'ENOENT') break;
    assert.equal(check.status, 0, check.stderr);
  }

  const plaintext = 'Test password 🔐\nsecond line\n';
  const created = runNode(nodeBlocks[0], { ORIGIN: origin, EXPIRES: '1h', VIEWS: '1' }, plaintext);
  assert.equal(created.status, 0, created.stderr);
  const link = created.stdout.trim();
  assert.match(link, /^http:\/\/127\.0\.0\.1:\d+\/s\/[a-f0-9]{64}#[A-Za-z0-9_-]{43}$/);
  assert.equal(created.stdout.includes(plaintext), false);

  const id = /\/s\/([a-f0-9]{64})/.exec(link)[1];
  const record = await readFile(join(dir, 'data', `${id}.json`), 'utf8');
  assert.equal(record.includes(plaintext), false);
  assert.equal(record.includes(link.split('#')[1]), false);
  assert.equal((await fetch(link)).status, 200); // Opening alone must not use the view.

  const received = runNode(nodeBlocks[1], { HAPPYSECRET_LINK: link });
  assert.equal(received.status, 0, received.stderr);
  assert.equal(received.stdout, plaintext);

  const spent = runNode(nodeBlocks[1], { HAPPYSECRET_LINK: link });
  assert.notEqual(spent.status, 0);
  assert.equal(spent.stdout, '');
  assert.match(spent.stderr, /unavailable|410/i);

  // A malformed key must be rejected before POST /consume, leaving the view available.
  const second = runNode(nodeBlocks[0], { ORIGIN: origin }, 'still available');
  assert.equal(second.status, 0, second.stderr);
  const secondLink = second.stdout.trim();
  const prefix = secondLink.slice(0, -1);
  const last = secondLink.at(-1);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const noncanonical = [...'BCDEF'].find(char => char !== last);
  assert.ok(alphabet.indexOf(noncanonical) % 4 !== 0);
  const malformed = runNode(nodeBlocks[1], { HAPPYSECRET_LINK: prefix + noncanonical });
  assert.notEqual(malformed.status, 0);
  assert.match(malformed.stderr, /No view was used/);
  const stillThere = runNode(nodeBlocks[1], { HAPPYSECRET_LINK: secondLink });
  assert.equal(stillThere.status, 0, stillThere.stderr);
  assert.equal(stillThere.stdout, 'still available');
});
