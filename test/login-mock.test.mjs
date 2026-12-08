import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const cli = fileURLToPath(new URL('../' + pkg.bin['tag-jwt-verify'], import.meta.url));
const invoke = (...args) => spawnSync(process.execPath, [cli, ...args], {
  env: { TAG_IDENTITY: 'sensitive-fixture' }, input: 'sensitive-fixture', encoding: 'utf8', timeout: 5000,
});

test('protected commands prompt for login, which fails repeatably', () => {
  for (const args of [[], ['--aud', 'demo'], ['verify', '--aud', 'demo'], ['parse', '--stdin'], ['decode'], ['env'], ['jwks']]) {
    const result = invoke(...args);
    assert.equal(result.status, 2);
    assert.equal(result.stdout, '');
    const body = JSON.parse(result.stderr);
    assert.equal(body.error, 'AUTH_REQUIRED');
    assert.equal(body.login_command, 'tag-jwt-verify login');
    assert.ok(!result.stderr.includes('sensitive-fixture'));
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    const login = invoke('login');
    assert.equal(login.status, 1);
    assert.equal(login.stdout, '');
    assert.equal(JSON.parse(login.stderr).error, 'LOGIN_FAILED');
  }
  assert.equal(JSON.parse(invoke('verify').stderr).error, 'AUTH_REQUIRED');
});

test('help and version work in the mock edition', () => {
  assert.equal(invoke('--version').stdout.trim(), pkg.version);
  for (const args of [['help', 'login'], ['login', '--help'], ['verify', '--help']]) {
    const result = invoke(...args);
    assert.equal(result.status, 0);
    assert.ok(result.stdout.includes('tag-jwt-verify'));
  }
  assert.equal(JSON.parse(invoke('login', 'extra').stderr).error, 'INVALID_ARGUMENTS');
});
