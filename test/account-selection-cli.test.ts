import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ACCOUNT_A = 'account_alpha_01'
const ACCOUNT_B = 'account_beta_02'

interface AccountFixture {
  name: string
  directory: string
  message: string
  contact: string
  messageSalt: string
  contactSalt: string
  messageKey: string
  contactKey: string
}

/** Runs the real CLI with synthetic files and a connection recorder. */
function fixture(singleAccount = false) {
  const directory = mkdtempSync(join(tmpdir(), 'weflow-account-cli-'))
  const dataRoot = join(directory, 'data')
  const home = join(directory, 'home')
  const configDir = join(home, '.weflow-cli')
  const configFile = join(configDir, 'config.json')
  const traceFile = join(directory, 'trace.json')
  const shimFile = join(directory, 'preload.mjs')
  mkdirSync(configDir, { recursive: true })
  mkdirSync(join(directory, 'temp'))

  function account(name: string, saltByte: number): AccountFixture {
    const accountDirectory = join(dataRoot, name)
    const message = join(accountDirectory, 'db_storage', 'message', 'message_0.db')
    const contact = join(accountDirectory, 'db_storage', 'contact', 'contact.db')
    const messageSalt = Buffer.alloc(16, saltByte).toString('hex')
    const contactSalt = Buffer.alloc(16, saltByte + 1).toString('hex')
    for (const [file, salt] of [[message, messageSalt], [contact, contactSalt]]) {
      mkdirSync(dirname(file), { recursive: true })
      const page = Buffer.alloc(4096)
      Buffer.from(salt, 'hex').copy(page)
      writeFileSync(file, page)
    }
    return {
      name, directory: accountDirectory, message, contact, messageSalt, contactSalt,
      messageKey: Buffer.alloc(32, saltByte + 2).toString('hex'),
      contactKey: Buffer.alloc(32, saltByte + 3).toString('hex'),
    }
  }
  const first = account(ACCOUNT_A, 16)
  const second = singleAccount ? undefined : account(ACCOUNT_B, 32)
  const keys: Record<string, string> = {}
  for (const entry of [first, second].filter((entry): entry is AccountFixture => Boolean(entry))) {
    keys[entry.messageSalt] = entry.messageKey
    keys[entry.contactSalt] = entry.contactKey
  }
  const initial = {
    dbPath: dataRoot, wxid: first.name, dataVersion: '4.x', dbKeyMap: JSON.stringify(keys),
    ntDbPath: first.message, ntKey: first.messageKey, ntSalt: first.messageSalt,
    contactDbPath: first.contact, contactKey: first.contactKey, contactSalt: first.contactSalt,
    decryptKey: 'synthetic-old-passphrase',
    snsDbPath: join(first.directory, 'db_storage', 'sns', 'sns.db'), snsKey: 'synthetic-old-sns', snsSalt: 'synthetic-old-salt',
    favDbPath: join(first.directory, 'db_storage', 'favorite', 'favorite.db'), favKey: 'synthetic-old-favorite',
    favPassphrase: 'synthetic-old-favorite-passphrase',
    assistantPrivacy: 'strict', aiApiKey: 'synthetic-ai-placeholder',
  }
  writeFileSync(configFile, JSON.stringify(initial))

  const moduleUrl = (relative: string) => JSON.stringify(pathToFileURL(join(ROOT, relative)).href)
  writeFileSync(shimFile, `
import { writeFileSync } from 'node:fs';
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { configService } from ${moduleUrl('src/services/configService.ts')};
import { keyService } from ${moduleUrl('src/core/keyService.ts')};
import { chatService } from ${moduleUrl('src/services/chatService.ts')};

const trace = { connections: [], writes: [], unexpectedOperations: [], detected: 0 };
const fields = ['dbPath', 'wxid', 'dataVersion', 'ntDbPath', 'ntKey', 'ntSalt',
  'contactDbPath', 'contactKey', 'contactSalt', 'decryptKey', 'snsDbPath', 'snsKey',
  'favDbPath', 'favKey', 'favPassphrase', 'dbKeyMap', 'assistantPrivacy', 'aiApiKey'];
const snapshot = () => Object.fromEntries(fields.map(field => [field, configService.get(field)]));
const originalSet = configService.set.bind(configService);
configService.set = (field, value, ...options) => { trace.writes.push(field); originalSet(field, value, ...options); };
chatService.connect = async () => {
  trace.connections.push(snapshot());
  return { success: true };
};
keyService.detectWeChatVersion = async () => { trace.detected++; return '4.x'; };
const block = name => (...args) => {
  trace.unexpectedOperations.push(name);
  throw new Error('Unexpected external operation in account-selection fixture');
};
for (const name of Object.getOwnPropertyNames(Object.getPrototypeOf(keyService))) {
  if (/extract|capture/i.test(name)) keyService[name] = block(name);
}
for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync']) {
  childProcess[name] = block(name);
}
syncBuiltinESMExports();
// Skip native client discovery on every host. The version service above is the
// only client observation needed for these configuration-routing tests.
Object.defineProperty(process, 'platform', { value: process.env.WEFLOW_ACCOUNT_TEST_PLATFORM || 'freebsd' });
process.on('exit', () => writeFileSync(process.env.WEFLOW_ACCOUNT_TEST_TRACE,
  JSON.stringify({ ...trace, final: snapshot() })));
`)

  function run(args: string[], overrides: Record<string, unknown> = {}, platform = 'freebsd') {
    writeFileSync(configFile, JSON.stringify({ ...initial, ...overrides }))
    const before = readFileSync(configFile, 'utf8')
    const env = { ...process.env }
    for (const name of Object.keys(env)) {
      if (/^(WEFLOW_|WX_|WEREAD_|NODE_OPTIONS$)/.test(name)) delete env[name]
    }
    Object.assign(env, {
      HOME: home, USERPROFILE: home, APPDATA: home, LOCALAPPDATA: home,
      TMPDIR: join(directory, 'temp'), TEMP: join(directory, 'temp'), TMP: join(directory, 'temp'),
      WEFLOW_ACCOUNT_TEST_TRACE: traceFile, WEFLOW_ACCOUNT_TEST_PLATFORM: platform,
    })
    const result = spawnSync(process.execPath, [
      '--import', 'tsx', '--import', pathToFileURL(shimFile).href,
      join(ROOT, 'bin', 'weflow-cli.ts'), ...args,
    ], { cwd: ROOT, env, encoding: 'utf8', timeout: 30_000 })
    assert.equal(result.error, undefined, result.error?.message)
    let trace: any
    try { trace = JSON.parse(readFileSync(traceFile, 'utf8')) }
    catch { assert.fail(`Fixture did not record CLI exit\n${result.stdout}\n${result.stderr}`) }
    assert.deepEqual(trace.unexpectedOperations, [], result.stdout + result.stderr)
    return { ...result, trace, before, after: readFileSync(configFile, 'utf8') }
  }
  return { directory, dataRoot, initial, first, second, keys, run, cleanup: () => rmSync(directory, { recursive: true, force: true }) }
}

function assertSelected(result: ReturnType<ReturnType<typeof fixture>['run']>, selected: AccountFixture) {
  assert.equal(result.status, 0, result.stdout + result.stderr)
  assert.equal(result.trace.connections.length, 1)
  const connection = result.trace.connections[0]
  assert.equal(connection.wxid, selected.name)
  assert.equal(connection.ntDbPath, selected.message)
  assert.equal(connection.ntKey, selected.messageKey)
  assert.equal(connection.ntSalt, selected.messageSalt)
  assert.equal(connection.contactDbPath, selected.contact)
  assert.equal(connection.contactKey, selected.contactKey)
}

test('init --account switches away from a usable previous account before connecting', () => {
  const f = fixture()
  try {
    const r = f.run(['init', '--account', ACCOUNT_B])
    assertSelected(r, f.second!)
    assert.equal(r.trace.detected, 1)
    assert.equal(r.trace.final.decryptKey, '')
    assert.equal(r.trace.final.snsDbPath, '')
    assert.equal(r.trace.final.favDbPath, '')
    assert.deepEqual(JSON.parse(r.trace.final.dbKeyMap), f.keys)
    assert.equal(r.trace.final.assistantPrivacy, 'strict')
    assert.equal(r.trace.final.aiApiKey, f.initial.aiApiKey)
  } finally { f.cleanup() }
})

test('default init restores missing message and contact paths using existing keys', () => {
  const f = fixture()
  try {
    const r = f.run(['init'], { ntDbPath: '', ntKey: '', ntSalt: '', contactDbPath: '', contactKey: '', contactSalt: '' })
    assertSelected(r, f.first)
    assert.equal(r.trace.detected, 0)
  } finally { f.cleanup() }
})

test('default init preserves a correct account when dbPath points directly at db_storage', () => {
  const f = fixture()
  try {
    const r = f.run(['init'], { dbPath: join(f.first.directory, 'db_storage') })
    assertSelected(r, f.first)
    assert.equal(r.trace.writes.includes('ntDbPath'), false)
    assert.equal(r.trace.writes.includes('ntKey'), false)
  } finally { f.cleanup() }
})

test('missing-key simulation can select another account without persisting any configuration changes', () => {
  const f = fixture()
  try {
    const r = f.run(['init', '--test-missing-keys', '--account', ACCOUNT_B])
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.equal(r.trace.connections.length, 0)
    assert.equal(r.trace.final.wxid, ACCOUNT_B)
    assert.equal(r.after, r.before)
  } finally { f.cleanup() }
})

test('multiple accounts with no selected wxid cannot reuse leftover database paths', () => {
  const f = fixture()
  try {
    const r = f.run(['init'], { wxid: '' })
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.equal(r.trace.connections.length, 0)
    assert.deepEqual(r.trace.writes, [])
    assert.equal(r.after, r.before)
  } finally { f.cleanup() }
})

for (const args of [['init'], ['init', '--account', ACCOUNT_B]]) {
  test(`${args.join(' ')} repairs a migrated configuration whose paths still point at another account`, () => {
    const f = fixture()
    try {
      const r = f.run(args, { wxid: ACCOUNT_B })
      assertSelected(r, f.second!)
      assert.equal(r.trace.final.snsDbPath, '')
      assert.equal(r.trace.final.favDbPath, '')
    } finally { f.cleanup() }
  })
}

for (const [singleAccount, account] of [[true, 'missing_account'], [false, 'account_']] as const) {
  test(`invalid explicit account ${account} leaves the existing configuration unchanged`, () => {
    const f = fixture(singleAccount)
    try {
      const r = f.run(['init', '--account', account])
      assert.equal(r.status, 1, r.stdout + r.stderr)
      assert.equal(r.trace.connections.length, 0)
      assert.deepEqual(r.trace.writes, [])
      assert.equal(r.after, r.before)
    } finally { f.cleanup() }
  })
}

test('an explicit account directory selects that account without --account', () => {
  const f = fixture()
  try { assertSelected(f.run(['init', '--path', f.second!.directory]), f.second!) }
  finally { f.cleanup() }
})

test('conflicting --path and --account fail before configuration writes', () => {
  const f = fixture()
  try {
    const r = f.run(['init', '--path', f.first.directory, '--account', ACCOUNT_B])
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.equal(r.trace.connections.length, 0)
    assert.deepEqual(r.trace.writes, [])
    assert.equal(r.after, r.before)
  } finally { f.cleanup() }
})

for (const options of [['--dry-run'], ['--dry-run', '--json'], ['--json']]) {
  test(`macOS scan ${options.join(' ')} cannot scan or update account configuration`, () => {
    const f = fixture()
    try {
      const r = f.run(['dbkey', '--scan-macos', '--save', '--account', ACCOUNT_B, ...options], {}, 'darwin')
      assert.equal(r.status, options.includes('--dry-run') ? 0 : 1, r.stdout + r.stderr)
      assert.deepEqual(r.trace.connections, [])
      assert.deepEqual(r.trace.writes, [])
      assert.equal(r.after, r.before)
      if (options.includes('--json')) {
        const body = JSON.parse(r.stdout)
        assert.equal(body.dryRun, options.includes('--dry-run'))
        if (!options.includes('--dry-run')) assert.equal(body.code, 'INTERACTIVE_REQUIRED')
        assert.equal('keys' in body, false)
      }
    } finally { f.cleanup() }
  })
}
