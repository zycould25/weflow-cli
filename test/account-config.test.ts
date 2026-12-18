import test from 'node:test'
import assert from 'node:assert/strict'
import { buildAccountSelectionPatch } from '../src/utils/accountConfig.js'

const oldAccount = {
  dbPath: '/fixture/data', wxid: 'account-a', dataVersion: '4.x',
  decryptKey: 'old-passphrase', dbPath3x: '/fixture/legacy', decryptKey3x: 'old-legacy-key',
  ntDbPath: '/fixture/data/account-a/db_storage/message/message_0.db', ntKey: 'old-key', ntSalt: 'old-salt',
  contactDbPath: '/fixture/data/account-a/db_storage/contact/contact.db', contactKey: 'old-contact-key', contactSalt: 'old-contact-salt',
  snsDbPath: '/fixture/data/account-a/db_storage/sns/sns.db', snsKey: 'old-sns-key', snsSalt: 'old-sns-salt',
  favDbPath: '/fixture/data/account-a/db_storage/favorite/favorite.db', favKey: 'old-fav-key', favPassphrase: 'old-fav-passphrase',
  emoticonSeed: 'old-emoticon-seed',
  dbKeyMap: JSON.stringify({ 'synthetic-salt-a': 'synthetic-key-a', 'synthetic-salt-b': 'synthetic-key-b' }),
  aiApiKey: 'placeholder-ai-token', wechatOcToken: 'placeholder-channel-token',
  assistantPrivacy: 'strict', whitelist: ['contact-a'],
}

test('switching accounts clears every account database path and credential', () => {
  const patch = buildAccountSelectionPatch(oldAccount, '/fixture/data', 'account-b')
  const next = { ...oldAccount, ...patch }
  assert.equal(next.dbPath, '/fixture/data')
  assert.equal(next.wxid, 'account-b')
  assert.equal(next.dataVersion, '4.x')
  for (const field of [
    'decryptKey', 'dbPath3x', 'decryptKey3x', 'ntDbPath', 'ntKey', 'ntSalt',
    'contactDbPath', 'contactKey', 'contactSalt', 'snsDbPath', 'snsKey', 'snsSalt',
    'favDbPath', 'favKey', 'favPassphrase', 'emoticonSeed',
  ] as const) {
    assert.equal(next[field], '', field)
    assert.notEqual(oldAccount[field], '', `positive control for ${field}`)
  }
  assert.equal(next.dbKeyMap, oldAccount.dbKeyMap)
  assert.equal(next.aiApiKey, oldAccount.aiApiKey)
  assert.equal(next.wechatOcToken, oldAccount.wechatOcToken)
  assert.equal(next.assistantPrivacy, oldAccount.assistantPrivacy)
  assert.deepEqual(next.whitelist, oldAccount.whitelist)
  assert.equal('dbKeyMap' in patch, false)
})

test('moving the same account to another root clears previous database locations', () => {
  const patch = buildAccountSelectionPatch(oldAccount, '/fixture/moved', 'account-a')
  assert.equal(patch.ntDbPath, '')
  assert.equal(patch.ntKey, '')
  assert.equal(patch.contactDbPath, '')
  assert.equal(patch.dbPath, '/fixture/moved')
})

test('reusing the same selected account keeps valid configuration', () => {
  assert.deepEqual(buildAccountSelectionPatch(oldAccount, '/fixture/data', 'account-a'), {})
  assert.deepEqual(buildAccountSelectionPatch(oldAccount, '/fixture/data/', 'account-a'), {})
  assert.equal(oldAccount.ntKey, 'old-key')
})

test('Windows trailing separators do not clear the existing account', () => {
  assert.deepEqual(buildAccountSelectionPatch({ dbPath: 'C:\\fixture\\data', wxid: 'account-a' },
    'C:\\fixture\\data\\', 'account-a'), {})
})

test('first selection clears stale database settings when the previous account is unknown', () => {
  const patch = buildAccountSelectionPatch({ dbPath: '/fixture/data' }, '/fixture/data', 'account-b')
  assert.equal(patch.wxid, 'account-b')
  assert.equal(patch.ntDbPath, '')
  assert.equal(patch.favPassphrase, '')
})

test('an old account database path is cleared even when wxid already names the new account', () => {
  const mixed = { ...oldAccount, wxid: 'account-b' }
  const patch = buildAccountSelectionPatch(mixed, '/fixture/data', 'account-b')
  assert.equal(patch.ntDbPath, '')
  assert.equal(patch.ntKey, '')
  assert.equal(patch.contactDbPath, '')
  assert.equal(patch.snsDbPath, '')
  assert.equal(patch.favDbPath, '')
})

test('each account-bound path can independently trigger stale configuration cleanup', () => {
  for (const field of ['ntDbPath', 'contactDbPath', 'snsDbPath', 'favDbPath'] as const) {
    const mixed = { ...oldAccount, [field]: '/fixture/data/account-b/db_storage/foreign.db' }
    const patch = buildAccountSelectionPatch(mixed, '/fixture/data', 'account-a')
    assert.equal(patch[field], '', field)
  }
})

test('a matching directory prefix does not make another account path valid', () => {
  const mixed = { ...oldAccount, ntDbPath: '/fixture/data/account-a/db_storage-other/message_0.db' }
  assert.equal(buildAccountSelectionPatch(mixed, '/fixture/data', 'account-a').ntDbPath, '')
})

test('Windows account paths are checked with Windows path semantics', () => {
  const current = {
    dbPath: 'C:\\fixture\\data', wxid: 'account-a',
    ntDbPath: 'C:\\fixture\\data\\account-a\\db_storage\\message\\message_0.db',
  }
  assert.deepEqual(buildAccountSelectionPatch(current, 'C:\\fixture\\data', 'account-a'), {})
  assert.equal(buildAccountSelectionPatch({ ...current,
    ntDbPath: 'C:\\fixture\\data\\account-b\\db_storage\\message\\message_0.db',
  }, 'C:\\fixture\\data', 'account-a').ntDbPath, '')
})

test('invalid account selection cannot produce a configuration mutation', () => {
  for (const account of ['', ' ', '.', '..', '../account-b', 'parent/account-b', 'parent\\account-b']) {
    assert.throws(() => buildAccountSelectionPatch(oldAccount, '/fixture/data', account))
  }
  assert.throws(() => buildAccountSelectionPatch(oldAccount, '', 'account-b'))
})
