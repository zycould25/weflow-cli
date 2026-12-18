/**
 * 多账号"用哪个账号"的选择规则（issue #23）。
 *
 * 上线前 `init` 是 `wxids[0]`：单账号机器看不出问题，多账号会直接读错人。
 * 这里钉住三件事：单账号照旧、多账号必须显式、指定了不存在/不唯一的账号要报错而不是猜。
 */
import test from 'node:test'
import assert from 'node:assert/strict'

import { pickAccount } from '../src/utils/accountSelect.js'

const two = ['wxid_aaa111bbb222ccc_4c8e', 'wxid_ddd333eee444fff_5d9f']

test('单账号：不需要指定', () => {
  assert.deepEqual(pickAccount(['wxid_only_1234']), { kind: 'one', wxid: 'wxid_only_1234' })
  // 显式参数仍需匹配唯一候选。
  assert.equal(pickAccount(['wxid_only_1234'], 'wxid_only_1234').kind, 'one')
})

test('单账号也拒绝错误的显式账号，并保留唯一前缀匹配', () => {
  const candidates = ['account-a']
  assert.equal(pickAccount(candidates, 'account-b').kind, 'unknown-account')
  assert.deepEqual(pickAccount(candidates, 'ACCOUNT-A'), { kind: 'one', wxid: 'account-a' })
  assert.deepEqual(pickAccount(candidates, 'account-'), { kind: 'one', wxid: 'account-a' })
})

test('无候选时，显式账号报告不存在', () => {
  assert.deepEqual(pickAccount([], 'account-a'), { kind: 'unknown-account', candidates: [] })
  assert.deepEqual(pickAccount([]), { kind: 'ambiguous', candidates: [] })
})

test('多账号 + 没指定：交回候选，绝不静默取第一个', () => {
  const r = pickAccount(two)
  assert.equal(r.kind, 'ambiguous')
  assert.deepEqual((r as any).candidates, two)
})

test('多账号 + 指定：完整名 / 大小写 / 唯一前缀都认', () => {
  assert.deepEqual(pickAccount(two, two[0]), { kind: 'chosen', wxid: two[0] })
  assert.deepEqual(pickAccount(two, two[1].toUpperCase()), { kind: 'chosen', wxid: two[1] })
  assert.deepEqual(pickAccount(two, 'wxid_ddd'), { kind: 'chosen', wxid: two[1] })
})

test('指定了不存在或前缀不唯一：报错，不猜', () => {
  assert.equal(pickAccount(two, 'wxid_zzz').kind, 'unknown-account')
  // `wxid_` 前缀同时匹配两个 → 不能当作确定了
  assert.equal(pickAccount(two, 'wxid_').kind, 'unknown-account')
})

test('目录仅大小写不同时，完整名字优先，模糊大小写匹配不猜', () => {
  const candidates = ['account-a', 'ACCOUNT-A']
  assert.deepEqual(pickAccount(candidates, 'ACCOUNT-A'), { kind: 'chosen', wxid: 'ACCOUNT-A' })
  assert.equal(pickAccount(candidates, 'Account-A').kind, 'unknown-account')
  assert.equal(pickAccount(candidates, 'account-').kind, 'unknown-account')
})
