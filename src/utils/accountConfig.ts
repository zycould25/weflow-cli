import { isAbsolute, relative, resolve, sep, win32 } from 'node:path'

/** Local database settings that belong to one selected account. */
export const ACCOUNT_DATABASE_FIELDS = [
  'decryptKey', 'dbPath3x', 'decryptKey3x',
  'ntDbPath', 'ntKey', 'ntSalt',
  'contactDbPath', 'contactKey', 'contactSalt',
  'snsDbPath', 'snsKey', 'snsSalt',
  'favDbPath', 'favKey', 'favPassphrase', 'emoticonSeed',
] as const

export type AccountSelectionPatch = Partial<Record<
  typeof ACCOUNT_DATABASE_FIELDS[number] | 'dbPath' | 'wxid' | 'dataVersion', string
>>

function normalizedRoot(value: string): string {
  // A trailing separator does not represent an account change. Handle Windows
  // paths when a configuration is inspected on another platform as well.
  return /^[a-z]:[\\/]|^\\\\/i.test(value) ? win32.resolve(value) : resolve(value)
}

function belongsToStorage(value: string, storage: string): boolean {
  const windowsPath = /^[a-z]:[\\/]|^\\\\/i.test(storage)
  const difference = windowsPath ? win32.relative(storage, normalizedRoot(value)) : relative(storage, normalizedRoot(value))
  const separator = windowsPath ? win32.sep : sep
  return difference !== '..' && !difference.startsWith('..' + separator)
    && !(windowsPath ? win32.isAbsolute(difference) : isAbsolute(difference))
}

/**
 * Select a 4.x account without retaining another account's database locations.
 * The salt-indexed dbKeyMap is shared across accounts and stays in the caller's
 * configuration. This function only builds a patch and never accesses files.
 */
export function buildAccountSelectionPatch(
  existing: {
    dbPath?: string; wxid?: string
    ntDbPath?: string; contactDbPath?: string; snsDbPath?: string; favDbPath?: string
  },
  nextDbPath: string,
  nextWxid: string,
): AccountSelectionPatch {
  if (!nextDbPath.trim() || !nextWxid.trim()
    || nextWxid === '.' || nextWxid === '..' || /[\\/]/.test(nextWxid)) {
    throw new Error('A data directory and a single account directory name are required')
  }
  const selectedRoot = normalizedRoot(nextDbPath)
  const storage = /^[a-z]:[\\/]|^\\\\/i.test(selectedRoot)
    ? win32.join(selectedRoot, nextWxid, 'db_storage')
    : resolve(selectedRoot, nextWxid, 'db_storage')
  const boundPaths = [existing.ntDbPath, existing.contactDbPath, existing.snsDbPath, existing.favDbPath]
  const hasForeignPath = boundPaths.some(value => Boolean(value && !belongsToStorage(value, storage)))
  if (existing.dbPath && existing.wxid === nextWxid
    && normalizedRoot(existing.dbPath) === selectedRoot && !hasForeignPath) return {}

  const patch: AccountSelectionPatch = {}
  for (const field of ACCOUNT_DATABASE_FIELDS) patch[field] = ''
  return { ...patch, dbPath: nextDbPath, wxid: nextWxid, dataVersion: '4.x' }
}
