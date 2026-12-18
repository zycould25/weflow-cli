#!/usr/bin/env python3
"""macOS 4.x（含 4.2.1）取每个库的密钥：找到内存里被异或掩码保护的密钥 blob。

为什么是这条路（而不是断点/钩子）
--------------------------------
4.1.8 之后微信把库密钥**不以明文常驻内存**：明文只在"用"的一瞬间存在，
常驻的是 `x'<64hex key><32hex salt>'` 与一个 32 字节周期掩码逐字节异或后的结果。
所以按明文串或裸 32 字节扫描在 4.2.x 上必然 0 命中（本项目实测 5 种方案全灭）。

关键技巧：掩码可以被**反推**——blob 明文里的 salt 就是库文件第一页的前 16 字节，
本地可读；于是 mask = blob[66..97] XOR salt_hex 就能还原全部 32 个掩码字节。
再校验整段能解成 `x'[0-9a-f]{96}'`，并用库首页 HMAC 复核。

权限：读别的进程内存需要 task_for_pid。macOS 上要么关 SIP，要么把微信 ad-hoc 重签。
本脚本不替你改系统安全设置，只在被拒时说清楚原因。
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

from _cli import emit as _emit
from _utils import load_config

C_SINGLE = pathlib.Path(__file__).with_name('macos_find_blob.c')
C_MULTI = pathlib.Path(__file__).with_name('macos_find_blob_multi.c')

class AccountScopeError(ValueError):
    """The selected account cannot be resolved without crossing its boundary."""


class ScanError(RuntimeError):
    """A scan failure whose message contains no captured keys or output."""


def account_storage(explicit: str = '', cfg: dict | None = None) -> pathlib.Path:
    """Resolve one account, without searching sibling accounts or default roots."""
    if explicit:
        storage = pathlib.Path(explicit).expanduser().absolute()
    else:
        cfg = cfg if cfg is not None else (load_config() or {})
        root = str(cfg.get('dbPath') or '')
        account = str(cfg.get('wxid') or '')
        if not root or not account:
            raise AccountScopeError('尚未明确选择账号，请先使用 init --account 选择账号')
        if pathlib.Path(account).name != account or account in ('.', '..'):
            raise AccountScopeError('配置中的账号目录名无效')
        base = pathlib.Path(root).expanduser().absolute()
        if base.name == 'db_storage':
            if base.parent.name != account:
                raise AccountScopeError('配置的数据目录与所选账号不一致')
            storage = base
        elif base.name == account:
            storage = base / 'db_storage'
        else:
            storage = base / account / 'db_storage'
    if storage.name != 'db_storage':
        raise AccountScopeError('--db-storage 必须指向所选账号的 db_storage 目录')
    if storage.is_symlink() or storage.parent.is_symlink():
        raise AccountScopeError('所选账号目录不能通过符号链接指向其他位置')
    try:
        resolved = storage.resolve(strict=True)
        account = storage.parent.resolve(strict=True)
    except OSError as exc:
        raise AccountScopeError('所选账号的数据库目录不存在或不可访问') from exc
    if not resolved.is_dir() or resolved != account / 'db_storage':
        raise AccountScopeError('所选账号的数据库目录无效')
    return resolved


def _within(path: pathlib.Path, storage: pathlib.Path) -> bool:
    try:
        path.relative_to(storage)
        return True
    except ValueError:
        return False


def wechat_pid(storage: pathlib.Path) -> int | None:
    """Choose the process that has the selected account's databases open."""
    candidates: set[int] = set()
    for name in ('WeChat', 'Weixin'):
        try:
            out = subprocess.run(['pgrep', '-x', name], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for tok in out.split():
            if tok.isdigit():
                candidates.add(int(tok))
    matched = []
    for pid in sorted(candidates):
        try:
            output = subprocess.run(
                ['/usr/sbin/lsof', '-n', '-P', '-p', str(pid), '-Fn'],
                capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        if any(line.startswith('n/') and line.endswith('.db')
               and _within(pathlib.Path(line[1:]), storage)
               for line in output.splitlines()):
            matched.append(pid)
    if len(matched) > 1:
        raise AccountScopeError('多个微信进程同时打开所选账号的数据库，无法确定扫描目标')
    return matched[0] if matched else None


def db_files(storage: pathlib.Path) -> list[pathlib.Path]:
    found: set[pathlib.Path] = set()
    for directory, children, files in os.walk(storage, followlinks=False):
        base = pathlib.Path(directory)
        for name in children + files:
            path = base / name
            if path.is_symlink() and not _within(path.resolve(), storage):
                raise AccountScopeError('所选账号目录含有指向其他账号或目录的符号链接')
        for name in files:
            if not name.endswith('.db'):
                continue
            path = (base / name).resolve(strict=True)
            if not _within(path, storage):
                raise AccountScopeError('数据库路径超出所选账号范围')
            if any(c in str(path) for c in ('\n', '\r', '\t')):
                raise AccountScopeError('数据库路径含有不支持的控制字符')
            if path.is_file():
                found.add(path)
    return sorted(found)


def verified_keys(output: str, dbs: list[pathlib.Path]) -> dict[str, str]:
    """Accept only known database paths with matching first-page HMACs."""
    from nt_decrypt import verify_raw_key_native
    allowed = {str(path): path for path in dbs}
    keys: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.split('\t')
        if len(parts) < 3 or parts[0] != 'HIT':
            continue
        path = allowed.get(parts[1])
        key = parts[2]
        if path is None or not re.fullmatch(r'[0-9a-fA-F]{64}', key):
            continue
        # Recheck the whitelist before opening a path returned by the scanner.
        if path.is_symlink() or path.resolve() != path:
            continue
        try:
            with path.open('rb') as stream:
                salt = stream.read(16).hex()
            if verify_raw_key_native(key, salt, str(path)) is True:
                keys[salt] = key.lower()
        except OSError:
            continue
    return keys


def build(cc: str, src: pathlib.Path, out: pathlib.Path) -> None:
    subprocess.run([cc, '-O2', '-o', str(out), str(src)], check=True,
                   capture_output=True, text=True)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ScanError('扫描已达到时间上限')
    return remaining


def _run_scanner(argv: list[str], timeout: float) -> subprocess.CompletedProcess:
    # SIGTERM lets sudo relay termination to its command before a forced exit.
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env={**os.environ, 'LC_ALL': 'C'})
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=3)
        raise ScanError('扫描已达到时间上限，已终止扫描进程') from None
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def run_sudo(argv: list[str], deadline: float | None = None) -> str:
    """Only an authentication failure may retry; both attempts share a budget."""
    deadline = deadline if deadline is not None else time.monotonic() + 120
    proc = _run_scanner(['sudo', '-n', '--'] + argv, _remaining(deadline))
    if proc.returncode != 0 and 'sudo:' in (proc.stderr or '') and 'a password is required' in proc.stderr:
        proc = _run_scanner(['sudo', '--'] + argv, _remaining(deadline))
    if proc.returncode != 0 and any(term in (proc.stderr or '') for term in ('task_for_pid', 'tfp failed')):
        raise ScanError('系统拒绝读取所选账号的微信进程内存')
    if proc.returncode not in (0, 1) or (proc.returncode and 'sudo:' in (proc.stderr or '')):
        raise ScanError('扫描进程未能正常执行，请检查本机终端授权')
    return proc.stdout


def main() -> int:
    ap = argparse.ArgumentParser(description='macOS 微信 4.x 库密钥扫描（异或掩码 blob）')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--time-budget', type=int, default=120)
    ap.add_argument('--db-storage', default='', help='所选账号的 db_storage 目录')
    args = ap.parse_args()

    if args.time_budget < 1:
        ap.error('--time-budget 必须大于 0')

    if sys.platform != 'darwin':
        raise SystemExit('这个脚本只用于 macOS')

    try:
        storage = account_storage(args.db_storage)
        dbs = db_files(storage)
        if not dbs:
            raise AccountScopeError('所选账号的目录中没有数据库')
        pid = wechat_pid(storage)
    except (AccountScopeError, OSError) as exc:
        msg = str(exc) if isinstance(exc, AccountScopeError) else '所选账号的数据库目录不可访问'
        _emit({'ok': False, 'error': msg}) if args.json else print(msg)
        return 1
    if not pid:
        msg = '没有找到打开所选账号数据库的微信进程，请登录所选账号'
        _emit({'ok': False, 'error': msg}) if args.json else print(msg)
        return 1

    tmp = pathlib.Path(tempfile.mkdtemp(prefix='weflow-mac-dbkey-'))
    cc = shutil.which('cc') or '/usr/bin/cc'
    deadline = time.monotonic() + args.time_budget
    try:
        single = tmp / 'findblob'
        multi = tmp / 'findblobm'
        build(cc, C_SINGLE, single)
        build(cc, C_MULTI, multi)

        # 种子库：优先消息库（一定被打开过）
        message_db = next((p for p in dbs if p.parent == storage / 'message'
                           and re.fullmatch(r'message_\d+\.db', p.name)), None)
        seed = message_db or dbs[0]
        out = run_sudo([str(single), str(pid), str(seed)], deadline)
        addr = ''
        for line in out.splitlines():
            if line.startswith('HIT@'):
                addr = line[4:].split()[0]
                break
        if not addr:
            msg = '没有在内存里找到密钥 blob（确认微信已登录并有聊天记录）'
            _emit({'ok': False, 'error': msg}) if args.json else print(msg)
            return 1

        salts = tmp / 'salts.txt'
        with salts.open('w') as f:
            for p in dbs:
                try:
                    with p.open('rb') as fh:
                        salt = fh.read(16)
                except OSError:
                    continue
                if len(salt) == 16:
                    f.write(f'{salt.hex()} {p}\n')

        out2 = run_sudo([str(multi), str(pid), str(salts), addr, str(32 << 20)], deadline)
        keys = verified_keys(out2, dbs)
    except (ScanError, OSError, subprocess.SubprocessError) as exc:
        msg = str(exc) if isinstance(exc, ScanError) else '扫描进程未能正常执行'
        _emit({'ok': False, 'error': msg}) if args.json else print(msg)
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    result = {'ok': bool(keys), 'keys': keys, 'count': len(keys),
              'dbTotal': len(dbs), 'pid': pid, 'seed': str(seed),
              'dbStorage': str(storage), 'messageDb': str(message_db) if message_db else '',
              'wxid': storage.parent.name}
    if args.json:
        _emit(result)
    else:
        print(f'  微信 pid={pid}  库={len(dbs)}  拿到密钥={len(keys)}')
        if not keys:
            print('  没有命中：确认微信已登录、库已打开')
    return 0 if keys else 1


if __name__ == '__main__':
    sys.exit(main())
