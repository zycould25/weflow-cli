"""Account-scoped macOS scan tests using synthetic files and mocked processes."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import importlib.util
import io
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from unittest.mock import Mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location('macos_dbkey_scan', SCRIPTS / 'macos_dbkey_scan.py')
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


def fixture_page(salt: bytes, key: bytes) -> bytes:
    """Synthetic ciphertext with a valid first-page HMAC, without chat data."""
    page = bytearray(salt + bytes((i % 251) for i in range(4096 - 16)))
    mac_salt = bytes(byte ^ 0x3a for byte in salt)
    mac_key = hashlib.pbkdf2_hmac('sha512', key, mac_salt, 2, 32)
    digest = hmac.new(mac_key, page[16:4032] + struct.pack('<I', 1), hashlib.sha512).digest()
    page[4032:] = digest
    return bytes(page)


class AccountScopeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name).resolve() / 'data'
        self.a = self.root / 'account_a' / 'db_storage'
        self.b = self.root / 'account_b' / 'db_storage'
        self.a.mkdir(parents=True)
        self.b.mkdir(parents=True)
        self.key = bytes(range(32))

    def db(self, storage, salt_byte=1, name='message/message_0.db'):
        db = storage / name
        db.parent.mkdir(parents=True, exist_ok=True)
        db.write_bytes(fixture_page(bytes([salt_byte]) * 16, self.key))
        return db

    def test_config_selects_second_account_without_searching_siblings(self):
        self.db(self.a, 1)
        selected = self.db(self.b, 2)
        storage = scan.account_storage(cfg={'dbPath': str(self.root), 'wxid': 'account_b'})
        self.assertEqual(storage, self.b)
        self.assertEqual(scan.db_files(storage), [selected])

    def test_config_accepts_account_or_storage_layout(self):
        for base in (self.b.parent, self.b):
            self.assertEqual(scan.account_storage(cfg={'dbPath': str(base), 'wxid': 'account_b'}), self.b)

    def test_explicit_selection_overrides_previous_config(self):
        self.assertEqual(scan.account_storage(str(self.b), {'dbPath': str(self.root), 'wxid': 'account_a'}), self.b)

    def test_data_root_alias_is_canonicalized_without_crossing_accounts(self):
        alias = self.root.parent / 'data_alias'
        alias.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(scan.account_storage(str(alias / 'account_b' / 'db_storage')), self.b)

    def test_no_selection_or_wrong_selection_never_picks_first_account(self):
        for config in ({}, {'dbPath': str(self.root)},
                       {'dbPath': str(self.root), 'wxid': 'missing'},
                       {'dbPath': str(self.a), 'wxid': 'account_b'},
                       {'dbPath': str(self.root), 'wxid': '../account_a'}):
            with self.subTest(config=config), self.assertRaises(scan.AccountScopeError):
                scan.account_storage(cfg=config)

    def test_explicit_data_root_is_not_an_account(self):
        with self.assertRaises(scan.AccountScopeError):
            scan.account_storage(str(self.root))

    def test_account_symlink_cannot_select_another_account(self):
        alias = self.root / 'account_alias'
        alias.symlink_to(self.a.parent, target_is_directory=True)
        with self.assertRaises(scan.AccountScopeError):
            scan.account_storage(str(alias / 'db_storage'))

    def test_storage_symlink_cannot_select_another_account(self):
        self.b.rmdir()
        self.b.symlink_to(self.a, target_is_directory=True)
        with self.assertRaises(scan.AccountScopeError):
            scan.account_storage(str(self.b))

    def test_database_symlink_cannot_read_another_account(self):
        other = self.db(self.a)
        (self.b / 'message_0.db').symlink_to(other)
        with self.assertRaises(scan.AccountScopeError):
            scan.db_files(self.b)

    def test_directory_symlink_cannot_read_another_account(self):
        self.db(self.a)
        (self.b / 'linked').symlink_to(self.a, target_is_directory=True)
        with self.assertRaises(scan.AccountScopeError):
            scan.db_files(self.b)

    def test_verified_keys_reject_other_account_and_invalid_candidate(self):
        selected = self.db(self.b, 2)
        other = self.db(self.a, 1)
        output = f'HIT\t{other}\t{self.key.hex()}\t0x100\nHIT\t{selected}\t{self.key.hex()}\t0x200'
        from nt_decrypt import verify_raw_key_native
        with patch('nt_decrypt.verify_raw_key_native', wraps=verify_raw_key_native) as verify:
            self.assertEqual(scan.verified_keys(output, [selected]), {(bytes([2]) * 16).hex(): self.key.hex()})
            self.assertEqual([call.args[2] for call in verify.call_args_list], [str(selected)])
        bad_output = f'HIT\t{selected}\t{bytes(32).hex()}\t0x200'
        self.assertEqual(scan.verified_keys(bad_output, [selected]), {})

    def test_replaced_whitelisted_file_is_not_followed(self):
        selected = self.db(self.b, 2)
        other = self.db(self.a, 1)
        selected.unlink()
        selected.symlink_to(other)
        self.assertEqual(scan.verified_keys(f'HIT\t{selected}\t{self.key.hex()}', [selected]), {})

    def processes(self, files_by_pid):
        def run(argv, **kwargs):
            if argv[0] == 'pgrep':
                return subprocess.CompletedProcess(argv, 0, '11\n22\n' if argv[-1] == 'WeChat' else '', '')
            pid = int(argv[argv.index('-p') + 1])
            return subprocess.CompletedProcess(argv, 0, '\n'.join('n' + str(p) for p in files_by_pid.get(pid, [])), '')
        return run

    def test_pid_belongs_to_selected_account(self):
        other = self.db(self.a, 1)
        selected = self.db(self.b, 2)
        with patch.object(scan.subprocess, 'run', side_effect=self.processes({11: [other], 22: [selected]})):
            self.assertEqual(scan.wechat_pid(self.b), 22)
            self.assertEqual(scan.wechat_pid(self.a), 11)

    def test_wrong_process_is_not_used_as_fallback(self):
        other = self.db(self.a)
        with patch.object(scan.subprocess, 'run', side_effect=self.processes({11: [other]})):
            self.assertIsNone(scan.wechat_pid(self.b))

    def test_multiple_matching_processes_are_ambiguous(self):
        selected = self.db(self.b)
        with patch.object(scan.subprocess, 'run', side_effect=self.processes({11: [selected], 22: [selected]})):
            with self.assertRaises(scan.AccountScopeError):
                scan.wechat_pid(self.b)

    def test_main_rejects_missing_account_before_process_access(self):
        with patch.object(scan.sys, 'platform', 'darwin'), \
             patch.object(scan.sys, 'argv', ['macos_dbkey_scan.py', '--json']), \
             patch.object(scan, 'load_config', return_value={'dbPath': str(self.root), 'wxid': 'missing'}), \
             patch.object(scan, 'wechat_pid') as pid, patch.object(scan, 'build') as build, \
             patch.object(scan, 'run_sudo') as sudo, patch.object(scan, '_emit') as emit:
            self.assertEqual(scan.main(), 1)
            pid.assert_not_called()
            build.assert_not_called()
            sudo.assert_not_called()
            self.assertFalse(emit.call_args.args[0]['ok'])

    def test_main_scans_and_returns_only_selected_account(self):
        other = self.db(self.a, 1)
        selected = self.db(self.b, 2)
        calls = []

        deadlines = []

        def native(argv, deadline):
            calls.append(argv)
            deadlines.append(deadline)
            if pathlib.Path(argv[0]).name == 'findblob':
                self.assertEqual(argv[1:], ['22', str(selected)])
                return 'HIT@0x200 key=placeholder\n'
            salts = pathlib.Path(argv[2]).read_text()
            self.assertIn(str(selected), salts)
            self.assertNotIn(str(other), salts)
            return f'HIT\t{other}\t{self.key.hex()}\t0x100\nHIT\t{selected}\t{self.key.hex()}\t0x200\n'

        stdout = io.StringIO()
        with patch.object(scan.sys, 'platform', 'darwin'), \
             patch.object(scan.sys, 'argv', ['macos_dbkey_scan.py', '--db-storage', str(self.b), '--json']), \
             patch.object(scan, 'wechat_pid', return_value=22) as pid, \
             patch.object(scan, 'build'), patch.object(scan, 'run_sudo', side_effect=native), \
             patch.object(scan, '_emit') as emit, contextlib.redirect_stdout(stdout):
            self.assertEqual(scan.main(), 0)
            pid.assert_called_once_with(self.b)
            result = emit.call_args.args[0]
        self.assertEqual(len(calls), 2)
        self.assertEqual(deadlines[0], deadlines[1])
        self.assertTrue(result['ok'])
        self.assertEqual(result['count'], 1)
        self.assertEqual(result['dbTotal'], 1)
        self.assertEqual(result['keys'], {(bytes([2]) * 16).hex(): self.key.hex()})
        self.assertEqual(result['dbStorage'], str(self.b))
        self.assertEqual(result['messageDb'], str(selected))
        self.assertEqual(result['wxid'], 'account_b')
        self.assertNotIn(self.key.hex(), stdout.getvalue())

    def test_permission_denial_is_not_reported_as_no_hits(self):
        denied = subprocess.CompletedProcess([], 2, '', 'pid 22: tfp failed')
        with patch.object(scan, '_run_scanner', return_value=denied) as run:
            with self.assertRaisesRegex(scan.ScanError, '系统拒绝'):
                scan.run_sudo(['scanner'])
            self.assertEqual(run.call_count, 1)

    def test_no_hits_does_not_repeat_scan(self):
        no_hits = subprocess.CompletedProcess([], 1, '', 'hits=0')
        with patch.object(scan, '_run_scanner', return_value=no_hits) as run:
            self.assertEqual(scan.run_sudo(['scanner']), '')
            self.assertEqual(run.call_count, 1)

    def test_authentication_retry_uses_remaining_budget(self):
        password = subprocess.CompletedProcess([], 1, '', 'sudo: a password is required')
        success = subprocess.CompletedProcess([], 0, 'result', '')
        with patch.object(scan, '_run_scanner', side_effect=[password, success]) as run, \
             patch.object(scan.time, 'monotonic', side_effect=[10.0, 13.0]):
            self.assertEqual(scan.run_sudo(['scanner'], deadline=20.0), 'result')
            self.assertEqual(run.call_args_list[0].args, (['sudo', '-n', '--', 'scanner'], 10.0))
            self.assertEqual(run.call_args_list[1].args, (['sudo', '--', 'scanner'], 7.0))

    def test_exhausted_budget_does_not_launch_scan(self):
        with patch.object(scan, '_run_scanner') as run, patch.object(scan.time, 'monotonic', return_value=20.0):
            with self.assertRaisesRegex(scan.ScanError, '时间上限'):
                scan.run_sudo(['scanner'], deadline=19.0)
            run.assert_not_called()

    def test_timeout_terminates_and_reaps_sudo(self):
        proc = Mock()
        proc.communicate.side_effect = [subprocess.TimeoutExpired('scanner', 2), ('', '')]
        with patch.object(scan.subprocess, 'Popen', return_value=proc):
            with self.assertRaisesRegex(scan.ScanError, '时间上限'):
                scan._run_scanner(['sudo', '--', 'scanner'], 2)
            proc.terminate.assert_called_once_with()
            proc.kill.assert_not_called()
            self.assertEqual(proc.communicate.call_count, 2)

    def test_timeout_forces_exit_if_sudo_does_not_terminate(self):
        proc = Mock()
        proc.communicate.side_effect = [subprocess.TimeoutExpired('scanner', 2),
                                        subprocess.TimeoutExpired('scanner', 3), ('', '')]
        with patch.object(scan.subprocess, 'Popen', return_value=proc):
            with self.assertRaises(scan.ScanError):
                scan._run_scanner(['sudo', '--', 'scanner'], 2)
            proc.terminate.assert_called_once_with()
            proc.kill.assert_called_once_with()
            self.assertEqual(proc.communicate.call_count, 3)

    def test_main_returns_structured_timeout_without_captured_output(self):
        self.db(self.b)
        with patch.object(scan.sys, 'platform', 'darwin'), \
             patch.object(scan.sys, 'argv', ['macos_dbkey_scan.py', '--db-storage', str(self.b), '--json']), \
             patch.object(scan, 'wechat_pid', return_value=22), patch.object(scan, 'build'), \
             patch.object(scan, 'run_sudo', side_effect=scan.ScanError('扫描已达到时间上限')), \
             patch.object(scan, '_emit') as emit:
            self.assertEqual(scan.main(), 1)
            self.assertEqual(emit.call_args.args[0], {'ok': False, 'error': '扫描已达到时间上限'})


if __name__ == '__main__':
    unittest.main()
