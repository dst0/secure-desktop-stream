#!/usr/bin/env python3
"""Verify fixture admission against the actual source fingerprint, not a directory copy."""

import hashlib
import importlib.util
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import sys
import json

SPEC = importlib.util.spec_from_file_location('collector', Path(__file__).with_name('collect-native-fixtures.py'))
COLLECTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COLLECTOR)
REAL_CPM_PINS = dict(COLLECTOR.CPM_PINNED_FIXTURES)


class FixtureAdmissionTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.source, self.tests = self.base / 'source', self.base / 'tests'
        self.source.mkdir()
        self.tests.mkdir()
        self.inventory, self.output = self.base / 'source.sha256', self.base / 'fixtures.sha256'
        self.entries = {}
        sunshine_root = Path(__file__).resolve().parents[2] / 'sunshine'
        generator = sunshine_root / 'tests/CMakeLists.txt'
        target = self.source / 'tests/CMakeLists.txt'
        target.parent.mkdir()
        target.write_bytes(generator.read_bytes())
        self.entries['tests/CMakeLists.txt'] = hashlib.sha256(target.read_bytes()).hexdigest()
        lock_bytes = (sunshine_root / 'package-lock.cmake').read_bytes()
        for name in ('sunshine.png', 'tests/unit/test_video.cpp', 'src_assets/windows/assets/shaders/directx/test.hlsl'):
            self.source_file(name)
        for name in COLLECTOR.COPYONLY_PATHS:
            if name == 'package-lock.cmake':
                lock_src = self.source / name
                lock_src.write_bytes(lock_bytes)
                self.entries[name] = hashlib.sha256(lock_bytes).hexdigest()
                self.runtime_file(name, name)
            else:
                self.source_file(name)
                self.runtime_file(name, name)
        for runtime, source in COLLECTOR.RENAMES.items():
            self.source_file(source)
            self.runtime_file(runtime, source)
        self.cpm_synthetic_digests = {}
        patched_cpm = {}
        for runtime, (lock_var, expected_commit, _) in REAL_CPM_PINS.items():
            payload = ('synthetic cpm ' + runtime).encode()
            path = self.tests / runtime
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            self.cpm_synthetic_digests[runtime] = digest
            patched_cpm[runtime] = (lock_var, expected_commit, digest)
        self.cpm_patch = patch.dict(COLLECTOR.CPM_PINNED_FIXTURES, patched_cpm, clear=True)
        self.cpm_patch.start()
        self.addCleanup(self.cpm_patch.stop)
        for name in ('src_assets/common/assets/web/public/assets/locale/en.json', 'src_assets/common/assets/web/public/assets/locale/uk.json'):
            self.source_file(name)
            self.runtime_file(name, name)
        self.write_inventory()

    def tearDown(self):
        self.temporary.cleanup()

    def source_file(self, name):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(('synthetic ' + name).encode())
        self.entries[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    def runtime_file(self, name, source):
        path = self.tests / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((self.source / source).read_bytes())

    def write_inventory(self):
        self.inventory.write_text(''.join(digest + '  ' + name + '\n' for name, digest in sorted(self.entries.items())))

    def collect(self):
        return COLLECTOR.collect(self.source, self.tests, self.inventory, self.output)

    def test_complete_copyonly_inventory_and_all_five_renames(self):
        (self.tests / 'libsunshine_tray_test_helpers.a').write_bytes(b'compiler archive')
        self.source_file('private-non-fixture.txt')
        self.write_inventory()
        result = self.collect()
        entries = COLLECTOR.EXPORTER.read_manifest(self.output)
        self.assertEqual(result['source_fixtures'], 3)
        self.assertEqual(result['runtime_fixtures'], 34)
        self.assertEqual(len(entries), 37)
        self.assertNotIn('source/private-non-fixture.txt', entries)
        self.assertFalse(any(name.endswith('.a') for name in entries))
        for runtime, source in COLLECTOR.RENAMES.items():
            self.assertEqual(entries['tests/' + runtime], self.entries[source])
        for runtime, digest in self.cpm_synthetic_digests.items():
            self.assertEqual(entries['tests/' + runtime], digest)

    def test_unpatched_cpm_pin_matches_repo_package_lock(self):
        lock_text = (Path(__file__).resolve().parents[2] / 'sunshine/package-lock.cmake').read_text(encoding='utf-8')
        self.assertIn('test_assets/web/images/logo-libvirtualhid.svg', REAL_CPM_PINS)
        for lock_var, expected_commit, expected_digest in REAL_CPM_PINS.values():
            COLLECTOR.verify_cpm_lock_commit(lock_text, lock_var, expected_commit)
            self.assertRegex(expected_digest, r'^[0-9a-f]{64}$')

    def test_cpm_fixture_commit_drift_and_tampering_fail_closed(self):
        cpm_rel = next(iter(REAL_CPM_PINS))
        cpm_path = self.tests / cpm_rel
        original_cpm = cpm_path.read_bytes()
        cpm_path.write_bytes(b'tampered cpm icon')
        with self.assertRaisesRegex(ValueError, 'fixture differs from reviewed CPM pin'):
            self.collect()
        self.assertFalse(self.output.exists())
        cpm_path.write_bytes(original_cpm)

        lock_path = self.source / 'package-lock.cmake'
        original_lock = lock_path.read_text(encoding='utf-8')
        lock_var, expected_commit, _ = REAL_CPM_PINS[cpm_rel]
        drifted_commit = '0' * 40 if expected_commit != '0' * 40 else '1' * 40
        drifted_lock = re.sub(
            rf'(?m)^(\s*set\(\s*{re.escape(lock_var)}\s+){re.escape(expected_commit)}(\s*\)\s*)$',
            rf'\g<1>{drifted_commit}\g<2>',
            original_lock,
        )
        self.assertNotEqual(drifted_lock, original_lock)
        lock_path.write_text(drifted_lock, encoding='utf-8')
        (self.tests / 'package-lock.cmake').write_bytes(lock_path.read_bytes())
        self.entries['package-lock.cmake'] = hashlib.sha256(lock_path.read_bytes()).hexdigest()
        self.write_inventory()
        with self.assertRaisesRegex(ValueError, 'unreviewed CPM fixture commit'):
            self.collect()
        self.assertFalse(self.output.exists())
        lock_path.write_text(original_lock, encoding='utf-8')
        (self.tests / 'package-lock.cmake').write_bytes(lock_path.read_bytes())
        self.entries['package-lock.cmake'] = hashlib.sha256(lock_path.read_bytes()).hexdigest()
        self.write_inventory()

        cpm_path.unlink()
        cpm_path.symlink_to(self.source / 'sunshine.png')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.collect()
        self.assertFalse(self.output.exists())

    def test_unknown_or_changed_fixture_cannot_be_admitted(self):
        unexpected = self.tests / 'unreviewed.txt'
        unexpected.write_bytes(b'not in reviewed source')
        with self.assertRaisesRegex(ValueError, 'unknown runtime fixtures'):
            self.collect()
        unexpected.unlink()
        runtime = self.tests / next(iter(COLLECTOR.RENAMES))
        runtime.write_bytes(b'changed COPYONLY bytes')
        with self.assertRaisesRegex(ValueError, 'differs from sealed source'):
            self.collect()
        self.assertFalse(self.output.exists())

    def test_missing_generated_copyonly_or_locale_is_rejected(self):
        for name in ('test_assets/web/images/logo-sunshine.svg', 'src_assets/common/assets/web/public/assets/locale/uk.json'):
            with self.subTest(name=name):
                path = self.tests / name
                original = path.read_bytes()
                path.unlink()
                try:
                    with self.assertRaisesRegex(ValueError, 'missing required runtime fixtures'):
                        self.collect()
                    self.assertFalse(self.output.exists())
                finally:
                    self.output.unlink(missing_ok=True)
                    path.write_bytes(original)

    def test_source_drift_missing_origin_and_symlink_fail_closed(self):
        path = self.source / 'sunshine.png'
        original = path.read_bytes()
        path.write_bytes(b'source changed after sealing')
        with self.assertRaisesRegex(ValueError, 'differs from sealed source'):
            self.collect()
        path.write_bytes(original)
        digest = self.entries.pop('sunshine.png')
        self.write_inventory()
        with self.assertRaisesRegex(ValueError, 'missing from sealed source'):
            self.collect()
        self.entries['sunshine.png'] = digest
        self.write_inventory()
        path.unlink()
        path.symlink_to(self.source / 'tests/unit/test_video.cpp')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.collect()

    def test_source_inventory_rejects_traversal_duplicates_and_invalid_hash(self):
        for line in ['a' * 64 + '  ../escape', 'a' * 64 + '  /absolute', 'bad  source', 'a' * 64 + '  same\n' + 'b' * 64 + '  same']:
            with self.subTest(line=line):
                self.inventory.write_text(line + '\n')
                with self.assertRaises(ValueError):
                    self.collect()
                self.assertFalse(self.output.exists())

    def test_generator_drift_and_removed_source_shader_are_rejected(self):
        generator = self.source / 'tests/CMakeLists.txt'
        original = generator.read_bytes()
        generator.write_bytes(original + b'\n# changed fixture generator\n')
        self.entries['tests/CMakeLists.txt'] = hashlib.sha256(generator.read_bytes()).hexdigest()
        self.write_inventory()
        with self.assertRaisesRegex(ValueError, 'unreviewed Windows fixture generator'):
            self.collect()
        generator.write_bytes(original)
        self.entries['tests/CMakeLists.txt'] = hashlib.sha256(original).hexdigest()
        self.source_file(COLLECTOR.SHADERS_PREFIX + 'second.hlsl')
        self.write_inventory()
        (self.source / (COLLECTOR.SHADERS_PREFIX + 'second.hlsl')).unlink()
        with self.assertRaisesRegex(ValueError, 'shader fixture set differs'):
            self.collect()
        self.assertFalse(self.output.exists())

    def test_cli_emits_standard_allowlist_bound_to_source_inventory(self):
        script = (
            'import importlib.util, json, sys; '
            'spec = importlib.util.spec_from_file_location("collector", sys.argv[1]); '
            'mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); '
            'digests = json.loads(sys.argv[2]); '
            'mod.CPM_PINNED_FIXTURES.update({k: (v[0], v[1], digests[k]) for k, v in mod.CPM_PINNED_FIXTURES.items()}); '
            'sys.argv = sys.argv[1:2] + sys.argv[3:]; '
            'mod.main()'
        )
        result = subprocess.run(
            [sys.executable, '-c', script, str(Path(COLLECTOR.__file__)), json.dumps(self.cpm_synthetic_digests),
             '--source-root', str(self.source), '--test-root', str(self.tests),
             '--source-inventory', str(self.inventory), '--output', str(self.output)],
            check=True, capture_output=True, text=True,
        )
        metadata = json.loads(result.stdout)
        self.assertEqual(metadata['source_inventory_sha256'], hashlib.sha256(self.inventory.read_bytes()).hexdigest())
        self.assertEqual(metadata['fixture_manifest_sha256'], hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertEqual(len(COLLECTOR.EXPORTER.read_manifest(self.output)), 37)

    def test_case_collisions_and_immutable_output(self):
        for name in ('A.txt', 'a.txt'):
            self.source_file(name)
            self.runtime_file(name, name)
        # Force the same collision on case-insensitive development filesystems.
        for root in (self.source, self.tests):
            for name in ('A.txt', 'a.txt'):
                (root / name).write_bytes(b'same reviewed bytes')
        for name in ('A.txt', 'a.txt'):
            self.entries[name] = hashlib.sha256(b'same reviewed bytes').hexdigest()
        self.write_inventory()
        runtime = COLLECTOR.EXPORTER.runtime_fixtures(self.tests) | {'tests/A.txt', 'tests/a.txt'}
        with patch.object(COLLECTOR.EXPORTER, 'runtime_fixtures', return_value=runtime), patch.object(COLLECTOR, 'COPYONLY_PATHS', COLLECTOR.COPYONLY_PATHS | {'A.txt', 'a.txt'}):
            with self.assertRaisesRegex(ValueError, 'case-colliding'):
                self.collect()
        self.assertFalse(self.output.exists())
        self.output.write_text('preserved receipt')
        with self.assertRaises(FileExistsError):
            self.collect()
        self.assertEqual(self.output.read_text(), 'preserved receipt')


if __name__ == '__main__':
    unittest.main()
