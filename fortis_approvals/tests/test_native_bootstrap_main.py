"""Real-Git bootstrap_main contract, security, race and quota regression tests.

Offline only: local file Git remote and fake GitHub REST transport exercise
the same parser, bundle validation, Core/WebAuthn and protected Store paths.
"""
import base64
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
from threading import Event, Thread, RLock
import time
import unittest
from unittest.mock import patch
import uuid
from urllib.parse import unquote

from fortis_approvals.core import Authenticator, Denied
from fortis_approvals.extensions.owner_policy_editor_v2 import OwnerPolicyEditor
from fortis_approvals.extensions.owner_policy_engine_v2 import PolicyAdmission, UnifiedPolicyCore
from fortis_approvals.extensions.owner_policy_r7_v2 import derive_admission
from fortis_approvals.integrations.github.pilot import GitHubPilotConfig, config_from_environment
from fortis_approvals.integrations.github.gateway.transport import GitHubHTTPTransport
from fortis_approvals.workflow.adapters import NativeGitHubAdapter
from fortis_approvals.workflow.git_backend import GitHubGitBackend, parse_bootstrap_porcelain
from fortis_approvals.workflow.store import (Store, BOOTSTRAP_ARTIFACT_COUNT_LIMIT,
    BOOTSTRAP_ARTIFACT_TTL_SECONDS)
from fortis_approvals.workflow.worker import Worker
from fortis_approvals.workflow.client import WorkflowClient, WorkflowTransport
from fortis_approvals.tests.test_owner_policy_engine_v2 import (
    ACTOR, CREDS, SOURCE, HTTPFixtureWebAuthn)
import test_github_pilot as m1


def git(root, *args, ok=(0,)):
    env = {**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
           'GIT_TERMINAL_PROMPT': '0'}
    proc = subprocess.run(
        ['git', '-c', 'credential.helper=', '-c', 'core.hooksPath=/dev/null', *args],
        cwd=root, env=env, capture_output=True)
    if proc.returncode not in ok:
        raise AssertionError(proc.stderr.decode(errors='replace'))
    return proc.stdout.decode('utf-8', 'strict').strip()


class LocalBootstrapBackend(GitHubGitBackend):
    """Test-only fixed local-file upstream; never selected by request/env."""
    def __init__(self, root, remote):
        self.root = Path(root); self.root.mkdir(mode=0o700)
        self.remote = Path(remote); self.owner = 'PilotOwner'; self.repositories = None
        from fortis_approvals.workflow.common import Git
        self.git = Git(self.root / 'runner', protocols='file')
        self.pushes = 0
        self.lock = RLock()
        self.token_path = self.root / 'unused-token'
        original_run = self.git.run
        def counted_run(args, **kwargs):
            if args and args[0] == 'push':
                self.pushes += 1
            return original_run(args, **kwargs)
        self.git.run = counted_run

    def url(self, repo):
        if type(repo) is not str or repo.casefold() != 'sandbox':
            raise Denied('GIT_REPOSITORY_DENIED')
        return str(self.remote)

    @contextmanager
    def credentials(self, repo):
        yield None


class BootstrapGitFixture:
    def __init__(self, root):
        self.root = Path(root)
        self.primary = self.root / 'Repos' / 'sandbox'
        self.primary.mkdir(parents=True)
        self.worktrees = self.root / 'Worktrees' / 'sandbox'
        self.worktrees.mkdir(parents=True)
        git(self.primary, 'init', '-b', 'main')
        git(self.primary, 'config', 'user.name', 'Offline Owner')
        git(self.primary, 'config', 'user.email', 'offline@example.invalid')
        (self.primary / 'README.md').write_text('base\n')
        (self.primary / 'delete.txt').write_text('remove later\n')
        git(self.primary, 'add', 'README.md', 'delete.txt')
        git(self.primary, 'commit', '-m', 'root commit')
        self.root_sha = git(self.primary, 'rev-parse', 'HEAD')
        git(self.primary, 'checkout', '-b', 'feature')
        (self.primary / 'run.sh').write_text('#!/bin/sh\necho bootstrap-fixture\n')
        (self.primary / 'run.sh').chmod(0o755)
        (self.primary / 'binary.dat').write_bytes(bytes(range(256)))
        git(self.primary, 'add', 'run.sh', 'binary.dat')
        git(self.primary, 'commit', '-m', 'feature branch commits')
        git(self.primary, 'checkout', 'main')
        (self.primary / 'README.md').write_text('base\nmain change\n')
        git(self.primary, 'add', 'README.md')
        git(self.primary, 'commit', '-m', 'main change')
        git(self.primary, 'merge', '--no-ff', 'feature', '-m', 'merge feature branch')
        git(self.primary, 'rm', 'delete.txt')
        git(self.primary, 'commit', '-m', 'delete obsolete file')
        self.expected = git(self.primary, 'rev-parse', 'main')
        self.commits = git(self.primary, 'rev-list', self.expected).splitlines()
        git(self.primary, 'remote', 'add', 'origin',
            'https://github.com/PilotOwner/sandbox.git')
        helper = self.root / 'legacy-helper'
        helper.write_text('#!/bin/sh\ntouch ' + str(self.root / 'HELPER_RAN') + '\nexit 1\n')
        helper.chmod(0o700)
        git(self.primary, 'config', 'credential.helper', str(helper))
        self.remote = self.root / 'remote.git'
        git(self.root, 'init', '--bare', str(self.remote))
        self.backend = LocalBootstrapBackend(self.root / 'gateway-git', self.remote)


class FakeBootstrapAPI:
    def __init__(self, fixture):
        self.fixture = fixture
        self.backend = fixture.backend
        self.repo_id = 123456789
        self.full_name = 'PilotOwner/sandbox'
        self.repo_slug = 'sandbox'
        self.private = True
        self.archived = False
        self.disabled = False
        self.default_branch = 'main'
        self.calls = []
        self.posts = 0
        self.missing = False
        self.override_main_sha = None

    def request(self, method, path, *, params=None, body=None,
                expected_statuses=(200,), allow_not_found=False):
        if not GitHubHTTPTransport._route_allowed(method, path):
            raise Denied('GITHUB_HTTP_ROUTE_DENIED')
        self.calls.append((method, path))
        prefix = '/repos/PilotOwner/'
        if path.startswith(prefix):
            rest = path[len(prefix):]
            slug, sep, tail = rest.partition('/')
            if slug.casefold() == self.repo_slug.casefold():
                path = prefix + self.repo_slug + (sep + tail if sep else '')
        base = '/repos/PilotOwner/' + self.repo_slug
        refs = self.backend.refs('sandbox')
        if method == 'GET' and path == base:
            if self.missing:
                if allow_not_found:
                    return {'_httpStatus': 404}
                raise Denied('GITHUB_BOOTSTRAP_REPO_INFO_INVALID')
            return dict(id=self.repo_id, name='sandbox', full_name=self.full_name,
                        private=self.private, default_branch=self.default_branch,
                        archived=self.archived, disabled=self.disabled,
                        html_url='https://github.com/PilotOwner/sandbox', pushed_at=None)
        if method == 'GET' and path.startswith(base + '/git/ref/heads/'):
            name = unquote(path.split('/git/ref/heads/', 1)[1])
            if name == 'main' and self.override_main_sha is not None:
                return {'object': {'sha': self.override_main_sha}}
            if name not in refs:
                if allow_not_found:
                    return {'_httpStatus': 404}
                raise Denied('GITHUB_BOOTSTRAP_REF_NOT_FOUND_FIXTURE')
            return {'object': {'sha': refs[name]}}
        if method == 'GET' and path == base + '/branches':
            rows = [dict(name=name, commit={'sha': sha}, protected=name == 'main')
                    for name, sha in sorted(refs.items())]
            start = (params['page'] - 1) * params['per_page']
            return rows[start:start + params['per_page']]
        if method == 'GET' and path.startswith(base + '/branches/'):
            name = unquote(path.split('/branches/', 1)[1])
            if name not in refs:
                if allow_not_found:
                    return {'_httpStatus': 404}
                raise Denied('GITHUB_BOOTSTRAP_BRANCH_NOT_FOUND_FIXTURE')
            return dict(name=name, commit={'sha': refs[name]}, protected=name == 'main')
        if method == 'GET' and path.startswith(base + '/compare/'):
            first, last = path.split('/compare/', 1)[1].split('...')
            for commit in (first, last):
                found = subprocess.run(['git', 'cat-file', '-e', commit + '^{commit}'],
                                       cwd=self.fixture.remote, capture_output=True)
                if found.returncode:
                    if allow_not_found:
                        return {'_httpStatus': 404}
                    raise Denied('GITHUB_BOOTSTRAP_COMPARE_UNAVAILABLE')
            common = git(self.fixture.remote, 'merge-base', first, last)
            behind, ahead = map(int, git(self.fixture.remote,
                'rev-list', '--left-right', '--count', first + '...' + last).split())
            status = ('identical' if first == last else 'ahead' if not behind
                      else 'behind' if not ahead else 'diverged')
            return dict(status=status, behind_by=behind, ahead_by=ahead,
                        base_commit={'sha': first}, merge_base_commit={'sha': common})
        raise AssertionError((method, path, params, body))


class BootstrapUnitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bootstrap-unit-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_config_gate_default_disabled_and_explicit_native_dynamic_opt_in(self):
        base = {'FORTIS_GITHUB_PILOT': '1', 'FORTIS_GITHUB_OWNER': 'PilotOwner',
                'FORTIS_GITHUB_REPOSITORY': 'sandbox',
                'FORTIS_GITHUB_FILE_PR_BRANCH':
                    'fortis-e2e/11111111-1111-4111-8111-111111111111-approve',
                'FORTIS_GITHUB_CI_READS': '1',
                'FORTIS_GITHUB_NATIVE_WORKTREE': '1',
                'FORTIS_GITHUB_REQUIRED_WORKFLOWS': '101',
                'FORTIS_GITHUB_NATIVE_MULTI_REPO': '1'}
        self.assertFalse(config_from_environment(base).bootstrap_main)
        self.assertTrue(config_from_environment(
            {**base, 'FORTIS_GITHUB_BOOTSTRAP_MAIN': '1'}).bootstrap_main)
        for value in ('2', 'yes', 'true'):
            with self.assertRaisesRegex(ValueError, 'GITHUB_BOOTSTRAP_MAIN_CONFIG_INVALID'):
                config_from_environment({**base, 'FORTIS_GITHUB_BOOTSTRAP_MAIN': value})
        with self.assertRaisesRegex(ValueError, 'GITHUB_PILOT_PARTIAL_CONFIGURATION'):
            config_from_environment({'FORTIS_GITHUB_PILOT': '0',
                                     'FORTIS_GITHUB_BOOTSTRAP_MAIN': '1'})
        with self.assertRaisesRegex(ValueError, 'GITHUB_BOOTSTRAP_MAIN_CONFIG_INVALID'):
            GitHubPilotConfig('PilotOwner', 'sandbox', bootstrap_main=True)
        legacy_branch = 'fortis-e2e/11111111-1111-4111-8111-111111111111-approve'
        with self.assertRaisesRegex(ValueError, 'GITHUB_BOOTSTRAP_MAIN_CONFIG_INVALID'):
            GitHubPilotConfig('PilotOwner', 'sandbox', file_pr_branch=legacy_branch,
                native_worktree=True, ci_reads=True, required_workflows=(1,),
                dynamic_repositories=True, bootstrap_main='yes')
        self.assertTrue(GitHubPilotConfig('PilotOwner', 'sandbox', file_pr_branch=legacy_branch,
            native_worktree=True, ci_reads=True, required_workflows=(1,),
            dynamic_repositories=True, bootstrap_main=True).bootstrap_main)

    def test_porcelain_parser_requires_exact_source_destination_and_new_flag(self):
        sha = '1' * 40
        good = ('To https://github.com/PilotOwner/sandbox.git\n'
                '*\t' + sha + ':refs/heads/main\t[new branch]\nDone\n')
        self.assertEqual(parse_bootstrap_porcelain(good, sha),
                         {'source': sha, 'destination': 'refs/heads/main',
                          'creationFlag': '*'})
        up_to_date = ('To https://github.com/PilotOwner/sandbox.git\n'
                      '=\t' + sha + ':refs/heads/main\t[up to date]\nDone\n')
        for bad in (up_to_date,
                good.replace('*\t', '+\t'),
                good.replace(sha + ':refs/heads/main', 'refs/heads/main:refs/heads/main'),
                good.replace('refs/heads/main\t', 'refs/heads/other\t'),
                good + '*\t' + sha + ':refs/heads/main\t[new branch]\n',
                'To https://github.com/PilotOwner/sandbox.git\nDone\n',
                'To x\n*\t' + sha + ':refs/heads/main\t[new branch]\nExtra\nDone\n'):
            with self.subTest(case=bad), self.assertRaises(Denied):
                parse_bootstrap_porcelain(bad, sha)

    def _metadata(self, digest, *, repo='sandbox', repo_id=123456789,
                  expected='a' * 40, staged=None, size=4):
        return dict(kind='bootstrap_main', repository=repo, repositoryId=repo_id,
            branch='main', expectedMainSha=expected, artifactSha256=digest,
            bundleBytes=size, historyCommitCount=1,
            historyRootSha=expected, historyCommits=[expected],
            paths=['README.md'], sensitivePaths=[], historyRiskPaths=[])

    def test_store_quota_orphan_interrupt_idempotency_and_ttl_reclaim(self):
        store = Store(self.root / 'store')
        now = 1_000_000
        protected = set()
        staged = []
        for i in range(BOOTSTRAP_ARTIFACT_COUNT_LIMIT):
            data = ('bundle-%02d' % i).encode()
            digest = hashlib.sha256(data).hexdigest()
            meta = self._metadata(digest, expected=('%040x' % (i + 1)), size=len(data))
            result = store.stage_bootstrap_artifact(
                'actor', digest, data, meta, protected=protected, now=now)
            self.assertEqual(result['stagedAtUtc'], now)
            staged.append((digest, data, meta))
        # Idempotent same digest/metadata does not consume another slot.
        same = staged[0]
        self.assertEqual(store.stage_bootstrap_artifact(
            'actor', same[0], same[1], same[2], protected=protected, now=now + 1)['stagedAtUtc'],
            now)
        # Seventeenth artifact exceeds quota unless old protected artifacts are reclaimable.
        extra = b'seventeenth'
        extra_digest = hashlib.sha256(extra).hexdigest()
        extra_meta = self._metadata(extra_digest, expected='f' * 40, size=len(extra))
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED'):
            store.stage_bootstrap_artifact('actor', extra_digest, extra,
                extra_meta, protected=protected, now=now)
        # Active ASK/UNCERTAIN/unresolved references protect even after TTL.
        all_digests = {d for d, _, _ in staged}
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED'):
            store.stage_bootstrap_artifact('actor', extra_digest, extra, extra_meta,
                protected=all_digests, now=now + BOOTSTRAP_ARTIFACT_TTL_SECONDS + 1)
        # Interrupted file-before-SQLite write is counted before TTL.
        orphan = b'orphan-bytes'
        orphan_digest = hashlib.sha256(orphan).hexdigest()
        orphan_path = store.artifacts / (orphan_digest + '.bundle')
        orphan_path.write_bytes(orphan)
        os.utime(orphan_path, (now, now))
        # Reclaim a terminal artifact after TTL, do not delete protected ones.
        terminal_first = staged[0]
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED'):
            store.stage_bootstrap_artifact('actor', extra_digest, extra, extra_meta,
                protected=all_digests - {terminal_first[0]}, now=now)
        # At TTL the unprotected terminal artifact and orphan file both reclaim;
        # protected rows remain byte-for-byte.
        result = store.stage_bootstrap_artifact('actor', extra_digest, extra, extra_meta,
            protected=all_digests - {terminal_first[0]},
            now=now + BOOTSTRAP_ARTIFACT_TTL_SECONDS + 1)
        self.assertEqual(result['artifactSha256'], extra_digest)
        self.assertFalse((store.artifacts / (terminal_first[0] + '.bundle')).exists())
        self.assertFalse(orphan_path.exists())
        self.assertEqual(store.artifact('actor', extra_digest)['artifactSha256'], extra_digest)
        # Interrupted matching digest with no SQLite row is adopted without new bytes.
        other = Store(self.root / 'store-adopt')
        adopt = b'adopt-bytes'
        adopt_digest = hashlib.sha256(adopt).hexdigest()
        adopt_path = other.artifacts / (adopt_digest + '.bundle')
        adopt_path.write_bytes(adopt)
        adopt_meta = self._metadata(adopt_digest, expected='e' * 40, size=len(adopt))
        adopted = other.stage_bootstrap_artifact('actor', adopt_digest, adopt, adopt_meta,
            protected=protected, now=now + 20)
        self.assertEqual(adopted['artifactSha256'], adopt_digest)
        # Corrupt orphan bytes fail closed rather than being overwritten.
        bad = b'bad-orphan'
        bad_digest = hashlib.sha256(bad).hexdigest()
        (other.artifacts / (bad_digest + '.bundle')).write_bytes(b'corrupt')
        bad_meta = self._metadata(bad_digest, expected='d' * 40, size=len(bad))
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED'):
            other.stage_bootstrap_artifact('actor', bad_digest, bad, bad_meta,
                protected=protected, now=now + 21)

    def test_store_protected_metadata_less_orphan_is_never_reclaimed(self):
        store = Store(self.root / 'store-protected-orphan')
        now = 2_000_000
        staged = []
        for i in range(15):
            data = ('protected-row-%02d' % i).encode()
            digest = hashlib.sha256(data).hexdigest()
            meta = self._metadata(digest, expected=('%040x' % (i + 1)), size=len(data))
            store.stage_bootstrap_artifact('actor', digest, data, meta,
                protected=set(), now=now)
            staged.append(digest)
        orphan = b'protected-metadata-less-orphan'
        orphan_digest = hashlib.sha256(orphan).hexdigest()
        orphan_path = store.artifacts / (orphan_digest + '.bundle')
        orphan_path.write_bytes(orphan)
        os.utime(orphan_path, (now, now))
        protected = set(staged) | {orphan_digest}
        extra = b'quota-probe'
        extra_digest = hashlib.sha256(extra).hexdigest()
        extra_meta = self._metadata(extra_digest, expected='f' * 40, size=len(extra))
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED'):
            store.stage_bootstrap_artifact('actor', extra_digest, extra,
                extra_meta, protected=protected,
                now=now + BOOTSTRAP_ARTIFACT_TTL_SECONDS + 1)
        self.assertEqual(orphan_path.read_bytes(), orphan)
        self.assertFalse((store.artifacts / (extra_digest + '.bundle')).exists())
        for digest in staged:
            self.assertTrue((store.artifacts / (digest + '.bundle')).is_file())
        with store.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM artifacts').fetchone()[0],
                             15)

    def test_store_metadata_file_inconsistency_preserves_evidence_and_fails_closed(self):
        store = Store(self.root / 'store-inconsistent')
        now = 2_100_000
        first = b'first-consistent'
        first_digest = hashlib.sha256(first).hexdigest()
        second = b'second-consistent'
        second_digest = hashlib.sha256(second).hexdigest()
        for data, digest, expected in (
                (first, first_digest, '1' * 40),
                (second, second_digest, '2' * 40)):
            store.stage_bootstrap_artifact('actor', digest, data,
                self._metadata(digest, expected=expected, size=len(data)),
                protected={first_digest, second_digest}, now=now)
        first_path = store.artifacts / (first_digest + '.bundle')
        second_path = store.artifacts / (second_digest + '.bundle')
        first_path.unlink()
        probe = b'inconsistent-probe'
        probe_digest = hashlib.sha256(probe).hexdigest()
        with self.assertRaisesRegex(Denied, 'WORKFLOW_ARTIFACT_INVALID'):
            store.stage_bootstrap_artifact('actor', probe_digest, probe,
                self._metadata(probe_digest, expected='3' * 40, size=len(probe)),
                protected=set(), now=now + BOOTSTRAP_ARTIFACT_TTL_SECONDS + 1)
        self.assertFalse(first_path.exists())
        self.assertEqual(second_path.read_bytes(), second)
        with store.db() as db:
            self.assertEqual(
                {r[0] for r in db.execute('SELECT digest FROM artifacts')},
                {first_digest, second_digest})
        # A non-target corrupt orphan is evidence, not a reclaim candidate.
        corrupt_store = Store(self.root / 'store-corrupt-orphan')
        corrupt = b'not-the-digest-bytes'
        corrupt_digest = hashlib.sha256(b'expected-corrupt-content').hexdigest()
        corrupt_path = corrupt_store.artifacts / (corrupt_digest + '.bundle')
        corrupt_path.write_bytes(corrupt)
        os.utime(corrupt_path, (now, now))
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED'):
            corrupt_store.stage_bootstrap_artifact('actor', probe_digest, probe,
                self._metadata(probe_digest, expected='3' * 40, size=len(probe)),
                protected=set(), now=now + BOOTSTRAP_ARTIFACT_TTL_SECONDS + 1)
        self.assertEqual(corrupt_path.read_bytes(), corrupt)
        self.assertFalse((corrupt_store.artifacts / (probe_digest + '.bundle')).exists())

    def test_store_crash_orphan_accounting_fails_closed_until_ttl_reclaim(self):
        store = Store(self.root / 'store-crash')
        now = 2_200_000
        staged = []
        for i in range(15):
            data = ('crash-staged-%02d' % i).encode()
            digest = hashlib.sha256(data).hexdigest()
            store.stage_bootstrap_artifact('actor', digest, data,
                self._metadata(digest, expected=('%040x' % (i + 1)), size=len(data)),
                protected=set(), now=now)
            staged.append((digest, data))
        orphan = b'crash-between-file-and-row'
        orphan_digest = hashlib.sha256(orphan).hexdigest()
        orphan_path = store.artifacts / (orphan_digest + '.bundle')
        orphan_path.write_bytes(orphan)
        os.utime(orphan_path, (now, now))
        extra = b'after-crash-new'
        extra_digest = hashlib.sha256(extra).hexdigest()
        extra_meta = self._metadata(extra_digest, expected='9' * 40, size=len(extra))
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED'):
            store.stage_bootstrap_artifact('actor', extra_digest, extra,
                extra_meta, protected=set(), now=now)
        self.assertEqual(orphan_path.read_bytes(), orphan)
        protected = {digest for digest, _ in staged[:14]}
        result = store.stage_bootstrap_artifact('actor', extra_digest, extra,
            extra_meta, protected=protected,
            now=now + BOOTSTRAP_ARTIFACT_TTL_SECONDS + 1)
        self.assertEqual(result['artifactSha256'], extra_digest)
        self.assertFalse(orphan_path.exists())
        self.assertFalse((store.artifacts / (staged[14][0] + '.bundle')).exists())
        for digest, _ in staged[:14]:
            self.assertTrue((store.artifacts / (digest + '.bundle')).is_file())

    def test_store_bootstrap_byte_quota_is_finite(self):
        store = Store(self.root / 'store-bytes')
        with patch('fortis_approvals.workflow.store.BOOTSTRAP_ARTIFACT_BYTES_LIMIT', 10):
            for index in range(2):
                data = bytes([index]) + b'abc'
                digest = hashlib.sha256(data).hexdigest()
                meta = self._metadata(digest, expected=('%040x' % (index + 1)), size=4)
                store.stage_bootstrap_artifact('actor', digest, data, meta,
                    protected=set(), now=1000 + index)
            data = b'xyz!'
            digest = hashlib.sha256(data).hexdigest()
            meta = self._metadata(digest, expected='f' * 40, size=4)
            with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED'):
                store.stage_bootstrap_artifact('actor', digest, data, meta,
                    protected=set(), now=1005)

    def test_bundle_history_metadata_risk_paths_and_bounds(self):
        fixture = BootstrapGitFixture(self.root / 'git')
        workflows = fixture.primary / '.github' / 'workflows'
        workflows.mkdir(parents=True)
        (workflows / 'ci.yml').write_text('name: fixture\n')
        (fixture.primary / '.env').write_text('PLACEHOLDER=not-used\n')
        (fixture.primary / 'run.sh').write_text('changed\n')
        git(fixture.primary, 'add', '.github/workflows/ci.yml', '.env', 'run.sh')
        git(fixture.primary, 'commit', '-m', 'sensitive and risk path fixture')
        tip = git(fixture.primary, 'rev-parse', 'main')
        bundle = self.root / 'valid.bundle'
        git(fixture.primary, 'bundle', 'create', str(bundle), 'refs/heads/main')
        data = bundle.read_bytes()
        metadata = fixture.backend.validate_bootstrap('sandbox', tip, data)
        self.assertEqual(metadata['expectedMainSha'], tip)
        self.assertEqual(metadata['artifactSha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(metadata['historyRootSha'], fixture.root_sha)
        self.assertEqual(metadata['historyCommitCount'], len(fixture.commits) + 1)
        self.assertEqual(metadata['historyCommits'][0], tip)
        self.assertIn('.github/workflows/ci.yml', metadata['sensitivePaths'])
        self.assertIn('.env', metadata['historyRiskPaths'])
        self.assertIn('run.sh', metadata['paths'])
        # Wrong ref set and wrong SHA are rejected before any remote write.
        multi = self.root / 'multi.bundle'
        git(fixture.primary, 'bundle', 'create', str(multi),
            'refs/heads/main', 'refs/heads/feature')
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_BUNDLE_REF_INVALID'):
            fixture.backend.validate_bootstrap('sandbox', tip, multi.read_bytes())
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_SHA_MISMATCH'):
            fixture.backend.validate_bootstrap('sandbox', 'f' * 40, data)
        with patch('fortis_approvals.workflow.git_backend.MAX_BOOTSTRAP_COMMITS', 2):
            with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_HISTORY_LIMIT'):
                fixture.backend.validate_bootstrap('sandbox', tip, data)
        with patch('fortis_approvals.workflow.git_backend.MAX_BOOTSTRAP_PATHS', 2):
            with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_HISTORY_LIMIT'):
                fixture.backend.validate_bootstrap('sandbox', tip, data)
        with patch('fortis_approvals.workflow.git_backend.MAX_BOOTSTRAP_PREVIEW_BYTES', 50):
            with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_HISTORY_LIMIT'):
                fixture.backend.validate_bootstrap('sandbox', tip, data)
        with patch('fortis_approvals.workflow.git_backend.MAX_BUNDLE', 8):
            with self.assertRaisesRegex(Denied, 'GIT_BUNDLE_LIMIT'):
                fixture.backend.validate_bootstrap('sandbox', tip, data)

    def test_policy_admission_editor_and_inner_policy_forbid_bootstrap_allow(self):
        from types import SimpleNamespace
        transport = SimpleNamespace(request=lambda *a, **k: None)
        adapter = NativeGitHubAdapter(transport, config=GitHubPilotConfig('PilotOwner',
            'sandbox', file_pr_branch='fortis-e2e/11111111-1111-4111-8111-111111111111-approve',
            ci_reads=True, native_worktree=True, required_workflows=(1,),
            dynamic_repositories=True, bootstrap_main=True), root=self.root / 'adapter',
            actor=ACTOR, backend=None, store=None)
        req = dict(service='github', operation='bootstrap_main', target='sandbox')
        self.assertEqual(adapter.inner_policy(ACTOR, req), 'ASK')
        self.assertEqual(adapter.inner_policy('other', req), 'DENY')
        disabled = NativeGitHubAdapter(transport, config=GitHubPilotConfig('PilotOwner',
            'sandbox', file_pr_branch='fortis-e2e/11111111-1111-4111-8111-111111111111-approve',
            ci_reads=True, native_worktree=True, required_workflows=(1,),
            dynamic_repositories=True, bootstrap_main=False), root=self.root / 'disabled',
            actor=ACTOR, backend=None, store=None)
        self.assertEqual(disabled.inner_policy(ACTOR, req), 'DENY')
        # Real unified policy + owner editor denies ALLOW, preserves DENY choice.
        auth = Authenticator({'machine': ACTOR})
        owner = HTTPFixtureWebAuthn()
        owner.origin = 'http://localhost:18990'
        policy_core = UnifiedPolicyCore(self.root / 'policy.sqlite',
            adapters={'github': adapter}, policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='test')
        # Derive admission must give only {DENY, ASK} in both editor modes.
        broker = SimpleNamespace(core=policy_core,
            actor_read_operations={}, actor_operations={ACTOR: frozenset({('github', 'bootstrap_main')})})
        native = {'actor': ACTOR, 'workspace': object()}
        for all_methods in (False, True):
            choices = derive_admission(policy_core, broker, native=native,
                extension_runtime=None, allow_all_method_policy_upgrade=all_methods)
            self.assertEqual(choices[(ACTOR, 'github', 'bootstrap_main')], {'DENY', 'ASK'})
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_OWNER_POLICY_ALLOW_DENIED'):
            PolicyAdmission(policy_core, {(ACTOR, 'github', 'bootstrap_main'):
                {'DENY', 'ASK', 'ALLOW'}})
        policy_core.install_policy_authority(
            {(ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}})
        editor = OwnerPolicyEditor(policy_core, owner, source_digest=SOURCE,
                                   credential_generation=lambda: CREDS)
        def candidate(desired, expected='ASK'):
            with policy_core._db() as db:
                rev, _, _ = policy_core._snapshot(db)
            return dict(actor=ACTOR, provider='github', operation='bootstrap_main',
                scope='actor', target=None, expectedPolicy=expected, desiredPolicy=desired,
                expectedRevision=rev, expectedPolicyVersion=policy_core.policy_version,
                reasonCode='OWNER_POLICY_CHANGE')
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_OWNER_POLICY_ALLOW_DENIED'):
            policy_core.preview_change(candidate('ALLOW'))
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_OWNER_POLICY_ALLOW_DENIED'):
            editor.begin(owner._session, owner._csrf, candidate('ALLOW'))
        begun = editor.begin(owner._session, owner._csrf, candidate('DENY'))
        editor.finish(owner._session, owner._csrf, begun['ceremonyId'],
                      {'syntheticTestOnlyUv': True}, begun['change'])
        self.assertEqual(policy_core._policy(ACTOR, req), 'DENY')
        # An exact DENY is preserved and cannot be raised to ALLOW.
        with policy_core._db() as db:
            rev, _, _ = policy_core._snapshot(db)
        exact = candidate('ASK')
        exact.update(scope='exact', target='sandbox', expectedPolicy='DENY',
            expectedRevision=rev, expectedPolicyVersion=policy_core.policy_version)
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_OWNER_POLICY_ALLOW_DENIED'):
            policy_core.preview_change({**exact, 'desiredPolicy': 'ALLOW'})
        # Exact target DENY overrides actor ASK after restore to ASK.
        restore = candidate('ASK', expected='DENY')
        begun = editor.begin(owner._session, owner._csrf, restore)
        editor.finish(owner._session, owner._csrf, begun['ceremonyId'],
                      {'syntheticTestOnlyUv': True}, begun['change'])
        with policy_core._db() as db:
            rev, _, _ = policy_core._snapshot(db)
        exact_deny = candidate('DENY')
        exact_deny.update(scope='exact', target='sandbox', expectedRevision=rev,
                          expectedPolicyVersion=policy_core.policy_version)
        begun = editor.begin(owner._session, owner._csrf, exact_deny)
        editor.finish(owner._session, owner._csrf, begun['ceremonyId'],
                      {'syntheticTestOnlyUv': True}, begun['change'])
        self.assertEqual(policy_core._policy(ACTOR, req), 'DENY')
        self.assertEqual(policy_core._policy(ACTOR, {**req, 'target': 'other'}), 'ASK')

    def test_exact_and_legacy_deny_apply_to_canonical_bootstrap_identity(self):
        from fortis_approvals.extensions.owner_policy_local_core_phase6c import LocalDenyCore
        from fortis_approvals.extensions.owner_policy_local_deny_apply_phase6c1 import OwnerLocalDenyApply
        legacy_branch = 'fortis-e2e/11111111-1111-4111-8111-111111111111-approve'
        config = GitHubPilotConfig('PilotOwner', 'sandbox',
            file_pr_branch=legacy_branch, ci_reads=True, native_worktree=True,
            required_workflows=(1,), dynamic_repositories=True,
            bootstrap_main=True)
        auth = Authenticator({'machine': ACTOR})
        owner = HTTPFixtureWebAuthn()
        owner.origin = 'http://localhost:18990'
        class RepoTransport:
            def request(self, method, path, *, params=None, body=None,
                        expected_statuses=(200,), allow_not_found=False):
                if method == 'GET' and path.startswith('/repos/PilotOwner/'):
                    return dict(id=7001, name='sandbox',
                        full_name='PilotOwner/sandbox', private=True,
                        default_branch='main', archived=False, disabled=False,
                        html_url='https://github.com/PilotOwner/sandbox',
                        pushed_at=None)
                raise AssertionError((method, path))
        payload = dict(requestId=str(uuid.uuid4()), service='github',
            operation='bootstrap_main', target='Sandbox',
            params=dict(expectedMainSha='a' * 40,
                artifactSha256='b' * 64, repositoryId=7001),
            expectedVersion=0, reason='Case variant exact/legacy deny probe')
        core = UnifiedPolicyCore(self.root / 'exact-deny.sqlite',
            adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK',
                (ACTOR, 'github', 'bootstrap_main', 'sandbox'): 'DENY'},
            authenticator=auth, owner_verifier=owner, policy_version='exact-test')
        core.install_policy_authority(
            {(ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}})
        adapter = NativeGitHubAdapter(RepoTransport(), config=config,
            root=self.root / 'exact-adapter', actor=ACTOR, backend=None,
            store=None, observation_core=core)
        core.adapters['github'] = adapter
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            core.submit(ACTOR, payload)
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            adapter.stage_bootstrap_main('Sandbox', 'a' * 40, b'x')
        with core._db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM requests').fetchone()[0], 0)

        # V1 legacy exact DENY for the canonical repository also denies a
        # case/alias target that would otherwise match only actor ASK.
        legacy_path = self.root / 'legacy-deny.sqlite'
        legacy = LocalDenyCore(legacy_path, adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='legacy-test')
        apply = OwnerLocalDenyApply(legacy, owner, source_digest=SOURCE,
            credential_generation_digest=CREDS, runtime_sonar_only=False)
        candidate = dict(actor=ACTOR, provider='github',
            operation='bootstrap_main', target='sandbox',
            expectedConfiguredScope='actor', expectedConfiguredPolicy='ASK',
            expectedPolicyVersion=legacy.policy_version, expectedRevision=0,
            reasonCode='OWNER_DENY_EXACT')
        begun = apply.begin_deny(owner._session, owner._csrf, candidate)
        apply.finish_deny(owner._session, owner._csrf, begun['ceremonyId'],
            {'syntheticTestOnlyUv': True}, begun['change'])
        legacy_core = UnifiedPolicyCore(legacy_path,
            adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='legacy-v2')
        legacy_core.install_policy_authority(
            {(ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}})
        legacy_adapter = NativeGitHubAdapter(RepoTransport(), config=config,
            root=self.root / 'legacy-adapter', actor=ACTOR, backend=None,
            store=None, observation_core=legacy_core)
        legacy_core.adapters['github'] = legacy_adapter
        self.assertEqual(legacy_core._policy(ACTOR, dict(service='github',
            operation='bootstrap_main', target='sandbox')), 'DENY')
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            legacy_core.submit(ACTOR, payload)
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            legacy_adapter.stage_bootstrap_main('Sandbox', 'a' * 40, b'x')
        with legacy_core._db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM requests').fetchone()[0], 0)


    def test_owner_exact_deny_case_rename_and_legacy_survive_repository_identity(self):
        legacy_branch = 'fortis-e2e/11111111-1111-4111-8111-111111111111-approve'
        config = GitHubPilotConfig('PilotOwner', 'sandbox',
            file_pr_branch=legacy_branch, ci_reads=True, native_worktree=True,
            required_workflows=(1,), dynamic_repositories=True,
            bootstrap_main=True)
        auth = Authenticator({'machine': ACTOR})
        owner = HTTPFixtureWebAuthn()
        owner.origin = 'http://localhost:18990'
        class RepoTransport:
            def __init__(self):
                self.slug = 'sandbox'
                self.full_name = 'PilotOwner/sandbox'
                self.repo_id = 7101
            def request(self, method, path, *, params=None, body=None,
                        expected_statuses=(200,), allow_not_found=False):
                if (method == 'GET' and path.count('/') == 3 and
                        path.startswith('/repos/PilotOwner/') and
                        path.rsplit('/', 1)[1].casefold() == self.slug.casefold()):
                    return dict(id=self.repo_id, name=self.slug,
                        full_name=self.full_name, private=True,
                        default_branch='main', archived=False, disabled=False,
                        html_url='https://github.com/' + self.full_name,
                        pushed_at=None)
                raise AssertionError((method, path))
        def set_exact_policy(core, owner_auth, editor, target, desired='DENY'):
            with core._db() as db:
                rev, _, _ = core._snapshot(db)
            candidate = dict(actor=ACTOR, provider='github',
                operation='bootstrap_main', scope='exact', target=target,
                expectedPolicy='ASK', desiredPolicy=desired,
                expectedRevision=rev, expectedPolicyVersion=core.policy_version,
                reasonCode='OWNER_POLICY_CHANGE')
            begun = editor.begin(owner_auth._session, owner_auth._csrf, candidate)
            editor.finish(owner_auth._session, owner_auth._csrf,
                begun['ceremonyId'], {'syntheticTestOnlyUv': True},
                begun['change'])
        transport = RepoTransport()
        core = UnifiedPolicyCore(self.root / 'owner-exact-case.sqlite',
            adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='case-test')
        core.install_policy_authority(
            {(ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}})
        editor = OwnerPolicyEditor(core, owner, source_digest=SOURCE,
                                   credential_generation=lambda: CREDS)
        adapter = NativeGitHubAdapter(transport, config=config,
            root=self.root / 'owner-exact-case-adapter', actor=ACTOR,
            backend=None, store=None, observation_core=core)
        core.adapters['github'] = adapter
        # Owner-created exact DENY for differently-cased target must deny
        # staging and Core admission for the canonical same-ID repository.
        set_exact_policy(core, owner, editor, 'Sandbox')
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            adapter.stage_bootstrap_main('sandbox', 'a' * 40, b'x')
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            core.submit(ACTOR, dict(requestId=str(uuid.uuid4()),
                service='github', operation='bootstrap_main', target='sandbox',
                params=dict(expectedMainSha='a' * 40,
                    artifactSha256='b' * 64, repositoryId=7101),
                expectedVersion=0, reason='Owner exact case DENY probe'))
        with core._db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM requests').fetchone()[0], 0)

        # Exact DENY for canonical slug remains effective after rename to a
        # new live slug while repositoryId is unchanged; alias is persisted
        # even by the pre-rename denied staging attempt.
        transport2 = RepoTransport()
        core2 = UnifiedPolicyCore(self.root / 'owner-exact-rename.sqlite',
            adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='rename-test')
        core2.install_policy_authority(
            {(ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}})
        editor2 = OwnerPolicyEditor(core2, owner, source_digest=SOURCE,
                                    credential_generation=lambda: CREDS)
        adapter2 = NativeGitHubAdapter(transport2, config=config,
            root=self.root / 'owner-exact-rename-adapter', actor=ACTOR,
            backend=None, store=None, observation_core=core2)
        core2.adapters['github'] = adapter2
        set_exact_policy(core2, owner, editor2, 'sandbox')
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            adapter2.stage_bootstrap_main('sandbox', 'a' * 40, b'x')
        transport2.slug = 'renamed'
        transport2.full_name = 'PilotOwner/renamed'
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            adapter2.stage_bootstrap_main('renamed', 'a' * 40, b'x')
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            core2.submit(ACTOR, dict(requestId=str(uuid.uuid4()),
                service='github', operation='bootstrap_main', target='renamed',
                params=dict(expectedMainSha='a' * 40,
                    artifactSha256='b' * 64, repositoryId=7101),
                expectedVersion=0, reason='Owner exact rename DENY probe'))
        with core2._db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM requests').fetchone()[0], 0)

        # Existing V1 legacy exact DENY follows the same case/rename identity.
        legacy_path = self.root / 'owner-legacy-rename.sqlite'
        from fortis_approvals.extensions.owner_policy_local_core_phase6c import LocalDenyCore
        from fortis_approvals.extensions.owner_policy_local_deny_apply_phase6c1 import OwnerLocalDenyApply
        legacy = LocalDenyCore(legacy_path, adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='legacy')
        apply = OwnerLocalDenyApply(legacy, owner, source_digest=SOURCE,
            credential_generation_digest=CREDS, runtime_sonar_only=False)
        candidate = dict(actor=ACTOR, provider='github',
            operation='bootstrap_main', target='sandbox',
            expectedConfiguredScope='actor', expectedConfiguredPolicy='ASK',
            expectedPolicyVersion=legacy.policy_version, expectedRevision=0,
            reasonCode='OWNER_DENY_EXACT')
        begun = apply.begin_deny(owner._session, owner._csrf, candidate)
        apply.finish_deny(owner._session, owner._csrf, begun['ceremonyId'],
            {'syntheticTestOnlyUv': True}, begun['change'])
        legacy_core = UnifiedPolicyCore(legacy_path,
            adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='legacy-v2')
        legacy_core.install_policy_authority(
            {(ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}})
        transport3 = RepoTransport()
        legacy_adapter = NativeGitHubAdapter(transport3, config=config,
            root=self.root / 'owner-legacy-rename-adapter', actor=ACTOR,
            backend=None, store=None, observation_core=legacy_core)
        legacy_core.adapters['github'] = legacy_adapter
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            legacy_adapter.stage_bootstrap_main('Sandbox', 'a' * 40, b'x')
        transport3.slug = 'renamed'; transport3.full_name = 'PilotOwner/renamed'
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            legacy_adapter.stage_bootstrap_main('renamed', 'a' * 40, b'x')
        with self.assertRaisesRegex(Denied, 'OPERATION_DENIED'):
            legacy_core.submit(ACTOR, dict(requestId=str(uuid.uuid4()),
                service='github', operation='bootstrap_main', target='renamed',
                params=dict(expectedMainSha='a' * 40,
                    artifactSha256='b' * 64, repositoryId=7101),
                expectedVersion=0, reason='Legacy exact rename DENY probe'))
        with legacy_core._db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM requests').fetchone()[0], 0)


    def test_exact_deny_before_first_observation_fails_closed_after_rename(self):
        legacy_branch = 'fortis-e2e/11111111-1111-4111-8111-111111111111-approve'
        config = GitHubPilotConfig('PilotOwner', 'renamed',
            file_pr_branch=legacy_branch, ci_reads=True, native_worktree=True,
            required_workflows=(1,), dynamic_repositories=True,
            bootstrap_main=True)
        auth = Authenticator({'machine': ACTOR})
        owner = HTTPFixtureWebAuthn()
        owner.origin = 'http://localhost:18990'
        class RepoTransport:
            def request(self, method, path, *, params=None, body=None,
                        expected_statuses=(200,), allow_not_found=False):
                if (method == 'GET' and
                        path.casefold() == '/repos/pilotowner/renamed'):
                    return dict(id=123456789, name='renamed',
                        full_name='PilotOwner/renamed', private=True,
                        default_branch='main', archived=False, disabled=False,
                        html_url='https://github.com/PilotOwner/renamed',
                        pushed_at=None)
                raise AssertionError((method, path))
        class NoRemote:
            def __init__(self):
                self.calls = 0
            def bootstrap_remote_refs(self, repository):
                self.calls += 1
                raise AssertionError('REMOTE_MUST_NOT_BE_CALLED')
        transport = RepoTransport()
        backend = NoRemote()
        core = UnifiedPolicyCore(self.root / 'owner-exact-pre-observation.sqlite',
            adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='pre-observation')
        core.install_policy_authority(
            {(ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}})
        editor = OwnerPolicyEditor(core, owner, source_digest=SOURCE,
                                   credential_generation=lambda: CREDS)
        adapter = NativeGitHubAdapter(transport, config=config,
            root=self.root / 'owner-exact-pre-observation-adapter',
            actor=ACTOR, backend=backend, store=None, observation_core=core)
        core.adapters['github'] = adapter
        # No bootstrap staging or other repository lookup has observed either
        # the old name or the current repository ID yet.
        with adapter._db() as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM bootstrap_repository_names').fetchone()[0], 0)
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM bootstrap_attempts').fetchone()[0], 0)
        with core._db() as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM requests').fetchone()[0], 0)
        # Owner sets an exact DENY for the pre-rename slug before any
        # repository identity observation.
        with core._db() as db:
            revision, _, _ = core._snapshot(db)
        candidate = dict(actor=ACTOR, provider='github',
            operation='bootstrap_main', scope='exact', target='sandbox',
            expectedPolicy='ASK', desiredPolicy='DENY',
            expectedRevision=revision, expectedPolicyVersion=core.policy_version,
            reasonCode='OWNER_POLICY_CHANGE')
        begun = editor.begin(owner._session, owner._csrf, candidate)
        editor.finish(owner._session, owner._csrf, begun['ceremonyId'],
            {'syntheticTestOnlyUv': True}, begun['change'])
        # The repository was renamed with unchanged ID 123456789. Because the
        # old name cannot be linked to that ID, the potentially applicable
        # exact DENY fails closed for explicit owner review instead of being
        # ignored.
        with self.assertRaisesRegex(Denied,
                'GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED'):
            adapter.stage_bootstrap_main('renamed', 'a' * 40, b'x')
        with self.assertRaisesRegex(Denied,
                'GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED'):
            core.submit(ACTOR, dict(requestId=str(uuid.uuid4()),
                service='github', operation='bootstrap_main', target='renamed',
                params=dict(expectedMainSha='a' * 40,
                    artifactSha256='b' * 64, repositoryId=123456789),
                expectedVersion=0, reason='Unlinked exact DENY owner review'))
        self.assertEqual(backend.calls, 0)
        with core._db() as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM requests').fetchone()[0], 0)
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM events').fetchone()[0], 0)
        with adapter._db() as db:
            names = {row[0] for row in db.execute(
                'SELECT name FROM bootstrap_repository_names WHERE repository_id=?',
                (123456789,))}
        self.assertIn('renamed', names)
        self.assertNotIn('sandbox', names)

    def test_reused_slug_binding_to_other_repository_id_still_requires_owner_review(self):
        legacy_branch = 'fortis-e2e/11111111-1111-4111-8111-111111111111-approve'
        config = GitHubPilotConfig('PilotOwner', 'renamed',
            file_pr_branch=legacy_branch, ci_reads=True, native_worktree=True,
            required_workflows=(1,), dynamic_repositories=True,
            bootstrap_main=True)
        auth = Authenticator({'machine': ACTOR})
        owner = HTTPFixtureWebAuthn()
        owner.origin = 'http://localhost:18990'
        class RepoTransport:
            def request(self, method, path, *, params=None, body=None,
                        expected_statuses=(200,), allow_not_found=False):
                if (method == 'GET' and
                        path.casefold() == '/repos/pilotowner/renamed'):
                    return dict(id=123456789, name='renamed',
                        full_name='PilotOwner/renamed', private=True,
                        default_branch='main', archived=False, disabled=False,
                        html_url='https://github.com/PilotOwner/renamed',
                        pushed_at=None)
                raise AssertionError((method, path))
        class NoRemote:
            def __init__(self):
                self.calls = 0
            def bootstrap_remote_refs(self, repository):
                self.calls += 1
                raise AssertionError('REMOTE_MUST_NOT_BE_CALLED')
        transport = RepoTransport()
        backend = NoRemote()
        core = UnifiedPolicyCore(self.root / 'owner-exact-reused-slug.sqlite',
            adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=auth, owner_verifier=owner, policy_version='reused-slug')
        core.install_policy_authority(
            {(ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}})
        editor = OwnerPolicyEditor(core, owner, source_digest=SOURCE,
                                   credential_generation=lambda: CREDS)
        adapter = NativeGitHubAdapter(transport, config=config,
            root=self.root / 'owner-exact-reused-slug-adapter',
            actor=ACTOR, backend=backend, store=None, observation_core=core)
        core.adapters['github'] = adapter
        with core._db() as db:
            revision, _, _ = core._snapshot(db)
        candidate = dict(actor=ACTOR, provider='github',
            operation='bootstrap_main', scope='exact', target='sandbox',
            expectedPolicy='ASK', desiredPolicy='DENY',
            expectedRevision=revision, expectedPolicyVersion=core.policy_version,
            reasonCode='OWNER_POLICY_CHANGE')
        begun = editor.begin(owner._session, owner._csrf, candidate)
        editor.finish(owner._session, owner._csrf, begun['ceremonyId'],
            {'syntheticTestOnlyUv': True}, begun['change'])
        # Another repository ID later reused the old slug. This observed alias
        # binding does not prove which repositoryId the earlier exact DENY
        # owner decision referred to.
        with adapter._db() as db:
            db.execute('INSERT INTO bootstrap_repository_names VALUES(?,?)',
                (999, 'sandbox'))
        with self.assertRaisesRegex(Denied,
                'GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED'):
            adapter.stage_bootstrap_main('renamed', 'a' * 40, b'x')
        with self.assertRaisesRegex(Denied,
                'GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED'):
            core.submit(ACTOR, dict(requestId=str(uuid.uuid4()),
                service='github', operation='bootstrap_main', target='renamed',
                params=dict(expectedMainSha='a' * 40,
                    artifactSha256='b' * 64, repositoryId=123456789),
                expectedVersion=0, reason='Reused slug exact DENY owner review'))
        self.assertEqual(backend.calls, 0)
        with core._db() as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM requests').fetchone()[0], 0)
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM events').fetchone()[0], 0)
        with adapter._db() as db:
            rows = {(row[0], row[1]) for row in db.execute(
                'SELECT name,repository_id FROM bootstrap_repository_names')}
        self.assertIn(('sandbox', 999), rows)
        self.assertIn(('renamed', 123456789), rows)
        self.assertNotIn(('sandbox', 123456789), rows)

    def test_protected_digests_cover_ordinary_native_operations_and_quota(self):
        from types import SimpleNamespace
        from fortis_approvals.core import Core
        from fortis_approvals.workflow.store import Store as WorkflowStore
        class FakeGitHub:
            def prepare(self,payload):
                return dict(operation=payload['operation'],
                    target=payload['target'],params=payload['params'])
        core_path = self.root / 'b3-core.sqlite'
        core = Core(core_path,
            adapters={'github': FakeGitHub()},
            policies={(ACTOR, 'github', 'push_commits'): 'ASK'},
            authenticator=Authenticator({'machine': ACTOR}),
            policy_version='b3-test')
        config = GitHubPilotConfig('PilotOwner', 'sandbox',
            file_pr_branch='fortis-e2e/11111111-1111-4111-8111-111111111111-approve',
            ci_reads=True, native_worktree=True, required_workflows=(1,),
            dynamic_repositories=True, bootstrap_main=True)
        store = WorkflowStore(self.root / 'b3-store')
        adapter_root = self.root / 'b3-adapter'; adapter_root.mkdir(mode=0o700)
        adapter = NativeGitHubAdapter(SimpleNamespace(request=lambda *a, **k: None),
            config=config, root=adapter_root, actor=ACTOR, backend=None,
            store=store, observation_core=core)
        push_ident = str(uuid.uuid4())
        push_digest = hashlib.sha256(b'ordinary-push-artifact').hexdigest()
        sent = core.submit(ACTOR, dict(requestId=push_ident,
            service='github', operation='push_commits', target='sandbox',
            params=dict(task='task-1', artifactSha256=push_digest,
                expectedHeadSha=None, newSha='b' * 40),
            expectedVersion=0, reason='PENDING ordinary push evidence'))
        self.assertEqual(sent['state'], 'PENDING')
        self.assertIn(push_digest, adapter._bootstrap_protected_digests())
        # Exercise every active/unresolved Core state for ordinary operation.
        for state in ('PENDING', 'APPROVED', 'DISPATCHED', 'UNCERTAIN',
                      'CLOSED_UNCONFIRMED'):
            with core._db() as db:
                db.execute('UPDATE requests SET state=? WHERE id=?',
                           (state, push_ident))
            with self.subTest(state=state):
                self.assertIn(push_digest,
                              adapter._bootstrap_protected_digests())
        # Terminal history is classifiable as safe terminal, while an
        # unknown state must fail closed rather than classify the artifact.
        with core._db() as db:
            db.execute("UPDATE requests SET state='STALE' WHERE id=?",
                       (push_ident,))
        self.assertNotIn(push_digest, adapter._bootstrap_protected_digests())
        # A terminal request still pins a metadata-less orphan: without its
        # metadata row it cannot be safely classified as reclaimable evidence.
        self.assertIn(push_digest,
                      adapter._bootstrap_protected_orphan_digests())
        with core._db() as db:
            db.execute("UPDATE requests SET state='UNCLASSIFIED' WHERE id=?",
                       (push_ident,))
        with self.assertRaisesRegex(Denied,
                'WORKFLOW_ARTIFACT_REFERENCE_INVALID'):
            adapter._bootstrap_protected_digests()
        with self.assertRaisesRegex(Denied,
                'WORKFLOW_ARTIFACT_REFERENCE_INVALID'):
            adapter._bootstrap_protected_orphan_digests()
        with core._db() as db:
            raw_payload = db.execute(
                'SELECT payload FROM requests WHERE id=?', (push_ident,)
            ).fetchone()[0]
            broken = json.loads(raw_payload)
            broken['params']['artifactSha256'] = 'not-a-digest'
            db.execute('UPDATE requests SET payload=? WHERE id=?',
                (json.dumps(broken, sort_keys=True, separators=(',', ':')),
                 push_ident))
        with self.assertRaisesRegex(Denied,
                'WORKFLOW_ARTIFACT_REFERENCE_INVALID'):
            adapter._bootstrap_protected_digests()
        with core._db() as db:
            db.execute('UPDATE requests SET payload=?, state=? WHERE id=?',
                       (raw_payload, 'PENDING', push_ident))

        # The metadata-less ordinary artifact (partial failure/restored
        # evidence) is protected across TTL and counted in bootstrap quota.
        now = 3_000_000
        orphan_path = store.artifacts / (push_digest + '.bundle')
        orphan_path.write_bytes(b'ordinary-push-artifact')
        orphan_path.chmod(0o600)
        os.utime(orphan_path, (now, now))
        protected = set(adapter._bootstrap_protected_digests())
        protected_orphans = set(adapter._bootstrap_protected_orphan_digests())
        self.assertIn(push_digest, protected)
        self.assertIn(push_digest, protected_orphans)
        bootstrap_rows = set()
        for index in range(15):
            data = ('b3-bootstrap-%02d' % index).encode()
            digest = hashlib.sha256(data).hexdigest()
            meta = dict(kind='bootstrap_main', repository='sandbox',
                repositoryId=123456789, branch='main', expectedMainSha='a' * 40,
                artifactSha256=digest, bundleBytes=len(data),
                historyCommitCount=1, historyRootSha='a' * 40,
                historyCommits=['a' * 40], paths=['README.md'],
                sensitivePaths=[], historyRiskPaths=[])
            store.stage_bootstrap_artifact(ACTOR, digest, data, meta,
                protected=protected, protected_orphans=protected_orphans,
                now=now)
            bootstrap_rows.add(digest)
        # One protected ordinary orphan plus 15 protected bootstrap rows fill
        # the 16-entry quota. Now mark the Core request terminal: the digest is
        # no longer in the active protected set, but the metadata-less orphan
        # is still preserved by protected_orphans across TTL.
        with core._db() as db:
            db.execute("UPDATE requests SET state='STALE' WHERE id=?",
                       (push_ident,))
        protected = bootstrap_rows | set(adapter._bootstrap_protected_digests())
        protected_orphans = set(adapter._bootstrap_protected_orphan_digests())
        self.assertNotIn(push_digest, protected)
        self.assertIn(push_digest, protected_orphans)
        extra = b'b3-extra'
        extra_digest = hashlib.sha256(extra).hexdigest()
        extra_meta = dict(kind='bootstrap_main', repository='sandbox',
            repositoryId=123456789, branch='main', expectedMainSha='c' * 40,
            artifactSha256=extra_digest, bundleBytes=len(extra),
            historyCommitCount=1, historyRootSha='c' * 40,
            historyCommits=['c' * 40], paths=['README.md'],
            sensitivePaths=[], historyRiskPaths=[])
        with self.assertRaisesRegex(Denied,
                'GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED'):
            store.stage_bootstrap_artifact(ACTOR, extra_digest, extra,
                extra_meta, protected=protected,
                protected_orphans=protected_orphans,
                now=now + BOOTSTRAP_ARTIFACT_TTL_SECONDS + 10)
        self.assertEqual(orphan_path.read_bytes(), b'ordinary-push-artifact')
        self.assertFalse((store.artifacts / (extra_digest + '.bundle')).exists())

    def test_bootstrap_attempt_inconsistency_fails_closed_preserving_orphan(self):
        from types import SimpleNamespace
        from fortis_approvals.core import Core
        from fortis_approvals.workflow.store import Store as WorkflowStore
        core = Core(self.root / 'b3-attempt-core.sqlite',
            adapters={'github': object()},
            policies={(ACTOR, 'github', 'bootstrap_main'): 'ASK'},
            authenticator=Authenticator({'machine': ACTOR}),
            policy_version='b3-attempt')
        config = GitHubPilotConfig('PilotOwner', 'sandbox',
            file_pr_branch='fortis-e2e/11111111-1111-4111-8111-111111111111-approve',
            ci_reads=True, native_worktree=True, required_workflows=(1,),
            dynamic_repositories=True, bootstrap_main=True)
        store = WorkflowStore(self.root / 'b3-attempt-store')
        adapter_root = self.root / 'b3-attempt-adapter'; adapter_root.mkdir(mode=0o700)
        adapter = NativeGitHubAdapter(SimpleNamespace(request=lambda *a, **k: None),
            config=config, root=adapter_root, actor=ACTOR, backend=None,
            store=store, observation_core=core)
        digest = hashlib.sha256(b'orphan-attempt').hexdigest()
        orphan = store.artifacts / (digest + '.bundle')
        orphan.write_bytes(b'orphan-attempt'); orphan.chmod(0o600)
        ident = str(uuid.uuid4())
        with adapter._db() as db:
            db.execute("INSERT INTO bootstrap_attempts VALUES(?,?,?,?,?,?,?,NULL)",
                (ident, 'sandbox', 123456789, 'a' * 40, digest,
                 'PUSH_STARTED', 1))
        # PUSH_STARTED protects the artifact in both classifications; a
        # metadata-less orphan cannot be reclaimed even if it is terminal.
        self.assertIn(digest, adapter._bootstrap_protected_digests())
        self.assertIn(digest, adapter._bootstrap_protected_orphan_digests())
        with adapter._db() as db:
            db.execute("UPDATE bootstrap_attempts SET phase='CONFIRMED' "
                       "WHERE request_id=?", (ident,))
        with self.assertRaisesRegex(Denied,
                'GITHUB_BOOTSTRAP_ARTIFACT_REFERENCE_INVALID'):
            adapter._bootstrap_protected_digests()
        with self.assertRaisesRegex(Denied,
                'GITHUB_BOOTSTRAP_ARTIFACT_REFERENCE_INVALID'):
            adapter._bootstrap_protected_orphan_digests()
        # Restored/partial data: an exact receipt makes the attempt terminal
        # for active protection, while the metadata-less orphan is still kept
        # because it cannot be safely classified as reclaimable.
        receipt = dict(requestId=ident, operation='bootstrap_main',
            repository='sandbox', repositoryId=123456789, branch='main',
            sha='a' * 40, artifactSha256=digest, remoteHeadSha='a' * 40,
            creationConfirmed=True, historyCommitCount=1,
            historyRootSha='a' * 40)
        with adapter._db() as db:
            db.execute('INSERT INTO receipts VALUES(?,?)',
                (ident, json.dumps(receipt, sort_keys=True,
                                   separators=(',', ':'))))
        self.assertNotIn(digest, adapter._bootstrap_protected_digests())
        self.assertIn(digest, adapter._bootstrap_protected_orphan_digests())
        self.assertEqual(orphan.read_bytes(), b'orphan-attempt')


class BootstrapTLSIntegrationTests(unittest.TestCase):
    login = m1.PilotTLSWebAuthnTests.login
    decide = m1.PilotTLSWebAuthnTests.decide
    stop = m1.PilotTLSWebAuthnTests.stop

    def owner_call(self, path, body=None):
        # Same TLS owner portal/client protocol as m1, with a wider local
        # timeout so parallel offline suites do not turn CPU contention into
        # a false owner-route failure.
        headers = {'Host': 'localhost:19203'}
        if self.cookie:
            headers['Cookie'] = 'fortis_owner=' + self.cookie
        if self.csrf:
            headers['X-Fortis-Csrf'] = self.csrf
        raw = None
        if body is not None:
            headers.update({'Origin': 'http://localhost:19203',
                            'Content-Type': 'application/json'})
            raw = json.dumps(body).encode()
        connection = http.client.HTTPConnection(
            '127.0.0.1', self.web.server_port, timeout=30)
        try:
            connection.request('POST' if body is not None else 'GET', path,
                               body=raw, headers=headers)
            response = connection.getresponse()
            return (response.status, json.loads(response.read()),
                    dict(response.getheaders()))
        finally:
            connection.close()

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bootstrap-tls-fixture-')
        self.addCleanup(temp.cleanup)
        self.fixture = BootstrapGitFixture(temp.name)
        self.api = FakeBootstrapAPI(self.fixture)
        legacy = 'fortis-e2e/11111111-1111-4111-8111-111111111111-approve'
        config = GitHubPilotConfig('PilotOwner', 'sandbox', file_pr_branch=legacy,
            ci_reads=True, native_worktree=True, required_workflows=(101,),
            dynamic_repositories=True, bootstrap_main=True)
        with patch('test_github_pilot.CONFIG', config), \
             patch('test_github_pilot.FakeGitHub', return_value=self.api), \
             patch('fortis_approvals.workflow.runtime.GitHubGitBackend',
                   return_value=self.fixture.backend):
            m1.PilotTLSWebAuthnTests.setUp(self)
        self.gateway = WorkflowTransport(
            endpoint='https://host.docker.internal:19204', allow_test_endpoint=True,
            grant_path=self.grant, certificate_path=self.cert)
        self.worker = Worker(owner='PilotOwner',
            repositories={'sandbox': self.fixture.primary},
            worktrees={'sandbox': self.fixture.worktrees}, gateway=self.gateway)
        self.flow = WorkflowClient(gateway=self.gateway, worker=self.worker)
        self.legacy = legacy
        self.config = config

    def app(self):
        return self.machine.get_app()

    def adapter(self):
        return self.app().github

    def store(self):
        return self.app().store

    def _stock_native_git_layout(self):
        # This offline fixture replaces the real in-state Git backend with a
        # local remote; add the stock empty runner layout release helpers expect.
        native = self.root / 'private' / 'native-git'
        gitdir = native / 'git'; runner = gitdir / 'runner'
        for directory in (gitdir, runner, runner / 'home', runner / 'empty-hooks'):
            directory.mkdir(mode=0o700, exist_ok=True)
            directory.chmod(0o700)
        empty_config = runner / 'empty.config'
        empty_config.write_bytes(b''); empty_config.chmod(0o600)

    def ask(self, request_id=None, reason='Offline real Git bootstrap test'):
        ident = request_id or str(uuid.uuid4())
        return ident, self.flow.bootstrap_main('sandbox', self.fixture.expected,
            request_id=ident, reason=reason)

    def push_remote_ref(self, sha, ref):
        git(self.fixture.primary, 'push', str(self.fixture.backend.remote),
            sha + ':' + ref)

    def test_successful_bootstrap_preserves_exact_history_and_requires_owner_webauthn(self):
        caps = self.flow.capabilities(refresh=True)
        self.assertEqual(caps['githubMethodPolicies']['bootstrap_main'], 'ASK')
        self.assertIn('bootstrap_main', caps['askGitHub'])
        self.assertNotIn('bootstrap_main', caps['allowGitHub'])
        marker = caps['githubBootstrapMain']
        self.assertEqual(marker, {
            'version': 1, 'policy': 'ASK', 'approval': 'WebAuthn',
            'configGate': 'FORTIS_GITHUB_BOOTSTRAP_MAIN', 'branch': 'main',
            'privateRepositoryRequired': True,
            'remoteRefsRequired': 'no-branches-or-tags',
            'atomicProtection': 'main-create-only',
            'existingRefOverwrite': 'FORBIDDEN',
            'bundleFormat': 'git-bundle-v1', 'automaticRetry': False})
        self.assertIn(('github', 'bootstrap_main'), self.portal.strong_operations)
        self.assertIn(('github', 'bootstrap_main'),
                      self.app().broker.actor_operations[m1.ACTOR])
        ident, reply = self.ask()
        self.assertEqual(reply, {'requestId': ident, 'state': 'PENDING'})
        self.assertEqual(self.api.posts, 0)
        self.assertEqual(self.fixture.backend.pushes, 0)
        self.assertEqual(self.core._read(ident)['state'], 'PENDING')
        self.assertEqual(self.core._read(ident)['preview']['repositoryId'],
                         self.api.repo_id)
        self.login()
        code, row, _ = self.decide(ident, 'approve', uv=False)
        self.assertEqual(code, 403)
        self.assertEqual(self.core._read(ident)['state'], 'PENDING')
        self.assertEqual(self.fixture.backend.pushes, 0)
        code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'EXECUTED'))
        self.assertEqual(self.fixture.backend.pushes, 1)
        self.assertEqual(git(self.fixture.remote, 'rev-parse', 'refs/heads/main'),
                         self.fixture.expected)
        self.assertEqual(git(self.fixture.remote, 'rev-list', 'refs/heads/main').splitlines(),
                         self.fixture.commits)
        self.assertEqual(git(self.fixture.remote, 'show',
                             self.fixture.expected + ':run.sh'),
                         '#!/bin/sh\necho bootstrap-fixture')
        self.assertEqual(git(self.fixture.remote, 'ls-tree', self.fixture.expected,
                             'run.sh').split()[0], '100755')
        raw = subprocess.check_output(['git', '-C', str(self.fixture.remote), 'show',
                                       self.fixture.expected + ':binary.dat'])
        self.assertEqual(raw, bytes(range(256)))
        self.assertEqual(git(self.fixture.remote, 'ls-tree', self.fixture.expected,
                             'delete.txt'), '')
        self.assertEqual(git(self.fixture.remote, 'fsck', '--strict', '--full'), '')
        self.assertEqual(git(self.fixture.remote, 'show-ref').splitlines(),
                         [self.fixture.expected + ' refs/heads/main'])
        result = self.flow.result(ident)
        self.assertEqual(result['state'], 'EXECUTED')
        receipt = result['result']
        self.assertEqual(receipt, dict(
            requestId=ident, operation='bootstrap_main', repository='sandbox',
            repositoryId=self.api.repo_id, branch='main',
            sha=self.fixture.expected, artifactSha256=receipt['artifactSha256'],
            remoteHeadSha=self.fixture.expected, creationConfirmed=True,
            historyCommitCount=len(self.fixture.commits),
            historyRootSha=self.fixture.root_sha))
        self.assertEqual(self.adapter().receipt(ident), receipt)
        with self.adapter()._db() as db:
            attempt = db.execute('SELECT phase,repository_id,expected_main_sha,'
                'artifact_sha256 FROM bootstrap_attempts WHERE request_id=?',
                (ident,)).fetchone()
        self.assertEqual(tuple(attempt),
                         ('CONFIRMED', self.api.repo_id, self.fixture.expected,
                          receipt['artifactSha256']))
        # Repeated helper invocation returns original status, never a second push.
        replay = self.flow.bootstrap_main('sandbox', self.fixture.expected,
            request_id=ident, reason='Idempotent replay')
        self.assertEqual(replay, {'requestId': ident, 'state': 'EXECUTED'})
        self.assertEqual(self.fixture.backend.pushes, 1)
        self.assertEqual(self.api.posts, 0)
        # Existing ordinary native workflow still works after bootstrap.
        fetched = self.flow.command('fetch', 'sandbox',
            {'ref': 'main', 'expectedSha': self.fixture.expected},
            request_id=str(uuid.uuid4()), reason='Post-bootstrap main fetch')
        self.assertEqual(fetched['state'], 'EXECUTED')
        created = self.flow.command('create_task', 'sandbox',
            {'task': 'post-bootstrap-check', 'baseSha': self.fixture.expected,
             'adoptHeadSha': None},
            request_id=str(uuid.uuid4()), reason='Post-bootstrap task creation')
        self.assertEqual(created['state'], 'EXECUTED')
        self.assertTrue((self.fixture.worktrees / 'post-bootstrap-check').is_dir())
        self.assertFalse((self.fixture.root / 'HELPER_RAN').exists())
        # Release/restore clone preserves exact confirmed bootstrap attempt,
        # original receipt row, request history and protected bundle bytes.
        from fortis_approvals.deploy import github_pilot_helpers as helpers
        self._stock_native_git_layout()
        identity = {'uid': os.geteuid(), 'gid': os.getegid()}
        before_state = helpers.inspect_state(self.root, github=True, native=True,
                                             **identity)
        restore = Path(tempfile.mkdtemp(prefix='bootstrap-confirmed-restore-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(restore, ignore_errors=True))
        restored = helpers.clone_state(self.root, restore, github=True,
                                       native=True, **identity)
        self.assertEqual(restored, before_state)
        artifact = self.store().artifacts / (receipt['artifactSha256'] + '.bundle')
        self.assertEqual(
            (restore / 'private' / 'native-git' / 'artifacts' /
             (receipt['artifactSha256'] + '.bundle')).read_bytes(),
            artifact.read_bytes())
        with sqlite3.connect(restore / 'private' / 'github-receipts.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT result FROM receipts WHERE request_id=?', (ident,)).fetchone()[0],
                json.dumps(receipt, sort_keys=True, ensure_ascii=False, separators=(',', ':')))
            self.assertEqual(db.execute(
                'SELECT phase,repository_id,expected_main_sha,artifact_sha256 '
                'FROM bootstrap_attempts WHERE request_id=?', (ident,)).fetchone(),
                ('CONFIRMED', self.api.repo_id, self.fixture.expected,
                 receipt['artifactSha256']))

    def test_existing_branch_or_tag_refs_denied_before_artifact_or_pending(self):
        adapter = self.adapter()
        store = self.store()
        data = self.worker.bootstrap_package(
            'sandbox', self.fixture.expected, str(uuid.uuid4()), 'Reference preflight fixture')
        # Another branch is not allowed even when refs/heads/main is absent.
        self.push_remote_ref(self.fixture.expected, 'refs/heads/other')
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY'):
            adapter.stage_bootstrap_main('sandbox', self.fixture.expected, data)
        self.assertEqual(list(store.artifacts.iterdir()), [])
        # A tag alone is likewise refused.
        git(self.fixture.root, 'init', '--bare', str(self.fixture.root / 'remote-tag.git'))
        self.fixture.backend.remote = self.fixture.root / 'remote-tag.git'
        self.push_remote_ref(self.fixture.expected, 'refs/tags/v1')
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_REMOTE_TAG_PRESENT'):
            adapter.stage_bootstrap_main('sandbox', self.fixture.expected, data)
        # Existing main even at the exact expected SHA blocks a new bootstrap.
        git(self.fixture.root, 'init', '--bare', str(self.fixture.root / 'remote-main.git'))
        self.fixture.backend.remote = self.fixture.root / 'remote-main.git'
        self.push_remote_ref(self.fixture.expected, 'refs/heads/main')
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY'):
            adapter.stage_bootstrap_main('sandbox', self.fixture.expected, data)
        self.assertEqual(list(store.artifacts.iterdir()), [])
        self.assertEqual(self.fixture.backend.pushes, 0)

    def test_same_sha_up_to_date_race_is_uncertain_with_no_receipt_or_retry(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        original = self.fixture.backend.git.run
        injected = {'done': False}
        def racing_run(args, **kwargs):
            if args and args[0] == 'push' and not injected['done']:
                injected['done'] = True
                self.push_remote_ref(self.fixture.expected, 'refs/heads/main')
            return original(args, **kwargs)
        with patch.object(self.fixture.backend.git, 'run', side_effect=racing_run):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'UNCERTAIN'))
        self.assertEqual(self.fixture.backend.pushes, 1)
        self.assertEqual(git(self.fixture.remote, 'rev-parse', 'refs/heads/main'),
                         self.fixture.expected)
        self.assertIsNone(self.adapter().receipt(ident))
        with self.adapter()._db() as db:
            attempt = db.execute('SELECT phase FROM bootstrap_attempts WHERE request_id=?',
                                 (ident,)).fetchone()
        self.assertEqual(attempt[0], 'PUSH_STARTED')
        self.assertEqual(self.flow.result(ident, reconcile=True)['state'], 'UNCERTAIN')
        # Crash after PUSH_STARTED but before Core updates state leaves
        # DISPATCHED; reconcile without a receipt never promotes it.
        with self.core._db() as db:
            db.execute("UPDATE requests SET state='DISPATCHED' WHERE id=?", (ident,))
        self.assertEqual(self.flow.result(ident, reconcile=True)['state'], 'DISPATCHED')
        with self.assertRaises(Denied):
            self.ask()
        self.assertEqual(self.fixture.backend.pushes, 1)

    def test_concurrent_branch_creation_during_push_rejected_without_overwrite(self):
        other = git(self.fixture.primary, 'commit-tree',
            git(self.fixture.primary, 'rev-parse', 'HEAD^{tree}'),
            '-p', self.fixture.root_sha, '-m', 'concurrent different main')
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        original = self.fixture.backend.git.run
        injected = {'done': False}
        def racing_run(args, **kwargs):
            if args and args[0] == 'push' and not injected['done']:
                injected['done'] = True
                self.push_remote_ref(other, 'refs/heads/main')
            return original(args, **kwargs)
        with patch.object(self.fixture.backend.git, 'run', side_effect=racing_run):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'UNCERTAIN'))
        self.assertEqual(self.fixture.backend.pushes, 1)
        self.assertEqual(git(self.fixture.remote, 'rev-parse', 'refs/heads/main'), other)
        self.assertIsNone(self.adapter().receipt(ident))
        self.assertEqual(self.flow.result(ident, reconcile=True)['state'], 'UNCERTAIN')

    def test_invalid_bundle_validation_completes_before_push_started_stale(self):
        ident = str(uuid.uuid4())
        data = b'not a Git bundle'
        digest = hashlib.sha256(data).hexdigest()
        metadata = dict(kind='bootstrap_main', repository='sandbox',
            repositoryId=self.api.repo_id, branch='main',
            expectedMainSha=self.fixture.expected, artifactSha256=digest,
            bundleBytes=len(data), historyCommitCount=len(self.fixture.commits),
            historyRootSha=self.fixture.root_sha,
            historyCommits=self.fixture.commits, paths=['README.md'],
            sensitivePaths=[], historyRiskPaths=[])
        self.store().stage_bootstrap_artifact(
            m1.ACTOR, digest, data, metadata, protected=set())
        pending = self.flow.github.bootstrap_main('sandbox', self.fixture.expected,
            digest, self.api.repo_id, request_id=ident, reason='Invalid bundle premarker regression')
        self.assertEqual(pending['state'], 'PENDING')
        self.login()
        code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'STALE'))
        self.assertEqual(self.fixture.backend.pushes, 0)
        self.assertEqual(git(self.fixture.remote, 'show-ref', ok=(0, 1)), '')
        self.assertIsNone(self.adapter().receipt(ident))
        with self.adapter()._db() as db:
            self.assertIsNone(db.execute(
                'SELECT 1 FROM bootstrap_attempts WHERE request_id=?', (ident,)).fetchone())

    def test_post_dispatch_repository_id_change_is_stale_before_push(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        adapter = self.adapter()
        original = adapter._bootstrap_prepare
        calls = {'n': 0}
        def changing(request):
            calls['n'] += 1
            out = original(request)
            if calls['n'] == 1:
                self.api.repo_id += 1
            return out
        with patch.object(adapter, '_bootstrap_prepare', side_effect=changing):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'STALE'))
        self.assertEqual(calls['n'], 2)
        self.assertEqual(self.fixture.backend.pushes, 0)
        self.assertEqual(git(self.fixture.remote, 'show-ref', ok=(0, 1)), '')
        self.assertIsNone(self.adapter().receipt(ident))
        with self.adapter()._db() as db:
            self.assertIsNone(db.execute(
                'SELECT 1 FROM bootstrap_attempts WHERE request_id=?', (ident,)).fetchone())

    def test_repository_delete_recreate_id_change_before_approval_is_stale(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        self.api.repo_id += 7
        code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'STALE'))
        self.assertEqual(self.fixture.backend.pushes, 0)
        self.assertEqual(git(self.fixture.remote, 'show-ref', ok=(0, 1)), '')
        self.assertIsNone(self.adapter().receipt(ident))

    def test_post_push_repository_id_change_is_uncertain_not_stale_no_receipt(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        original = self.fixture.backend.git.run
        injected = {'done': False}
        def racing_run(args, **kwargs):
            if args and args[0] == 'push' and not injected['done']:
                injected['done'] = True
                self.api.repo_id += 1
            return original(args, **kwargs)
        with patch.object(self.fixture.backend.git, 'run', side_effect=racing_run):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'UNCERTAIN'))
        self.assertEqual(self.fixture.backend.pushes, 1)
        self.assertEqual(git(self.fixture.remote, 'rev-parse', 'refs/heads/main'),
                         self.fixture.expected)
        self.assertIsNone(self.adapter().receipt(ident))
        with self.adapter()._db() as db:
            self.assertEqual(db.execute(
                'SELECT phase FROM bootstrap_attempts WHERE request_id=?',
                (ident,)).fetchone()[0], 'PUSH_STARTED')

    def test_post_push_readback_mismatch_is_uncertain(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        original = self.fixture.backend.git.run
        injected = {'done': False}
        def racing_run(args, **kwargs):
            if args and args[0] == 'push' and not injected['done']:
                injected['done'] = True
                self.api.override_main_sha = 'f' * 40
            return original(args, **kwargs)
        with patch.object(self.fixture.backend.git, 'run', side_effect=racing_run):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'UNCERTAIN'))
        self.assertEqual(self.fixture.backend.pushes, 1)
        self.assertEqual(git(self.fixture.remote, 'rev-parse', 'refs/heads/main'),
                         self.fixture.expected)
        self.assertIsNone(self.adapter().receipt(ident))
        self.assertEqual(self.flow.result(ident, reconcile=True)['state'], 'UNCERTAIN')

    def test_post_push_extra_tag_is_uncertain_and_no_receipt(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        original = self.fixture.backend.git.run
        injected = {'done': False}
        def racing_run(args, **kwargs):
            if args and args[0] == 'push' and not injected['done']:
                injected['done'] = True
                self.push_remote_ref(self.fixture.expected, 'refs/tags/late')
            return original(args, **kwargs)
        with patch.object(self.fixture.backend.git, 'run', side_effect=racing_run):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'UNCERTAIN'))
        self.assertEqual(self.fixture.backend.pushes, 1)
        self.assertEqual(git(self.fixture.remote, 'rev-parse', 'refs/heads/main'),
                         self.fixture.expected)
        self.assertIsNone(self.adapter().receipt(ident))

    def test_lost_receipt_confirmation_ack_reconciles_executed_without_second_push(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        adapter = self.adapter()
        original_confirm = adapter.confirm
        calls = {'n': 0}
        def lose_first_ack(request_id, result):
            calls['n'] += 1
            if calls['n'] == 1:
                raise RuntimeError('OFFLINE_LOST_CONFIRM_ACK')
            return original_confirm(request_id, result)
        with patch.object(adapter, 'confirm', side_effect=lose_first_ack):
            code, row, _ = self.decide(ident, 'approve')
            self.assertEqual((code, row['state']), (200, 'UNCERTAIN'))
            reconciled = self.flow.result(ident, reconcile=True)
        self.assertEqual(reconciled['state'], 'EXECUTED')
        self.assertEqual(self.fixture.backend.pushes, 1)
        self.assertIsNotNone(adapter.receipt(ident))

    def test_same_repo_duplicate_and_closed_unconfirmed_attempt_stay_blocked(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        # Concurrent second request is blocked before replacing/creating ASK.
        second = str(uuid.uuid4())
        with self.assertRaises(Denied):
            self.flow.github.bootstrap_main('sandbox', self.fixture.expected,
                hashlib.sha256(b'unused').hexdigest(), self.api.repo_id,
                request_id=second, reason='Duplicate active bootstrap')
        self.assertEqual(self.core._read(ident)['state'], 'PENDING')
        self.login()
        original = self.fixture.backend.git.run
        injected = {'done': False}
        def racing_run(args, **kwargs):
            if args and args[0] == 'push' and not injected['done']:
                injected['done'] = True
                self.push_remote_ref(self.fixture.expected, 'refs/heads/main')
            return original(args, **kwargs)
        with patch.object(self.fixture.backend.git, 'run', side_effect=racing_run):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual(row['state'], 'UNCERTAIN')
        # Owner administrative closure goes through the real authenticated
        # Owner Portal route/session, never direct SQLite editing. It does
        # not create a receipt or reset/delete the unresolved attempt journal.
        code, unresolved, _ = self.owner_call('/v1/owner/unresolved')
        self.assertEqual(code, 200)
        owned = next(x for x in unresolved['items'] if x['requestId'] == ident)
        code, closed, _ = self.owner_call('/v1/owner/incidents/close/simple',
            {'requestId': ident, 'fingerprint': owned['fingerprint']})
        self.assertEqual((code, closed['state']), (200, 'CLOSED_UNCONFIRMED'))
        self.assertIsNone(closed['result'])
        self.assertIsNone(self.adapter().receipt(ident))
        self.assertEqual(closed['incidentClosure']['owner'], self.portal.auth.owner)
        self.assertEqual(closed['incidentClosure']['outcome'], 'UNCONFIRMED')
        self.assertFalse(closed['incidentClosure']['remoteEffectVerified'])
        self.assertEqual(self.core.owner_unresolved()['total'], 0)
        with self.adapter()._db() as db:
            self.assertEqual(db.execute(
                'SELECT phase FROM bootstrap_attempts WHERE request_id=?',
                (ident,)).fetchone()[0], 'PUSH_STARTED')
        details = self.flow.details(ident)
        self.assertEqual(details['bootstrapAttempt'], dict(
            phase='PUSH_STARTED', repository='sandbox',
            repositoryId=self.api.repo_id, expectedMainSha=self.fixture.expected,
            artifactSha256=details['bootstrapAttempt']['artifactSha256'],
            startedAt=details['bootstrapAttempt']['startedAt'], confirmedAt=None))
        self.assertEqual(details['bootstrapAttempt']['artifactSha256'],
                         self.core._read(ident)['request']['params']['artifactSha256'])
        digest = self.core._read(ident)['request']['params']['artifactSha256']
        protected = self.store().artifacts / (digest + '.bundle')
        self.assertTrue(protected.is_file())
        before = protected.read_bytes()
        # Closure remains fail-closed: same/alias/case/different digest and
        # other request IDs cannot bypass the verified repositoryId.
        with self.assertRaises(Denied):
            self.ask()
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED'):
            self.core.submit(m1.ACTOR, dict(
                requestId=str(uuid.uuid4()), service='github',
                operation='bootstrap_main', target='Sandbox',
                params=dict(expectedMainSha=self.fixture.expected,
                    artifactSha256='b' * 64, repositoryId=self.api.repo_id),
                expectedVersion=0, reason='Case-variant unresolved attempt probe'))
        self.assertEqual(protected.read_bytes(), before)
        self.assertEqual(self.fixture.backend.pushes, 1)
        # Existing release/restore helper preserves github-receipts.sqlite
        # (including bootstrap_attempts), request/audit history, and artifact.
        from fortis_approvals.deploy import github_pilot_helpers as helpers
        self._stock_native_git_layout()
        orphan = b'release-preserved-metadata-less-orphan'
        orphan_digest = hashlib.sha256(orphan).hexdigest()
        orphan_path = self.store().artifacts / (orphan_digest + '.bundle')
        orphan_path.write_bytes(orphan); orphan_path.chmod(0o600)
        identity = {'uid': os.geteuid(), 'gid': os.getegid()}
        receipt = helpers.inspect_state(self.root, github=True, native=True,
                                        **identity)
        restore = Path(tempfile.mkdtemp(prefix='bootstrap-restore-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(restore, ignore_errors=True))
        restored = helpers.clone_state(self.root, restore, github=True,
                                       native=True, **identity)
        self.assertEqual(restored, receipt)
        self.assertEqual(
            (restore / 'private' / 'github-receipts.sqlite').read_bytes(),
            (self.root / 'private' / 'github-receipts.sqlite').read_bytes())
        self.assertEqual(
            (restore / 'private' / 'native-git' / 'artifacts' /
             (digest + '.bundle')).read_bytes(), before)
        self.assertEqual(
            (restore / 'private' / 'native-git' / 'artifacts' /
             (orphan_digest + '.bundle')).read_bytes(), orphan)
        with sqlite3.connect(restore / 'private' / 'github-receipts.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT phase,repository_id,expected_main_sha,artifact_sha256 '
                'FROM bootstrap_attempts WHERE request_id=?', (ident,)).fetchone(),
                ('PUSH_STARTED', self.api.repo_id, self.fixture.expected, digest))
            self.assertIsNone(db.execute(
                'SELECT result FROM receipts WHERE request_id=?', (ident,)).fetchone())

    def test_repository_id_binding_blocks_case_alias_rename_and_different_digest(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        digest = self.core._read(ident)['request']['params']['artifactSha256']
        data = self.worker.bootstrap_package(
            'sandbox', self.fixture.expected, str(uuid.uuid4()), 'Alias guard fixture')
        adapter = self.adapter()
        stage_before = sorted(p.name for p in self.store().artifacts.iterdir())
        for target in ('Sandbox', 'renamed'):
            if target == 'renamed':
                self.api.full_name = 'PilotOwner/renamed'
                self.api.repo_slug = 'renamed'
            with self.subTest(target=target):
                with self.assertRaisesRegex(Denied,
                        'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED'):
                    self.core.submit(m1.ACTOR, dict(
                        requestId=str(uuid.uuid4()), service='github',
                        operation='bootstrap_main', target=target,
                        params=dict(expectedMainSha=self.fixture.expected,
                            artifactSha256='c' * 64,
                            repositoryId=self.api.repo_id),
                        expectedVersion=0,
                        reason='Different digest repository identity probe'))
                with self.assertRaisesRegex(Denied,
                        'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED'):
                    adapter.stage_bootstrap_main(target,
                        self.fixture.expected, data)
                self.assertEqual(sorted(p.name for p in
                    self.store().artifacts.iterdir()), stage_before)
        # The durable PUSH_STARTED writer itself also binds to repository_id,
        # not the caller's target spelling/alias.
        self.api.full_name = 'PilotOwner/sandbox'
        self.api.repo_slug = 'sandbox'
        fake = dict(requestId=str(uuid.uuid4()), target='Sandbox',
            params=dict(expectedMainSha=self.fixture.expected,
                artifactSha256=digest, repositoryId=self.api.repo_id))
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED'):
            adapter._start_bootstrap_attempt(fake, {}, {})
        with adapter._db() as db:
            self.assertIsNone(db.execute(
                'SELECT 1 FROM bootstrap_attempts WHERE request_id=?',
                (fake['requestId'],)).fetchone())
        self.assertEqual(self.fixture.backend.pushes, 0)
        self.assertEqual(self.api.posts, 0)

    def test_marker_commit_lost_ack_fails_closed_without_push_or_stale(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        adapter = self.adapter()
        original = adapter._start_bootstrap_attempt
        calls = {'n': 0}
        def committed_then_lost_ack(request, preview, row):
            original(request, preview, row)
            calls['n'] += 1
            raise RuntimeError('OFFLINE_MARKER_ACK_LOST')
        with patch.object(adapter, '_start_bootstrap_attempt',
                          side_effect=committed_then_lost_ack):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'UNCERTAIN'))
        self.assertEqual(calls['n'], 1)
        self.assertEqual(self.fixture.backend.pushes, 0)
        self.assertIsNone(adapter.receipt(ident))
        with adapter._db() as db:
            self.assertEqual(db.execute(
                'SELECT phase FROM bootstrap_attempts WHERE request_id=?',
                (ident,)).fetchone()[0], 'PUSH_STARTED')
        self.assertEqual(self.flow.result(ident, reconcile=True)['state'],
                         'UNCERTAIN')
        with self.assertRaises(Denied):
            self.ask()
        self.assertEqual(self.fixture.backend.pushes, 0)

    def test_marker_write_unreliable_without_row_fails_closed_and_blocks(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        self.login()
        adapter = self.adapter()
        with patch.object(adapter, '_start_bootstrap_attempt',
                          side_effect=RuntimeError('OFFLINE_MARKER_WRITE_UNKNOWN')):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual((code, row['state']), (200, 'UNCERTAIN'))
        self.assertEqual(self.fixture.backend.pushes, 0)
        self.assertIsNone(adapter.receipt(ident))
        with adapter._db() as db:
            self.assertIsNone(db.execute(
                'SELECT 1 FROM bootstrap_attempts WHERE request_id=?',
                (ident,)).fetchone())
        self.assertEqual(self.flow.result(ident, reconcile=True)['state'],
                         'UNCERTAIN')
        # The unresolved Core request retains repositoryId binding and blocks
        # even alias/case variants and a different artifact digest.
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED'):
            self.core.submit(m1.ACTOR, dict(
                requestId=str(uuid.uuid4()), service='github',
                operation='bootstrap_main', target='Sandbox',
                params=dict(expectedMainSha=self.fixture.expected,
                    artifactSha256='d' * 64,
                    repositoryId=self.api.repo_id),
                expectedVersion=0,
                reason='Unreliable marker request identity probe'))
        self.assertEqual(self.fixture.backend.pushes, 0)

    def test_two_concurrent_bootstrap_admissions_serialize_to_one_pending(self):
        data = self.worker.bootstrap_package(
            'sandbox', self.fixture.expected, str(uuid.uuid4()), 'Parallel admission fixture')
        uploaded = self.gateway.post('/v1/git/bootstrap-artifact', dict(
            repository='sandbox', expectedMainSha=self.fixture.expected,
            bundle=base64.b64encode(data).decode('ascii')))
        from threading import Barrier
        barrier = Barrier(2)
        results = {}; errors = {}
        ids = [str(uuid.uuid4()), str(uuid.uuid4())]
        def submit(ident):
            barrier.wait(timeout=5)
            try:
                results[ident] = self.core.submit(m1.ACTOR, dict(
                    requestId=ident, service='github', operation='bootstrap_main',
                    target='sandbox', params=dict(
                        expectedMainSha=self.fixture.expected,
                        artifactSha256=uploaded['artifactSha256'],
                        repositoryId=uploaded['repositoryId']),
                    expectedVersion=0, reason='Parallel bootstrap admission fixture'))
            except Exception as exc:
                errors[ident] = exc
        threads = [Thread(target=submit, args=(ident,), daemon=True) for ident in ids]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=10)
        for thread in threads: self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1, (results, errors))
        self.assertEqual(next(iter(results.values()))['state'], 'PENDING')
        self.assertEqual(len(errors), 1)
        only_error = next(iter(errors.values()))
        self.assertIsInstance(only_error, Denied)
        self.assertEqual(str(only_error), 'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED')
        self.assertEqual(self.fixture.backend.pushes, 0)

    def test_protected_digests_include_pending_and_unresolved_attempt(self):
        ident, reply = self.ask()
        self.assertEqual(reply['state'], 'PENDING')
        digest = self.core._read(ident)['request']['params']['artifactSha256']
        self.assertIn(digest, self.adapter()._bootstrap_protected_digests())
        self.login()
        original = self.fixture.backend.git.run
        injected = {'done': False}
        def racing_run(args, **kwargs):
            if args and args[0] == 'push' and not injected['done']:
                injected['done'] = True
                self.push_remote_ref(self.fixture.expected, 'refs/heads/main')
            return original(args, **kwargs)
        with patch.object(self.fixture.backend.git, 'run', side_effect=racing_run):
            code, row, _ = self.decide(ident, 'approve')
        self.assertEqual(row['state'], 'UNCERTAIN')
        self.assertIn(digest, self.adapter()._bootstrap_protected_digests())

    def test_concurrent_submit_serialized_and_artifact_survives_prepare_pending_gap(self):
        data = self.worker.bootstrap_package(
            'sandbox', self.fixture.expected, str(uuid.uuid4()), 'Concurrency fixture')
        digest = hashlib.sha256(data).hexdigest()
        uploaded = self.gateway.post('/v1/git/bootstrap-artifact', dict(
            repository='sandbox', expectedMainSha=self.fixture.expected,
            bundle=base64.b64encode(data).decode('ascii')))
        self.assertEqual(uploaded['artifactSha256'], digest)
        # Force the staged artifact past TTL so an unrestricted reclaim would
        # delete it between refs prepare and Core PENDING insertion.
        old = int(time.time()) - BOOTSTRAP_ARTIFACT_TTL_SECONDS - 10
        with self.store().db() as db:
            row = db.execute('SELECT metadata FROM artifacts WHERE actor=? AND digest=?',
                             (m1.ACTOR, digest)).fetchone()
            meta = json.loads(row[0]); meta['stagedAtUtc'] = old
            db.execute('UPDATE artifacts SET metadata=? WHERE actor=? AND digest=?',
                       (json.dumps(meta, sort_keys=True, separators=(',', ':')),
                        m1.ACTOR, digest))
        adapter = self.adapter()
        original = adapter._bootstrap_prepare
        entered = Event(); release = Event(); calls = {'n': 0}
        def blocking_prepare(request):
            out = original(request)
            calls['n'] += 1
            if calls['n'] == 1:
                entered.set()
                self.assertTrue(release.wait(5))
            return out
        first_id = str(uuid.uuid4())
        results = {}
        errors = {}
        def submit_first():
            payload = dict(requestId=first_id, service='github', operation='bootstrap_main',
                target='sandbox', params=dict(expectedMainSha=self.fixture.expected,
                    artifactSha256=digest, repositoryId=uploaded['repositoryId']),
                expectedVersion=0, reason='Serialized admission fixture')
            try:
                results[first_id] = self.core.submit(m1.ACTOR, payload)
            except Exception as exc:
                errors['first'] = exc
        def stage_second():
            try:
                adapter.stage_bootstrap_main('sandbox', self.fixture.expected, data)
            except Exception as exc:
                errors['second'] = exc
        with patch.object(adapter, '_bootstrap_prepare', side_effect=blocking_prepare):
            thread1 = Thread(target=submit_first, daemon=True)
            thread1.start()
            self.assertTrue(entered.wait(5))
            thread2 = Thread(target=stage_second, daemon=True)
            thread2.start()
            time.sleep(0.15)
            self.assertEqual(list(errors), [])
            release.set()
            thread1.join(timeout=5); thread2.join(timeout=5)
            self.assertFalse(thread1.is_alive()); self.assertFalse(thread2.is_alive())
        self.assertNotIn('first', errors)
        self.assertEqual(results[first_id]['state'], 'PENDING')
        self.assertIsInstance(errors.get('second'), Denied)
        self.assertTrue((self.store().artifacts / (digest + '.bundle')).is_file())
        # A second concurrent submit for the same repo is rejected by Core
        # under the same transaction/guard, leaving one PENDING only.
        second_id = str(uuid.uuid4())
        with self.assertRaisesRegex(Denied, 'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED'):
            self.core.submit(m1.ACTOR, dict(requestId=second_id, service='github',
                operation='bootstrap_main', target='sandbox',
                params=dict(expectedMainSha=self.fixture.expected,
                    artifactSha256=digest, repositoryId=uploaded['repositoryId']),
                expectedVersion=0, reason='Second concurrent admission fixture'))


class BootstrapPolicyTransitionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bootstrap-policy-transition-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.owner = HTTPFixtureWebAuthn()
        self.owner.origin = 'http://localhost:19203'
        self.sonar = m1.ReadAndProposalFakeSonar()
        self.grant = 'R7-SOURCE-TEST-GRANT-00000000000000000001'
        legacy = 'fortis-e2e/11111111-1111-4111-8111-111111111111-approve'
        self.config_disabled = GitHubPilotConfig('PilotOwner', 'sandbox',
            file_pr_branch=legacy, ci_reads=True, native_worktree=True,
            required_workflows=(101,), dynamic_repositories=True,
            bootstrap_main=False)
        self.config_enabled = GitHubPilotConfig('PilotOwner', 'sandbox',
            file_pr_branch=legacy, ci_reads=True, native_worktree=True,
            required_workflows=(101,), dynamic_repositories=True,
            bootstrap_main=True)
        class Transport:
            def request(self, *args, **kwargs):
                raise AssertionError('UPSTREAM_MUST_NOT_BE_CALLED_DURING_BUILD')
        self.transport = Transport()

    def build(self, state, config, opt_in):
        from fortis_approvals.r7_unified_candidate import build_r7_unified_candidate
        with patch('fortis_approvals.r7_unified_candidate.IncidentOwnerWebAuthn',
                   return_value=self.owner):
            return build_r7_unified_candidate(state=state,
                owner_origin='http://localhost:19203',
                ingress_host='host.docker.internal:19204',
                ingress_grant=self.grant, sonar_transport=self.sonar,
                organizations=('acme',), project_keys=('acme_project',),
                github_pilot=config, github_transport=self.transport,
                unified_policy_source_opt_in=opt_in)

    def test_bootstrap_transition_preserves_history_denies_grants_and_rollout(self):
        from fortis_approvals.deploy.github_pilot_helpers import _local_policy_receipt
        from fortis_approvals.extensions.owner_policy_r7_v2 import R7UnifiedPolicySourceOptIn
        from fortis_approvals.extensions.runtime import ExtensionConfig
        from fortis_approvals.r7_unified_server import _owner_release_unified_policy

        cfg = ExtensionConfig({'schemaVersion': 1, 'providers': {},
            'ownerPolicyEditor': 'UNIFIED_V2',
            'ownerPolicyAuthorityUpgrade': 'OWNER_BOOTSTRAP_MAIN_V1'})
        option = _owner_release_unified_policy(cfg, str(uuid.uuid4()),
            lambda: CREDS)
        self.assertTrue(option.allow_bootstrap_main_policy_upgrade)
        with self.assertRaises(Denied):
            ExtensionConfig({'schemaVersion': 1, 'providers': {},
                'ownerPolicyAuthorityUpgrade': 'OWNER_BOOTSTRAP_MAIN_V1'})

        state = self.root / 'state'; state.mkdir(mode=0o700)
        opt_disabled = R7UnifiedPolicySourceOptIn(SOURCE, lambda: CREDS)
        core, owner, portal, ingress = self.build(state,
            self.config_disabled, opt_disabled)
        self.assertIs(type(core), UnifiedPolicyCore)
        old_authority = core.authority.sha
        # Historical V2 owner edit/DENY decision on another method.
        with core._db() as db:
            rev, _, _ = core._snapshot(db)
        candidate = dict(actor=m1.ACTOR, provider='github',
            operation='mark_pr_ready', scope='exact', target='sandbox',
            expectedPolicy='ASK', desiredPolicy='DENY',
            expectedRevision=rev,
            expectedPolicyVersion=core.policy_version,
            reasonCode='OWNER_POLICY_CHANGE')
        begun = portal.editor.begin(owner._session, owner._csrf, candidate)
        portal.editor.finish(owner._session, owner._csrf, begun['ceremonyId'],
            {'syntheticTestOnlyUv': True}, begun['change'])
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            old_meta = db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall()
            old_rules = db.execute(
                'SELECT coordinate,policy FROM owner_local_policy_v2_rules '
                'ORDER BY coordinate').fetchall()
            old_events = db.execute(
                'SELECT revision,request_id,at,owner,change '
                'FROM owner_local_policy_v2_events ORDER BY revision').fetchall()
            old_receipt = _local_policy_receipt(db)
        self.assertEqual(old_meta[0][1], old_authority)
        self.assertEqual(old_meta[0][0], 1)
        # Disabled rollout of the same source/config leaves authority,
        # historical events/DENY and grants byte-for-byte unchanged.
        disabled_again, _, _, disabled_ingress = self.build(state,
            self.config_disabled, opt_disabled)
        self.assertEqual(disabled_again.authority.sha, old_authority)
        self.assertEqual(disabled_again._policy(m1.ACTOR, dict(service='github',
            operation='mark_pr_ready', target='sandbox')), 'DENY')
        self.assertEqual(disabled_again._policy(m1.ACTOR, dict(service='github',
            operation='create_pull_request', target='sandbox')), 'ALLOW')
        self.assertEqual(disabled_again._policy(m1.ACTOR, dict(service='github',
            operation='bootstrap_main', target='sandbox')), 'DENY')
        with self.assertRaises(Denied):
            disabled_again.authority.admitted(
                (m1.ACTOR, 'github', 'bootstrap_main'))
        self.assertNotIn('githubBootstrapMain',
            disabled_ingress._dispatch('/v1/workspace/capabilities', {},
                self.grant, m1.ACTOR))
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall(), old_meta)
            self.assertEqual(db.execute(
                'SELECT coordinate,policy FROM owner_local_policy_v2_rules '
                'ORDER BY coordinate').fetchall(), old_rules)
            self.assertEqual(db.execute(
                'SELECT revision,request_id,at,owner,change '
                'FROM owner_local_policy_v2_events ORDER BY revision').fetchall(),
                old_events)
            self.assertIsNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='owner_local_policy_v2_authority_epochs'").fetchone())

        # Enabling the gate on persisted authority without the explicit
        # reviewed opt-in must fail closed and preserve the old authority.
        opt_no_flag = R7UnifiedPolicySourceOptIn(SOURCE, lambda: CREDS,
            allow_bootstrap_main_policy_upgrade=False)
        with self.assertRaises(Denied):
            self.build(state, self.config_enabled, opt_no_flag)
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall(), old_meta)
        # Enabled transition adds only bootstrap_main authority and appends
        # one monotone epoch; it never resets/rewrites prior history.
        opt_enabled = R7UnifiedPolicySourceOptIn(SOURCE, lambda: CREDS,
            allow_bootstrap_main_policy_upgrade=True)
        migrated, _, migrated_portal, migrated_ingress = self.build(state,
            self.config_enabled, opt_enabled)
        new_authority = migrated.authority.sha
        self.assertNotEqual(new_authority, old_authority)
        self.assertEqual(migrated.authority.choices[
            (m1.ACTOR, 'github', 'bootstrap_main')], {'DENY', 'ASK'})
        self.assertEqual(migrated._policy(m1.ACTOR, dict(service='github',
            operation='bootstrap_main', target='sandbox')), 'ASK')
        self.assertEqual(migrated._policy(m1.ACTOR, dict(service='github',
            operation='mark_pr_ready', target='sandbox')), 'DENY')
        self.assertEqual(migrated._policy(m1.ACTOR, dict(service='github',
            operation='create_pull_request', target='sandbox')), 'ALLOW')
        self.assertIn('githubBootstrapMain', migrated_ingress._dispatch(
            '/v1/workspace/capabilities', {}, self.grant, m1.ACTOR))
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            meta = db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall()
            epochs = db.execute(
                'SELECT id,through_revision,old_authority,new_authority,old_choices '
                'FROM owner_local_policy_v2_authority_epochs ORDER BY id').fetchall()
            self.assertEqual(meta[0][0], old_meta[0][0])
            self.assertEqual(meta[0][1], new_authority)
            self.assertEqual(meta[0][2], old_meta[0][2])
            self.assertEqual(len(epochs), 1)
            self.assertEqual(epochs[0][:4],
                (1, old_meta[0][0], old_authority, new_authority))
            self.assertEqual(db.execute(
                'SELECT coordinate,policy FROM owner_local_policy_v2_rules '
                'ORDER BY coordinate').fetchall(), old_rules)
            self.assertEqual(db.execute(
                'SELECT revision,request_id,at,owner,change '
                'FROM owner_local_policy_v2_events ORDER BY revision').fetchall(),
                old_events)
            self.assertEqual(_local_policy_receipt(db)['revision'],
                             old_receipt['revision'])
        rows = migrated_portal.editor.inventory()['operations']
        bootstrap_row = next(r for r in rows if r['actor'] == m1.ACTOR and
            (r['provider'], r['operation']) == ('github', 'bootstrap_main') and
            r['scope'] == 'actor')
        self.assertEqual(bootstrap_row['editablePolicies'], ['ASK', 'DENY'])
        self.assertNotIn('ALLOW', bootstrap_row['editablePolicies'])
        # Restart on the migrated authority adds no second epoch and keeps
        # all history effective.
        restarted, _, _, _ = self.build(state, self.config_enabled, opt_enabled)
        self.assertEqual(restarted.authority.sha, new_authority)
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM owner_local_policy_v2_authority_epochs'
            ).fetchone()[0], 1)
        # Rollback to the disabled gate against migrated state fails closed
        # without resetting or rewriting authority.
        with self.assertRaises(Denied):
            self.build(state, self.config_disabled, opt_disabled)
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall(), meta)
        # An isolated state copy can start disabled/rollback? Disabled
        # fails closed, while enabled restart preserves exact epochs/history.
        copied_state = self.root / 'state-copy'
        __import__('shutil').copytree(state, copied_state)
        copied, _, _, _ = self.build(copied_state, self.config_enabled, opt_enabled)
        self.assertEqual(copied.authority.sha, new_authority)
        with sqlite3.connect(copied_state / 'approvals.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall(), meta)
            self.assertEqual(db.execute(
                'SELECT id,through_revision,old_authority,new_authority,old_choices '
                'FROM owner_local_policy_v2_authority_epochs').fetchall(), epochs)
        with self.assertRaises(Denied):
            self.build(copied_state, self.config_disabled, opt_disabled)

    def test_combined_all_methods_bootstrap_literal_migrates_existing_state(self):
        from fortis_approvals.deploy.github_pilot_helpers import _local_policy_receipt
        from fortis_approvals.extensions.owner_policy_r7_v2 import R7UnifiedPolicySourceOptIn
        from fortis_approvals.extensions.runtime import ExtensionConfig
        from fortis_approvals.r7_unified_server import _owner_release_unified_policy

        expected = {
            'OWNER_LABELS_V1': (True, False, False),
            'OWNER_ALL_METHODS_V1': (False, True, False),
            'OWNER_BOOTSTRAP_MAIN_V1': (False, False, True),
            'OWNER_ALL_METHODS_BOOTSTRAP_MAIN_V1': (False, True, True),
        }
        for literal, flags in expected.items():
            config = ExtensionConfig({'schemaVersion': 1, 'providers': {},
                'ownerPolicyEditor': 'UNIFIED_V2',
                'ownerPolicyAuthorityUpgrade': literal})
            option = _owner_release_unified_policy(config, str(uuid.uuid4()),
                lambda: CREDS)
            self.assertEqual((option.allow_label_policy_upgrade,
                option.allow_all_method_policy_upgrade,
                option.allow_bootstrap_main_policy_upgrade), flags)
        with self.assertRaises(Denied):
            ExtensionConfig({'schemaVersion': 1, 'providers': {},
                'ownerPolicyAuthorityUpgrade':
                    'OWNER_ALL_METHODS_BOOTSTRAP_MAIN_V1'})

        state = self.root / 'combined-state'; state.mkdir(mode=0o700)
        all_only = R7UnifiedPolicySourceOptIn(SOURCE, lambda: CREDS,
            allow_all_method_policy_upgrade=True)
        core0, owner0, portal0, _ = self.build(
            state, self.config_disabled, all_only)
        old_authority = core0.authority.sha
        with core0._db() as db:
            rev, _, _ = core0._snapshot(db)
        candidate = dict(actor=m1.ACTOR, provider='github',
            operation='mark_pr_ready', scope='exact', target='sandbox',
            expectedPolicy='ASK', desiredPolicy='DENY',
            expectedRevision=rev,
            expectedPolicyVersion=core0.policy_version,
            reasonCode='OWNER_POLICY_CHANGE')
        begun = portal0.editor.begin(owner0._session, owner0._csrf, candidate)
        portal0.editor.finish(owner0._session, owner0._csrf, begun['ceremonyId'],
            {'syntheticTestOnlyUv': True}, begun['change'])
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            old_meta = db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall()
            old_rules = db.execute(
                'SELECT coordinate,policy FROM owner_local_policy_v2_rules '
                'ORDER BY coordinate').fetchall()
            old_events = db.execute(
                'SELECT revision,request_id,at,owner,change '
                'FROM owner_local_policy_v2_events ORDER BY revision').fetchall()
            old_receipt = _local_policy_receipt(db)
        self.assertEqual(old_meta[0][1], old_authority)
        # Existing all-methods flag alone cannot migrate the enabled gate.
        with self.assertRaises(Denied):
            self.build(state, self.config_enabled, all_only)
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall(), old_meta)
            self.assertIsNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='owner_local_policy_v2_authority_epochs'").fetchone())
        combined = R7UnifiedPolicySourceOptIn(SOURCE, lambda: CREDS,
            allow_all_method_policy_upgrade=True,
            allow_bootstrap_main_policy_upgrade=True)
        migrated, _, portal1, ingress1 = self.build(
            state, self.config_enabled, combined)
        new_authority = migrated.authority.sha
        self.assertNotEqual(new_authority, old_authority)
        self.assertEqual(migrated.authority.choices[
            (m1.ACTOR, 'github', 'bootstrap_main')], {'DENY', 'ASK'})
        self.assertEqual(migrated._policy(m1.ACTOR, dict(service='github',
            operation='bootstrap_main', target='sandbox')), 'ASK')
        self.assertEqual(migrated._policy(m1.ACTOR, dict(service='github',
            operation='mark_pr_ready', target='sandbox')), 'DENY')
        self.assertEqual(migrated.authority.choices[
            (m1.ACTOR, 'github', 'create_pull_request')],
            {'DENY', 'ASK', 'ALLOW'})
        self.assertIn('githubBootstrapMain', ingress1._dispatch(
            '/v1/workspace/capabilities', {}, self.grant, m1.ACTOR))
        self.assertIs(ingress1.broker.read_approval, migrated._owner_read_approval)
        rows = portal1.editor.inventory()['operations']
        bootstrap_row = next(r for r in rows if r['actor'] == m1.ACTOR and
            (r['provider'], r['operation']) == ('github', 'bootstrap_main') and
            r['scope'] == 'actor')
        self.assertEqual(bootstrap_row['editablePolicies'], ['ASK', 'DENY'])
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            meta = db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall()
            epochs = db.execute(
                'SELECT id,through_revision,old_authority,new_authority,old_choices '
                'FROM owner_local_policy_v2_authority_epochs ORDER BY id').fetchall()
            self.assertEqual(meta[0][0], old_meta[0][0])
            self.assertEqual(meta[0][1], new_authority)
            self.assertEqual(meta[0][2], old_meta[0][2])
            self.assertEqual(len(epochs), 1)
            self.assertEqual(epochs[0][:4],
                (1, old_meta[0][0], old_authority, new_authority))
            self.assertEqual(db.execute(
                'SELECT coordinate,policy FROM owner_local_policy_v2_rules '
                'ORDER BY coordinate').fetchall(), old_rules)
            self.assertEqual(db.execute(
                'SELECT revision,request_id,at,owner,change '
                'FROM owner_local_policy_v2_events ORDER BY revision').fetchall(),
                old_events)
            self.assertEqual(_local_policy_receipt(db)['revision'],
                             old_receipt['revision'])
        restarted, _, _, _ = self.build(state, self.config_enabled, combined)
        self.assertEqual(restarted.authority.sha, new_authority)
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM owner_local_policy_v2_authority_epochs'
            ).fetchone()[0], 1)
        # Rollback to the old all-methods-only mode fails closed on migrated state.
        with self.assertRaises(Denied):
            self.build(state, self.config_disabled, all_only)
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            self.assertEqual(db.execute(
                'SELECT revision,authority,legacy_digest '
                'FROM owner_local_policy_v2_meta').fetchall(), meta)
        # Combined upgrade with the gate disabled keeps default-disabled behavior.
        state2 = self.root / 'combined-disabled'; state2.mkdir(mode=0o700)
        disabled, _, _, disabled_ingress = self.build(
            state2, self.config_disabled, combined)
        self.assertEqual(disabled._policy(m1.ACTOR, dict(service='github',
            operation='bootstrap_main', target='sandbox')), 'DENY')
        self.assertNotIn('githubBootstrapMain', disabled_ingress._dispatch(
            '/v1/workspace/capabilities', {}, self.grant, m1.ACTOR))
        self.assertEqual(disabled.authority.choices[
            (m1.ACTOR, 'github', 'create_pull_request')],
            {'DENY', 'ASK', 'ALLOW'})

    def test_bootstrap_transition_preserves_prior_authority_epochs_and_rules(self):
        from fortis_approvals.extensions.owner_policy_r7_v2 import R7UnifiedPolicySourceOptIn
        state = self.root / 'epoch-state'; state.mkdir(mode=0o700)
        plain = R7UnifiedPolicySourceOptIn(SOURCE, lambda: CREDS)
        core, owner, portal, _ = self.build(state, self.config_disabled, plain)
        with core._db() as db:
            rev, _, _ = core._snapshot(db)
        candidate = dict(actor=m1.ACTOR, provider='github',
            operation='mark_pr_ready', scope='exact', target='sandbox',
            expectedPolicy='ASK', desiredPolicy='DENY',
            expectedRevision=rev, expectedPolicyVersion=core.policy_version,
            reasonCode='OWNER_POLICY_CHANGE')
        begun = portal.editor.begin(owner._session, owner._csrf, candidate)
        portal.editor.finish(owner._session, owner._csrf, begun['ceremonyId'],
            {'syntheticTestOnlyUv': True}, begun['change'])
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            old_rules = db.execute(
                'SELECT coordinate,policy FROM owner_local_policy_v2_rules '
                'ORDER BY coordinate').fetchall()
            old_events = db.execute(
                'SELECT revision,request_id,at,owner,change '
                'FROM owner_local_policy_v2_events ORDER BY revision').fetchall()
        labels_only = R7UnifiedPolicySourceOptIn(SOURCE, lambda: CREDS,
            allow_label_policy_upgrade=True)
        label_core, _, _, _ = self.build(state, self.config_disabled,
            labels_only)
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            first_epoch = db.execute(
                'SELECT * FROM owner_local_policy_v2_authority_epochs '
                'ORDER BY id').fetchall()
            self.assertEqual(len(first_epoch), 1)
            self.assertEqual(first_epoch[0][1], 1)
        self.assertNotEqual(label_core.authority.sha, core.authority.sha)
        bootstrap_labels = R7UnifiedPolicySourceOptIn(SOURCE, lambda: CREDS,
            allow_label_policy_upgrade=True,
            allow_bootstrap_main_policy_upgrade=True)
        migrated, _, _, _ = self.build(state, self.config_enabled,
            bootstrap_labels)
        self.assertEqual(migrated._policy(m1.ACTOR, dict(service='github',
            operation='mark_pr_ready', target='sandbox')), 'DENY')
        self.assertEqual(migrated._policy(m1.ACTOR, dict(service='github',
            operation='bootstrap_main', target='sandbox')), 'ASK')
        with sqlite3.connect(state / 'approvals.sqlite') as db:
            epochs = db.execute(
                'SELECT * FROM owner_local_policy_v2_authority_epochs '
                'ORDER BY id').fetchall()
            self.assertEqual(len(epochs), 2)
            self.assertEqual(epochs[0], first_epoch[0])
            self.assertEqual(epochs[1][1], 1)
            self.assertEqual(epochs[1][2], label_core.authority.sha)
            self.assertEqual(epochs[1][3], migrated.authority.sha)
            self.assertEqual(db.execute(
                'SELECT coordinate,policy FROM owner_local_policy_v2_rules '
                'ORDER BY coordinate').fetchall(), old_rules)
            self.assertEqual(db.execute(
                'SELECT revision,request_id,at,owner,change '
                'FROM owner_local_policy_v2_events ORDER BY revision').fetchall(),
                old_events)
        restarted, _, _, _ = self.build(state, self.config_enabled,
            bootstrap_labels)
        self.assertEqual(restarted.authority.sha, migrated.authority.sha)
        self.assertEqual(restarted._policy(m1.ACTOR, dict(service='github',
            operation='mark_pr_ready', target='sandbox')), 'DENY')


    def test_registry_predecessor_combines_bootstrap_and_functional_epochs(self):
        from copy import deepcopy
        from contextlib import closing
        from fortis_approvals.extensions.owner_policy_r7_v2 import (
            BootstrapMainAuthorityPredecessor, RegistryAuthorityPredecessor,
            _REGISTRY_MANAGED_SOURCE_BEFORE)
        from fortis_approvals.extensions.owner_policy_engine_v2 import PolicyAdmission
        from fortis_approvals.integrations.github.gateway.review_attestation import (
            ACTOR as REVIEW, SERVICE, BUNDLE_OPERATION)
        from fortis_approvals.integrations.registry.read_contract import PLANNER_ACTOR
        from fortis_approvals.synthetic import SyntheticAdapter
        ordinary = SyntheticAdapter(self.root / 'bootstrap-registry-predecessor.sqlite')
        old_coord = (m1.ACTOR, 'synthetic', 'old_operation', 'target')
        read_ops = ('candidate_head', 'candidate_list_desired',
                    'candidate_original_operation')
        read_coords = {(m1.ACTOR, 'registry', op, 'fortis-approvals'):
                       'DENY' for op in read_ops}
        review_coord = (REVIEW, SERVICE, BUNDLE_OPERATION,
                        'fortis-approvals')
        planner_coord = (PLANNER_ACTOR, 'registry', 'ingest_merged',
                         'fortis-approvals')
        def ask(*args):
            return 'ASK'
        old_github = {
            'owner': 'PilotOwner', 'repository': 'sandbox',
            'branch_prefix': 'fortis-e2e/', 'file_pr_branch': '',
            'ci_reads': False, 'native_worktree': True,
            'required_workflows': [], 'bootstrap_task': '',
            'dynamic_repositories': True, 'bootstrap_main': True,
            'ci_control_repositories': [], 'cd_read_repositories': []}
        scope = {
            'origin': 'registry-bootstrap-predecessor',
            'github': deepcopy(old_github),
            'readGrants': {m1.ACTOR: [['github', 'list_branches']]},
            'writeGrants': {m1.ACTOR: sorted([
                ['github', 'push_commits'],
                ['github', 'bootstrap_main']])},
            'registryFunctional': '581381a958f9d2736810c657524582497eea71db13fa478971e136d8c822059b',
            'extensions': {
                'definitions': {'registry': {
                    'source': _REGISTRY_MANAGED_SOURCE_BEFORE,
                    'operations': [[op, '1', 'read', True, None, None]
                                   for op in read_ops]}},
                'credentials': {'registry': {}}}}
        policies = {old_coord: 'ALLOW', **read_coords,
            (m1.ACTOR, 'github', 'bootstrap_main'): 'ASK',
            review_coord: ask, planner_coord: ask}
        all_policies = {'DENY', 'ASK', 'ALLOW'}
        choices = {old_coord: all_policies, **{key: all_policies for key in read_coords},
            (m1.ACTOR, 'github', 'bootstrap_main'): {'DENY', 'ASK'}}
        auth = Authenticator({'machine': m1.ACTOR, 'review': REVIEW,
                              'planner': PLANNER_ACTOR})
        adapters = {'synthetic': ordinary, 'registry': object(),
                    'release-review': object(), 'github': object()}
        path = self.root / 'bootstrap-registry-state.sqlite'
        core = UnifiedPolicyCore(path, adapters=adapters, policies=policies,
            authenticator=auth, owner_verifier=self.owner,
            policy_version='registry-bootstrap')
        bootstrap_predecessor = BootstrapMainAuthorityPredecessor(
            core, scope, choices, all_methods=False)
        predecessor = RegistryAuthorityPredecessor(core, scope, choices,
            previous_functional_digests=(
                '41d27088b48ab14887ab99602f6d86dd3ebcaf7e8e4d30b9c5b409cf6f337bb4',),
            bootstrap_predecessor=bootstrap_predecessor)
        variants = predecessor.variants()
        self.assertGreaterEqual(len(variants), 2)
        for variant_scope, variant_baseline in variants:
            self.assertNotIn('bootstrap_main', variant_scope.get('github', {}))
            self.assertNotIn((m1.ACTOR, 'github', 'bootstrap_main'),
                             variant_baseline)
            self.assertIn(old_coord, variant_baseline)
        functional = [(variant_scope, variant_baseline)
            for variant_scope, variant_baseline in variants
            if 'registryFunctional' in variant_scope]
        self.assertTrue(functional)
        old_scope, old_baseline = functional[0]
        old_choices = dict(predecessor.choices)
        self.assertNotIn((m1.ACTOR, 'github', 'bootstrap_main'), old_choices)
        old_digest = PolicyAdmission(core, old_choices,
            scope_binding=old_scope,
            historical_baseline=old_baseline).sha
        old_path = self.root / 'bootstrap-registry-old.sqlite'
        old_core = UnifiedPolicyCore(old_path, adapters=adapters,
            policies=old_baseline, authenticator=auth,
            owner_verifier=self.owner, policy_version='old-registry')
        old_core.install_policy_authority(old_choices,
            scope_binding=old_scope)
        self.assertEqual(old_core.authority.sha, old_digest)
        new_path = self.root / 'bootstrap-registry-new.sqlite'
        with closing(sqlite3.connect(old_path)) as source,                 closing(sqlite3.connect(new_path)) as target:
            source.backup(target)
        new_path.chmod(0o600)
        new_core = UnifiedPolicyCore(new_path, adapters=adapters,
            policies=policies, authenticator=auth, owner_verifier=self.owner,
            policy_version='new-registry')
        new_digest = PolicyAdmission(new_core, choices,
            scope_binding=scope).sha
        new_core.install_policy_authority(choices, scope_binding=scope,
            reviewed_registry_predecessor=predecessor,
            reviewed_bootstrap_predecessor=bootstrap_predecessor,
            reviewed_upgrade_from=predecessor.choices)
        self.assertEqual(new_core.authority.sha, new_digest)
        self.assertEqual(new_core.authority.choices[
            (m1.ACTOR, 'github', 'bootstrap_main')], {'DENY', 'ASK'})
        with new_core._db() as db:
            epochs = db.execute(
                'SELECT old_authority,new_authority '
                'FROM owner_local_policy_v2_authority_epochs ORDER BY id'
            ).fetchall()
        self.assertEqual([tuple(row) for row in epochs],
                         [(old_digest, new_digest)])
        # The same combined predecessor must admit an existing all-methods +
        # Registry/functional baseline, with only the bootstrap coordinate added.
        all_bootstrap_predecessor = BootstrapMainAuthorityPredecessor(
            core, scope, choices, all_methods=True)
        all_predecessor = RegistryAuthorityPredecessor(core, scope, choices,
            previous_functional_digests=(
                '41d27088b48ab14887ab99602f6d86dd3ebcaf7e8e4d30b9c5b409cf6f337bb4',),
            bootstrap_predecessor=all_bootstrap_predecessor)
        all_variants = all_predecessor.variants()
        self.assertGreaterEqual(len(all_variants), 2)
        all_functional = [(variant_scope, variant_baseline)
            for variant_scope, variant_baseline in all_variants
            if 'registryFunctional' in variant_scope]
        self.assertTrue(all_functional)
        all_old_scope, all_old_baseline = all_functional[0]
        all_old_choices = dict(all_predecessor.choices)
        self.assertNotIn((m1.ACTOR, 'github', 'bootstrap_main'), all_old_choices)
        all_old_digest = PolicyAdmission(core, all_old_choices,
            scope_binding=all_old_scope,
            historical_baseline=all_old_baseline).sha
        all_old_path = self.root / 'bootstrap-registry-all-old.sqlite'
        all_old_core = UnifiedPolicyCore(all_old_path, adapters=adapters,
            policies=all_old_baseline, authenticator=auth,
            owner_verifier=self.owner, policy_version='all-old-registry')
        all_old_core.install_policy_authority(all_old_choices,
            scope_binding=all_old_scope)
        self.assertEqual(all_old_core.authority.sha, all_old_digest)
        all_new_path = self.root / 'bootstrap-registry-all-new.sqlite'
        with closing(sqlite3.connect(all_old_path)) as source, \
                closing(sqlite3.connect(all_new_path)) as target:
            source.backup(target)
        all_new_path.chmod(0o600)
        all_new_core = UnifiedPolicyCore(all_new_path, adapters=adapters,
            policies=policies, authenticator=auth, owner_verifier=self.owner,
            policy_version='all-new-registry')
        all_new_digest = PolicyAdmission(all_new_core, choices,
            scope_binding=scope).sha
        all_new_core.install_policy_authority(choices, scope_binding=scope,
            reviewed_registry_predecessor=all_predecessor,
            reviewed_bootstrap_predecessor=all_bootstrap_predecessor,
            reviewed_upgrade_from=all_predecessor.choices)
        self.assertEqual(all_new_core.authority.sha, all_new_digest)
        self.assertEqual(all_new_core.authority.choices[
            (m1.ACTOR, 'github', 'bootstrap_main')], {'DENY', 'ASK'})
        with all_new_core._db() as db:
            all_epochs = db.execute(
                'SELECT old_authority,new_authority '
                'FROM owner_local_policy_v2_authority_epochs ORDER BY id'
            ).fetchall()
        self.assertEqual([tuple(row) for row in all_epochs],
                         [(all_old_digest, all_new_digest)])


class BootstrapGateDisabledTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bootstrap-disabled-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.temp = temp

    def test_gate_disabled_has_no_capability_no_grant_and_rejects_before_body(self):
        from fortis_approvals.r7_unified_candidate import build_r7_unified_candidate
        from io import BytesIO
        from types import SimpleNamespace
        state = self.root / 'private'; state.mkdir(mode=0o700)
        config = GitHubPilotConfig('PilotOwner', 'sandbox',
            file_pr_branch='fortis-e2e/11111111-1111-4111-8111-111111111111-approve',
            ci_reads=True, native_worktree=True, required_workflows=(1,),
            dynamic_repositories=True, bootstrap_main=False)
        # No upstream call is needed; a callable fake transport fails closed if used.
        transport = SimpleNamespace(request=lambda *a, **k: (_ for _ in ()).throw(
            AssertionError('UPSTREAM_MUST_NOT_BE_CALLED')))
        core, _, portal, ingress = build_r7_unified_candidate(
            state=state, owner_origin='http://localhost:19203',
            ingress_host='host.docker.internal:19204',
            ingress_grant='OFFLINE-BOOTSTRAP-GATE-DISABLED-GRANT-0001',
            sonar_transport=m1.ReadAndProposalFakeSonar(),
            organizations=(m1.ORG,), project_keys=(m1.PROJECT,),
            github_pilot=config, github_transport=transport)
        request = dict(service='github', operation='bootstrap_main', target='sandbox')
        self.assertEqual(core._policy(m1.ACTOR, request), 'DENY')
        self.assertNotIn(('github', 'bootstrap_main'),
                         ingress.broker.actor_operations.get(m1.ACTOR, ()))
        self.assertNotIn(('github', 'bootstrap_main'), portal.strong_operations)
        capabilities = ingress._dispatch('/v1/workspace/capabilities', {},
                                        'OFFLINE-BOOTSTRAP-GATE-DISABLED-GRANT-0001',
                                        m1.ACTOR)
        self.assertNotIn('githubBootstrapMain', capabilities)
        self.assertNotIn('bootstrap_main', capabilities['askGitHub'])
        self.assertNotIn('bootstrap_main', capabilities['allowGitHub'])
        self.assertNotIn('bootstrap_main', capabilities['githubMethodPolicies'])
        # Gate disabled rejects before reading CONTENT_LENGTH/body or storing.
        env = {'REQUEST_METHOD': 'POST', 'PATH_INFO': '/v1/git/bootstrap-artifact',
               'HTTP_HOST': 'host.docker.internal:19204', 'QUERY_STRING': '',
               'HTTP_AUTHORIZATION': 'Bearer OFFLINE-BOOTSTRAP-GATE-DISABLED-GRANT-0001',
               'wsgi.url_scheme': 'https', 'REMOTE_ADDR': '127.0.0.1',
               'wsgi.input': BytesIO(b'{}')}
        statuses = []
        body = b''.join(ingress(env, lambda status, headers: statuses.append(
            (status, dict(headers)))))
        self.assertEqual(int(statuses[0][0][:3]), 403)
        self.assertEqual(json.loads(body), {'error': 'WORKFLOW_DENIED'})
        self.assertEqual(statuses[0][1]['X-Fortis-Artifact-Diagnostic'],
                         'GITHUB_BOOTSTRAP_MAIN_DISABLED')
        artifacts = state / 'native-git' / 'artifacts'
        self.assertEqual(list(artifacts.iterdir()), [])
