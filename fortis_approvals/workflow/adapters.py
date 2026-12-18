"""Trusted policies/adapters for native publication and delegated local commands."""
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time
from ..core import Denied, Stale, canonical
from ..integrations.github.gateway.adapter import GitHubAdapter
from ..integrations.github.gateway.analysis_adapter import AnalysisGitHubAdapter
from ..integrations.github.gateway.transport import GitHubTransportError
from ..integrations.github.analysis_contract import READ_NAMES as CI_READ_NAMES, ACTION_NAMES as CI_ACTION_NAMES
from ..integrations.github.contract import (DEPLOYMENT_READ_NAMES,
    validate_github_action, validate_github_read, validate_github_read_projection)
from .error_diagnostics import observe_adapter
from ..integrations.github.publisher_profile import PublisherProfile
from ..integrations.github.release_label_ci import ServerCIReader, collect_ci
from .common import WORKSPACE_OPS, MAX_BUNDLE, branch, digest, file_path, require, sha, slug

_BOOTSTRAP_PRE_EFFECT_CODES = frozenset({
    'GITHUB_BOOTSTRAP_MAIN_DISABLED', 'GITHUB_BOOTSTRAP_REPO_NOT_PRIVATE',
    'GITHUB_BOOTSTRAP_DEFAULT_BRANCH_INVALID', 'GITHUB_BOOTSTRAP_REPOSITORY_ID_MISMATCH',
    'GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY', 'GITHUB_BOOTSTRAP_REMOTE_TAG_PRESENT',
    'GITHUB_BOOTSTRAP_ARTIFACT_REQUIRED', 'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH',
    'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED', 'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED',
    'GITHUB_BOOTSTRAP_BUNDLE_REF_INVALID', 'GITHUB_BOOTSTRAP_SHA_MISMATCH',
    'GITHUB_BOOTSTRAP_BUNDLE_INVALID', 'GITHUB_BOOTSTRAP_HISTORY_LIMIT',
    'GITHUB_BOOTSTRAP_HISTORY_AMBIGUOUS', 'GITHUB_BOOTSTRAP_REPO_INFO_INVALID',
    'GITHUB_BOOTSTRAP_REPO_ARCHIVED_OR_DISABLED', 'GITHUB_BOOTSTRAP_REMOTE_CHECK_INVALID',
    'GITHUB_BOOTSTRAP_METADATA_MISMATCH', 'GITHUB_BOOTSTRAP_MAIN_PARAMS_INVALID',
    'GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED',
})
_BOOTSTRAP_BLOCKING_STATES = frozenset({
    'PENDING', 'APPROVED', 'DISPATCHED', 'UNCERTAIN', 'CLOSED_UNCONFIRMED'})
_BOOTSTRAP_SAFE_TERMINAL = frozenset({
    'REJECTED', 'EXPIRED', 'STALE', 'EXECUTED', 'CANCELLED_BEFORE_DISPATCH', 'REVOKED'})
_BOOTSTRAP_METADATA_FIELDS = frozenset({
    'kind', 'repository', 'repositoryId', 'branch', 'expectedMainSha',
    'artifactSha256', 'bundleBytes', 'historyCommitCount', 'historyRootSha',
    'historyCommits', 'paths', 'sensitivePaths', 'historyRiskPaths', 'stagedAtUtc'})


def _bootstrap_stale(exc):
    code = str(exc) if isinstance(exc, Denied) else ''
    return Stale(code if code in _BOOTSTRAP_PRE_EFFECT_CODES
                 else 'GITHUB_BOOTSTRAP_PRECHECK_FAILED')


class NativeGitHubAdapter(AnalysisGitHubAdapter):
    publisher = PublisherProfile()  # legacy test/composition subclasses remain disabled
    observation_core = None
    _PR_CREATE_CHECKPOINTS=frozenset({
        'PR_CREATE_POST_STARTED','PR_CREATE_POST_ACKNOWLEDGED'
    })

    def inner_policy(self,actor,request):
        if type(request) is dict and request.get('operation')=='bootstrap_main':
            # Hard-ASK ceiling independent of outer owner policy/conditional paths.
            return ('ASK' if actor==self.actor and self.bootstrap_main_enabled()
                    else 'DENY')
        # Dedicated release publisher retains its separate per-write ASK
        # proof even when the Owner grants outer method ALLOW.
        from ..integrations.github.publisher_profile import ACTOR as PUBLISHER_ACTOR
        if actor==PUBLISHER_ACTOR:
            return self.publisher.policy(actor,request)
        return 'ALLOW'

    def bootstrap_main_enabled(self):
        return (getattr(self.config,'bootstrap_main',False) is True and
                getattr(self.config,'native_worktree',False) is True and
                getattr(self.config,'dynamic_repositories',False) is True)

    def submission_guard(self,actor,payload):
        if type(payload) is dict and payload.get('operation')=='bootstrap_main':
            # Held across Core's atomic PENDING insert and prepare/revalidation.
            return self._bootstrap_lock
        return nullcontext()

    def _bootstrap_core(self):
        core=self.observation_core
        require(core is not None,'GITHUB_BOOTSTRAP_CORE_REQUIRED')
        return core

    @staticmethod
    def _bootstrap_core_conflicts(connection,repository_id,*,exclude_request_id=None):
        sql=("SELECT id,state FROM requests WHERE json_extract(payload,'$.service')='github' "
             "AND json_extract(payload,'$.operation')='bootstrap_main' "
             "AND json_extract(payload,'$.params.repositoryId')=? "
             "AND state IN ('PENDING','APPROVED','DISPATCHED','UNCERTAIN','CLOSED_UNCONFIRMED')")
        args=[repository_id]
        if exclude_request_id is not None:
            sql+=" AND id<>?";args.append(exclude_request_id)
        return connection.execute(sql,args).fetchall()

    @staticmethod
    def _bootstrap_attempt_conflict(connection,repository_id,*,exclude_request_id=None):
        sql=("SELECT 1 FROM bootstrap_attempts WHERE repository_id=? "
             "AND phase!='CONFIRMED'")
        args=[repository_id]
        if exclude_request_id is not None:
            sql+=" AND request_id<>?";args.append(exclude_request_id)
        sql+=" LIMIT 1"
        return connection.execute(sql,args).fetchone() is not None

    def _bootstrap_unresolved(self,repository_id,db=None,*,exclude_request_id=None):
        require(type(repository_id) is int and not isinstance(repository_id,bool) and
                0<repository_id<2**63,'GITHUB_BOOTSTRAP_REPO_INFO_INVALID')
        if db is None:
            core=self._bootstrap_core()
            with core._db() as connection:
                rows=self._bootstrap_core_conflicts(
                    connection,repository_id,exclude_request_id=exclude_request_id)
        else:
            rows=self._bootstrap_core_conflicts(
                db,repository_id,exclude_request_id=exclude_request_id)
        if rows:
            return True
        with self._db() as connection:
            return self._bootstrap_attempt_conflict(
                connection,repository_id,exclude_request_id=exclude_request_id)

    def _bootstrap_record_repository_names(self,repository_id,*names):
        values=[]
        for name in names:
            if (type(name) is str and 0<len(name)<=200 and
                    name not in values):
                values.append(name)
        if values:
            with self._db() as db:
                db.executemany(
                    'INSERT OR IGNORE INTO bootstrap_repository_names VALUES(?,?)',
                    [(repository_id,name) for name in values])

    def _bootstrap_repository_aliases(self,repository_id,repository,info):
        names={repository,info['repositoryCanonical'],
               info['repositoryFullName']}
        if '/' in info['repositoryFullName']:
            names.add(info['repositoryFullName'].split('/',1)[1])
        with self._db() as db:
            names.update(row[0] for row in db.execute(
                'SELECT name FROM bootstrap_repository_names WHERE repository_id=?',
                (repository_id,)))
            names.update(row[0] for row in db.execute(
                'SELECT DISTINCT repository FROM bootstrap_attempts WHERE repository_id=?',
                (repository_id,)))
        core=self._bootstrap_core()
        with core._db() as db:
            names.update(row[0] for row in db.execute(
                "SELECT DISTINCT json_extract(payload,'$.target') FROM requests "
                "WHERE json_extract(payload,'$.service')='github' "
                "AND json_extract(payload,'$.operation')='bootstrap_main' "
                "AND json_extract(payload,'$.params.repositoryId')=?",
                (repository_id,)))
        return names

    def _bootstrap_exact_policy_targets(self,actor):
        core=self._bootstrap_core()
        candidates=set()
        def collect(mapping):
            for key in list(mapping):
                if (type(key) is tuple and len(key)==4 and key[0]==actor and
                        key[1]=='github' and key[2]=='bootstrap_main' and
                        type(key[3]) is str):
                    candidates.add(key[3])
        collect(core.policies)
        snapshot=getattr(core,'_snapshot',None)
        if callable(snapshot):
            with core._db() as db:
                db.execute('BEGIN')
                _,overlay,legacy=snapshot(db)
            collect(overlay)
            collect(legacy)
        elif getattr(core,'_local_policy_initialized',False) is True:
            with core._db() as db:
                rows=db.execute(
                    'SELECT target FROM owner_local_denials WHERE actor=? '
                    'AND service=? AND operation=?',
                    (actor,'github','bootstrap_main')).fetchall()
            for (target,) in rows:
                if type(target) is str:
                    candidates.add(target)
        return candidates

    def _bootstrap_repository_bindings(self):
        # Only already observed identity links count. Missing mapping must not
        # make a potentially applicable exact DENY disappear after rename.
        bindings={}
        def add(name,repository_id):
            if (type(name) is str and name and
                    type(repository_id) is int and
                    not isinstance(repository_id,bool)):
                bindings.setdefault(name.casefold(),set()).add(repository_id)
        with self._db() as db:
            for name,repository_id in db.execute(
                    'SELECT name,repository_id FROM bootstrap_repository_names'):
                add(name,repository_id)
            for name,repository_id in db.execute(
                    'SELECT DISTINCT repository,repository_id FROM bootstrap_attempts'):
                add(name,repository_id)
        core=self._bootstrap_core()
        with core._db() as db:
            for name,repository_id in db.execute(
                    "SELECT DISTINCT json_extract(payload,'$.target'),"
                    "json_extract(payload,'$.params.repositoryId') FROM requests "
                    "WHERE json_extract(payload,'$.service')='github' "
                    "AND json_extract(payload,'$.operation')='bootstrap_main'"):
                add(name,repository_id)
        return bindings

    def _bootstrap_require_admitted(self,actor,repository,info):
        # Exact/legacy DENY is bound to the verified repository identity,
        # including case variants and historical names after rename. Known
        # aliases apply directly; an exact non-ASK rule that cannot be linked
        # to another observed repositoryId fails closed for owner review.
        core=self._bootstrap_core()
        aliases=self._bootstrap_repository_aliases(
            info['repositoryId'],repository,info)
        alias_casefolds={name.casefold() for name in aliases
                         if type(name) is str and name}
        exact_targets=self._bootstrap_exact_policy_targets(actor)
        matched={name for name in exact_targets
                 if name.casefold() in alias_casefolds}
        targets={repository,info['repositoryCanonical']}|matched
        for target in sorted((name for name in targets if type(name) is str),
                             key=lambda value:(value.casefold(),value)):
            policy=core._policy(actor,dict(service='github',
                operation='bootstrap_main',target=target))
            require(policy=='ASK','OPERATION_DENIED')
        bindings=None
        for target in sorted(exact_targets-matched,
                             key=lambda value:(value.casefold(),value)):
            policy=core._policy(actor,dict(service='github',
                operation='bootstrap_main',target=target))
            if policy=='ASK':
                continue
            if bindings is None:
                bindings=self._bootstrap_repository_bindings()
            bound=bindings.get(target.casefold(),set())
            if bound and info['repositoryId'] not in bound:
                # Exact rule is linked to a different observed repository ID.
                continue
            require(False,'GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED')

    def _submit_bootstrap_guard(self,actor,payload,db):
        require(self.bootstrap_main_enabled(),'GITHUB_BOOTSTRAP_MAIN_DISABLED')
        info=self._bootstrap_repo_info(payload['target'],
            expected_repository_id=payload['params']['repositoryId'])
        self._bootstrap_require_admitted(actor,payload['target'],info)
        require(not self._bootstrap_unresolved(info['repositoryId'],db),
                'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED')

    def submit_check(self,actor,payload,db):
        if type(payload) is dict and payload.get('operation')=='bootstrap_main':
            self._submit_bootstrap_guard(actor,payload,db)

    def bootstrap_attempt(self, request_id):
        """Safe read-only projection of the durable bootstrap marker/journal."""
        if type(request_id) is not str or not re.fullmatch(
                r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',request_id):
            return None
        with self._db() as db:
            row=db.execute(
                'SELECT phase,repository,repository_id,expected_main_sha,'
                'artifact_sha256,started_at,confirmed_at '
                'FROM bootstrap_attempts WHERE request_id=?',(request_id,)).fetchone()
        if row is None:
            return None
        return dict(phase=row[0],repository=row[1],repositoryId=row[2],
            expectedMainSha=row[3],artifactSha256=row[4],
            startedAt=row[5],confirmedAt=row[6])

    def _bootstrap_protected_digests(self):
        protected=set()
        core=self._bootstrap_core()
        # The artifact store is shared by all native Git operations. Collect
        # every Core request that references an artifact digest, not only
        # bootstrap_main, so push_commits evidence/orphans cannot be reclaimed.
        with core._db() as db:
            rows=db.execute(
                "SELECT id,state,json_extract(payload,'$.service'),"
                "json_extract(payload,'$.operation'),"
                "json_extract(payload,'$.params.artifactSha256') "
                "FROM requests WHERE json_extract(payload,'$.params.artifactSha256') "
                "IS NOT NULL").fetchall()
        for ident,state,service,operation,artifact in rows:
            bootstrap=service=='github' and operation=='bootstrap_main'
            code=('GITHUB_BOOTSTRAP_ARTIFACT_REFERENCE_INVALID' if bootstrap
                  else 'WORKFLOW_ARTIFACT_REFERENCE_INVALID')
            require(type(state) is str and (state in _BOOTSTRAP_SAFE_TERMINAL or
                    state in _BOOTSTRAP_BLOCKING_STATES) and
                    type(artifact) is str and re.fullmatch('[0-9a-f]{64}',artifact),
                    code)
            if state not in _BOOTSTRAP_SAFE_TERMINAL:
                protected.add(artifact)
        with self._db() as db:
            attempts=db.execute(
                'SELECT request_id,phase,artifact_sha256 FROM bootstrap_attempts'
            ).fetchall()
            receipts={row[0]:row[1] for row in db.execute(
                'SELECT request_id,result FROM receipts')}
        for ident,phase,artifact in attempts:
            require(type(ident) is str and phase in ('PUSH_STARTED','CONFIRMED') and
                    type(artifact) is str and re.fullmatch('[0-9a-f]{64}',artifact),
                    'GITHUB_BOOTSTRAP_ARTIFACT_REFERENCE_INVALID')
            if phase=='PUSH_STARTED':
                protected.add(artifact)
                continue
            raw=receipts.get(ident)
            try: receipt=json.loads(raw) if type(raw) is str else None
            except (TypeError,ValueError): receipt=None
            # A CONFIRMED attempt without its exact receipt is inconsistent
            # restored/partial evidence: fail closed instead of deleting bytes.
            require(type(receipt) is dict and receipt.get('requestId')==ident and
                    receipt.get('operation')=='bootstrap_main' and
                    receipt.get('artifactSha256')==artifact and
                    receipt.get('creationConfirmed') is True,
                    'GITHUB_BOOTSTRAP_ARTIFACT_REFERENCE_INVALID')
        return frozenset(protected)

    def _bootstrap_protected_orphan_digests(self):
        # A metadata-less orphan cannot be safely classified as terminal even
        # when the owning request/attempt is terminal: preserve any artifact
        # digest referenced by existing native Git history or attempt journal.
        protected=set(self._bootstrap_protected_digests())
        core=self._bootstrap_core()
        with core._db() as db:
            rows=db.execute(
                "SELECT json_extract(payload,'$.params.artifactSha256') FROM requests "
                "WHERE json_extract(payload,'$.params.artifactSha256') IS NOT NULL"
            ).fetchall()
        for (artifact,) in rows:
            require(type(artifact) is str and
                    re.fullmatch('[0-9a-f]{64}',artifact),
                    'WORKFLOW_ARTIFACT_REFERENCE_INVALID')
            protected.add(artifact)
        with self._db() as db:
            rows=db.execute('SELECT artifact_sha256 FROM bootstrap_attempts').fetchall()
        for (artifact,) in rows:
            require(type(artifact) is str and
                    re.fullmatch('[0-9a-f]{64}',artifact),
                    'GITHUB_BOOTSTRAP_ARTIFACT_REFERENCE_INVALID')
            protected.add(artifact)
        return frozenset(protected)

    def _bootstrap_repo_info(self,repository,*,expected_repository_id=None):
        self._repo(repository)
        raw=self._api('GET',self._path(repository))
        require(type(raw) is dict,'GITHUB_BOOTSTRAP_REPO_INFO_INVALID')
        repository_id=raw.get('id')
        require(type(repository_id) is int and not isinstance(repository_id,bool) and
                0<repository_id<2**63,'GITHUB_BOOTSTRAP_REPO_INFO_INVALID')
        full=raw.get('full_name')
        canonical=(full.split('/',1)[1] if type(full) is str and full.count('/')==1
                   else None)
        require(type(full) is str and type(canonical) is str and
                bool(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,99}',canonical)) and
                full.casefold()==(self.owner+'/'+repository).casefold() and
                type(raw.get('private')) is bool and
                type(raw.get('archived')) is bool and
                type(raw.get('disabled')) is bool and
                type(raw.get('default_branch')) is str,
                'GITHUB_BOOTSTRAP_REPO_INFO_INVALID')
        require(raw['archived'] is False and raw['disabled'] is False,
                'GITHUB_BOOTSTRAP_REPO_ARCHIVED_OR_DISABLED')
        require(raw['default_branch']=='main','GITHUB_BOOTSTRAP_DEFAULT_BRANCH_INVALID')
        require(raw['private'] is True,'GITHUB_BOOTSTRAP_REPO_NOT_PRIVATE')
        if expected_repository_id is not None and repository_id!=expected_repository_id:
            raise Denied('GITHUB_BOOTSTRAP_REPOSITORY_ID_MISMATCH')
        self._bootstrap_record_repository_names(
            repository_id,repository,canonical,full)
        return dict(repositoryId=repository_id,repositoryFullName=full,
                    repositoryCanonical=canonical,
                    repositoryPrivate=True,defaultBranch='main')

    def _bootstrap_remote_absent(self,repository):
        refs=self.backend.bootstrap_remote_refs(repository)
        require(type(refs) is dict and type(refs.get('branches')) is dict and
                type(refs.get('tags')) is dict,'GITHUB_BOOTSTRAP_REMOTE_CHECK_INVALID')
        if refs['tags']:
            raise Denied('GITHUB_BOOTSTRAP_REMOTE_TAG_PRESENT')
        if refs['branches']:
            raise Denied('GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY')
        ref=self._ref(repository,'main',allow_not_found=True)
        require(type(ref) is dict,'GITHUB_BOOTSTRAP_REMOTE_CHECK_INVALID')
        if ref.get('_httpStatus')!=404:
            raise Denied('GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY')
        return dict(remoteHeadSha=None,remoteBranches=[],remoteTags=[])

    def _bootstrap_metadata(self,row):
        require(type(row) is dict and set(row)==_BOOTSTRAP_METADATA_FIELDS and
                row.get('kind')=='bootstrap_main' and row.get('branch')=='main',
                'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
        require(type(row['repository']) is str and type(row['repositoryId']) is int and
                not isinstance(row['repositoryId'],bool) and
                0<row['repositoryId']<2**63 and
                type(row['expectedMainSha']) is str and re.fullmatch('[0-9a-f]{40}',row['expectedMainSha']) and
                type(row['artifactSha256']) is str and re.fullmatch('[0-9a-f]{64}',row['artifactSha256']) and
                type(row['bundleBytes']) is int and 0<row['bundleBytes']<=MAX_BUNDLE and
                type(row['historyCommitCount']) is int and 1<=row['historyCommitCount']<=1000 and
                type(row['historyRootSha']) is str and re.fullmatch('[0-9a-f]{40}',row['historyRootSha']) and
                type(row['historyCommits']) is list and
                len(row['historyCommits'])==row['historyCommitCount'] and
                all(type(x) is str and re.fullmatch('[0-9a-f]{40}',x) for x in row['historyCommits']) and
                row['historyCommits'][0]==row['expectedMainSha'] and
                len(set(row['historyCommits']))==len(row['historyCommits']) and
                type(row['paths']) is list and len(row['paths'])<=1000 and
                all(type(x) is str for x in row['paths']) and
                type(row['sensitivePaths']) is list and
                type(row['historyRiskPaths']) is list and
                type(row['stagedAtUtc']) is int and row['stagedAtUtc']>=0,
                'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
        for name in row['paths']:file_path(name)
        require(row['paths']==sorted(set(row['paths'])) and
                all(type(x) is str and x in row['paths'] for x in
                    row['sensitivePaths']+row['historyRiskPaths']) and
                row['sensitivePaths']==sorted(set(row['sensitivePaths'])) and
                row['historyRiskPaths']==sorted(set(row['historyRiskPaths'])),
                'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
        return row

    def _bootstrap_artifact(self,request):
        p=request['params'];repo=request['target'];digest=p['artifactSha256']
        try:
            row=self.workflow.artifact(self.actor,digest)
        except Denied as exc:
            if str(exc)=='WORKFLOW_ARTIFACT_UNAVAILABLE':
                raise Denied('GITHUB_BOOTSTRAP_ARTIFACT_REQUIRED') from None
            raise
        self._bootstrap_metadata(row)
        require(row['repository']==repo and row['expectedMainSha']==p['expectedMainSha'] and
                row['repositoryId']==p['repositoryId'],
                'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
        path=self.workflow.artifacts/(digest+'.bundle')
        try:
            require(not path.is_symlink() and path.is_file(),'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
            info=path.stat()
            require(info.st_size==row['bundleBytes'] and 0<info.st_size<=MAX_BUNDLE,
                    'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
            flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_CLOEXEC',0)
            fd=os.open(path,flags)
            with os.fdopen(fd,'rb') as stream:
                data=stream.read(MAX_BUNDLE+1)
        except Denied:
            raise
        except OSError:
            raise Denied('GITHUB_BOOTSTRAP_ARTIFACT_CHANGED') from None
        require(len(data)==row['bundleBytes'] and
                hashlib.sha256(data).hexdigest()==digest,
                'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
        return row,data

    def _bootstrap_prepare(self,request):
        require(self.bootstrap_main_enabled(),'GITHUB_BOOTSTRAP_MAIN_DISABLED')
        repo=request.get('target');p=request.get('params')
        validate_github_action('bootstrap_main',repo,p)
        row,data=self._bootstrap_artifact(request)
        info=self._bootstrap_repo_info(repo,expected_repository_id=p['repositoryId'])
        self._bootstrap_require_admitted(self.actor,repo,info)
        remote=self._bootstrap_remote_absent(repo)
        preview=dict(operation='bootstrap_main',repository=repo,
            repositoryId=info['repositoryId'],
            repositoryFullName=info['repositoryFullName'],
            repositoryPrivate=True,defaultBranch=info['defaultBranch'],branch='main',
            expectedMainSha=p['expectedMainSha'],
            remoteHeadSha=remote['remoteHeadSha'],
            remoteBranches=remote['remoteBranches'],remoteTags=remote['remoteTags'],
            artifactSha256=p['artifactSha256'],bundleBytes=row['bundleBytes'],
            historyCommitCount=row['historyCommitCount'],
            historyRootSha=row['historyRootSha'],
            historyCommits=row['historyCommits'],paths=row['paths'],
            sensitivePaths=row['sensitivePaths'],historyRiskPaths=row['historyRiskPaths'])
        require(len(canonical(preview).encode())<=200000,
                'GITHUB_BOOTSTRAP_HISTORY_LIMIT')
        return preview,row,data

    def stage_bootstrap_main(self,repository,expected_main_sha,data):
        require(self.bootstrap_main_enabled(),'GITHUB_BOOTSTRAP_MAIN_DISABLED')
        self._repo(repository);sha(expected_main_sha)
        require(type(data) is bytes and 0<len(data)<=MAX_BUNDLE,'GIT_BUNDLE_LIMIT')
        info=self._bootstrap_repo_info(repository)
        self._bootstrap_require_admitted(self.actor,repository,info)
        # Fail closed before remote/bundle work when the verified repository
        # identity already has an active/unresolved attempt. Rechecked under
        # the admission lock below to close the race with Core submit.
        require(not self._bootstrap_unresolved(info['repositoryId']),
                'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED')
        self._bootstrap_remote_absent(repository)
        metadata=self.backend.validate_bootstrap(repository,expected_main_sha,data)
        require(type(metadata) is dict,'GITHUB_BOOTSTRAP_BUNDLE_INVALID')
        digest=hashlib.sha256(data).hexdigest()
        with self._bootstrap_lock:
            # Re-verify live identity and policy while serialized with Core
            # admission/staging; store only the metadata bound to this ID.
            locked_info=self._bootstrap_repo_info(repository)
            require(locked_info['repositoryId']==info['repositoryId'],
                    'GITHUB_BOOTSTRAP_REPOSITORY_ID_MISMATCH')
            self._bootstrap_require_admitted(self.actor,repository,locked_info)
            require(not self._bootstrap_unresolved(locked_info['repositoryId']),
                    'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED')
            metadata=dict(metadata,repositoryId=locked_info['repositoryId'])
            require(len(canonical({k:v for k,v in metadata.items()
                                  if k not in ('kind','stagedAtUtc')}).encode())<=200000,
                    'GITHUB_BOOTSTRAP_HISTORY_LIMIT')
            protected=self._bootstrap_protected_digests()
            protected_orphans=self._bootstrap_protected_orphan_digests()
            stored=self.workflow.stage_bootstrap_artifact(
                self.actor,digest,data,metadata,protected=protected,
                protected_orphans=protected_orphans)
        self._bootstrap_metadata(stored)
        require(stored['repository']==repository and
                stored['expectedMainSha']==expected_main_sha and
                stored['repositoryId']==info['repositoryId'],
                'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
        return dict(artifactSha256=digest,bundleBytes=stored['bundleBytes'],
            repository=repository,repositoryId=stored['repositoryId'],branch='main',
            expectedMainSha=expected_main_sha,
            historyCommitCount=stored['historyCommitCount'],
            historyRootSha=stored['historyRootSha'],paths=stored['paths'],
            sensitivePaths=stored['sensitivePaths'],policy='ASK',approval='WebAuthn')

    def _start_bootstrap_attempt(self,request,preview,row):
        """Write the durable PUSH_STARTED marker or fail closed as UNCERTAIN.

        Precondition Denied means no marker was written; any other DB/commit
        exception has an unreliable marker outcome and must never become a
        false STALE or permit a repeat WRITE.
        """
        ident=request['requestId'];p=request['params'];repo=request['target']
        core=self._bootstrap_core()
        try:
            with self._db() as db:
                db.execute('BEGIN IMMEDIATE')
                if db.execute('SELECT 1 FROM bootstrap_attempts WHERE request_id=?',
                              (ident,)).fetchone() is not None:
                    # The marker for this request already exists; never treat
                    # that as a pre-marker stale/no-push outcome.
                    raise GitHubTransportError(
                        'GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED')
                with core._db() as connection:
                    conflicts=self._bootstrap_core_conflicts(
                        connection,p['repositoryId'],exclude_request_id=ident)
                require(not conflicts,'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED')
                require(not self._bootstrap_attempt_conflict(
                    db,p['repositoryId'],exclude_request_id=ident),
                    'GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED')
                db.execute('INSERT INTO bootstrap_attempts '
                    '(request_id,repository,repository_id,expected_main_sha,'
                    'artifact_sha256,phase,started_at,confirmed_at) '
                    "VALUES(?,?,?,?,?,'PUSH_STARTED',?,NULL)",
                    (ident,repo,p['repositoryId'],p['expectedMainSha'],
                     p['artifactSha256'],int(time.time())))
        except Denied:
            raise
        except Exception:
            raise GitHubTransportError(
                'GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED') from None

    def _save_bootstrap_receipt(self,request,result):
        ident=request['requestId'];p=request['params'];repo=request['target']
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT result FROM receipts WHERE request_id=?',
                           (ident,)).fetchone()
            attempt=db.execute(
                'SELECT * FROM bootstrap_attempts WHERE request_id=?',(ident,)).fetchone()
            if row is not None:
                require(attempt is not None and attempt[5]=='CONFIRMED' and
                        json.loads(row[0])==result,'GITHUB_BOOTSTRAP_RECEIPT_CONFLICT')
                return
            require(attempt is not None and attempt[5]=='PUSH_STARTED' and
                    attempt[1]==repo and
                    attempt[2]==p['repositoryId'] and
                    attempt[3]==p['expectedMainSha'] and
                    attempt[4]==p['artifactSha256'] and
                    result.get('requestId')==ident and
                    result.get('repository')==repo and
                    result.get('repositoryId')==p['repositoryId'] and
                    result.get('sha')==p['expectedMainSha'] and
                    result.get('artifactSha256')==p['artifactSha256'] and
                    result.get('creationConfirmed') is True,
                    'GITHUB_BOOTSTRAP_ATTEMPT_MISSING')
            db.execute('INSERT INTO receipts(request_id,result) VALUES(?,?)',
                       (ident,canonical(result)))
            db.execute("UPDATE bootstrap_attempts SET phase='CONFIRMED',confirmed_at=? "
                       "WHERE request_id=? AND phase='PUSH_STARTED'",
                       (int(time.time()),ident))
            require(db.execute('SELECT changes()').fetchone()[0]==1,
                    'GITHUB_BOOTSTRAP_ATTEMPT_CONFIRM_RACED')

    def _bootstrap_apply(self,request):
        p=request['params'];repo=request['target'];ident=request['requestId']
        with self._bootstrap_lock:
            with self._db() as db:
                existing=db.execute(
                    'SELECT phase FROM bootstrap_attempts WHERE request_id=?',
                    (ident,)).fetchone()
            if existing is not None:
                # A durable PUSH_STARTED marker from this request already
                # crossed the irreversibility boundary; never return STALE.
                raise GitHubTransportError(
                    'GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED')
            try:
                preview,row,data=self._bootstrap_prepare(request)
                core=self._bootstrap_core()
                core_row=core._read(ident)
                require(core_row.get('state')=='DISPATCHED' and
                        canonical(core_row.get('request'))==canonical(request) and
                        canonical(core_row.get('preview'))==canonical(preview),
                        'GITHUB_BOOTSTRAP_PREVIEW_CHANGED')
            except Stale:
                raise
            except Denied as exc:
                raise _bootstrap_stale(exc) from None
            except Exception:
                raise Stale('GITHUB_BOOTSTRAP_PRECHECK_FAILED') from None
            def start_attempt(metadata):
                expected={k:row[k] for k in (
                    'repository','kind','branch','expectedMainSha','artifactSha256',
                    'bundleBytes','historyCommitCount','historyRootSha',
                    'historyCommits','paths','sensitivePaths','historyRiskPaths')}
                if canonical(metadata)!=canonical(expected):
                    raise Stale('GITHUB_BOOTSTRAP_METADATA_MISMATCH')
                try:
                    # Last external identity/visibility check stays as close
                    # as possible to the durable marker write. External checks
                    # are not atomic with SQLite; mismatch still stops pre-push.
                    info=self._bootstrap_repo_info(repo,
                        expected_repository_id=p['repositoryId'])
                    self._bootstrap_require_admitted(self.actor,repo,info)
                except Stale:
                    raise
                except Denied as exc:
                    raise _bootstrap_stale(exc) from None
                except Exception:
                    raise Stale('GITHUB_BOOTSTRAP_PRESTART_FAILED') from None
                try:
                    self._start_bootstrap_attempt(request,preview,row)
                except Denied as exc:
                    raise _bootstrap_stale(exc) from None
            try:
                _,git_readback=self.backend.push_bootstrap(
                    repo,p['expectedMainSha'],data,start_attempt=start_attempt)
            except Stale:
                raise
            except Exception:
                # Any non-Stale outcome at/after the marker callback is
                # fail-closed: never convert an unreliable marker commit or
                # post-PUSH_STARTED effect into STALE.
                raise GitHubTransportError(
                    'GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED') from None
            # PUSH_STARTED is durable; no failure below may become STALE.
            try:
                require(canonical(git_readback)==canonical(
                    dict(branches={'main':p['expectedMainSha']},tags=[])),
                    'GITHUB_BOOTSTRAP_READBACK_UNCONFIRMED')
                self._bootstrap_repo_info(repo,expected_repository_id=p['repositoryId'])
                ref=self._ref(repo,'main',allow_not_found=True)
                require(type(ref) is dict and
                        type(ref.get('object')) is dict and
                        ref['object'].get('sha')==p['expectedMainSha'],
                        'GITHUB_BOOTSTRAP_READBACK_UNCONFIRMED')
                result=dict(requestId=ident,operation='bootstrap_main',
                    repository=repo,repositoryId=p['repositoryId'],branch='main',
                    sha=p['expectedMainSha'],artifactSha256=p['artifactSha256'],
                    remoteHeadSha=p['expectedMainSha'],creationConfirmed=True,
                    historyCommitCount=row['historyCommitCount'],
                    historyRootSha=row['historyRootSha'])
                self._save_bootstrap_receipt(request,result)
                return result
            except Exception:
                raise GitHubTransportError(
                    'GITHUB_BOOTSTRAP_READBACK_UNCONFIRMED') from None

    def pr_create_checkpoint(self, request_id, checkpoint):
        """Mandatory Core journal for native PR-create around the effect edge.

        Never claim nonexecution from an absent ACK; never use an ordinary
        heartbeat or a response code as proof of the original effect.
        """
        if checkpoint not in self._PR_CREATE_CHECKPOINTS or type(request_id) is not str:
            raise Denied('GITHUB_PR_CREATE_CHECKPOINT_INVALID')
        core=self.observation_core
        if core is None:
            # Native publish must have a trusted Core state store. No silent
            # best-effort skip when the journal binding is missing.
            raise Denied('GITHUB_PR_CREATE_CHECKPOINT_CORE_REQUIRED')
        with core._db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT state,payload FROM requests WHERE id=?',
                (request_id,)).fetchone()
            if row is None or row['state']!='DISPATCHED':
                raise Denied('GITHUB_PR_CREATE_CHECKPOINT_STATE_INVALID')
            payload=json.loads(row['payload'])
            if (payload.get('service'),payload.get('operation'))!=(
                    'github','create_pull_request'):
                raise Denied('GITHUB_PR_CREATE_CHECKPOINT_OPERATION_INVALID')
            core._event(db,request_id,checkpoint,{
                'origin':'GITHUB_ADAPTER',
                'effectAssessment':'OUTCOME_UNCONFIRMED',
                'providerAcknowledged':checkpoint=='PR_CREATE_POST_ACKNOWLEDGED',
            })

    def __init__(self,transport,*,config,root,actor,backend,store,observation_core=None,
                 publisher_profile=None):
        self.publisher = PublisherProfile() if publisher_profile is None else publisher_profile
        if type(self.publisher) is not PublisherProfile or self.publisher.enabled and observation_core is None:
            raise ValueError("GITHUB_PUBLISHER_CORE_REQUIRED")
        self.config=config;self.actor=actor;self.backend=backend;self.workflow=store
        self.observation_core=observation_core
        self._bootstrap_lock=threading.RLock()
        super().__init__(transport,owner=config.owner,repositories=(config.repository,),
            receipt_store=Path(root)/'github-receipts.sqlite',bindings={})
        with self._db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS bootstrap_attempts(
                request_id TEXT PRIMARY KEY, repository TEXT NOT NULL,
                repository_id INTEGER NOT NULL, expected_main_sha TEXT NOT NULL,
                artifact_sha256 TEXT NOT NULL,
                phase TEXT NOT NULL CHECK(phase IN ('PUSH_STARTED','CONFIRMED')),
                started_at INTEGER NOT NULL, confirmed_at INTEGER)""")
            db.execute("CREATE INDEX IF NOT EXISTS bootstrap_attempts_repository "
                       "ON bootstrap_attempts(repository,phase)")
            db.execute("CREATE INDEX IF NOT EXISTS bootstrap_attempts_repository_id "
                       "ON bootstrap_attempts(repository_id,phase)")
            db.execute("""CREATE TABLE IF NOT EXISTS bootstrap_repository_names(
                repository_id INTEGER NOT NULL, name TEXT NOT NULL,
                PRIMARY KEY(repository_id,name))""")
        if config.dynamic_repositories:
            # No second repository allowlist: upstream token determines access.
            # Legacy single-repository mode remains the default until owner rollout.
            self.repositories=None

    def _visual_prepare(self,request):
        p=request['params'];repo=request['target'];ident=request['requestId']
        from ..integrations.github.contract import validate_github_action
        validate_github_action(request['operation'],repo,p)
        require(repo=='visual-workspace','VISUAL_REVIEW_REPOSITORY_DENIED')
        raw=self._api('GET',self._path(repo))
        require(type(raw) is dict and raw.get('full_name')==self.owner+'/'+repo and
                type(raw.get('private')) is bool and raw.get('has_issues') is True and
                type(raw.get('id')) is int and 0<raw['id']<2**63,
                'VISUAL_REVIEW_REPO_INVALID')
        for row in p['media']:
            self.workflow.visual_png(self.actor,ident,repo,p['runId'],row)
        return dict(operation='publish_visual_review',repository=repo,runId=p['runId'],
                    repositoryId=raw['id'],media=p['media'],
                    contentSha256=hashlib.sha256(canonical({k:v for k,v in p.items() if k!='media'}).encode()).hexdigest())

    def visual_evidence(self,ident):
        """Read-only durable evidence for actor-scoped existing details endpoint."""
        with self._db() as db:
            table=db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='visual_reviews'").fetchone()
            row=(db.execute('SELECT repository,run_id,issue_number,uploads FROM visual_reviews WHERE id=?',
                            (ident,)).fetchone() if table is not None else None)
            if row is not None:
                return dict(repository=row[0],runId=row[1],issueNumber=row[2],
                            uploadedFiles=len(json.loads(row[3])))
            table=db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='visual_revisions'").fetchone()
            row=(db.execute('SELECT repository,run_id,issue_number,revision,comment_id,uploads '
                            'FROM visual_revisions WHERE id=?',(ident,)).fetchone()
                 if table is not None else None)
        if row is None:return None
        return dict(repository=row[0],runId=row[1],issueNumber=row[2],
                    revision=row[3],commentId=row[4],uploadedFiles=len(json.loads(row[5])))

    def _revision_prepare(self,request):
        """Bind an append-only revision to the original, private Fortis Issue.

        Never accept an arbitrary issue number, PR, or a marker copied to an
        unrelated issue. The original published Issue's *durable* reservation
        and the live GitHub identity must both agree before any media upload.
        """
        core=self.observation_core
        require(core is not None and core._policy(self.actor,request) in ('ASK','ALLOW'),
                'GITHUB_REVISION_POLICY_DENIED')
        p=request['params'];repo=request['target']
        preview=self._visual_prepare(request)
        number=p['issueNumber'];base_run=p['baseRunId']
        with self._db() as db:
            table=db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='visual_reviews'").fetchone()
            require(table is not None,'GITHUB_REVISION_ORIGINAL_NOT_PUBLISHED')
            first=db.execute('SELECT issue_number FROM visual_reviews WHERE repository=? AND run_id=?',
                             (repo,base_run)).fetchone()
            require(first is not None and first[0]==number,
                    'GITHUB_REVISION_ORIGINAL_NOT_PUBLISHED')
            # Fail closed after a partially completed earlier revision, including
            # uploads without a comment receipt. No competing asset may adopt it.
            table=db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='visual_revisions'").fetchone()
            if table is not None:
                rows=db.execute('SELECT asset_id,revision,run_id,comment_id,comment_sha256,id FROM visual_revisions '
                                'WHERE repository=? AND issue_number=? ORDER BY revision',
                                (repo,number)).fetchall()
                require(not rows or all(row[0]==p['assetId'] for row in rows),
                        'GITHUB_REVISION_ASSET_CONFLICT')
                require(p['runId']!=base_run and db.execute(
                    'SELECT 1 FROM visual_revisions WHERE repository=? AND run_id=?',
                    (repo,p['runId'])).fetchone() is None,'GITHUB_REVISION_RUN_RESERVED')
                require(p['revision']==(rows[-1][1]+1 if rows else 2),
                        'GITHUB_REVISION_OUT_OF_ORDER')
                # An unresolved older revision is not a valid base for another
                # mutation. Never skip over partially uploaded media/comments.
                require(all(row[3] is not None for row in rows),
                        'GITHUB_REVISION_PREVIOUS_UNCONFIRMED')
            else:
                rows=[]
                require(p['revision']==2,'GITHUB_REVISION_OUT_OF_ORDER')
        if rows:
            previous=rows[-1]
            # A GitHub comment ID can be durable even when the final readback
            # failed. It does not establish a completed v2 Core action.
            completed=self.receipt(previous[5])
            require(type(completed) is dict and
                    completed.get('requestId')==previous[5] and
                    completed.get('operation')=='append_visual_revision' and
                    completed.get('repository')==repo and
                    completed.get('issueNumber')==number and
                    completed.get('revision')==previous[1] and
                    completed.get('runId')==previous[2] and
                    completed.get('commentId')==previous[3],
                    'GITHUB_REVISION_PREVIOUS_UNCONFIRMED')
            core_row=core._read(previous[5])
            require(core_row.get('state')=='EXECUTED',
                    'GITHUB_REVISION_PREVIOUS_UNCONFIRMED')
            comment=self._api('GET',self._path(repo,'issues/comments/'+str(previous[3])))
            expected='<!-- fortis-visual-revision:'+p['assetId']+':'+str(previous[1])+':'+previous[2]+' -->'
            expected_url='https://github.com/'+self.owner+'/'+repo+'/issues/'+str(number)+'#issuecomment-'+str(previous[3])
            require(type(comment) is dict and comment.get('id')==previous[3] and
                    comment.get('html_url')==expected_url and
                    type(comment.get('body')) is str and comment['body'].startswith(expected+'\n') and
                    hashlib.sha256(comment['body'].encode()).hexdigest()==previous[4],
                    'GITHUB_REVISION_PREVIOUS_COMMENT_CHANGED')
        issue=self._api('GET',self._path(repo,'issues/'+str(number)))
        link='https://github.com/'+self.owner+'/'+repo+'/issues/'+str(number)
        marker='<!-- fortis-visual-review:'+base_run+' -->'
        require(type(issue) is dict and issue.get('number')==number and
                issue.get('html_url')==link and issue.get('state')=='open' and
                'pull_request' not in issue and type(issue.get('body')) is str and
                issue['body'].startswith(marker+'\n'),
                'GITHUB_REVISION_ORIGINAL_ISSUE_CHANGED')
        return {**preview,'issueNumber':number,'baseRunId':base_run,
                'assetId':p['assetId'],'revision':p['revision'],
                'sourceSha':p['sourceSha'],'originalIssueUrl':link,
                'originalBodySha256':hashlib.sha256(issue['body'].encode()).hexdigest()}

    def _revision_apply(self,request):
        """One-shot append. Reserve before any GitHub effect; never replay on UNKNOWN.

        A failed upload/comment/readback leaves durable evidence and blocks a
        second request for the same version, even with a new requestId.
        """
        ident=request['requestId'];p=request['params'];repo=request['target']
        preview=self._revision_prepare(request)
        core=self.observation_core
        row=core._read(ident)
        # Both scopes require the SAME immutable Core DISPATCHED admission.
        # ASK needs explicit owner approval; ALLOW must have no owner decision.
        # Neither a preview nor a manually fabricated request is authorization.
        policy=core._policy(self.actor,request)
        authorized=(policy=='ALLOW' and row['decision'] is None and row['owner'] is None or
                    policy=='ASK' and row['decision']=='approve' and
                    type(row['owner']) is str and bool(row['owner']))
        require(row['state']=='DISPATCHED' and authorized and
                int(core.clock()) < row['expiresAt'] and
                row['policyVersion']==core.policy_version and
                core.auth.active(row['actor']) and row['actor']==self.actor and
                canonical(row['request'])==canonical(request) and
                canonical(row['preview'])==canonical(preview),
                'GITHUB_REVISION_CORE_ADMISSION_REQUIRED')
        number=p['issueNumber']
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS visual_revisions ('
                'id TEXT PRIMARY KEY, repository TEXT NOT NULL, issue_number INTEGER NOT NULL, '
                'base_run_id TEXT NOT NULL, asset_id TEXT NOT NULL, revision INTEGER NOT NULL, '
                'run_id TEXT NOT NULL, source_sha TEXT NOT NULL, comment_id INTEGER, '
                'comment_sha256 TEXT, '
                'uploads TEXT NOT NULL, UNIQUE(repository,run_id), '
                'UNIQUE(repository,issue_number,revision))')
            require(db.execute('SELECT 1 FROM visual_reviews WHERE repository=? AND run_id=?',
                               (repo,p['runId'])).fetchone() is None,
                    'GITHUB_REVISION_RUN_RESERVED')
            require(db.execute('SELECT 1 FROM visual_revisions WHERE repository=? AND run_id=?',
                               (repo,p['runId'])).fetchone() is None,
                    'GITHUB_REVISION_RUN_RESERVED')
            db.execute('INSERT INTO visual_revisions VALUES(?,?,?,?,?,?,?,?,NULL,NULL,?)',
                       (ident,repo,number,p['baseRunId'],p['assetId'],p['revision'],
                        p['runId'],p['sourceSha'],'{}'))
        uploads={}
        for item in p['media']:
            data=self.workflow.visual_png(self.actor,ident,repo,p['runId'],item)
            filename='fortis-'+str(item['index'])+'-'+item['sha256'][:16]+'.png'
            url=self.transport.upload_visual_png(preview['repositoryId'],filename,data)
            uploads[str(item['index'])]=url
            with self._db() as db:
                db.execute('UPDATE visual_revisions SET uploads=? WHERE id=?',
                           (canonical(uploads),ident))
        def alt(value):
            return value.replace('\\','\\\\').replace('[','\\[').replace(']','\\]').replace('\r',' ').replace('\n',' ')
        marker='<!-- fortis-visual-revision:'+p['assetId']+':'+str(p['revision'])+':'+p['runId']+' -->'
        text=(marker+'\n\n## '+p['assetId']+' — v'+str(p['revision'])+'\n\n'+
              p['description']+'\n\n**Source Git SHA:** `'+p['sourceSha']+'`'+
              '\n\n**QA:** '+p['qaSummary']+'\n\n**Duration:** '+
              str(p['durationSeconds'])+' seconds\n\n## Preview\n\n'+
              '\n\n'.join('!['+alt(item['name'])+']('+uploads[str(item['index'])]+')'
                           for item in p['media']))
        created=self._api('POST',self._path(repo,'issues/'+str(number)+'/comments'),
                          body={'body':text},expected=(201,))
        comment_id=created.get('id') if type(created) is dict else None
        url= ('https://github.com/'+self.owner+'/'+repo+'/issues/'+str(number)+
              '#issuecomment-'+str(comment_id))
        require(type(comment_id) is int and 0<comment_id<2**63 and
                created.get('html_url')==url and created.get('body')==text,
                'GITHUB_REVISION_COMMENT_CREATE_UNCONFIRMED')
        with self._db() as db:
            db.execute('UPDATE visual_revisions SET comment_id=?,comment_sha256=? WHERE id=?',
                       (comment_id,hashlib.sha256(text.encode()).hexdigest(),ident))
        saved=self._api('GET',self._path(repo,'issues/comments/'+str(comment_id)))
        require(type(saved) is dict and saved.get('id')==comment_id and
                saved.get('html_url')==url and saved.get('body')==text,
                'GITHUB_REVISION_COMMENT_READBACK_UNCONFIRMED')
        result=dict(requestId=ident,operation='append_visual_revision',repository=repo,
                    issueNumber=number,runId=p['runId'],revision=p['revision'],
                    commentId=comment_id,url=url,uploadedFiles=len(uploads))
        self._save_receipt(ident,result)
        return result

    def _visual_apply(self,request):
        """Single Core action; partial GitHub effects are never blindly replayed."""
        ident=request['requestId'];p=request['params'];repo=request['target']
        preview=self._visual_prepare(request)
        # Reserve the run before the first GitHub effect. An unresolved run blocks
        # new request IDs, even if the original HTTP response was lost.
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS visual_reviews ('
                'id TEXT PRIMARY KEY, repository TEXT, run_id TEXT, issue_number INTEGER, '
                'uploads TEXT NOT NULL, UNIQUE(repository,run_id))')
            row=db.execute('SELECT id FROM visual_reviews WHERE repository=? AND run_id=?',
                           (repo,p['runId'])).fetchone()
            require(row is None,'VISUAL_REVIEW_RUN_ALREADY_RESERVED')
            # Persist the one-shot boundary before *any* GitHub mutation.
            db.execute('INSERT INTO visual_reviews VALUES(?,?,?,NULL,?)',
                       (ident,repo,p['runId'],'{}'))
        # The reservation is durable; unexpected exceptions leave an incident.
        marker='<!-- fortis-visual-review:'+p['runId']+' -->'
        intro=(marker+'\n\n'+p['description']+'\n\n**QA:** '+p['qaSummary']+
               '\n\n**Duration:** '+str(p['durationSeconds'])+' seconds')
        created=self._api('POST',self._path(repo,'issues'),body={
            'title':p['title'],'body':intro},expected=(201,))
        require(type(created) is dict and type(created.get('number')) is int and
                0<created['number']<=1000000 and
                created.get('html_url')=='https://github.com/'+self.owner+'/'+repo+'/issues/'+str(created['number']),
                'VISUAL_REVIEW_CREATE_UNCONFIRMED')
        number=created['number']
        with self._db() as db:
            db.execute('UPDATE visual_reviews SET issue_number=? WHERE id=?',(number,ident))
        attachments=[]
        for item in p['media']:
            data=self.workflow.visual_png(self.actor,ident,repo,p['runId'],item)
            filename='fortis-'+str(item['index'])+'-'+item['sha256'][:16]+'.png'
            url=self.transport.upload_visual_png(preview['repositoryId'],filename,data)
            attachments.append((item,url))
            with self._db() as db:
                db.execute('UPDATE visual_reviews SET uploads=? WHERE id=?',
                           (canonical({str(row['index']):link for row,link in attachments}),ident))
        def alt(value):
            return value.replace('\\','\\\\').replace('[','\\[').replace(']','\\]').replace('\r',' ').replace('\n',' ')
        body=intro+'\n\n## Preview\n\n'+'\n\n'.join(
            '!['+alt(item['name'])+']('+url+')' for item,url in attachments)
        updated=self._api('PATCH',self._path(repo,'issues/'+str(number)),body={'body':body})
        require(type(updated) is dict and updated.get('number')==number,
                'VISUAL_REVIEW_UPDATE_UNCONFIRMED')
        saved=self._api('GET',self._path(repo,'issues/'+str(number)))
        url='https://github.com/'+self.owner+'/'+repo+'/issues/'+str(number)
        require(type(saved) is dict and saved.get('number')==number and
                saved.get('html_url')==url and saved.get('body')==body and
                saved.get('state')=='open' and 'pull_request' not in saved,
                'VISUAL_REVIEW_READBACK_UNCONFIRMED')
        result=dict(requestId=ident,operation='publish_visual_review',repository=repo,
                    runId=p['runId'],issueNumber=number,url=url,uploadedFiles=len(attachments))
        self._save_receipt(ident,result)
        return result

    def _workflow(self, repo, ident, path):
        # Unlike the Sonar review profile, native GitHub CI is not pinned
        # to a Sonar project. The run, workflow path and ID come from GitHub.
        require(type(ident) is int and 0 < ident < 2**63 and
            type(path) is str and
            re.fullmatch(r'\.github/workflows/[A-Za-z0-9_-]+\.ya?ml', path),
            'GITHUB_NATIVE_WORKFLOW_INVALID')

    def _manifest_project_key(self, repo):
        # CI-recorded claim only: not independently Sonar-verified.
        return None

    def _ci_control_allowed(self, repo):
        return repo in self.config.ci_control_repositories

    def _repo(self,target):
        if not self.config.dynamic_repositories:return super()._repo(target)
        if (type(target) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}',target)
                or target in ('.','..')):
            raise Denied('GITHUB_REPOSITORY_INVALID')
        return target

    def _access(self,repo):
        """Token-scoped repo preflight, never a source of write authorization."""
        repo=self._repo(repo)
        if not self.config.dynamic_repositories:return repo
        info=self._api('GET',self._path(repo),allow_not_found=True)
        require(type(info) is dict and info.get('_httpStatus')!=404 and type(info.get('full_name')) is str,
                'GITHUB_REPOSITORY_ACCESS_UNCONFIRMED')
        require(type(info) is dict and type(info.get('full_name')) is str and
                info['full_name'].casefold()==(self.owner+'/'+repo).casefold() and
                info.get('archived') is False and info.get('disabled') is False and
                info.get('default_branch')=='main','GITHUB_REPOSITORY_ACCESS_UNCONFIRMED')
        return repo

    def read(self,request):
        # P4 defence in depth: even if an old broker grant/policy is inherited,
        # no Deployments read may leave this adapter outside exact owner config.
        if type(request) is dict and request.get('operation') in DEPLOYMENT_READ_NAMES:
            if request.get('target') not in self.config.cd_read_repositories:
                raise Denied('GITHUB_CD_READ_REPOSITORY_NOT_ADMITTED')
        if type(request) is dict and request.get('operation') in CI_READ_NAMES:
            self._access(request.get('target'))
            return AnalysisGitHubAdapter.read(self,request)
        if not self.config.dynamic_repositories:
            return GitHubAdapter.read(self,request)
        if type(request) is not dict or request.get('service')!='github':
            return GitHubAdapter.read(self,request)
        operation=request.get('operation');target=request.get('target');params=request.get('params')
        validate_github_read(operation,target,params)
        if operation=='list_repositories':
            require(target==self.owner,'GITHUB_OWNER_NOT_ALLOWLISTED')
            names=set()
            for page in range(1,11):
                rows=self._api('GET','/user/repos',params={
                    'affiliation':'owner','page':page,'per_page':100})
                require(type(rows) is list and len(rows)<=100,
                        'GITHUB_REPOSITORIES_RESPONSE_INVALID')
                for row in rows:
                    require(type(row) is dict and type(row.get('owner')) is dict and
                            type(row['owner'].get('login')) is str,
                            'GITHUB_REPOSITORY_RESPONSE_INVALID')
                    if row['owner']['login'].casefold()!=self.owner.casefold():
                        continue
                    name=row.get('name');full_name=row.get('full_name')
                    require(type(name) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}',name)
                            and name not in ('.','..') and type(full_name) is str and
                            full_name.casefold()==(self.owner+'/'+name).casefold() and
                            type(row.get('archived')) is bool and type(row.get('disabled')) is bool and
                            type(row.get('default_branch')) is str,
                            'GITHUB_REPOSITORY_RESPONSE_INVALID')
                    if (row['archived'] is False and row['disabled'] is False and
                            row['default_branch']=='main'):
                        names.add(name)
                if len(rows)<100:
                    break
            else:
                raise Denied('GITHUB_REPOSITORY_INVENTORY_LIMIT')
            result={'operation':'list_repositories','items':[
                {'name':name,'owner':self.owner} for name in sorted(names,key=str.casefold)]}
            validate_github_read_projection(operation,result)
            return result
        self._access(target)
        return GitHubAdapter.read(self,request)

    def _dynamic_ci_gate(self,repo,head):
        """Exact required check names from active GitHub branch rules, no local repo list.

        Unknown/absent rules and unverified checks MUST NOT authorize merge.
        Classic branch protections without visible rules require explicit
        owner review or a subsequent verified API extension.
        """
        required={}
        for page in range(1,11):
            rules=self._api('GET',self._path(repo,'rules/branches/main'),
                            params={'page':page,'per_page':100})
            require(type(rules) is list,'GIT_BRANCH_RULES_INVALID')
            for rule in rules:
                require(type(rule) is dict and type(rule.get('type')) is str,'GIT_BRANCH_RULES_INVALID')
                if rule['type'] in ('workflows','required_workflows','required_deployments'):
                    raise Denied('GIT_REQUIRED_RULE_UNSUPPORTED')
                if rule['type']!='required_status_checks':continue
                params=rule.get('parameters')
                require(type(params) is dict and type(params.get('required_status_checks')) is list,
                        'GIT_REQUIRED_CHECKS_INVALID')
                for check in params['required_status_checks']:
                    require(type(check) is dict and type(check.get('context')) is str and
                            0<len(check['context'])<=200,'GIT_REQUIRED_CHECKS_INVALID')
                    app=check.get('integration_id')
                    require(app is None or type(app) is int and (app>0 or app==-1),
                            'GIT_REQUIRED_CHECKS_INVALID')
                    if app==-1:app=None  # GitHub 'any source' integration selector.
                    key=(check['context'],app);required[key]=None
            if len(rules)<100:break
        else:raise Denied('GIT_BRANCH_RULES_TOO_MANY')
        require(required,'GIT_REQUIRED_CHECKS_UNCONFIGURED')
        runs=[]
        for page in range(1,11):
            response=self._api('GET',self._path(repo,'commits/'+head+'/check-runs'),
                               params={'page':page,'per_page':100})
            require(type(response) is dict and type(response.get('check_runs')) is list,
                    'GIT_CHECK_RUNS_INVALID')
            runs+=response['check_runs']
            if len(response['check_runs'])<100:break
        else:raise Denied('GIT_CHECK_RUNS_TOO_MANY')
        statuses=self._api('GET',self._path(repo,'commits/'+head+'/status'))
        require(type(statuses) is dict and type(statuses.get('statuses')) is list,
                'GIT_COMMIT_STATUS_INVALID')
        evidence=[]
        for (name,app) in required:
            candidates=[r for r in runs if r.get('name')==name and r.get('head_sha')==head and
                        (app is None or type(r.get('app')) is dict and r['app'].get('id')==app)]
            if candidates:
                latest=max(candidates,key=lambda r:(r.get('id') if type(r.get('id')) is int else 0))
                require(type(latest.get('id')) is int and latest['id']>0,'GIT_CHECK_RUNS_INVALID')
                require(latest.get('status')=='completed' and latest.get('conclusion')=='success',
                        'GIT_REQUIRED_CI_NOT_SUCCESSFUL')
                evidence.append(dict(context=name,runId=latest['id'],headSha=head,source='check_run'))
                continue
            # A check pinned to a GitHub App may not be satisfied by a legacy commit status.
            require(app is None,'GIT_REQUIRED_CI_MISSING')
            matches=[s for s in statuses['statuses'] if s.get('context')==name]
            require(matches,'GIT_REQUIRED_CI_MISSING')
            latest=max(matches,key=lambda s:(s.get('id') if type(s.get('id')) is int else 0))
            require(type(latest.get('id')) is int and latest['id']>0,'GIT_COMMIT_STATUS_INVALID')
            require(latest.get('state')=='success','GIT_REQUIRED_CI_NOT_SUCCESSFUL')
            evidence.append(dict(context=name,statusId=latest['id'],headSha=head,source='commit_status'))
        return evidence

    def task(self,repo,task):
        self._repo(repo);slug(task)
        value=self.workflow.task(self.actor,repo,task)
        require(not value.get('closed'),'WORKFLOW_TASK_CLOSED')
        return value

    def task_branch(self,repo,name):
        branch(name)
        return self.task(repo,name[5:])

    def artifact(self,request):
        p=request['params'];row=self.workflow.artifact(self.actor,p['artifactSha256'])
        require(row['repository']==request['target'] and row['task']==p['task'] and
            row['newSha']==p['newSha'] and row['expectedHeadSha']==p['expectedHeadSha'],'GIT_ARTIFACT_BINDING_MISMATCH')
        self.task(request['target'],p['task'])
        return row

    def push_policy(self,actor,request):
        if actor!=self.actor:return 'DENY'
        try:return 'ASK' if self.artifact(request)['sensitivePaths'] else 'ALLOW'
        except (Denied,KeyError,TypeError):return 'DENY'

    def _ci_gate(self,repo,head,branch_name):
        rows=[]
        for page in range(1,101):
            raw=self._api('GET',self._path(repo,'actions/runs'),params={'head_sha':head,'event':'pull_request','page':page,'per_page':100})
            require(type(raw) is dict and type(raw.get('workflow_runs')) is list,'GIT_CI_RESPONSE_INVALID')
            rows+=raw['workflow_runs']
            if len(raw['workflow_runs'])<100:break
        else:raise Denied('GIT_CI_INVENTORY_LIMIT')
        witness=[]
        for ident in self.config.required_workflows:
            matches=[r for r in rows if r.get('workflow_id')==ident and r.get('head_sha')==head and
                r.get('head_branch')==branch_name and r.get('event')=='pull_request']
            require(matches,'GIT_REQUIRED_CI_MISSING')
            latest=max(matches,key=lambda r:(r.get('run_number',0),r.get('run_attempt',0),r.get('id',0)))
            require(latest.get('status')=='completed' and latest.get('conclusion')=='success','GIT_REQUIRED_CI_NOT_SUCCESSFUL')
            witness.append(dict(workflowId=ident,runId=latest['id'],attempt=latest['run_attempt'],headSha=head))
        return witness

    def prepare(self,request):
        if (type(request) is dict and request.get('service')=='github' and
                request.get('operation')=='bootstrap_main'):
            return self._bootstrap_prepare(request)[0]
        if request['operation'] in ('create_release_label','add_pr_release_labels','remove_pr_release_label'):
            self.publisher.admission_guard(self, request)
        operation=request['operation'];repo=self._access(request['target']);p=request['params']
        if operation in ('publish_visual_review','append_visual_revision'):
            return self._visual_prepare(request) if operation=='publish_visual_review' else self._revision_prepare(request)
        if operation in CI_ACTION_NAMES:
            return AnalysisGitHubAdapter.prepare(self,request)
        if operation=='push_commits':
            row=self.artifact(request);task=self.task(repo,p['task'])
            actual=self._ref(repo,task['branch'],allow_not_found=True)
            old=None if actual.get('_httpStatus')==404 else self._sha(actual.get('object',{}).get('sha'))
            if old!=p['expectedHeadSha']:raise Stale('GIT_REMOTE_HEAD_CHANGED')
            return dict(operation=operation,repository=repo,**{k:row[k] for k in (
                'task','branch','baseSha','expectedHeadSha','newSha','bundleSha256','commits','paths',
                'sensitivePaths','sensitivePreview','diffSha256')})
        if operation in ('create_release_label','add_pr_release_labels','remove_pr_release_label'):
            validate_github_action(operation,repo,p)
            if operation!='create_release_label':
                pr=self._api('GET',self._path(repo,'pulls/'+str(p['number'])))
                require(type(pr) is dict and type(pr.get('head')) is dict and
                        type(pr['head'].get('repo')) is dict and
                        pr['head']['repo'].get('full_name')==self.owner+'/'+repo and
                        type(pr.get('base')) is dict and
                        type(pr['base'].get('repo')) is dict and
                        pr['base']['repo'].get('full_name')==self.owner+'/'+repo,
                        'GITHUB_RELEASE_PR_REPOSITORY_DENIED')
                self.task_branch(repo,pr['head'].get('ref'))
            snapshot = GitHubAdapter.prepare(self,request)
            if self.publisher.gated(request):
                if operation == 'create_release_label':
                    snapshot['releaseLabelPolicy'] = self.publisher.fingerprint(self.actor)
                else:
                    snapshot['releaseLabelAdmission'] = collect_ci(ServerCIReader(self),
                        profile=self.publisher, registry_actor=self.actor, owner=self.owner,
                        head=snapshot['headSha'], number=p['number'], branch=pr['head']['ref'])
            return snapshot
        require(operation in ('create_pull_request','mark_pr_ready','merge_pull_request','update_pull_request','update_workflow_file'),'GIT_OPERATION_DISABLED')
        if operation=='create_pull_request':
            self.task_branch(repo,p['head']);require(p['base']=='main','GIT_PR_BASE_DENIED')
        elif operation=='update_workflow_file':
            self.task_branch(repo,p['branch'])
        else:
            if operation=='update_pull_request':
                validate_github_action(operation,repo,p)
            raw=self._api('GET',self._path(repo,'pulls/'+str(p['number'])))
            expected=self.config.owner+'/'+repo
            require(raw.get('head',{}).get('repo',{}).get('full_name')==expected and
                    raw.get('base',{}).get('repo',{}).get('full_name')==expected,'GIT_PR_REPOSITORY_MISMATCH')
            pr=self._project_pull(raw);self.task_branch(repo,pr['head']['ref'])
            require(pr['base']['ref']=='main' and pr['state']=='open' and not pr['merged'],'GIT_PR_SCOPE_DENIED')
            if pr['head']['sha']!=p['expectedHeadSha']:raise Stale('GIT_PR_HEAD_CHANGED')
            if operation=='mark_pr_ready':
                require(pr['draft'] is True and type(raw.get('node_id')) is str and
                        re.fullmatch('[A-Za-z0-9_+=/-]{1,240}',raw['node_id']),'GIT_DRAFT_PR_REQUIRED')
                return dict(operation=operation,repository=repo,number=p['number'],head=pr['head'],base=pr['base'],nodeId=raw['node_id'])
            if operation=='update_pull_request':
                return GitHubAdapter.prepare(self,request)
            require(not pr['draft'] and p['mergeMethod']=='merge','GIT_READY_PR_MERGE_REQUIRED')
            ci=(self._dynamic_ci_gate(repo,p['expectedHeadSha'])
                if self.config.dynamic_repositories and repo!=self.config.repository
                else self._ci_gate(repo,p['expectedHeadSha'],pr['head']['ref']))
            return {**GitHubAdapter.prepare(self,request),'requiredCI':ci}
        return GitHubAdapter.prepare(self,request)

    def apply_approved(self, request, approved_preview):
        bound = ('releaseLabelAdmission' in approved_preview or 'releaseLabelPolicy' in approved_preview)
        if self.publisher.gated(request) or bound:
            return GitHubAdapter.apply(self, request, approved_preview=approved_preview)
        return self.apply(request)

    def _before_release_label_write(self, request, snapshot, approved_preview):
        bound = ('releaseLabelAdmission' in snapshot or 'releaseLabelPolicy' in snapshot or
                 type(approved_preview) is dict and ('releaseLabelAdmission' in approved_preview or
                                                    'releaseLabelPolicy' in approved_preview))
        if not self.publisher.gated(request) and not bound:
            return
        try:
            require(self.publisher.gated(request) and type(approved_preview) is dict,
                    'GITHUB_RELEASE_APPROVED_PREVIEW_REQUIRED')
            core = self.observation_core
            require(core is not None, 'GITHUB_RELEASE_APPROVED_CORE_REQUIRED')
            row = core._read(request['requestId'])
            # Owner policy ALLOW for the ordinary Repo actor is different
            # from publisher ASK: it needs a durable owner-managed rule, not
            # a fabricated per-request owner signature. Publisher remains ASK.
            policy=core._policy(row['actor'],request)
            actor_allow=(row['actor']==self.actor and policy=='ALLOW' and
                         row['decision'] is None and
                         getattr(getattr(core,'authority',None),'choices',None) is not None and
                         'ALLOW' in core.authority.admitted((row['actor'],request['service'],
                            request['operation']))[1])
            owner_ask=(row['decision']=='approve' and type(row['owner']) is str and
                       bool(row['owner']) and policy=='ASK')
            require(row['state'] == 'DISPATCHED' and (actor_allow or owner_ask) and
                    int(core.clock()) < row['expiresAt'] and
                    row['policyVersion'] == core.policy_version and core.auth.active(row['actor']) and
                    canonical(row['request']) == canonical(request) and
                    canonical(row['preview']) == canonical(approved_preview) == canonical(snapshot),
                    'GITHUB_RELEASE_APPROVED_CONTEXT_CHANGED')
            try:
                self.publisher.validate_composition(core, self.publisher_broker, self.actor, self.config)
            except ValueError:
                raise Denied('GITHUB_RELEASE_PROFILE_CHANGED') from None
            policy_hash = self.publisher.fingerprint(self.actor)
            if request['operation'] == 'create_release_label':
                require(snapshot.get('releaseLabelPolicy') == policy_hash,
                        'GITHUB_RELEASE_PROFILE_CHANGED')
            else:
                admission = snapshot.get('releaseLabelAdmission')
                require(type(admission) is dict and admission.get('profileSha256') == policy_hash,
                        'GITHUB_RELEASE_PROFILE_CHANGED')
                self.task_branch(request['target'], admission['branch'])
        except Denied:
            # This hook is called before the provider effect edge only.
            raise Stale('GITHUB_RELEASE_APPROVED_CONTEXT_CHANGED') from None

    @observe_adapter('GITHUB_ADAPTER')
    def apply(self,request):
        prior=self.receipt(request['requestId'])
        if prior is not None:return prior
        operation=request['operation']
        if operation=='bootstrap_main':
            return self._bootstrap_apply(request)
        if operation in ('create_release_label','add_pr_release_labels','remove_pr_release_label'):
            row = None
            if self.observation_core is not None:
                try:
                    row = self.observation_core._read(request['requestId'])
                except Denied:
                    require(not self.publisher.gated(request), 'GITHUB_RELEASE_APPROVED_PREVIEW_REQUIRED')
            bound = (row is not None and ('releaseLabelAdmission' in row['preview'] or
                                         'releaseLabelPolicy' in row['preview']))
            if self.publisher.gated(request) or bound:
                require(row is not None and row['state'] == 'DISPATCHED',
                        'GITHUB_RELEASE_APPROVED_PREVIEW_REQUIRED')
                return self.apply_approved(request, row['preview'])
        if operation in CI_ACTION_NAMES:
            self._access(request['target'])
            return AnalysisGitHubAdapter.apply(self,request)
        if operation=='publish_visual_review':return self._visual_apply(request)
        if operation=='append_visual_revision':return self._revision_apply(request)
        if operation not in ('push_commits','mark_pr_ready'):
            return GitHubAdapter.apply(self,request)
        snapshot=self.prepare(request);repo=request['target'];p=request['params']
        if operation=='push_commits':
            row=self.artifact(request);path=self.workflow.artifacts/(p['artifactSha256']+'.bundle')
            data=path.read_bytes()
            require(hashlib.sha256(data).hexdigest()==p['artifactSha256'],'GIT_ARTIFACT_CHANGED')
            metadata=self.backend.push(repo,self.task(repo,p['task']),p['expectedHeadSha'],p['newSha'],data)
            require(metadata==row,'GIT_ARTIFACT_REVALIDATION_MISMATCH')
            result=dict(requestId=request['requestId'],operation=operation,repository=repo,branch=row['branch'],
                        sha=p['newSha'],bundleSha256=p['artifactSha256'],paths=row['paths'])
        else:
            self.transport.mark_ready(snapshot['nodeId'])
            raw=self._api('GET',self._path(repo,'pulls/'+str(p['number'])));pr=self._project_pull(raw)
            require(not pr['draft'] and pr['head']==snapshot['head'] and pr['base']==snapshot['base'],'GIT_READY_READBACK_UNCONFIRMED')
            result=dict(requestId=request['requestId'],operation=operation,repository=repo,pullRequest=pr)
        self._save_receipt(request['requestId'],result)
        return result

    def confirm(self, request_id, result):
        if type(result) is dict and result.get('operation')=='bootstrap_main':
            if not super().confirm(request_id,result):
                return False
            required={'requestId','operation','repository','repositoryId','branch',
                      'sha','artifactSha256','remoteHeadSha','creationConfirmed',
                      'historyCommitCount','historyRootSha'}
            if (set(result)!=required or result.get('branch')!='main' or
                    result.get('creationConfirmed') is not True or
                    result.get('remoteHeadSha')!=result.get('sha')):
                return False
            with self._db() as db:
                row=db.execute(
                    'SELECT repository,repository_id,expected_main_sha,artifact_sha256,phase '
                    'FROM bootstrap_attempts WHERE request_id=?',(request_id,)).fetchone()
            return (row is not None and row[4]=='CONFIRMED' and
                    row[0]==result['repository'] and
                    row[1]==result['repositoryId'] and
                    row[2]==result['sha'] and
                    row[3]==result['artifactSha256'])
        return super().confirm(request_id,result)


class WorkspaceAdapter:
    """Core DISPATCHED covers the actual worker effect, not merely permit issuance."""
    def __init__(self,*,core,github,store,actor,wait_seconds=90):
        self.core=core;self.github=github;self.store=store;self.actor=actor;self.wait_seconds=wait_seconds

    def _ancestor(self,repo,base,head):
        # Exact immutable SHAs; no branch name or caller-supplied merged flag.
        raw=self.github._api('GET',self.github._path(repo,'compare/'+base+'...'+head),
                             params={'per_page':1},allow_not_found=True)
        require(type(raw) is dict,'WORKSPACE_CLEANUP_COMPARE_INVALID')
        if raw.get('_httpStatus')==404:return False  # Unpublished local head.
        require(raw.get('status') in ('ahead','behind','diverged','identical') and
                type(raw.get('base_commit')) is dict and raw['base_commit'].get('sha')==base and
                type(raw.get('merge_base_commit')) is dict and
                type(raw.get('behind_by')) is int and raw['behind_by']>=0 and
                type(raw.get('ahead_by')) is int and raw['ahead_by']>=0,
                'WORKSPACE_CLEANUP_COMPARE_INVALID')
        forward=(raw['status']=='identical' and base==head and raw['ahead_by']==0 or
                 raw['status']=='ahead' and base!=head and raw['ahead_by']>0)
        return (forward and raw['behind_by']==0 and raw['merge_base_commit'].get('sha')==base)

    def _cleanup_proof(self,repo,p):
        main=self.github._sha(self.github._ref(repo,'main').get('object',{}).get('sha'))
        head=p['expectedHeadSha']
        if self._ancestor(repo,head,main):
            return dict(kind='ancestor',mainSha=main,acceptedSha=head)
        # Squash/rebase do not retain the task HEAD as an ancestor. A closed
        # same-repo PR must retain that exact HEAD and its merge in current main.
        rows=self.github._api('GET',self.github._path(repo,'commits/'+head+'/pulls'),
                              params={'per_page':100,'page':1},allow_not_found=True)
        if type(rows) is dict and rows.get('_httpStatus')==404:rows=[]
        require(type(rows) is list and len(rows)<=100,'WORKSPACE_CLEANUP_PULLS_INVALID')
        full=self.github.config.owner+'/'+repo
        for item in rows:
            require(type(item) is dict and type(item.get('number')) is int and
                    1<=item['number']<=1000000,'WORKSPACE_CLEANUP_PULLS_INVALID')
            raw=self.github._api('GET',self.github._path(repo,'pulls/'+str(item['number'])))
            require(type(raw) is dict,'WORKSPACE_CLEANUP_PULL_INVALID')
            h=raw.get('head');b=raw.get('base');merged=raw.get('merge_commit_sha')
            if not (raw.get('number')==item['number'] and raw.get('state')=='closed' and
                    raw.get('merged') is True and raw.get('draft') is False and
                    type(raw.get('merged_at')) is str and bool(raw['merged_at']) and
                    type(h) is dict and h.get('ref')=='task/'+p['task'] and h.get('sha')==head and
                    type(h.get('repo')) is dict and h['repo'].get('full_name')==full and
                    type(b) is dict and b.get('ref')=='main' and
                    type(b.get('repo')) is dict and b['repo'].get('full_name')==full):continue
            sha(merged)
            if self._ancestor(repo,merged,main):
                return dict(kind='pull_request',mainSha=main,acceptedSha=merged,number=item['number'])
        return dict(kind='unmerged',mainSha=main,acceptedSha=None)

    def cleanup_policy(self,actor,payload):
        if actor!=self.actor:return 'DENY'
        if 'params' not in payload:return 'ASK'  # No blanket ALLOW capability.
        try:
            proof=self.prepare(payload)['cleanup']
            return 'ASK' if proof['kind']=='unmerged' else 'ALLOW'
        except (Denied,Stale,KeyError,TypeError,ValueError):return 'DENY'

    def prepare(self,payload):
        repo=self.github._access(payload['target']);op=payload['operation'];p=payload['params']
        require(op in WORKSPACE_OPS and type(p) is dict,'WORKSPACE_OPERATION_DENIED')
        fields={
          'inspect':{'task'},'fetch':{'ref','expectedSha'},'create_task':{'task','baseSha','adoptHeadSha'},
          'edit':{'task','expectedHeadSha','expectedTreeSha256','changes'},
          'check':{'task','expectedHeadSha','profile'},
          'stage':{'task','expectedHeadSha','expectedTreeSha256','paths'},
          'commit':{'task','expectedHeadSha','expectedIndexSha256','message'},
          'sync_task':{'task','expectedHeadSha','baseSha'},'update_main':{'expectedHeadSha','mergeRequestId'},
          'update_main_from_pr':{'expectedHeadSha','number','expectedPrHeadSha','expectedMergeSha'},
          'cleanup_task':{'task','expectedHeadSha','mergeRequestId'}}
        allowed=(fields[op],{'task','expectedHeadSha'}) if op=='cleanup_task' else (fields[op],)
        require(set(p) in allowed,'WORKSPACE_PARAMS_INVALID')
        snapshot=dict(operation=op,repository=repo,params=p)
        if 'task' in p and p['task'] is not None:
            slug(p['task'])
            if op not in ('inspect','create_task'):snapshot['task']=self.github.task(repo,p['task'])
        elif op not in ('inspect','fetch','update_main','update_main_from_pr'):raise Denied('WORKSPACE_TASK_REQUIRED')
        for key in ('expectedHeadSha','baseSha'):
            if key in p:sha(p[key])
        if op=='fetch':
            require(p['ref']=='main' or re.fullmatch('task/[a-z0-9][a-z0-9-]{0,99}',p['ref']),'WORKSPACE_FETCH_REF_DENIED')
            sha(p['expectedSha'],optional=True)
            ref=self.github._ref(repo,p['ref']);actual=self.github._sha(ref.get('object',{}).get('sha'))
            if p['expectedSha'] is not None and p['expectedSha']!=actual:raise Stale('WORKSPACE_FETCH_HEAD_CHANGED')
            snapshot['remoteSha']=actual
        if op in ('create_task','sync_task'):
            main=self.github._sha(self.github._ref(repo,'main').get('object',{}).get('sha'))
            if main!=p['baseSha']:raise Stale('WORKSPACE_BASE_HEAD_CHANGED')
        if op=='create_task':
            sha(p['adoptHeadSha'],optional=True)
            # Local safety: the worker checks an immutable head and exact task
            # path/branch; it does not copy staged/untracked primary files.
        if op=='check':require(p['profile']=='syntax','WORKSPACE_CHECK_PROFILE_DENIED')
        if op=='edit':
            require(type(p['changes']) is list and 0<len(p['changes'])<=20,'WORKSPACE_EDIT_LIMIT')
            import base64
            total=0
            for change in p['changes']:
                require(type(change) is dict and set(change)=={'path','content','delete','executable'},'WORKSPACE_EDIT_INVALID')
                file_path(change['path'])
                require(type(change['delete']) is bool and type(change['executable']) is bool and type(change['content']) is str,'WORKSPACE_EDIT_INVALID')
                total+=len(base64.b64decode(change['content'],validate=True))
            require(total<=16000 and len({x['path'] for x in p['changes']})==len(p['changes']),'WORKSPACE_EDIT_LIMIT')
        if op=='stage':
            require(type(p['paths']) is list and 0<len(p['paths'])<=64 and len(set(p['paths']))==len(p['paths']),'WORKSPACE_PATHS_INVALID')
            for name in p['paths']:file_path(name)
            require(type(p['expectedTreeSha256']) is str and re.fullmatch('[0-9a-f]{64}',p['expectedTreeSha256']),'WORKSPACE_TREE_DIGEST_INVALID')
        if op=='commit':
            require(type(p['expectedIndexSha256']) is str and re.fullmatch('[0-9a-f]{64}',p['expectedIndexSha256']),'WORKSPACE_INDEX_DIGEST_INVALID')
            require(type(p['message']) is str and 0<len(p['message'].strip())<=500,'WORKSPACE_MESSAGE_INVALID')
        if op=='cleanup_task':
            require(repo!=self.github.config.repository or p['task']!=self.github.config.bootstrap_task,
                    'WORKSPACE_BOOTSTRAP_SOURCE_RETAINED')
            snapshot['cleanup']=self._cleanup_proof(repo,p)
            # Old Repo workers recognize only mergeSha + exact local-main
            # ancestry. They can safely succeed or refuse, never lack the key.
            snapshot['mergeSha']=snapshot['cleanup']['mainSha']
        if op=='update_main_from_pr':
            # Alternative to Gateway-side ASK merge: the owner merged in GitHub UI.
            # Bind to one exact reviewed PR, owner identity, and remote main SHA.
            require(type(p['number']) is int and 1<=p['number']<=1000000,'WORKSPACE_EXTERNAL_PR_NUMBER_INVALID')
            sha(p['expectedPrHeadSha']);sha(p['expectedMergeSha'])
            raw=self.github._api('GET',self.github._path(repo,'pulls/'+str(p['number'])))
            pr=self.github._project_pull(raw)
            expected_full_name=self.github.config.owner+'/'+repo
            require(pr['number']==p['number'] and pr['state']=='closed' and pr['merged'] is True and
                    pr['draft'] is False and pr['base']['ref']=='main' and
                    pr['head']['ref'].startswith('task/') and
                    type(raw.get('head',{}).get('repo')) is dict and
                    raw['head']['repo'].get('full_name')==expected_full_name and
                    type(raw.get('base',{}).get('repo')) is dict and
                    raw['base']['repo'].get('full_name')==expected_full_name,
                    'WORKSPACE_EXTERNAL_PR_NOT_ADMITTED')
            branch(pr['head']['ref'])  # Same-repo registered native task branch only.
            require(pr['head']['sha']==p['expectedPrHeadSha'],'WORKSPACE_EXTERNAL_PR_HEAD_CHANGED')
            require(type(raw.get('merged_at')) is str and bool(raw['merged_at']) and
                    type(raw.get('merged_by')) is dict and
                    raw['merged_by'].get('login')==self.github.config.owner,
                    'WORKSPACE_EXTERNAL_OWNER_MERGE_REQUIRED')
            require(raw.get('merge_commit_sha')==p['expectedMergeSha'],
                    'WORKSPACE_EXTERNAL_MERGE_SHA_CHANGED')
            actual=self.github._sha(self.github._ref(repo,'main').get('object',{}).get('sha'))
            if actual!=p['expectedMergeSha']:raise Stale('WORKSPACE_EXTERNAL_MAIN_CHANGED')
            snapshot['mergeSha']=p['expectedMergeSha']
            snapshot['externalPullNumber']=p['number']
        if op=='update_main' or (op=='cleanup_task' and 'mergeRequestId' in p):
            row=self.core._read(p['mergeRequestId'])
            require(row['actor']==self.actor and row['state']=='EXECUTED' and row['decision']=='approve' and
                row['request']['service']=='github' and row['request']['operation']=='merge_pull_request' and
                row['request']['target']==repo and row['result']['merged'] is True,'WORKSPACE_APPROVED_MERGE_REQUIRED')
            merged=row['result']['sha'];sha(merged)
            if op=='cleanup_task' and row['request']['params']['expectedHeadSha']!=p['expectedHeadSha']:
                raise Stale('WORKSPACE_CLEANUP_HEAD_CHANGED')
            actual=self.github._sha(self.github._ref(repo,'main').get('object',{}).get('sha'))
            if op=='update_main':
                if actual!=merged:raise Stale('WORKSPACE_APPROVED_MAIN_CHANGED')
                snapshot['mergeSha']=merged
        return snapshot

    @observe_adapter('WORKSPACE_ADAPTER')
    def apply(self,payload):
        prior=self.receipt(payload['requestId'])
        if prior is not None:return prior
        snapshot=self.prepare(payload)
        if payload['operation']=='cleanup_task':
            row=self.core._read(payload['requestId'])
            require(row['actor']==self.actor and row['state']=='DISPATCHED' and
                    row['request']==payload,'WORKSPACE_CLEANUP_AUTHORIZATION_REQUIRED')
            if row['preview']!=snapshot:raise Stale('WORKSPACE_CLEANUP_PROOF_CHANGED')
            approved=row['decision']=='approve' and row['owner'] is not None
            require(approved or (row['decision'] is None and snapshot['cleanup']['kind']!='unmerged'),
                    'WORKSPACE_CLEANUP_OWNER_REQUIRED')
            snapshot={**snapshot,'ownerApprovedCleanup':approved}
        self.store.enqueue(self.actor,{**payload,'approvedPreview':snapshot})
        deadline=time.monotonic()+self.wait_seconds
        while time.monotonic()<deadline:
            row=self.store.job(payload['requestId'])
            if row and row['state']=='DONE':return self.receipt(payload['requestId'])
            if row and row['state']=='FAILED':
                if row['error']=='STALE':raise Stale('WORKSPACE_PRECONDITION_FAILED')
                raise RuntimeError('WORKSPACE_LOCAL_OUTCOME_UNCERTAIN')
            time.sleep(.1)
        raise RuntimeError('WORKSPACE_WORKER_NOT_CONFIRMED')

    def receipt(self,ident):
        row=self.store.job(ident)
        if row and row['state']=='DONE':
            payload=json.loads(row['payload'])
            if payload['operation']=='create_task':
                p=payload['params']
                self.store.register(self.actor,payload['target'],p['task'],dict(repository=payload['target'],task=p['task'],branch='task/'+p['task'],baseSha=p['baseSha']))
            elif payload['operation']=='cleanup_task':
                self.store.close_task(self.actor,payload['target'],payload['params']['task'])
            return json.loads(row['result'])
        return None

    def confirm(self,ident,result):
        return type(result) is dict and result.get('requestId')==ident and self.receipt(ident)==result
