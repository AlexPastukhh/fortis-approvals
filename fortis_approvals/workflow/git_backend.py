"""Gateway native Git object transfer. Fixed GitHub origin; no credentials in Repo."""
from contextlib import contextmanager, ExitStack
import base64
import hashlib
import logging
import os
from pathlib import Path
import re
import tempfile
from functools import wraps
from threading import RLock

def serialized(method):
    @wraps(method)
    def call(self,*args,**kwargs):
        with self.lock:return method(self,*args,**kwargs)
    return call

from ..core import Denied, Stale, canonical
from ..integrations.github.gateway.transport import _read_token, GitHubTransportError
from .common import Git, MAX_BUNDLE, MAX_NEW_COMMITS, branch, file_path, require, secure_dir, sha, GIT_FAILURE_CODES, GitCommandFailure, GitCommandTimeout


# Log only fixed diagnostic identifiers to the operator stderr, never Git stderr,
# auth config or arbitrary exception text. Core persistence semantics stay unchanged.
_log = logging.getLogger(__name__)
GIT_PUSH_PHASES = frozenset({
    'revalidate', 'setup', 'fetch_main', 'fetch_task', 'import_bundle',
    'pre_push_check', 'push', 'readback',
})
GIT_PUSH_FAILURE_CODES = GIT_FAILURE_CODES | frozenset({
    'GIT_PUSH_READBACK_UNCONFIRMED', 'GIT_PUSH_STEP_UNCONFIRMED',
    'GITHUB_BOOTSTRAP_BRANCH_NOT_CREATED_UNCONFIRMED',
    'GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED',
    'GITHUB_BOOTSTRAP_READBACK_UNCONFIRMED',
})
MAX_BOOTSTRAP_COMMITS = 1000
MAX_BOOTSTRAP_PATHS = 1000
MAX_BOOTSTRAP_PREVIEW_BYTES = 200000
_RISK_NAMES = frozenset({
    '.netrc', '.npmrc', '.pypirc', '.env', 'id_rsa', 'id_ed25519',
    'credentials', 'credential', 'secrets', 'secret', 'token',
})
_RISK_SUFFIXES = frozenset({
    '.pem', '.key', '.p12', '.pfx', '.kdbx', '.sqlite', '.sqlite3',
    '.db', '.log', '.cookie', '.cookies',
})


def _history_risk_path(name):
    lower = name.lower()
    basename = lower.rsplit('/', 1)[-1]
    if basename in _RISK_NAMES or basename.startswith(('credentials.', 'secrets.',
                                                       '.env.', 'token.')):
        return basename != '.env.example'
    return any(basename.endswith(suffix) for suffix in _RISK_SUFFIXES)


def parse_bootstrap_porcelain(text, expected_sha):
    """Require the exact porcelain new-branch creation proof.

    With a SHA source Git prints that exact SHA (not refs/heads/main) on the
    status line. The localized summary text is never the proof.
    """
    sha(expected_sha)
    if type(text) is not str:
        raise Denied('GITHUB_BOOTSTRAP_BRANCH_NOT_CREATED_UNCONFIRMED')
    lines = text.splitlines()
    status = [line for line in lines if '\t' in line]
    if len(status) != 1:
        raise Denied('GITHUB_BOOTSTRAP_BRANCH_NOT_CREATED_UNCONFIRMED')
    others = [line for line in lines if '\t' not in line]
    if (len(others) > 2 or
            (others and not others[0].startswith('To ')) or
            (len(others) == 2 and others[1] != 'Done')):
        raise Denied('GITHUB_BOOTSTRAP_BRANCH_NOT_CREATED_UNCONFIRMED')
    parts = status[0].split('\t')
    if len(parts) != 3:
        raise Denied('GITHUB_BOOTSTRAP_BRANCH_NOT_CREATED_UNCONFIRMED')
    flag, refspec, summary = parts
    if flag != '*' or refspec != expected_sha + ':refs/heads/main' or not summary:
        raise Denied('GITHUB_BOOTSTRAP_BRANCH_NOT_CREATED_UNCONFIRMED')
    return dict(source=expected_sha, destination='refs/heads/main', creationFlag='*')


class GitPushFailure(RuntimeError):
    def __init__(self, phase, code, validation_phase=None):
        if phase not in GIT_PUSH_PHASES or code not in GIT_PUSH_FAILURE_CODES:
            raise ValueError('GIT_PUSH_DIAGNOSTIC_INVALID')
        self.phase, self.code = phase, code
        self.validation_phase=validation_phase
        super().__init__('GIT_PUSH_STEP_UNCONFIRMED')


@contextmanager
def push_phase(phase, new_sha=None):
    try:
        yield
    except Stale:
        raise
    except Exception as exc:
        # Known codes only. Never log exception repr, traceback, Git stderr or auth config.
        code = (str(exc) if isinstance(exc, (Denied, RuntimeError))
                and str(exc) in GIT_PUSH_FAILURE_CODES else 'GIT_PUSH_STEP_UNCONFIRMED')
        diagnostic = GitPushFailure(phase, code, getattr(exc,'artifact_phase',None))
        correlation = (new_sha if type(new_sha) is str
                       and re.fullmatch('[0-9a-f]{40}', new_sha) else 'unavailable')
        _log.error('GIT_PUSH_DIAGNOSTIC phase=%s code=%s newSha=%s',
                   diagnostic.phase, diagnostic.code, correlation)
        raise diagnostic from None


class GitHubGitBackend:
    def __init__(self, root, *, owner, repositories, token_path='/run/github-token/token'):
        self.root=secure_dir(root);self.owner=owner
        self.repositories=None if repositories is None else frozenset(repositories)
        self.token_path=token_path
        self.git=Git(self.root/'runner',protocols='https');self.lock=RLock()

    def url(self,repo):
        require((self.repositories is None or repo in self.repositories) and
            type(self.owner) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,99}',self.owner) and
            type(repo) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,99}',repo) and
            repo not in ('.','..'),'GIT_REPOSITORY_DENIED')
        return 'https://github.com/'+self.owner+'/'+repo+'.git'

    @contextmanager
    def credentials(self,repo):
        token=_read_token(self.token_path,expected_uid=10001)
        with tempfile.TemporaryDirectory(prefix='git-auth-',dir=self.root) as folder:
            p=Path(folder)/'config'
            header=base64.b64encode(('x-access-token:'+token).encode()).decode()
            text='[http "'+self.url(repo)+'"]\n\textraHeader = Authorization: Basic '+header+'\n'
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:f.write(text)
            token=None;header=None;text=None
            yield p

    @serialized
    def refs(self,repo):
        with self.credentials(repo) as config:
            raw=self.git.text(['ls-remote','--heads',self.url(repo)],config=config)
        result={}
        for line in raw.splitlines():
            oid,ref=line.split('\t');sha(oid)
            require(ref.startswith('refs/heads/'),'GIT_REMOTE_REF_INVALID')
            result[ref[11:]]=oid
        return result

    def _bootstrap_refs(self,repo,config):
        raw=self.git.text(['ls-remote','--heads','--tags',self.url(repo)],
                          config=config,timeout=90)
        branches={};tags={}
        for line in raw.splitlines():
            parts=line.split('\t')
            require(len(parts)==2,'GIT_REMOTE_REF_INVALID')
            oid,ref=parts;sha(oid)
            if ref.startswith('refs/heads/'):
                branches[ref[11:]]=oid
            elif ref.startswith('refs/tags/'):
                tags[ref[10:]]=oid
            else:
                raise Denied('GIT_REMOTE_REF_INVALID')
        return dict(branches=branches,tags=tags)

    @serialized
    def bootstrap_remote_refs(self,repo):
        self.url(repo)
        with self.credentials(repo) as config:
            return self._bootstrap_refs(repo,config)

    @contextmanager
    def _validated_bootstrap(self,repo,expected,data):
        sha(expected)
        require(type(data) is bytes and 0<len(data)<=MAX_BUNDLE,'GIT_BUNDLE_LIMIT')
        with tempfile.TemporaryDirectory(prefix='git-bootstrap-',dir=self.root) as folder:
            bare=self._init(folder)
            bundle=Path(folder)/'input.bundle';bundle.write_bytes(data);bundle.chmod(0o600)
            try:
                heads=self.git.text(['bundle','list-heads',bundle],cwd=bare).splitlines()
                require(len(heads)==1,'GITHUB_BOOTSTRAP_BUNDLE_REF_INVALID')
                require(heads[0].split(' ',1)[1]=='refs/heads/main',
                        'GITHUB_BOOTSTRAP_BUNDLE_REF_INVALID')
                require(heads[0].split(' ',1)[0]==expected,
                        'GITHUB_BOOTSTRAP_SHA_MISMATCH')
                self.git.run(['bundle','verify',bundle],cwd=bare)
                self.git.run(['-c','protocol.file.allow=always','fetch','--no-tags',
                              '--no-write-fetch-head',bundle,
                              'refs/heads/main:refs/heads/candidate'],cwd=bare,protocols='file')
                require(self.git.text(['--no-replace-objects','cat-file','-t',expected],
                                      cwd=bare)=='commit','GITHUB_BOOTSTRAP_BUNDLE_INVALID')
                self.git.run(['--no-replace-objects','fsck','--strict','--full','--no-reflogs'],
                             cwd=bare)
                objects=self.git.text(['--no-replace-objects','cat-file','--batch-check',
                                       '--batch-all-objects'],cwd=bare).splitlines()
                require(len(objects)<=100000 and
                        sum(int(x.rsplit(' ',1)[1]) for x in objects)<=256*1024*1024,
                        'GITHUB_BOOTSTRAP_HISTORY_LIMIT')
                commits=self.git.text(['--no-replace-objects','rev-list',expected],
                                      cwd=bare).splitlines()
                require(0<len(commits)<=MAX_BOOTSTRAP_COMMITS,
                        'GITHUB_BOOTSTRAP_HISTORY_LIMIT')
                roots=self.git.text(['--no-replace-objects','rev-list','--max-parents=0',
                                     expected],cwd=bare).splitlines()
                require(len(roots)==1,'GITHUB_BOOTSTRAP_HISTORY_AMBIGUOUS')
                paths=set();sensitive=set()
                for commit in commits:
                    raw=self.git.run(['--no-replace-objects','diff-tree','--root','-m','-r',
                                      '--no-commit-id','--name-only','-z',commit],cwd=bare)[1]
                    for item in raw.split(b'\0'):
                        if not item:continue
                        name=file_path(item.decode('utf-8','strict'));paths.add(name)
                        if name=='.github/workflows' or name.startswith('.github/workflows/'):
                            sensitive.add(name)
                        require(len(paths)<=MAX_BOOTSTRAP_PATHS,
                                'GITHUB_BOOTSTRAP_HISTORY_LIMIT')
                risk=sorted(name for name in paths if _history_risk_path(name))
                metadata=dict(repository=repo,kind='bootstrap_main',branch='main',
                    expectedMainSha=expected,artifactSha256=hashlib.sha256(data).hexdigest(),
                    bundleBytes=len(data),historyCommitCount=len(commits),
                    historyRootSha=roots[0],historyCommits=list(commits),
                    paths=sorted(paths),sensitivePaths=sorted(sensitive),
                    historyRiskPaths=risk)
                require(len(canonical({k:v for k,v in metadata.items()
                                      if k not in ('kind','bundleBytes')}).encode())<=MAX_BOOTSTRAP_PREVIEW_BYTES,
                        'GITHUB_BOOTSTRAP_HISTORY_LIMIT')
                yield metadata,bare
            except (Stale,Denied):
                raise
            except (GitCommandFailure,GitCommandTimeout,UnicodeError,ValueError,
                    KeyError,TypeError,IndexError,OSError):
                raise Denied('GITHUB_BOOTSTRAP_BUNDLE_INVALID') from None

    @serialized
    def validate_bootstrap(self,repo,expected,data):
        with self._validated_bootstrap(repo,expected,data) as (metadata,_):
            return metadata

    @serialized
    def push_bootstrap(self,repo,expected,data,*,start_attempt):
        """Validate fully, durably mark PUSH_STARTED, then one CAS push.

        Every verified failure before the marker callback is Stale (no
        external push). An exception from the marker callback itself is an
        unreliable marker-write outcome and becomes the fixed unconfirmed
        error (no push, Core UNCERTAIN), never STALE. After the callback
        returns, every failure/ambiguity is likewise UNCERTAIN.
        """
        with ExitStack() as stack, self.credentials(repo) as config:
            try:
                metadata,bare=stack.enter_context(self._validated_bootstrap(repo,expected,data))
                refs=self._bootstrap_refs(repo,config)
                if refs['tags']:raise Denied('GITHUB_BOOTSTRAP_REMOTE_TAG_PRESENT')
                if refs['branches']:raise Denied('GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY')
            except Stale:
                raise
            except Denied as exc:
                code=exc.args[0] if len(exc.args)==1 and type(exc.args[0]) is str else None
                known={'GITHUB_BOOTSTRAP_REMOTE_TAG_PRESENT',
                       'GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY',
                       'GITHUB_BOOTSTRAP_BUNDLE_REF_INVALID',
                       'GITHUB_BOOTSTRAP_SHA_MISMATCH',
                       'GITHUB_BOOTSTRAP_BUNDLE_INVALID',
                       'GITHUB_BOOTSTRAP_HISTORY_LIMIT',
                       'GITHUB_BOOTSTRAP_HISTORY_AMBIGUOUS',
                       'GIT_BUNDLE_LIMIT','GIT_REMOTE_REF_INVALID'}
                raise Stale(code if code in known else 'GITHUB_BOOTSTRAP_PRECHECK_FAILED') from None
            except (GitCommandFailure,GitCommandTimeout,OSError,RuntimeError,ValueError):
                raise Stale('GITHUB_BOOTSTRAP_PRECHECK_FAILED') from None
            try:
                start_attempt(metadata)
            except Stale:
                # A verified pre-marker failure means no durable marker was
                # written and no push started.
                raise
            except Exception:
                # Marker commit/ACK outcome is unreliable. Do not push and do
                # not let Core classify this as STALE.
                raise GitHubTransportError(
                    'GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED') from None
            try:
                with push_phase('push',expected):
                    lease='--force-with-lease=refs/heads/main:'
                    _,raw=self.git.run(['push','--porcelain','--no-follow-tags',lease,
                                        self.url(repo),expected+':refs/heads/main'],
                                       cwd=bare,config=config,timeout=80)
                    parse_bootstrap_porcelain(raw.decode('utf-8','strict'),expected)
                with push_phase('readback',expected):
                    readback=self._bootstrap_refs(repo,config)
                    if (readback['tags'] or
                            readback['branches']!={'main':expected}):
                        raise GitHubTransportError('GITHUB_BOOTSTRAP_READBACK_UNCONFIRMED')
                return metadata,dict(branches=readback['branches'],tags=[])
            except Exception:
                # The marker is durable; every failure/ambiguity is UNCERTAIN.
                raise GitHubTransportError('GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED') from None

    def _init(self,folder):
        bare=Path(folder)/'repo.git'
        self.git.run(['init','--bare',bare])
        return bare

    def _fetch(self,repo,bare,ref,dest,config):
        # Explicit refspec and URL only. No origin, hooks, helper, tags or submodules.
        try:
            self.git.run(['-c','protocol.file.allow=never','fetch','--no-tags','--no-write-fetch-head',
                          self.url(repo),'refs/heads/'+ref+':'+dest],cwd=bare,config=config,timeout=90)
        except (GitCommandFailure,GitCommandTimeout) as exc:
            exc.artifact_phase='FETCH_MAIN' if ref=='main' else 'FETCH_TASK'
            raise

    @serialized
    def fetch_bundle(self,repo,ref,expected=None):
        require(ref=='main' or re.fullmatch('task/[a-z0-9][a-z0-9-]{0,99}',ref),'GIT_FETCH_REF_DENIED')
        if expected is not None:sha(expected)
        with tempfile.TemporaryDirectory(prefix='git-fetch-',dir=self.root) as folder,self.credentials(repo) as config:
            bare=self._init(folder)
            self._fetch(repo,bare,ref,'refs/heads/transfer',config)
            head=self.git.text(['rev-parse','refs/heads/transfer'],cwd=bare)
            if expected is not None and head!=expected:raise Stale('GIT_FETCH_HEAD_CHANGED')
            p=Path(folder)/'transfer.bundle'
            self.git.run(['bundle','create',p,'refs/heads/transfer'],cwd=bare)
            require(p.stat().st_size<=MAX_BUNDLE,'GIT_BUNDLE_LIMIT')
            data=p.read_bytes()
            return dict(repository=repo,ref=ref,sha=head,bundleSha256=hashlib.sha256(data).hexdigest(),
                        bundle=base64.b64encode(data).decode())

    @contextmanager
    def _validated(self,repo,task,old,new,data):
        _artifact_phase=None
        try:
            sha(old,optional=True);sha(new);branch(task['branch'])
            require(type(data) is bytes and 0<len(data)<=MAX_BUNDLE,'GIT_BUNDLE_LIMIT')
            _artifact_phase='SETUP'
            with tempfile.TemporaryDirectory(prefix='git-validate-',dir=self.root) as folder,self.credentials(repo) as config:
                bare=self._init(folder);p=Path(folder)/'input.bundle';p.write_bytes(data);p.chmod(0o600)
                # Fetch trusted main first. Any bundle prerequisites must already be in this bare quarantine.
                _artifact_phase='FETCH_MAIN'
                self._fetch(repo,bare,'main','refs/remotes/verify/main',config)
                main=self.git.text(['rev-parse','refs/remotes/verify/main'],cwd=bare)
                _artifact_phase='READ_REMOTE_REFS'
                refs=self.refs(repo)
                current=refs.get(task['branch'])
                if old is None and current is not None:
                    # A caller expecting a new branch found an existing remote
                    # ref. Fail before provider POST/push and do not overwrite.
                    raise Stale('GIT_EXPECTED_REMOTE_HEAD_MISMATCH')
                if current!=old:raise Stale('GIT_REMOTE_HEAD_CHANGED')
                if old is not None:
                    _artifact_phase='FETCH_TASK'
                    self._fetch(repo,bare,task['branch'],'refs/remotes/verify/task',config)
                    if self.git.text(['rev-parse','refs/remotes/verify/task'],cwd=bare)!=old:raise Stale('GIT_REMOTE_HEAD_CHANGED')
                _artifact_phase='BUNDLE_IDENTITY'
                heads=self.git.text(['bundle','list-heads',p],cwd=bare).splitlines()
                require(heads==[new+' refs/heads/'+task['branch']],'GIT_BUNDLE_REF_MISMATCH')
                self.git.run(['bundle','verify',p],cwd=bare)
                _artifact_phase='BUNDLE_IMPORT'
                self.git.run(['-c','protocol.file.allow=always','fetch','--no-tags','--no-write-fetch-head',
                              p,'refs/heads/'+task['branch']+':refs/heads/candidate'],cwd=bare,
                              protocols='file')
                _artifact_phase='COMMIT_INTEGRITY'
                require(self.git.text(['cat-file','-t',new],cwd=bare)=='commit','GIT_COMMIT_REQUIRED')
                self.git.run(['fsck','--strict','--full','--no-reflogs'],cwd=bare)
                objects=self.git.text(['cat-file','--batch-check','--batch-all-objects'],cwd=bare).splitlines()
                require(len(objects)<=100000 and sum(int(x.rsplit(' ',1)[1]) for x in objects)<=256*1024*1024,'GIT_OBJECT_LIMIT')
                _artifact_phase='ANCESTRY'
                base=old or task['baseSha'];sha(base)
                code,_=self.git.run(['merge-base','--is-ancestor',base,new],cwd=bare,ok=(0,1))
                require(code==0,'GIT_NON_FAST_FORWARD_DENIED')
                commits=self.git.text(['rev-list',new,'^'+base],cwd=bare).splitlines()
                require(0<len(commits)<=MAX_NEW_COMMITS,'GIT_COMMIT_RANGE_LIMIT')
                _artifact_phase='PATH_PROJECTION'
                paths=set();sensitive=set()
                for commit in commits:
                    # Inspect every new commit and every merge parent, including reverted intermediate changes.
                    raw=self.git.run(['diff-tree','--root','-m','-r','--no-commit-id','--name-only','-z',commit],cwd=bare)[1]
                    for item in raw.split(b'\0'):
                        if not item:continue
                        name=file_path(item.decode('utf-8','strict'));paths.add(name)
                        if name=='.github/workflows' or name.startswith('.github/workflows/'):sensitive.add(name)
                require(len(paths)<=1000,'GIT_CHANGED_PATH_LIMIT')
                diff=self.git.run(['diff','--no-ext-diff','--binary',base,new],cwd=bare)[1]
                preview=[]
                for name in sorted(sensitive):
                    # Git object reads never check out files or invoke filters.
                    code,blob=self.git.run(['show',new+':'+name],cwd=bare,ok=(0,128))
                    if code:content=None
                    else:
                        require(len(blob)<=64000,'GIT_WORKFLOW_PREVIEW_LIMIT')
                        content=blob.decode('utf-8','strict')
                    preview.append(dict(path=name,after=content))
                require(len(canonical(preview).encode())<=200000,'GIT_WORKFLOW_PREVIEW_LIMIT')
                metadata=dict(repository=repo,task=task['task'],branch=task['branch'],baseSha=task['baseSha'],
                    expectedHeadSha=old,newSha=new,bundleSha256=hashlib.sha256(data).hexdigest(),commits=commits,
                    paths=sorted(paths),sensitivePaths=sorted(sensitive),sensitivePreview=preview,
                    diffSha256=hashlib.sha256(diff).hexdigest())
                yield metadata,bare,config

        except (Denied,Stale,GitCommandTimeout) as exc:
            if _artifact_phase is not None:
                exc.artifact_phase=_artifact_phase
            raise

    @serialized
    def validate(self,repo,task,old,new,data):
        with self._validated(repo,task,old,new,data) as (metadata,_,__):
            return metadata

    @serialized
    def push(self,repo,task,old,new,data):
        # A fresh validation owns this quarantine through push and readback.
        # Reuse its verified objects instead of fetching/importing them again.
        with ExitStack() as stack:
            with push_phase('revalidate', new):
                metadata,bare,config=stack.enter_context(self._validated(repo,task,old,new,data))
            with push_phase('pre_push_check', new):
                base=old or task['baseSha']
                require(self.git.run(['merge-base','--is-ancestor',base,new],cwd=bare,ok=(0,1))[0]==0,'GIT_NON_FAST_FORWARD_DENIED')
            lease='--force-with-lease=refs/heads/'+task['branch']+':'+(old or '')
            with push_phase('push', new):
                self.git.run(['push','--porcelain','--no-follow-tags',lease,self.url(repo),
                              new+':refs/heads/'+task['branch']],cwd=bare,config=config,timeout=80)
            with push_phase('readback', new):
                if self.refs(repo).get(task['branch'])!=new:raise RuntimeError('GIT_PUSH_READBACK_UNCONFIRMED')
            return metadata
