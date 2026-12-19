"""Workflow client/CLI. Every command uses the authenticated Gateway boundary."""
import argparse
import base64
import hashlib
import json
import re
import sys
from threading import Thread
import time
import uuid

from ..clients.gateway_transport import GatewayTransport
from ..diagnostic_contract import inspect_diagnostic_capability
from ..core import Denied
from .error_diagnostics import category, evidence, ERROR_CODES
from ..integrations.github.repo_client.client import GitHubClient
from ..integrations.github.contract import validate_github_action
from .common import require, repository_lock, WORKSPACE_OPS
from .ingress import NATIVE_PATHS
from .incident_read import IncidentInspector
from .worker import Worker
from .intents import IntentClient, WORKSPACE_COMMANDS, GITHUB_COMMANDS
from .powershell_client import PowerShellMachineClient


class WorkflowTransport(GatewayTransport):
    def __init__(self,**kw):
        super().__init__(**kw)
        self.post_paths=self.post_paths|NATIVE_PATHS
        self.max_response_bytes=36*1024*1024
        self.timeout=180


class WorkflowClient:
    def __init__(self,*,gateway,worker,worker_observability=False,
                 automatic_recovery=False, intent_root=None, capabilities=None):
        # Critical version gate: after a source merge Repo may run new client
        # against old Primary. Old /finish rejects a fifth diagnostic field.
        self.gateway=gateway;self.worker=worker;self.github=GitHubClient(gateway=gateway)
        require(capabilities is None or type(capabilities) is dict,
                'WORKFLOW_CAPABILITIES_RESPONSE_INVALID')
        self._capabilities=capabilities
        self.worker_observability=worker_observability is True
        self.incidents=IncidentInspector(self)
        self.powershell=PowerShellMachineClient(gateway)
        self.git_delivery=GitDelivery(self)
        self.automatic_recovery=automatic_recovery is True
        self.intents=IntentClient(self, **({'root':intent_root} if intent_root is not None else {}))
        self.github.intent_client=self.intents if self.automatic_recovery else None

    @classmethod
    def for_release_label_publisher(cls, *, gateway, intent_root):
        """Explicit owner-private transport/journal, no Repo worker or fallback.

        Actual mounts/isolation/credential delivery require owner verification.
        A disabled profile can still read its original receipts and journal.
        """
        from pathlib import Path
        from ..integrations.github.publisher_evidence import own_label_evidence
        require(gateway is not None and callable(getattr(gateway, 'post', None)),
                'PUBLISHER_EXPLICIT_GATEWAY_REQUIRED')
        require(isinstance(intent_root, (str, Path)) and Path(intent_root).is_absolute()
                and Path(intent_root) != Path('/'), 'PUBLISHER_PRIVATE_INTENT_ROOT_REQUIRED')
        client = cls(gateway=gateway, worker=None, automatic_recovery=True, intent_root=intent_root)
        require(own_label_evidence(client.capabilities(refresh=True)) is not None,
                'PUBLISHER_SCOPED_GATEWAY_REQUIRED')
        return client

    def capabilities(self, *, refresh=False):
        """Advisory protocol features; each WRITE still has fresh server admission."""
        if refresh or self._capabilities is None:
            caps=self.gateway.post('/v1/workspace/capabilities',{})
            require(type(caps) is dict,'WORKFLOW_CAPABILITIES_RESPONSE_INVALID')
            self._capabilities=caps
        return self._capabilities

    def diagnostic_capabilities(self):
        """Read existing actor-scoped Gateway capabilities; no new request/WRITE.

        Missing/unknown versions are NOT authorization for effect recovery.
        Transport errors propagate, rather than being mislabeled legacy.
        """
        caps=self.capabilities(refresh=True)
        if type(caps) is not dict:
            raise Denied('WORKFLOW_CAPABILITIES_RESPONSE_INVALID')
        return inspect_diagnostic_capability(caps.get('diagnosticContract'))

    def result(self,ident,reconcile=False):
        return self.gateway.post('/v1/workspace/'+('reconcile' if reconcile else 'result'),dict(requestId=ident),accept_202=True)

    def details(self,ident,*,event_offset=0,event_limit=100):
        """Read-only full request + audit/worker evidence for any actor.

        An authenticated AI may inspect a different initiator's request but
        cannot approve, execute, retry, or reconcile it. No machine secret,
        owner cookie, or worker claim token is exposed. Requires deployed
        globalRequestInventory.crossActorDetails capability.
        """
        return self.gateway.post('/v1/workspace/details',
            dict(requestId=ident,eventOffset=event_offset,eventLimit=event_limit))

    def list_uncertain(self, *, offset=0, limit=100):
        """List this machine actor's current UNCERTAIN UUIDs without owner routes.

        The result is paginated. Recheck across concurrent request transitions
        before asserting an exact inventory for a controlled release.
        """
        return self.gateway.post('/v1/workspace/list_uncertain',
            dict(offset=offset,limit=limit))

    def list_requests(self, *, offset=0, limit=100, unresolved_only=True):
        """All actors' request metadata through the authenticated machine Gateway.

        Includes PENDING/APPROVED/DISPATCHED/UNCERTAIN by default;
        unresolved_only=False also includes history. Use details(UUID) to
        read a full request/preview/audit and local evidence from any actor.
        No owner permission, cross-actor execution or retry.
        Requires a deployed Gateway advertising globalRequestInventory.
        """
        return self.gateway.post('/v1/workspace/list_requests',
            dict(offset=offset,limit=limit,unresolvedOnly=unresolved_only))

    def activity(self, *, offset=0, limit=100):
        """Read-only actor-owned active job inventory; not quiescence proof."""
        if not self.worker_observability:
            raise Denied('WORKFLOW_ACTIVITY_NOT_INSTALLED')
        return self.gateway.post('/v1/workspace/activity',dict(offset=offset,limit=limit))

    def _finish_claim(self, ident, job):
        # A heartbeat is only evidence that this client was executing recently;
        # it cannot renew a claim, prove liveness or authorize a second effect.
        from threading import Event
        signal_stop=Event()
        def beat():
            while not signal_stop.is_set():
                try:self.gateway.post('/v1/workspace/heartbeat',
                                      dict(requestId=ident,claim=job['claim']))
                except Exception:pass  # best effort telemetry; never replay
                if signal_stop.wait(5):break
        heartbeat=Thread(target=beat,daemon=True) if self.worker_observability else None
        if heartbeat is not None:heartbeat.start()
        diagnostic=None
        try:
            try:
                result, error = self.worker.execute(job)
                if error=='UNCERTAIN':
                    code='UNKNOWN'
                    try:code=self.worker.failure_code(job)
                    except Exception:pass  # worker may not have a journal
                    if type(code) is not str or code not in ERROR_CODES:code='UNKNOWN'
                    diagnostic=evidence('WORKER_EXECUTE',code)
            except Exception as exc:
                result, error = None, 'UNCERTAIN'
                diagnostic=evidence('WORKER_CLIENT',category(exc))
        finally:
            signal_stop.set()
            if heartbeat is not None:heartbeat.join(timeout=2)
        body=dict(requestId=ident,claim=job['claim'],result=result,error=error)
        if diagnostic is not None and self.worker_observability:
            body['diagnostic']=diagnostic
        # Lost finish ACK still propagates. No retry or claim re-delivery.
        self.gateway.post('/v1/workspace/finish',body)

    def command(self,operation,repository,params,*,request_id=None,reason,wait_owner=False):
        if self.automatic_recovery and operation in WORKSPACE_COMMANDS:
            return self.intents.command(operation,repository,params,request_id=request_id,
                reason=reason,wait_owner=wait_owner)
        return self._command_once(operation,repository,params,request_id=request_id,
                                  reason=reason,wait_owner=wait_owner)

    def _command_once(self,operation,repository,params,*,request_id,reason,wait_owner=False):
        # A new command has one original UUID before either network call.
        # The intent coordinator continues to own its supplied attempt IDs.
        if request_id is None:request_id=str(uuid.uuid4())
        try:
            require(type(request_id) is str and str(uuid.UUID(request_id))==request_id,
                    'WORKFLOW_REQUEST_ID_INVALID')
        except (ValueError,AttributeError):
            raise Denied('WORKFLOW_REQUEST_ID_INVALID') from None
        try:
            return self._command_bound(operation,repository,params,request_id=request_id,
                                       reason=reason,wait_owner=wait_owner)
        except Exception as exc:
            # Even a lost submit/claim/finish ACK must identify the original.
            # Do not perform a second effect or hide the original exception.
            exc.request_id=request_id
            raise

    def _command_bound(self,operation,repository,params,*,request_id,reason,wait_owner=False):
        response={};failure=[]
        def submit():
            try:response.update(self.gateway.post('/v1/workspace/submit',
                dict(requestId=request_id,operation=operation,target=repository,params=params,reason=reason),accept_202=True))
            except Exception as e:failure.append(e)
        thread=Thread(target=submit,daemon=True);thread.start()
        deadline=time.monotonic()+190
        while time.monotonic()<deadline:
            if failure:raise failure[0]
            # Submit may be blocked waiting for the worker. A claim failure
            # is not evidence that submit was denied or that no effect exists.
            try:
                job=self.gateway.post('/v1/workspace/claim',dict(requestId=request_id))['job']
            except Exception as exc:
                thread.join(timeout=1)
                if failure:raise failure[0]
                # Claim denial cannot prove the concurrent submit was
                # rejected before Core. Preserve original UUID and tell
                # caller to read it, even if a maintenance hold is known.
                if hasattr(exc,'next_action'):
                    exc.next_action={**exc.next_action,'kind':'READ_ORIGINAL_OR_STOP',
                                     'requestId':request_id,'retryEffect':False}
                raise
            if job and job.get('payload'):
                self._finish_claim(request_id, job)
                thread.join(timeout=3)
                return self.result(request_id,reconcile=True)
            if not thread.is_alive():
                if failure:raise failure[0]
                if response.get('state')=='UNCERTAIN':return self.result(request_id,reconcile=True)
                if response.get('state')=='PENDING' and not wait_owner:return response
                if response.get('state') not in ('PENDING','APPROVED','DISPATCHED','UNCERTAIN'):
                    return self.result(request_id)
            time.sleep(.15)
        raise Denied('WORKFLOW_WORKER_WAIT_TIMEOUT')

    def resume(self,ident):
        row=self.result(ident)
        if row['state']=='UNCERTAIN':return self.result(ident,reconcile=True)
        if row['state'] in ('EXECUTED','REJECTED','STALE','EXPIRED','REVOKED',
                            'CLOSED_UNCONFIRMED','CANCELLED_BEFORE_DISPATCH'):return row
        deadline=time.monotonic()+100
        while time.monotonic()<deadline:
            job=self.gateway.post('/v1/workspace/claim',dict(requestId=ident))['job']
            if job and job.get('payload'):
                self._finish_claim(ident, job)
                return self.result(ident,reconcile=True)
            time.sleep(.2)
        return self.result(ident,reconcile=True)

    def update_main_from_pr(self,repository,*,expected_head_sha,number,
                            expected_pr_head_sha,expected_merge_sha,request_id=None,reason):
        """Owner-merged GitHub PR: prove exact remote PR/main, then local ff-only."""
        return self.command('update_main_from_pr',repository,
            dict(expectedHeadSha=expected_head_sha,number=number,
                 expectedPrHeadSha=expected_pr_head_sha,expectedMergeSha=expected_merge_sha),
            request_id=request_id,reason=reason)

    def cleanup_task(self,repository,task,expected_head_sha,*,request_id,reason,wait_owner=False):
        """Merged clean task: ALLOW; otherwise owner ASK. No remote deletion."""
        return self.command('cleanup_task',repository,
            dict(task=task,expectedHeadSha=expected_head_sha),
            request_id=request_id,reason=reason,wait_owner=wait_owner)

    def bootstrap_main(self,repository,expected_main_sha,*,request_id=None,reason):
        """Package local clean main, stage once, submit hard-ASK bootstrap."""
        require(self.worker is not None,'GITHUB_BOOTSTRAP_WORKER_REQUIRED')
        ident=request_id or str(uuid.uuid4())
        try:
            require(type(ident) is str and str(uuid.UUID(ident))==ident,
                    'GITHUB_BOOTSTRAP_REQUEST_ID_INVALID')
            require(type(expected_main_sha) is str and
                    re.fullmatch('[0-9a-f]{40}',expected_main_sha),
                    'GITHUB_BOOTSTRAP_SHA_INVALID')
            caps=self.capabilities(refresh=True)
            marker=caps.get('githubBootstrapMain') if type(caps) is dict else None
            require(marker is not None,'GITHUB_BOOTSTRAP_MAIN_DISABLED')
            expected_fields={
                'version':1,'approval':'WebAuthn',
                'configGate':'FORTIS_GITHUB_BOOTSTRAP_MAIN','branch':'main',
                'privateRepositoryRequired':True,
                'remoteRefsRequired':'no-branches-or-tags',
                'atomicProtection':'main-create-only',
                'existingRefOverwrite':'FORBIDDEN',
                'bundleFormat':'git-bundle-v1','automaticRetry':False}
            require(type(marker) is dict and
                    set(marker)==set(expected_fields)|{'policy'} and
                    all(marker.get(k)==v for k,v in expected_fields.items()) and
                    marker.get('policy') in ('ASK','DENY'),
                    'GITHUB_BOOTSTRAP_CAPABILITY_MISMATCH')
            policies=caps.get('githubMethodPolicies')
            require(marker['policy']=='ASK' and
                    isinstance(policies,dict) and
                    policies.get('bootstrap_main')=='ASK' and
                    'bootstrap_main' in caps.get('askGitHub',[]) and
                    'bootstrap_main' not in caps.get('allowGitHub',[]),
                    'GITHUB_BOOTSTRAP_POLICY_DENIED')
            # Never re-stage/re-submit an existing request UUID. The original
            # Core status is the only safe answer on reentry.
            prior=self.result(ident)
            if type(prior) is dict and prior.get('state')!='NOT_FOUND':
                return self.github.status(ident)
            data=self.worker.bootstrap_package(
                repository,expected_main_sha,ident,reason)
            artifact=hashlib.sha256(data).hexdigest()
            uploaded=self.gateway.post('/v1/git/bootstrap-artifact',dict(
                repository=repository,expectedMainSha=expected_main_sha,
                bundle=base64.b64encode(data).decode('ascii')))
            stage_fields={'artifactSha256','bundleBytes','repository','repositoryId',
                'branch','expectedMainSha','historyCommitCount','historyRootSha',
                'paths','sensitivePaths','policy','approval'}
            require(type(uploaded) is dict and set(uploaded)==stage_fields and
                    uploaded['artifactSha256']==artifact and
                    uploaded['bundleBytes']==len(data) and
                    uploaded['repository']==repository and
                    uploaded['expectedMainSha']==expected_main_sha and
                    uploaded['branch']=='main' and
                    type(uploaded['repositoryId']) is int and
                    not isinstance(uploaded['repositoryId'],bool) and
                    0<uploaded['repositoryId']<2**63 and
                    uploaded['policy']=='ASK' and uploaded['approval']=='WebAuthn' and
                    type(uploaded['historyCommitCount']) is int and
                    1<=uploaded['historyCommitCount']<=1000 and
                    type(uploaded['historyRootSha']) is str and
                    re.fullmatch('[0-9a-f]{40}',uploaded['historyRootSha']) and
                    type(uploaded['paths']) is list and
                    type(uploaded['sensitivePaths']) is list,
                    'GITHUB_BOOTSTRAP_STAGE_RESPONSE_INVALID')
            return self.github.bootstrap_main(repository,expected_main_sha,
                artifact,uploaded['repositoryId'],request_id=ident,reason=reason)
        except Exception as exc:
            if not getattr(exc,'request_id',None):
                try:exc.request_id=ident
                except Exception:pass
            raise

    def publish(self,repository,task,expected_old,new_sha,*,request_id=None,reason):
        if self.automatic_recovery:
            return self.intents.publish(repository,task,expected_old,new_sha,
                                       request_id=request_id,reason=reason)
        return self._publish_once(repository,task,expected_old,new_sha,
                                  request_id=request_id,reason=reason)

    def _publish_once(self,repository,task,expected_old,new_sha,*,request_id,reason,package_id=None):
        # Existing local commit objects are bundled, never reconstructed from file contents.
        data=self.worker.publish_package(repository,task,expected_old,new_sha,package_id or request_id,reason)
        if package_id is not None:
            # A frozen package can outlive local edits. Recheck the current
            # worktree after reading it, before any new artifact/WRITE call.
            root,state,run,text=self.worker._open(repository)
            with repository_lock(state/'repository.lock'):
                snapshot=self.worker._snapshot(repository,task,root,run,text)
            require(snapshot['headSha']==new_sha and snapshot['clean'],
                    'WORKER_PUBLISH_HEAD_CHANGED')
        artifact=hashlib.sha256(data).hexdigest()
        prior=self.result(request_id)
        if prior['state']!='NOT_FOUND':
            # Re-entry goes straight to Core's immutable request-ID comparison, never to another push.
            return self.github.push_commits(repository,task,artifact,expected_old,new_sha,
                request_id=request_id,reason=reason)
        uploaded=self.gateway.post('/v1/git/artifact',dict(repository=repository,task=task,
            expectedHeadSha=expected_old,newSha=new_sha,bundle=base64.b64encode(data).decode()))
        require(uploaded['artifactSha256']==hashlib.sha256(data).hexdigest() and uploaded['newSha']==new_sha,
                'WORKFLOW_ARTIFACT_BINDING_MISMATCH')
        return self.github.push_commits(repository,task,uploaded['artifactSha256'],expected_old,new_sha,
            request_id=request_id,reason=reason)


# Repo-only Git/PR orchestration, not copied into the Gateway image.
_SHA = re.compile(r'[0-9a-f]{40}\Z')
_REPO = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z')
_TASK = re.compile(r'[a-z0-9][a-z0-9-]{0,99}\Z')
_MAX_PAGES = 10


def _identity(repository, task, new_sha):
    require(type(repository) is str and _REPO.fullmatch(repository) is not None and
            repository not in ('.', '..'), 'GIT_DELIVERY_REPOSITORY_INVALID')
    require(type(task) is str and _TASK.fullmatch(task) is not None,
            'GIT_DELIVERY_TASK_INVALID')
    require(type(new_sha) is str and _SHA.fullmatch(new_sha) is not None,
            'GIT_DELIVERY_SHA_INVALID')
    return 'task/' + task


def _request_id(value):
    try:
        require(type(value) is str and str(uuid.UUID(value)) == value,
                'GIT_DELIVERY_UUID_INVALID')
    except (ValueError, AttributeError):
        raise Denied('GIT_DELIVERY_UUID_INVALID') from None


def _read_pages(read, *, page_size):
    """Only a complete bounded listing can establish absence of a ref/PR."""
    items = []
    for page in range(1, _MAX_PAGES + 1):
        response = read(page, page_size)
        rows = response['items']
        require(type(rows) is list and len(rows) <= page_size,
                'GIT_DELIVERY_READ_INVALID')
        items.extend(rows)
        if len(rows) < page_size:
            return items
    raise Denied('GIT_DELIVERY_READ_INCOMPLETE')


class GitDelivery:
    def __init__(self, client):
        self.client = client

    @staticmethod
    def _result(status, code, repository, branch, new_sha, *, remote_sha=None,
                pr=None, expected_remote_sha=None, push_request_id=None,
                pr_request_id=None):
        return {
            'status': status, 'code': code,
            'repository': repository, 'branch': branch, 'desiredHeadSha': new_sha,
            'remoteHeadSha': remote_sha, 'expectedRemoteSha': expected_remote_sha,
            'pullRequestNumber': pr['number'] if pr else None,
            'pullRequestUrl': pr['url'] if pr else None,
            'pushRequestId': push_request_id, 'prRequestId': pr_request_id,
        }

    def inspect(self, repository, task, new_sha, *, draft=None):
        """Return DONE/CONTINUE/STOP from complete typed GitHub GET only.

        This is a *goal-state* verdict, never attribution to a historic UUID.
        """
        branch = _identity(repository, task, new_sha)
        require(draft is None or type(draft) is bool, 'GIT_DELIVERY_DRAFT_INVALID')
        try:
            if getattr(self.client, 'automatic_recovery', False):
                coordinator = self.client.intents
                remote = coordinator._branch(repository, branch)
                branches = [{'name': branch, 'sha': remote}] if remote is not None else []
                prs = coordinator._pulls(repository, branch, 'main')
            else:
                branches = _read_pages(
                    lambda page, size: self.client.github.list_branches(
                        repository, page=page, per_page=size), page_size=100)
                prs = _read_pages(
                    lambda page, size: self.client.github.list_pull_requests(
                        repository, state='all', page=page, per_page=size), page_size=50)
        except Exception:
            # Preserve any original UUID and fail closed on GET, bad payload,
            # truncated pages or transport errors; never guess non-execution.
            return self._result('STOP', 'GIT_DELIVERY_READ_UNAVAILABLE_OR_INCOMPLETE',
                                repository, branch, new_sha)
        refs = [row for row in branches if row['name'] == branch]
        if len(refs) > 1:
            return self._result('STOP', 'GIT_DELIVERY_BRANCH_AMBIGUOUS',
                                repository, branch, new_sha)
        remote_sha = refs[0]['sha'] if refs else None
        matches = [p for p in prs if p['head']['ref'] == branch and
                   p['base']['ref'] == 'main']
        if len(matches) > 1:
            return self._result('STOP', 'GIT_DELIVERY_PR_AMBIGUOUS', repository,
                                branch, new_sha, remote_sha=remote_sha)
        pr = matches[0] if matches else None
        if pr is not None and (pr['state'] != 'open' or pr['merged'] is True):
            return self._result('STOP', 'GIT_DELIVERY_PRIOR_PR_CLOSED', repository,
                                branch, new_sha, remote_sha=remote_sha, pr=pr)
        if pr is not None and pr['head']['sha'] != remote_sha:
            return self._result('STOP', 'GIT_DELIVERY_REF_PR_SHA_MISMATCH', repository,
                                branch, new_sha, remote_sha=remote_sha, pr=pr)
        if remote_sha == new_sha and pr is not None and (
                draft is not None and pr['draft'] is not draft):
            return self._result('STOP', 'GIT_DELIVERY_PR_DRAFT_MISMATCH',
                                repository, branch, new_sha, remote_sha=remote_sha, pr=pr)
        if remote_sha == new_sha and pr is not None:
            return self._result('DONE', 'GIT_DELIVERY_PR_EXISTS_EXACT_SHA',
                                repository, branch, new_sha, remote_sha=remote_sha, pr=pr)
        if remote_sha == new_sha:
            return self._result('CONTINUE', 'GIT_DELIVERY_PR_CREATE_REQUIRED',
                                repository, branch, new_sha, remote_sha=remote_sha)
        return self._result('CONTINUE', 'GIT_DELIVERY_PUSH_REQUIRED', repository,
                            branch, new_sha, remote_sha=remote_sha,
                            expected_remote_sha=remote_sha, pr=pr)

    def submit(self, repository, task, new_sha, *, title, body, draft=False,
               push_request_id=None, pr_request_id=None, reason):
        """Publish through one continuation handle and the existing coordinators.

        Explicit legacy clients retain the original single-attempt behavior.
        No facade-specific mutation retry loop or merge is introduced.
        """
        if getattr(self.client, 'automatic_recovery', False):
            return self.client.intents.delivery(repository, task, new_sha,
                title=title, body=body, draft=draft, push_request_id=push_request_id,
                pr_request_id=pr_request_id, reason=reason)
        branch = _identity(repository, task, new_sha)
        _request_id(push_request_id)
        _request_id(pr_request_id)
        require(push_request_id != pr_request_id, 'GIT_DELIVERY_UUID_REUSE')
        require(type(reason) is str and bool(reason.strip()),
                'GIT_DELIVERY_REASON_REQUIRED')
        validate_github_action('create_pull_request', repository, {
            'head': branch, 'base': 'main', 'title': title, 'body': body,
            'draft': draft,
        })
        view = self.inspect(repository, task, new_sha, draft=draft)
        if view['status'] != 'CONTINUE':
            return view

        if view['code'] == 'GIT_DELIVERY_PUSH_REQUIRED':
            # Server still validates exact worktree, ancestry, ref and CAS.
            # A local worktree mismatch must never cause a remote WRITE.
            try:
                root, _, run, text = self.client.worker._open(repository)
                self.client.worker._target(
                    repository, task, root, run, text)
                snap = self.client.worker._snapshot(repository, task, root, run, text)
                require(snap['clean'] is True and snap['headSha'] == new_sha,
                        'GIT_DELIVERY_LOCAL_HEAD_OR_CLEAN_MISMATCH')
            except Exception:
                return self._result('STOP', 'GIT_DELIVERY_LOCAL_PRECONDITION_FAILED',
                                    repository, branch, new_sha,
                                    remote_sha=view['remoteHeadSha'],
                                    push_request_id=push_request_id,
                                    pr_request_id=pr_request_id)
            try:
                old = view['expectedRemoteSha']
                push = self.client.publish(repository, task, old, new_sha,
                    request_id=push_request_id, reason=reason)
                push_state = push.get('state')
            except Exception:
                push_state = 'UNKNOWN'
            # Never resubmit push on UNCERTAIN/transport loss. Check actual ref.
            view = self.inspect(repository, task, new_sha, draft=draft)
            if view['status'] == 'STOP':
                return self._result('STOP', view['code'], repository, branch,
                                    new_sha, push_request_id=push_request_id,
                                    pr_request_id=pr_request_id)
            if view['remoteHeadSha'] != new_sha:
                return self._result('STOP', 'GIT_DELIVERY_PUSH_NOT_VERIFIED',
                                    repository, branch, new_sha,
                                    remote_sha=view['remoteHeadSha'],
                                    push_request_id=push_request_id,
                                    pr_request_id=pr_request_id)
            if push_state == 'PENDING':
                return self._result('CONTINUE', 'GIT_DELIVERY_PUSH_AWAITING_OWNER',
                                    repository, branch, new_sha,
                                    remote_sha=view['remoteHeadSha'],
                                    push_request_id=push_request_id,
                                    pr_request_id=pr_request_id)
            if view['status'] == 'DONE':
                view['pushRequestId'] = push_request_id
                view['prRequestId'] = pr_request_id
                return view

        # PR create only if a complete second readback says it is absent.
        if view['code'] != 'GIT_DELIVERY_PR_CREATE_REQUIRED':
            return self._result('STOP', 'GIT_DELIVERY_UNSAFE_TO_CREATE_PR',
                                repository, branch, new_sha,
                                remote_sha=view['remoteHeadSha'],
                                push_request_id=push_request_id,
                                pr_request_id=pr_request_id)
        try:
            created = self.client.github.create_pull_request(
                repository, branch, 'main', title, body=body, draft=draft,
                request_id=pr_request_id, reason=reason)
            pr_state = created.get('state')
        except Exception:
            pr_state = 'UNKNOWN'
        final = self.inspect(repository, task, new_sha, draft=draft)
        final['pushRequestId'] = push_request_id
        final['prRequestId'] = pr_request_id
        if final['status'] == 'DONE':
            return final
        if pr_state == 'PENDING' and final['code'] == 'GIT_DELIVERY_PR_CREATE_REQUIRED':
            final['status'] = 'CONTINUE'
            final['code'] = 'GIT_DELIVERY_PR_AWAITING_OWNER'
        else:
            final['status'] = 'STOP'
            final['code'] = ('GIT_DELIVERY_PR_NOT_VERIFIED' if
                             final['code'] == 'GIT_DELIVERY_PR_CREATE_REQUIRED' else
                             final['code'])
        return final


def default_client(endpoint='https://host.docker.internal:19204'):
    gateway=WorkflowTransport(endpoint=endpoint)
    capabilities=gateway.post('/v1/workspace/capabilities',{})
    repo=capabilities['repository']
    dynamic=capabilities.get('dynamicRepositories',False)
    require(type(dynamic) is bool,'WORKFLOW_DYNAMIC_FLAG_INVALID')
    worker=Worker(owner=capabilities['owner'],
        repositories={} if dynamic else {repo:'/workspace/repo/Repos/'+repo},
        worktrees={} if dynamic else {repo:'/workspace/repo/Worktrees/'+repo},gateway=gateway,
        dynamic_repositories=dynamic,repository_root='/workspace/repo/Repos',
        worktree_root='/workspace/repo/Worktrees')
    obs=capabilities.get('workerActivity')
    diagnostics=capabilities.get('workerDiagnostics')
    accepted=(type(obs) is dict and obs.get('signal')=='heartbeat-observation-v1' and
              obs.get('readOnly') is True and
              type(diagnostics) is dict and diagnostics.get('codes')=='bounded-class-v1')
    return WorkflowClient(gateway=gateway,worker=worker,worker_observability=accepted,
                          automatic_recovery=True,capabilities=capabilities)


def main():
    parser=argparse.ArgumentParser(description='Typed worktree workflow; no direct GitHub credential/helper.')
    parser.add_argument('operation')
    parser.add_argument('--request-id')
    parser.add_argument('--intent-id')
    parser.add_argument('--repository',default='fortis-approvals')
    parser.add_argument('--reason',default='Authorized task worktree workflow')
    args=parser.parse_args()
    retry=args.operation=='retry'
    if retry:
        if not args.intent_id or args.request_id:
            parser.error('retry requires --intent-id and does not accept --request-id')
    elif args.intent_id:
        parser.error('--intent-id is only used with retry')
    if not retry and args.operation not in WORKSPACE_OPS | GITHUB_COMMANDS | {'publish','git-delivery','publish_visual_review'} and not args.request_id:
        parser.error('this operation requires --request-id')
    if args.operation=='git-delivery' and args.request_id:
        parser.error('git-delivery uses a parent intent; legacy push/pr IDs belong in its JSON body')
    if retry or args.operation in ('resume','result'):
        body={}
    else:
        raw=sys.stdin.read()
        body=json.loads(raw) if raw.strip() else {}
    client=default_client()
    if retry:result=client.intents.retry(args.intent_id)
    elif args.operation=='resume':result=client.resume(args.request_id)
    elif args.operation=='publish':
        result=client.publish(args.repository,body['task'],body['expectedHeadSha'],body['newSha'],
            request_id=args.request_id,reason=args.reason)
    elif args.operation=='result':result=client.result(args.request_id)
    elif args.operation=='details':
        result=client.details(args.request_id,
            event_offset=body.get('eventOffset',0),
            event_limit=body.get('eventLimit',100))
    elif args.operation=='git-delivery':
        result=client.git_delivery.submit(args.repository,body['task'],body['newSha'],
            title=body['title'],body=body['body'],draft=body.get('draft',False),
            push_request_id=body.get('pushRequestId'),pr_request_id=body.get('prRequestId'),reason=args.reason)
    elif args.operation=='publish_visual_review':
        result=client.github.publish_visual_review(repository=args.repository,**body,
            request_id=args.request_id,reason=args.reason)
    elif args.operation in GITHUB_COMMANDS:
        result=client.github.action(args.operation,args.repository,body,
                                   request_id=args.request_id,reason=args.reason)
    else:
        try:
            result=client.command(args.operation,args.repository,body,request_id=args.request_id,reason=args.reason)
        except Denied as exc:
            # Closed diagnostic fields only, never raw provider/transport text.
            code=str(exc)
            if not re.fullmatch(r'[A-Z][A-Z0-9_]{0,119}',code):code='WORKFLOW_COMMAND_FAILED'
            ident=getattr(exc,'request_id',None)
            result={'requestId':ident,'code':code,'status':'STOP',
                    'nextAction':getattr(exc,'next_action',None) or
                    {'kind':'READ_ORIGINAL_OR_STOP' if ident else 'FIX_PRECONDITION','retryEffect':False}}
            print(json.dumps(result,sort_keys=True))
            sys.exit(1)
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':main()
