"""Optional owner-only incident lifecycle extension for the pinned R7 components.

The persistence-compatible Core, WebAuthn and base OwnerPortal source bytes are
immutable release guards. This module subclasses those components for new
owner-facing operations, never mutating legacy tables or machine routes.
"""
from contextlib import nullcontext
import hashlib
import json
import re
import sqlite3

from .core import Core, Denied, Conflict, ApprovalError, Stale, canonical
from .owner_auth import OwnerWebAuthn, _hash
from .owner_shell_portal import OwnerShellPortal
from .extensions.owner_inventory import owner_policy_inventory
from .extensions.owner_policy_preview import preview_policy_change
from .extensions.owner_policy_review_http import OwnerPolicyReviewHTTP


class IncidentCore(Core):
    STATES = Core.STATES | {'CLOSED_UNCONFIRMED', 'CANCELLED_BEFORE_DISPATCH'}

    def _event(self, db, request_id, state, detail=None):
        # Core.submit inserts the request and its first PENDING audit row in
        # the same transaction. Bind that initial event to the persisted
        # creation second, rather than reading the clock a second time.
        # This preserves the pinned Core storage/schema and all later event
        # timestamps. Never reinterpret an existing historical event.
        if state == 'PENDING':
            row = db.execute('SELECT created_at,state FROM requests WHERE id=?',
                             (request_id,)).fetchone()
            prior = db.execute('SELECT 1 FROM events WHERE request_id=? LIMIT 1',
                               (request_id,)).fetchone()
            if row is not None and row['state'] == 'PENDING' and prior is None:
                db.execute('INSERT INTO events(request_id,at,state,detail) VALUES(?,?,?,?)',
                           (request_id, row['created_at'], state, canonical(detail or {})))
                return
        super()._event(db, request_id, state, detail)

    def submit(self, actor, payload):
        # Optional adapter admission hooks extend submit only for adapters that
        # explicitly declare them (currently github.bootstrap_main). All other
        # operations delegate unchanged to pinned Core.submit, preserving the
        # release-storage source gate and ordinary request semantics.
        adapter = (self.adapters.get(payload.get('service'))
                   if isinstance(payload, dict) and
                   type(payload.get('service')) is str else None)
        guard = getattr(adapter, 'submission_guard', None)
        check = getattr(adapter, 'submit_check', None)
        if not callable(guard) and not callable(check):
            return super().submit(actor, payload)
        body = self._payload(payload)
        request_id = payload['requestId']
        def fingerprint(snapshot):
            # Owner signature MUST bind the immutable before/after preview too.
            return hashlib.sha256(canonical({'actor': actor, 'request': json.loads(body),
                    'policyVersion': self.policy_version, 'preview': snapshot}).encode()).hexdigest()
        context = guard(actor, payload) if callable(guard) else nullcontext()
        with context:
            with self._db() as db:
                db.execute('BEGIN IMMEDIATE')
                prior = db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
                if prior:
                    if (prior['fingerprint'] != fingerprint(json.loads(prior['snapshot'])) or
                        prior['actor'] != actor):
                        raise Conflict('REQUEST_ID_CONFLICT')
                    return self._view(prior)
                key = (payload['service'], payload['operation'])
                policy = self._policy(actor, payload)
                if policy == 'DENY' or policy not in ('ALLOW', 'ASK') or key[0] not in self.adapters:
                    raise Denied('OPERATION_DENIED')
                if callable(check):
                    # Same Core write transaction and adapter admission context.
                    check(actor, payload, db)
                snapshot = self.adapters[key[0]].prepare(payload)
                digest = fingerprint(snapshot)
                now = int(self.clock())
                state = 'PENDING' if policy == 'ASK' else 'APPROVED'
                db.execute('''INSERT INTO requests (id, fingerprint, actor, payload, snapshot,
                               state, policy_version, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)''',
                           (request_id, digest, actor, body, canonical(snapshot), state,
                            self.policy_version, now, now + self.expiry_seconds))
                self._event(db, request_id, state, {'policy': policy})
        if policy == 'ALLOW':
            return self.execute(request_id)
        return self._read(request_id)

    def owner_incident_closure(self, request_id):
        # Owner portal only. Preserve the operator attestation and audit event,
        # not a synthetic successful remote result.
        row=self._read(request_id)
        if row['state']!='CLOSED_UNCONFIRMED':
            return None
        with self._db() as db:
            evidence=db.execute(
                "SELECT detail FROM events WHERE request_id=? AND state='CLOSED_UNCONFIRMED' "
                "ORDER BY seq DESC LIMIT 1",(request_id,)).fetchone()
            if not evidence:
                raise Denied('INCIDENT_CLOSURE_AUDIT_MISSING')
            return json.loads(evidence['detail'])

    def owner_unresolved(self, *, limit=100):
        """Owner-only inventory, separate from pending approvals and history.

        Keep the exact Core state: an UNCERTAIN operation is not proof of
        failure or success. Never expire, replay, or relabel it on read.
        """
        if type(limit) is not int or not 0 < limit <= 100:
            raise Denied('LIST_INVALID')
        states=('APPROVED','DISPATCHED','UNCERTAIN')
        with self._db() as db:
            total=db.execute(
                'SELECT COUNT(*) FROM requests WHERE state IN (?,?,?)',states
            ).fetchone()[0]
            rows=db.execute(
                'SELECT * FROM requests WHERE state IN (?,?,?) '
                'ORDER BY created_at DESC,id DESC LIMIT ?',(*states,limit)
            ).fetchall()
            return {'items':[self._view(row) for row in rows],
                    'total':total,'truncated':total>len(rows)}

    def machine_request_details(self, credential, request_id, *, event_offset=0, event_limit=100):
        """Read-only request/audit/receipt for any authenticated machine actor.

        The authenticated machine grant authorizes investigation globally.
        No decision, dispatch, claim, retry, session, or machine credential
        is exposed or performed. In particular, WorkspaceAdapter.receipt()
        is never called: it may register tasks after dispatch.
        """
        if (type(event_offset) is not int or event_offset < 0 or event_offset > 1000000 or
            type(event_limit) is not int or not 1 <= event_limit <= 100):
            raise Denied('INCIDENT_READ_PAGINATION_DENIED')
        if (type(request_id) is not str or not re.fullmatch(
                r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',request_id)):
            raise Denied('INCIDENT_READ_UUID_INVALID')
        self.auth.authenticate(credential)
        # Machine-only global read: no Core.client(status), whose actor
        # equality is still required for result/reconcile/execute/owner paths.
        row=self._read(request_id)
        with self._db() as db:
            count=db.execute('SELECT COUNT(*) FROM events WHERE request_id=?',
                             (request_id,)).fetchone()[0]
            events=[dict(seq=r['seq'],at=r['at'],state=r['state'],
                        detail=json.loads(r['detail'])) for r in db.execute(
                'SELECT seq,at,state,detail FROM events WHERE request_id=? '
                'ORDER BY seq LIMIT ? OFFSET ?', (request_id,event_limit,event_offset))]
        adapter=self.adapters.get(row['request']['service'])
        job=None
        evidence=None
        bootstrap_attempt=None
        if adapter is not None:
            store=getattr(adapter,'store',None)
            if callable(getattr(store,'job',None)):
                saved=store.job(request_id)
                if saved is not None:
                    if saved['actor']!=row['actor']:
                        raise Denied('INCIDENT_WORKER_ACTOR_MISMATCH')
                    job=dict(state=saved['state'],actor=saved['actor'],
                             error=saved['error'],hasClaim=bool(saved['claim']),
                             result=json.loads(saved['result']) if saved['result'] else None)
                    # Preserve the exact legacy machine details schema for old
                    # jobs; new evidence is present only when it truly exists.
                    if saved.get('diagnostic') is not None:
                        job['diagnostic']=json.loads(saved['diagnostic'])
                    # Additive evidence: timestamps may be NULL on legacy jobs.
                    # A heartbeat is never proof of worker quiescence.
                    if saved.get('claimed_at') is not None:
                        job['claimedAt']=saved['claimed_at']
                    if saved.get('heartbeat_at') is not None:
                        job['lastHeartbeatAt']=saved['heartbeat_at']
                    if job['state']=='DONE' and type(job['result']) is dict:
                        evidence={'source':'native-worker-job','result':job['result']}
            elif row['request']['service']=='github':
                # GitHub receipt lookup is a local read; no upstream dispatch.
                receipt=adapter.receipt(request_id)
                if receipt is not None:
                    evidence={'source':'github-receipts','result':receipt}
                lookup=getattr(adapter,'bootstrap_attempt',None)
                if callable(lookup):
                    bootstrap_attempt=lookup(request_id)
        result={'schemaVersion':1,'request':row,'events':events,
                'eventOffset':event_offset,'eventTotal':count,
                'eventsTruncated':event_offset+len(events)<count,
                'worker':job,'receipt':evidence,
                'incidentClosure':self.owner_incident_closure(request_id)
                    if row['state']=='CLOSED_UNCONFIRMED' else None}
        if bootstrap_attempt is not None:
            result['bootstrapAttempt']=bootstrap_attempt
        return result

    def owner_close_simple(self, request_id, expected_fingerprint, owner):
        """Owner-authenticated administrative dismissal; not a result assertion.

        One click after existing WebAuthn login + CSRF. Never calls any
        adapter, never writes worker jobs/receipts, and never redispatches.
        """
        if (type(request_id) is not str or not re.fullmatch(
                r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',request_id) or
            type(expected_fingerprint) is not str or not re.fullmatch(
                r'[0-9a-f]{64}',expected_fingerprint) or
            type(owner) is not str or not owner):
            raise Denied('INCIDENT_SIMPLE_CLOSE_INPUT_INVALID')
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            record=db.execute('SELECT * FROM requests WHERE id=?',(request_id,)).fetchone()
            if record is None or record['state']!='UNCERTAIN' or (
                    record['fingerprint']!=expected_fingerprint):
                raise Denied('INCIDENT_NOT_UNCERTAIN_OR_CHANGED')
            row=self._view(record)
            changed=db.execute(
                "UPDATE requests SET state='CLOSED_UNCONFIRMED' "
                "WHERE id=? AND state='UNCERTAIN' AND fingerprint=?",
                (request_id,expected_fingerprint)).rowcount
            if changed!=1:raise Denied('INCIDENT_CONCURRENT_CHANGE')
            self._event(db,request_id,'CLOSED_UNCONFIRMED',{
                'owner':owner,'closeMethod':'authenticated_owner_session',
                'originalFailure':row['failure'],
                'originalFingerprint':row['fingerprint'],
                'outcome':'UNCONFIRMED',
                'remoteEffectVerified':False,'workerStateUnchanged':True})
            return self._view(db.execute(
                'SELECT * FROM requests WHERE id=?',(request_id,)).fetchone())

    def owner_cancel_approved(self, request_id, expected_fingerprint, owner):
        """Owner-only, transactionally prevent first dispatch of an APPROVED intent.

        Core.execute() serializes its preflight and DISPATCHED marker with the
        same approvals database writer lock. This transition wins *only* before
        the durable DISPATCHED marker, and never rewrites an executed request.
        """
        if (type(request_id) is not str or not re.fullmatch(
                r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', request_id) or
            type(expected_fingerprint) is not str or not re.fullmatch(
                r'[0-9a-f]{64}', expected_fingerprint) or
            type(owner) is not str or not owner):
            raise Denied('INCIDENT_CANCEL_APPROVED_INPUT_INVALID')
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            record=db.execute('SELECT * FROM requests WHERE id=?',(request_id,)).fetchone()
            if (record is None or record['state']!='APPROVED' or
                    record['fingerprint']!=expected_fingerprint):
                raise Denied('INCIDENT_NOT_APPROVED_OR_CHANGED')
            ever_dispatched=db.execute(
                "SELECT 1 FROM events WHERE request_id=? AND state='DISPATCHED' LIMIT 1",
                (request_id,)).fetchone()
            if ever_dispatched or record['result'] is not None:
                raise Denied('INCIDENT_DISPATCH_ALREADY_POSSIBLE')
            # Defense in depth against an inconsistent or partly migrated
            # worker store: do not cancel if a native job already exists.
            request=json.loads(record['payload'])
            adapter=self.adapters.get(request['service'])
            store=getattr(adapter,'store',None)
            if callable(getattr(store,'job',None)) and store.job(request_id) is not None:
                raise Denied('INCIDENT_WORKER_JOB_PRESENT')
            if request['service'] in ('github','sonar') and adapter is not None:
                if adapter.receipt(request_id) is not None:
                    raise Denied('INCIDENT_RECEIPT_PRESENT')
            changed=db.execute(
                "UPDATE requests SET state='CANCELLED_BEFORE_DISPATCH', "
                "failure='OWNER_CANCELLED_BEFORE_DISPATCH' "
                "WHERE id=? AND state='APPROVED' AND fingerprint=?",
                (request_id,expected_fingerprint)).rowcount
            if changed!=1:
                raise Denied('INCIDENT_CONCURRENT_CHANGE')
            self._event(db,request_id,'CANCELLED_BEFORE_DISPATCH',{
                'owner':owner,'cancelMethod':'authenticated_owner_session',
                'originalFingerprint':expected_fingerprint,
                'dispatchRecorded':False,'effectNotDispatchedByGateway':True,
                'workerStateUnchanged':True})
            return self._view(db.execute(
                'SELECT * FROM requests WHERE id=?',(request_id,)).fetchone())

    def owner_assess(self, request_id):
        """Passive evidence inventory, not a retry, reconciliation or provider probe.

        A durable local receipt is an automatic signal for owner reconciliation,
        but absence of a receipt never proves non-execution after DISPATCHED.
        """
        if type(request_id) is not str or not re.fullmatch(
                r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',request_id):
            raise Denied('INCIDENT_ASSESS_REQUEST_INVALID')
        with self._db() as db:
            db.execute('BEGIN')
            record=db.execute('SELECT * FROM requests WHERE id=?',(request_id,)).fetchone()
            if record is None:
                raise Denied('REQUEST_NOT_AVAILABLE')
            state=record['state']
            dispatched=bool(db.execute(
                "SELECT 1 FROM events WHERE request_id=? AND state='DISPATCHED' LIMIT 1",
                (request_id,)).fetchone())
            cancelled=bool(db.execute(
                "SELECT 1 FROM events WHERE request_id=? AND state='CANCELLED_BEFORE_DISPATCH' LIMIT 1",
                (request_id,)).fetchone())
            payload=json.loads(record['payload'])
        adapter=self.adapters.get(payload['service'])
        worker=None
        receipt=False
        evidence_unavailable=False
        # Existing job/receipt stores only: no upstream calls or provider
        # mutation, no WorkspaceAdapter.receipt (can register a task).
        try:
            if adapter is not None:
                store=getattr(adapter,'store',None)
                if callable(getattr(store,'job',None)):
                    saved=store.job(request_id)
                    if saved is not None:
                        if saved.get('actor')!=record['actor']:
                            raise Denied('INCIDENT_WORKER_ACTOR_MISMATCH')
                        worker=saved['state']
                        receipt=(worker=='DONE' and saved.get('result') is not None)
                elif payload['service'] in ('github','sonar'):
                    receipt=adapter.receipt(request_id) is not None
        except Exception:
            # Missing evidence is never a positive non-execution or receipt
            # proof; do not surface raw provider/storage exception strings.
            evidence_unavailable=True
        if evidence_unavailable:
            verdict='OUTCOME_UNCONFIRMED'
        elif state=='CANCELLED_BEFORE_DISPATCH' and cancelled and not dispatched and worker is None and not receipt:
            verdict='VERIFIED_NOT_DISPATCHED'
        elif state=='APPROVED' and not dispatched and worker is None and not receipt:
            verdict='CANCELLABLE_IF_STILL_APPROVED'
        elif state=='EXECUTED':
            verdict='CORE_EXECUTION_CONFIRMED'
        elif receipt and state in ('UNCERTAIN','DISPATCHED'):
            verdict='RECEIPT_PRESENT_RECONCILE_REQUIRED'
        elif receipt and state=='CLOSED_UNCONFIRMED':
            verdict='RECEIPT_AFTER_CLOSURE_REVIEW_REQUIRED'
        else:
            verdict='OUTCOME_UNCONFIRMED'
        return {
            'requestId':request_id,'state':state,'verdict':verdict,
            'dispatchedRecorded':dispatched,'workerState':worker,
            'receiptRecorded':receipt,'evidenceUnavailable':evidence_unavailable,
            'canCancelNow':verdict=='CANCELLABLE_IF_STILL_APPROVED',
            'freshRequestEligibleAfterPreflight':verdict=='VERIFIED_NOT_DISPATCHED',
            'readOnly':True,
            'note':'Only durable Gateway evidence; external effect unknown after dispatch without independent verification.'
        }

    @staticmethod
    def _closure_fingerprint(row, backup_volume, explanation):
        # Owner attestation of an operator-verified backup, NOT a backup
        # verification performed by the Gateway itself.
        if (type(backup_volume) is not str or not re.fullmatch(
                r'fortis-gateway-backup-[0-9a-f]{32}',backup_volume) or
            type(explanation) is not str or
                not 20 <= len(explanation.strip()) <= 1000):
            raise Denied('INCIDENT_BACKUP_ATTESTATION_REQUIRED')
        return hashlib.sha256(canonical({
            'purpose':'CLOSE_UNCONFIRMED_V1',
            'requestId':row['requestId'],
            'originalFingerprint':row['fingerprint'],
            'state':'UNCERTAIN',
            'backupVolume':backup_volume,
            'explanation':explanation,
        }).encode()).hexdigest()

    def owner_incident_fingerprint(self, request_id, backup_volume, explanation):
        row=self._read(request_id)
        if row['state']!='UNCERTAIN':
            raise Denied('INCIDENT_NOT_UNCERTAIN')
        return self._closure_fingerprint(row,backup_volume,explanation)

    def owner_close_uncertain(self, request_id, backup_volume, explanation, proof):
        """Archive a resolved *investigation*, never assert remote effect success.

        Requires a separately signed WebAuthn ceremony and operator-attested
        verified cold backup. The backup identity is recorded but cannot be
        validated against host Docker from this isolated owner process.
        """
        if (self.owner_verifier is None or type(proof) is not dict or
                set(proof)!={'session','ceremonyId','response'}):
            raise Denied('INCIDENT_WEBAUTHN_REQUIRED')
        fingerprint=self.owner_incident_fingerprint(
            request_id,backup_volume,explanation)
        # Fail closed when a durable receipt exists or a worker has not
        # conclusively reached FAILED. Never infer a failure from a timeout.
        def check_receipt(row):
            adapter=self.adapters.get(row['request']['service'])
            if adapter is None:
                raise Denied('INCIDENT_ADAPTER_UNAVAILABLE')
            receipt=adapter.receipt(request_id)
            if receipt is not None:
                raise Denied('INCIDENT_RECEIPT_AVAILABLE_RECONCILE_FIRST')
            store=getattr(adapter,'store',None)
            if callable(getattr(store,'job',None)):
                # Workspace's Store has jobs; GitHubAdapter.store is only
                # the Path to github-receipts.sqlite, with no worker queue.
                job=store.job(request_id)
                if not job or job.get('state')!='FAILED':
                    raise Denied('INCIDENT_WORKER_NOT_TERMINAL')
        prior=self._read(request_id)
        check_receipt(prior)
        owner=self.owner_verifier.verify(
            request_id,fingerprint,'close_uncertain',proof)
        if type(owner) is not str or not owner:
            raise Denied('INCIDENT_OWNER_PROOF_REQUIRED')
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            record=db.execute('SELECT * FROM requests WHERE id=?',(request_id,)).fetchone()
            if record is None or record['state']!='UNCERTAIN':
                raise Denied('INCIDENT_STATE_CHANGED')
            current=self._view(record)
            if self._closure_fingerprint(current,backup_volume,explanation)!=fingerprint:
                raise Denied('INCIDENT_DETAILS_CHANGED')
            check_receipt(current)
            updated=db.execute(
                "UPDATE requests SET state='CLOSED_UNCONFIRMED' WHERE id=? AND state='UNCERTAIN'",
                (request_id,)).rowcount
            if updated!=1:
                raise Denied('INCIDENT_CONCURRENT_CHANGE')
            self._event(db,request_id,'CLOSED_UNCONFIRMED',{
                'owner':owner,
                'backupVolumeOwnerAttested':backup_volume,
                'explanation':explanation,
                'originalFailure':current['failure'],
                'proofSha256':hashlib.sha256(canonical(proof).encode()).hexdigest(),
                'remoteEffectVerified':False,
            })
            return self._view(db.execute(
                'SELECT * FROM requests WHERE id=?',(request_id,)).fetchone())



class IncidentOwnerWebAuthn(OwnerWebAuthn):
    def begin_decision(self, session, request_id, fingerprint, decision):
        if decision != 'close_uncertain':
            return super().begin_decision(session, request_id, fingerprint, decision)
        self.session(session)
        return self._begin_assertion(
            'decision', session_hash=_hash(session),
            request_id=request_id, fingerprint=fingerprint, decision=decision)


class IncidentOwnerPortal(OwnerShellPortal):
    # The historic approvals, WebAuthn, PowerShell and static routes remain
    # delegated through OwnerShellPortal -> protected OwnerPortal.
    def __init__(self, core, authenticator, *, policy_review_ledger=None, **kwargs):
        super().__init__(core, authenticator, **kwargs)
        # No default source/DB discovery or permission grant; a trusted host
        # must explicitly provide a pre-bound inactive ledger instance.
        self._policy_review = (OwnerPolicyReviewHTTP(core, authenticator, policy_review_ledger)
            if policy_review_ledger is not None else None)

    def _owner_view(self, row):
        action = (row['request']['service'], row['request']['operation'])
        view={**row, 'requiresStrongProof': self._strong(row),
              'approvalAllowed': (action not in self.blocked_approvals and
                                  self._approval_policy_current(row)),
              'incidentClosure': self.core.owner_incident_closure(row['requestId'])
                      if row['state']=='CLOSED_UNCONFIRMED' else None}
        if action==('release','merge_and_register') and row['state']=='UNCERTAIN':
            from .extensions.merge_register import MergeRegisterAdapter
            adapter=self.core.adapters.get('release')
            if type(adapter) is MergeRegisterAdapter:
                try:
                    view['mergeRegistrationAvailable']=adapter.registration_available(row['requestId'])
                except Denied:
                    view['mergeRegistrationAvailable']=False
        return view

    def __call__(self, env, start):
        method=env.get('REQUEST_METHOD')
        path=env.get('PATH_INFO','')
        get_inventory=method=='GET' and path=='/v1/owner/provider-inventory'
        post_policy_preview=method=='POST' and path=='/v1/owner/policy/preview'
        get_policy_review_caps=(method=='GET' and
            path=='/v1/owner/policy/review/capabilities')
        post_policy_review=(method=='POST' and path in (
            '/v1/owner/policy/review/begin','/v1/owner/policy/review/finish'))
        get_unresolved=method=='GET' and path=='/v1/owner/unresolved'
        get_registry=method=='GET' and path=='/v1/owner/registry/capabilities'
        post_registry=method=='POST' and path in (
            '/v1/owner/registry/review','/v1/owner/registry/retain','/v1/owner/registry/ingest')
        post_incident=method=='POST' and path in (
            '/v1/owner/reconcile',
            '/v1/owner/incidents/close/simple',
            '/v1/owner/incidents/cancel/approved',
            '/v1/owner/incidents/assess',
            '/v1/owner/incidents/close/begin',
            '/v1/owner/incidents/close/finish')
        if not (get_inventory or post_policy_preview or get_policy_review_caps or
                post_policy_review or get_unresolved or post_incident or post_registry or get_registry):
            return super().__call__(env,start)
        try:
            if (env.get('HTTP_HOST') != self.host or env.get('QUERY_STRING') or
                    any(env.get(x) for x in (
                        'HTTP_X_FORWARDED_HOST','HTTP_FORWARDED',
                        'HTTP_PROXY_AUTHORIZATION','HTTP_AUTHORIZATION'))):
                raise Denied('HOST_DENIED')
            token=self._cookie(env)
            if get_inventory:
                self.auth.session(token)
                return self._reply(start,200,owner_policy_inventory(
                    self.core,getattr(self,'_extension_runtime',None)))
            if get_policy_review_caps:
                self.auth.session(token)
                if self._policy_review is None or self.read_only_banner:
                    return self._reply(start,200,{'configured':False,
                        'kind':'OWNER_POLICY_DRAFT_REVIEW_ONLY','requiresStrongWebAuthn':True,
                        'canApply':False})
                return self._reply(start,200,self._policy_review.capabilities())
            if get_registry:
                self.auth.session(token)
                planner=getattr(self,'_registry_planner_runtime',None)
                configured=planner is not None and not self.read_only_banner
                result={'configured':configured,'deploymentAllowed':False,'admissionAllowed':False}
                if configured:
                    result['repository']=planner.baseline()['repository']
                    result['localRevision']=planner.cursor.checkpoint()['localCheckpoint']['revision']
                return self._reply(start,200,result)
            if get_unresolved:
                self.auth.session(token)
                rows=self.core.owner_unresolved()
                return self._reply(start,200,{
                    **rows,'items':[self._owner_view(x) for x in rows['items']]})
            if env.get('HTTP_ORIGIN') != self.origin:
                raise Denied('ORIGIN_DENIED')
            body=self._json(env)
            csrf=env.get('HTTP_X_FORTIS_CSRF')
            if not csrf:raise Denied('CSRF_REQUIRED')
            self.auth.session(token,csrf)
            if post_registry:
                runtime=getattr(self,'_registry_review_runtime',None)
                if self.read_only_banner or runtime is None:
                    raise Denied('OWNER_REGISTRY_REVIEW_NOT_CONFIGURED')
                if path=='/v1/owner/registry/review' and set(body)=={'requestId','number','headSha'}:
                    result=runtime.prepare_review(request_id=body['requestId'],number=body['number'],expected_head_sha=body['headSha'])
                elif path=='/v1/owner/registry/retain' and set(body)=={'requestId'}:
                    result=runtime.retain_merge(request_id=body['requestId'])
                elif path=='/v1/owner/registry/ingest':
                    planner=getattr(self,'_registry_planner_runtime',None)
                    if planner is None:
                        raise Denied('OWNER_REGISTRY_PLANNER_NOT_CONFIGURED')
                    result=planner.submit(body)
                else:
                    raise Denied('OWNER_REGISTRY_REVIEW_SCHEMA')
                return self._reply(start,200,result)
            if post_policy_preview:
                return self._reply(start,200,preview_policy_change(
                    self.core,getattr(self,'_extension_runtime',None),body))
            if post_policy_review:
                if self.read_only_banner or self._policy_review is None:
                    raise Denied('OWNER_POLICY_REVIEW_NOT_CONFIGURED')
                runtime=getattr(self,'_extension_runtime',None)
                if path=='/v1/owner/policy/review/begin' and set(body)=={'candidate'}:
                    return self._reply(start,200,self._policy_review.begin(
                        token,csrf,body['candidate'],runtime))
                if path=='/v1/owner/policy/review/finish' and set(body)=={
                        'ceremonyId','response','change'}:
                    return self._reply(start,200,self._policy_review.finish(
                        token,csrf,body['ceremonyId'],body['response'],body['change'],runtime))
                raise Denied('OWNER_POLICY_REVIEW_REQUEST_SCHEMA')
            if self.read_only_banner and path!='/v1/owner/incidents/assess':
                raise Denied('INCIDENT_OWNER_WRITE_NOT_ENABLED')
            if path=='/v1/owner/incidents/assess' and set(body)=={'requestId'}:
                return self._reply(start,200,self.core.owner_assess(body['requestId']))
            if path=='/v1/owner/incidents/cancel/approved' and set(body)=={
                    'requestId','fingerprint'}:
                owner_session=self.auth.session(token,csrf)
                return self._reply(start,200,self._owner_view(
                    self.core.owner_cancel_approved(
                        body['requestId'],body['fingerprint'],owner_session['owner'])))
            if path=='/v1/owner/incidents/close/simple' and set(body)=={
                    'requestId','fingerprint'}:
                owner_session=self.auth.session(token,csrf)
                return self._reply(start,200,self._owner_view(
                    self.core.owner_close_simple(
                        body['requestId'],body['fingerprint'],owner_session['owner'])))
            if path=='/v1/owner/reconcile' and set(body)=={'requestId'}:
                if (type(body['requestId']) is not str or not
                        re.fullmatch(
                            r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',
                            body['requestId'])):
                    raise Denied('REQUEST_ID_INVALID')
                return self._reply(start,200,self._owner_view(
                    self.core.reconcile(body['requestId'])))
            if path=='/v1/owner/incidents/close/begin' and set(body)=={
                    'requestId','backupVolume','explanation','acknowledgeUnknown'}:
                if body['acknowledgeUnknown'] is not True:
                    raise Denied('INCIDENT_UNKNOWN_OUTCOME_ACK_REQUIRED')
                fingerprint=self.core.owner_incident_fingerprint(
                    body['requestId'],body['backupVolume'],body['explanation'])
                return self._reply(start,200,self.auth.begin_decision(
                    token,body['requestId'],fingerprint,'close_uncertain'))
            if path=='/v1/owner/incidents/close/finish' and set(body)=={
                    'requestId','backupVolume','explanation','acknowledgeUnknown',
                    'ceremonyId','response'}:
                if body['acknowledgeUnknown'] is not True:
                    raise Denied('INCIDENT_UNKNOWN_OUTCOME_ACK_REQUIRED')
                proof={'session':token,'ceremonyId':body['ceremonyId'],
                       'response':body['response']}
                return self._reply(start,200,self._owner_view(
                    self.core.owner_close_uncertain(
                        body['requestId'],body['backupVolume'],body['explanation'],proof)))
            return self._reply(start,404,{'error':'ROUTE_NOT_FOUND'})
        except Denied as exc:
            return self._reply(start,403,{'error':str(exc)})
        except Stale as exc:
            return self._reply(start,409,{'error':str(exc)})
        except (ApprovalError,ValueError,TypeError,KeyError,UnicodeError):
            return self._reply(start,400,{'error':'REQUEST_INVALID'})
        except (OSError,RuntimeError,sqlite3.DatabaseError):
            return self._reply(start,500,{'error':'OUTCOME_UNCONFIRMED'})
