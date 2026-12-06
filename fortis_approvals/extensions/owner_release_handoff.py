"""Opt-in owner-only CHECK handoff. No new grants or default installation.

A protected composition must supply the exact manifest/authority resolver and
a dedicated authenticated release transport. Normal Core/owner auth is used;
the response-completion hook is not a general maintenance bypass.
"""
from dataclasses import dataclass
import hashlib
import hmac
import re
import time
import uuid

from ..core import Denied, ApprovalError, canonical
from ..owner_portal import OwnerPortal
from ..integrations.registry_contracts import semantic_contract as sc
from .maintenance_ingress import MaintenanceIngress, RouteAdmission

PREFIX='/v1/owner/release-handoff'
AUDIENCE='fortis-windows-release:handoff:v1'
DOMAIN=b'fortis:windows-release:handoff:v1\n'
from ..integrations.registry_contracts.maintenance_contract import UUID,JOB_FIELDS,job_checked
RESULT_FIELDS=('releaseId','actionId','jobDigest','state','approvalId')
MARKER='fortis.internal.release_handoff.after_response'


def signed(claims,key,stage):
    c=dict(claims,stage=stage)
    return {'claims':c,'mac':hmac.new(key,DOMAIN+canonical(c).encode('utf-8'),
                                    hashlib.sha256).hexdigest()}


@dataclass(frozen=True)
class ReleaseHandoffBinding:
    client: object
    proof_key: bytes
    # Must resolve the exact registered plan/manifest, verify effective scope
    # and readiness, and return a current digest; no browser-chosen paths.
    admission: object
    # Must independently verify passive read authority for this exact action.
    status_allowed: object
    clock: object=time.time
    # Optional protected resolver for the exact stock context and manifest.
    # No resolver means UNKNOWN, not permission to re-launch.
    readback: object=None
    readiness: object=None
    # The protected startup binds the exact immutable manifest and the
    # current Core. Legacy isolated fixtures may omit this capability.
    history: object=None
    # Live pinned material admission under a mutable reservation must not
    # call a stock read-only probe that needs exclusive Registry access.
    admission_ready: object=None
    # Positive protected inventory marker; never derived from NOT_FOUND.
    retired_preparation: object=None
    current_selection: object=None

    def __post_init__(self):
        sc.need(type(self.proof_key) is bytes and 32<=len(self.proof_key)<=4096
                and all(callable(x) for x in (self.admission,self.status_allowed,self.clock))
                and (self.readback is None or callable(self.readback))
                and (self.readiness is None or callable(self.readiness))
                and (self.admission_ready is None or callable(self.admission_ready))
                and (self.retired_preparation is None or callable(self.retired_preparation))
                and (self.current_selection is None or callable(self.current_selection))
                and all(callable(getattr(self.client,m,None)) for m in ('accept','release','status','status_release')),
                'RELEASE_HANDOFF_CONFIG_REQUIRED')


def require_release_handoff_startup(binding, *, reviewed):
    """Trusted startup boundary only, not a loader, grant or readiness proof.

    The real runtime must provide the protected resolver and mTLS client.
    Incomplete or unreviewed composition must never expose an active route.
    The fixture entrypoint remains separate from this source startup guard.
    """
    from .owner_release_transport import OwnerReleaseClient
    from .release_handoff_owner_mount import ProtectedReleaseMount
    if type(binding) is ProtectedReleaseMount:
        sc.need(reviewed is True,'RELEASE_HANDOFF_STARTUP_BINDING_REQUIRED')
        return
    sc.need(reviewed is True and type(binding) is ReleaseHandoffBinding
            and type(binding.client) is OwnerReleaseClient
            and callable(binding.readiness) and callable(binding.readback),
            'RELEASE_HANDOFF_STARTUP_BINDING_REQUIRED')


def require_release_handoff_authority(core, actor, target):
    """No implicit enrollment or actor-wide fallback at startup."""
    from ..integrations.registry_contracts.semantic_wire import enrollment_choices
    sc.need(target=='fortis-approvals','RELEASE_HANDOFF_EXACT_AUTHORITY_REQUIRED')
    for operation in ('check_ordinary','read_handoff'):
        coord=(actor,'release',operation,target)
        sc.need(core.authority.choices.get(coord)==enrollment_choices(coord)
                and core.authority.baseline.get(coord)=='DENY',
                'RELEASE_HANDOFF_EXACT_AUTHORITY_REQUIRED')


class ReleaseOwnerPortal:
    def __init__(self,base,owner,access,gate,binding):
        sc.need(type(binding) is ReleaseHandoffBinding and base.core is access.core
                and base.auth is base.core.owner_verifier and access.gate is gate,
                'RELEASE_HANDOFF_COMPOSITION_INVALID')
        self.base,self.owner,self.access,self.gate,self.binding=base,owner,access,gate,binding
        from .release_check_approval import install_release_check_approval
        self.approval=install_release_check_approval(base.core,base,binding.admission,binding.history)

    @staticmethod
    def status_path(env):
        return (env.get('REQUEST_METHOD')=='GET' and
                env.get('CONTENT_LENGTH') in (None,'','0') and
                re.fullmatch(PREFIX+r'/(?:status|by-release|readiness)/[0-9a-f-]{36}',env.get('PATH_INFO','')) is not None)

    def admission(self,token,csrf,job,*,approval_id=None,history_states=('ABSENT','EXECUTED'),phase=None):
        session=self.base.auth.session(token,csrf)
        actor=self.access.owner(session); owner=session['owner']
        sc.need(not self.base.read_only_banner,'OWNER_OPERATION_WRITE_NOT_ENABLED')
        status=self.gate.effective_status()
        sc.need(status['phase']=='NORMAL' and not status['stateFreeze'],'RELEASE_MAINTENANCE')
        from .release_check_approval import POLICY_OPERATIONS
        sc.need(phase is None or self.binding.history is not None and
                self.binding.history.portal_phases and phase in POLICY_OPERATIONS,
                'RELEASE_PHASE_APPROVAL_UNAVAILABLE')
        request={'service':'release','operation':POLICY_OPERATIONS.get(phase,'check_ordinary'),
                 'target':'fortis-approvals','params':job}
        # A new operation needs a separately admitted exact ASK. Existing
        # Merge & Register, shell or metadata grants never authorize it.
        sc.need(self.base.core._policy(actor,request)=='ASK','RELEASE_HANDOFF_POLICY_DENIED')
        version=self.base.core.policy_version
        sc.need(self.binding.readiness is not None,'RELEASE_HANDOFF_NOT_READY')
        if self.binding.admission_ready is not None:
            sc.need(self.binding.admission_ready(owner,actor,job) is True,'RELEASE_HANDOFF_NOT_READY')
        else:
            ready=self.binding.readiness(owner,actor,job['releaseId'])
            sc.need(ready['state']=='READY_FOR_CHECK' and ready['job']==job,
                    'RELEASE_HANDOFF_NOT_READY')
        resolved=self.binding.admission(owner,actor,job)
        sc.hex_id(resolved,64)
        if self.binding.history is not None:
            with self.base.core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                proof=self.binding.history.verify(db,owner,actor,job,version=version,
                    approval_id=approval_id,states=history_states,phase=phase)
                sc.need(proof['preWitnessDigest']==resolved,'RELEASE_CHECK_HISTORY_CHANGED')
        sc.need(self.base.core.policy_version==version and
                self.base.core._policy(actor,request)=='ASK' and self.access.owner(
                    self.base.auth.session(token,csrf))==actor,'RELEASE_HANDOFF_POLICY_CHANGED')
        admission_digest=sc.digest([owner,actor,version,resolved])
        fingerprint=sc.digest(['fortis-release-check-v1',job,admission_digest])
        return owner,actor,admission_digest,fingerprint

    @staticmethod
    def receipt(result,job):
        sc.fields(result,RESULT_FIELDS)
        sc.need(result['releaseId']==job['releaseId'] and result['actionId']==job['actionId']
                and result['jobDigest']==sc.digest(job)
                and result['state'] in ('HELD','RELEASED','CLAIMED','DISPATCHED','RECOVERY_REQUIRED','STOP_BEFORE_EFFECT','CHECK_SEALED'),
                'RELEASE_HANDOFF_RECEIPT_INVALID')
        sc.uuid_id(result['approvalId'])
        return dict(result)

    def active_approvals(self,owner,actor,selector,ident):
        rows=self.approval.approved_for(owner,actor,selector,ident)
        active=[]
        for row in rows:
            job=job_checked(row['request']['params']['job'])
            retired=self.binding.retired_preparation(owner,actor,job['actionId']) if self.binding.retired_preparation else None
            if retired is not None:
                sc.need(retired['job']==job,'RELEASE_PREPARATION_RETIREMENT_CHANGED')
                continue
            if selector=='releaseId' and self.binding.current_selection is not None:
                if not self.binding.current_selection(owner,actor,job):continue
            active.append(row)
        return active

    def original_approval(self,owner,actor,selector,ident,approval_id=None):
        rows=(self.approval.approved_for(owner,actor,selector,ident) if selector=='actionId'
              else self.active_approvals(owner,actor,selector,ident))
        if approval_id is not None:
            rows=[r for r in rows if r['requestId']==approval_id]
        if not rows:return None
        row=rows[0];params=row['request']['params'];job=job_checked(params['job'])
        sc.need(all(r['request']['params']['job']==job for r in rows),
                'RELEASE_HANDOFF_OUTCOME_UNCONFIRMED')
        audit=self.approval.historical(row['requestId'],owner,actor,job,params['admissionDigest'])
        return row,job,audit

    def protected_unused(self,owner,actor,result):
        """Check the exact previous action and bounded host proof."""
        sc.need(result['state']=='STOP_BEFORE_EFFECT' and result.get('stopReason')=='PROTECTED_UNUSED',
                'RELEASE_HANDOFF_ORIGINAL_ACTION_REQUIRED')
        context=result.get('contextBinding');proof=result.get('controllerOutcome')
        sc.need(type(context) is dict and type(proof) is dict and proof['state']=='STOP_BEFORE_EFFECT'
                and all(proof[k]==context[k] for k in ('attemptId','intentDigest','pairDigest')))
        sc.uuid_id(proof['attemptId'])
        for k in ('intentDigest','pairDigest','receiptDigest','archiveDigest'):sc.hex_id(proof[k],64)
        prior=self.original_approval(owner,actor,'actionId',result['actionId'],result['approvalId'])
        sc.need(prior is not None and prior[1]['releaseId']==result['releaseId']
                and sc.digest(prior[1])==result['jobDigest']
                and context['manifestDigest']==prior[1]['manifestDigest'],
                'RELEASE_HANDOFF_CONTEXT_CHANGED')
        return prior[1]

    def continue_held(self,token,csrf,body,env):
        """Explicit continuation of an already valid exact owner decision.
        Never a new ASK, never automatic after response loss. A fresh scoped
        session, positive HELD readback and current Core decision are
        mandatory; release still follows response exhaustion.
        """
        sc.fields(body,('job','approvalId'))
        job=job_checked(body['job']);ident=body['approvalId'];sc.uuid_id(ident)
        history=self.binding.history
        sc.need(history is not None and history.material(job)['intent']['schemaVersion']==2,
                'RELEASE_HANDOFF_ORIGINAL_ACTION_REQUIRED')
        owner,actor,admission,fingerprint=self.admission(token,csrf,job,approval_id=ident,history_states=('EXECUTED',))
        query={'service':'release','operation':'read_handoff','target':'fortis-approvals',
               'params':{'releaseId':job['releaseId']}}
        def scoped():
            return (self.base.core._policy(actor,query)=='ALLOW'
                    and self.binding.status_allowed(owner,actor,'releaseId',job['releaseId']) is True)
        sc.need(scoped(),'RELEASE_HANDOFF_STATUS_DENIED')
        result=self.receipt(self.binding.client.status_release(job['releaseId']),job)
        sc.need(result['state']=='HELD' and result['approvalId']==ident,'RELEASE_HANDOFF_ORIGINAL_ACTION_REQUIRED')
        audit=self.approval.current(ident,owner,actor,job,admission)
        def after_close():
            try:
                if not scoped() or self.admission(token,csrf,job,approval_id=ident,history_states=('EXECUTED',))!=(owner,actor,admission,fingerprint):
                    return
                if self.approval.current(ident,owner,actor,job,admission)!=audit:return
                prior=self.receipt(self.binding.client.status_release(job['releaseId']),job)
                if prior['state']!='HELD' or prior['approvalId']!=ident:return
                now=int(self.binding.clock())
                claims={'schemaVersion':1,'audience':AUDIENCE,'jobDigest':sc.digest(job),'owner':owner,'actor':actor,
                        'approvalId':ident,'admissionDigest':admission,'decisionDigest':audit,
                        'issuedAt':now,'expiresAt':now+60}
                self.receipt(self.binding.client.release(job,signed(claims,self.binding.proof_key,'continue-release')),job)
            except Exception:
                return # original status only; never retry the callback
        env[MARKER]=after_close
        return result

    def recover(self,token,csrf,body):
        # Only a fresh scoped owner session may request reconciliation.
        # This is not a new CHECK ASK; it cannot renew the launch proof.
        sc.fields(body,('releaseId','actionId','approvalId'))
        for k in body:sc.uuid_id(body[k])
        session=self.base.auth.session(token,csrf);owner=session['owner'];actor=self.access.owner(session)
        sc.need(not self.base.read_only_banner,'OWNER_OPERATION_WRITE_NOT_ENABLED')
        status=self.gate.effective_status()
        sc.need(status['phase']=='NORMAL' and not status['stateFreeze'],'RELEASE_MAINTENANCE')
        version=self.base.core.policy_version
        def scoped():
            return (self.base.core.policy_version==version and self.access.owner(self.base.auth.session(token,csrf))==actor
                    and all(self.base.core._policy(actor,{'service':'release','operation':'read_handoff',
                            'target':'fortis-approvals','params':{k:body[k]}})=='ALLOW'
                        and self.binding.status_allowed(owner,actor,k,body[k]) is True
                        for k in ('releaseId','actionId')))
        sc.need(scoped(),'RELEASE_HANDOFF_STATUS_DENIED')
        original=self.original_approval(owner,actor,'actionId',body['actionId'],body['approvalId'])
        sc.need(original is not None,'RELEASE_HANDOFF_OUTCOME_UNCONFIRMED')
        row,job,audit=original
        sc.need(job['releaseId']==body['releaseId'] and scoped()
                and (self.binding.retired_preparation is None or
                     self.binding.retired_preparation(owner,actor,job['actionId']) is None)
                and (self.binding.current_selection is None or self.binding.current_selection(owner,actor,job)),
                'RELEASE_HANDOFF_CHANGED')
        now=int(self.binding.clock())
        claims={'schemaVersion':1,'audience':AUDIENCE,'jobDigest':sc.digest(job),'owner':owner,'actor':actor,
                'approvalId':row['requestId'],'admissionDigest':row['request']['params']['admissionDigest'],
                'decisionDigest':audit,'issuedAt':now,'expiresAt':now+60}
        sc.need(callable(getattr(self.binding.client,'recover',None)),'RELEASE_HANDOFF_OUTCOME_UNCONFIRMED')
        return self.receipt(self.binding.client.recover(job,signed(claims,self.binding.proof_key,'recover')),job)

    def __call__(self,env,start):
        env.pop(MARKER,None)
        path=env.get('PATH_INFO','')
        if not (path in (PREFIX+'/begin',PREFIX+'/finish',PREFIX+'/recover',PREFIX+'/continue') or self.status_path(env)):
            return self.owner(env,start)
        reply=OwnerPortal._reply
        try:
            sc.need(env.get('HTTP_HOST')==self.base.host and not env.get('QUERY_STRING')
                    and not any(env.get(k) for k in ('HTTP_X_FORWARDED_HOST','HTTP_FORWARDED',
                        'HTTP_AUTHORIZATION','HTTP_PROXY_AUTHORIZATION','HTTP_X_HTTP_METHOD_OVERRIDE')),
                    'HOST_DENIED')
            token=self.base._cookie(env)
            if self.status_path(env):
                ident=path.rsplit('/',1)[1]
                selector='releaseId' if '/by-release/' in path or '/readiness/' in path else 'actionId'
                sc.need(UUID.fullmatch(ident) is not None)
                session=self.base.auth.session(token)
                actor=self.access.owner(session);owner=session['owner']
                request={'service':'release','operation':'read_handoff','target':'fortis-approvals',
                         'params':{selector:ident}}
                version=self.base.core.policy_version
                sc.need(self.base.core._policy(actor,request)=='ALLOW'
                        and self.binding.status_allowed(owner,actor,selector,ident) is True,
                        'RELEASE_HANDOFF_STATUS_DENIED')
                if '/readiness/' in path:
                    sc.need(self.binding.readiness is not None,'RELEASE_HANDOFF_NOT_READY')
                    result=self.binding.readiness(owner,actor,ident)
                    sc.fields(result,('releaseId','state','reason','job')+tuple(k for k in ('shellConflict','sourceWait') if k in result))
                    sc.need(result['releaseId']==ident and result['state'] in
                            ('READY_FOR_PREPARE','READY_FOR_CHECK','STOP'))
                    if result['state']=='READY_FOR_CHECK':
                        sc.need(job_checked(result['job'])['releaseId']==ident and result['reason'] is None)
                    else:sc.need(result['job'] is None)
                    sc.need(self.base.core.policy_version==version and
                            self.base.core._policy(actor,request)=='ALLOW' and
                            self.binding.status_allowed(owner,actor,selector,ident) is True and
                            self.access.owner(self.base.auth.session(token))==actor,'RELEASE_HANDOFF_STATUS_DENIED')
                    if result['state']=='READY_FOR_CHECK' and self.binding.history is not None and self.binding.history.portal_phases:
                        try:
                            result={**result,'phaseApproval':self.binding.history.phase_status(owner,actor,result['job'])}
                        except Denied as exc:
                            # This is an invalidated exact preparation, NOT a
                            # proof of unused host action or permission to retry.
                            if str(exc) not in ('RELEASE_CHECK_HISTORY_CHANGED','RELEASE_CHECK_HISTORY_PENDING','RELEASE_PHASE_APPROVAL_EXPIRED',
                                                'RELEASE_PHASE_APPROVAL_UNAVAILABLE'):raise
                            result={'releaseId':ident,'state':'STOP','reason':str(exc),'job':None}
                        sc.need(self.base.core.policy_version==version
                                and self.base.core._policy(actor,request)=='ALLOW'
                                and self.binding.status_allowed(owner,actor,selector,ident) is True,
                                'RELEASE_HANDOFF_STATUS_DENIED')
                    if result['state']=='READY_FOR_CHECK' and self.binding.history is not None:
                        job=result['job']
                        if self.binding.history.material(job)['intent']['schemaVersion']==2:
                            saved=self.binding.client.status_release(ident)
                            if saved.get('state')=='HELD':
                                prior=self.receipt(saved,job)
                                try:
                                    row=self.base.core._read(prior['approvalId'])
                                    admission=row['request']['params']['admissionDigest']
                                    self.approval.current(prior['approvalId'],owner,actor,job,admission)
                                except Denied:
                                    pass
                                else:
                                    result={**result,'heldContinuation':{'approvalId':prior['approvalId']}}
                    return reply(start,200,result)
                read=self.binding.client.status_release if selector=='releaseId' else self.binding.client.status
                result=read(ident)
                # Don't disclose unscoped host data, even on a trusted transport.
                sc.need(type(result) is dict and result.get(selector)==ident)
                unconfirmed=None
                if selector=='releaseId' and result.get('state')=='STOP_BEFORE_EFFECT':
                    approvals=self.active_approvals(owner,actor,selector,ident)
                    if approvals:
                        latest=approvals[0]
                        pending=job_checked(latest['request']['params']['job'])
                        if pending['actionId']!=result['actionId']:
                            # The previous STOP does not settle a newer
                            # approved but unconfirmed original assignment.
                            self.protected_unused(owner,actor,result)
                            unconfirmed=(pending['actionId'],latest['requestId'])
                            result={'releaseId':ident,'state':'NOT_FOUND'}
                if result.get('state')=='NOT_FOUND':
                    sc.fields(result,(selector,'state'))
                    retired=(self.binding.retired_preparation(owner,actor,ident)
                             if selector=='actionId' and self.binding.retired_preparation is not None else None)
                    if retired is not None:
                        old=retired['job']
                        result={'releaseId':old['releaseId'],'actionId':old['actionId'],'jobDigest':sc.digest(old),
                                'state':'PREPARATION_RETIRED','reason':retired['reason']}
                    elif self.active_approvals(owner,actor,selector,ident):
                        result={selector:ident,'state':'UNKNOWN'}
                        try:
                            if unconfirmed is not None:
                                original=self.original_approval(owner,actor,'actionId',*unconfirmed)
                            else:
                                original=self.original_approval(owner,actor,selector,ident)
                            row,job,_=original
                            result={'releaseId':job['releaseId'],'actionId':job['actionId'],
                                    'approvalId':row['requestId'],'jobDigest':sc.digest(job),'state':'UNKNOWN'}
                        except Exception:
                            pass # approval exists but cannot establish one exact original

                else:
                    extra=set(result)-set(RESULT_FIELDS)
                    sc.need(extra <= {'stopReason','contextBinding','controllerOutcome','recoveryRequested','replacementBinding','deliveryOutcome','deliveryRecovery'}
                            and ('contextBinding' in extra)==('controllerOutcome' in extra))
                    sc.fields(result,(*RESULT_FIELDS,*sorted(extra)))
                    if 'deliveryRecovery' in result:
                        sc.need(result['state']=='CHECK_SEALED' and result.get('deliveryOutcome',{}).get('pending') in
                                ('Apply','Backup','Promote') and result['deliveryRecovery'] in
                                ('WAIT_HOST_BUSY','ORIGINAL_READBACK_REQUIRED','PREDECESSOR_READBACK_REQUIRED',
                                 'ORIGINAL_RECOVERY_RECORD_UNCONFIRMED','ORIGINAL_RECOVERY_AVAILABLE'))
                    if 'recoveryRequested' in result:
                        sc.need(result['recoveryRequested'] is True and result['state'] in ('DISPATCHED','RECOVERY_REQUIRED'))

                    sc.uuid_id(result['releaseId']);sc.uuid_id(result['actionId']);sc.uuid_id(result['approvalId'])
                    sc.hex_id(result['jobDigest'],64)
                    sc.need(result['state'] in ('HELD','RELEASED','CLAIMED','DISPATCHED','RECOVERY_REQUIRED','STOP_BEFORE_EFFECT','CHECK_SEALED'))
                    if 'stopReason' in result:
                        sc.need(result['state']=='STOP_BEFORE_EFFECT' and result['stopReason'] in
                                ('ADMISSION_DENIED','APPROVAL_EXPIRED_UNUSED','WORKER_INTERRUPTED_BEFORE_LAUNCH',
                                 'PINS_OR_ADMISSION_CHANGED','LOCKED_EFFECT_DENIED','PROTECTED_UNUSED'))
                    if result['state']=='STOP_BEFORE_EFFECT' and result.get('stopReason')=='PROTECTED_UNUSED':
                        self.protected_unused(owner,actor,result)
                        # The proof is host-private protected stock evidence,
                        # not a new Registry receipt or an installed result.
                        result.pop('contextBinding')
                    elif result['state'] in ('DISPATCHED','RECOVERY_REQUIRED','CHECK_SEALED'):
                        original=self.controller_readback(owner,actor,result)
                        host=result.get('controllerOutcome',{'state':'UNKNOWN'})
                        context=result.get('contextBinding')
                        if context is not None and original.get('state')=='BEGIN_RECEIPTS_VERIFIED':
                            sc.need(all(original[k]==context[k] for k in ('attemptId','intentDigest','pairDigest')))
                        # A host result alone is never evidence for Installed.
                        # A CHECK seal is shown only when the protected original
                        # begin receipts and exact host seal binding agree.
                        if (result['state']=='CHECK_SEALED' and original.get('state')=='BEGIN_RECEIPTS_VERIFIED'
                                and type(context) is dict and type(host) is dict and host.get('state')=='CHECK_SEALED'
                                and all(host.get(k)==original[k] for k in ('attemptId','intentDigest','pairDigest'))):
                            sc.hex_id(host['receiptDigest'],64)
                            original={**original,'state':'CHECK_SEALED','checkReceiptDigest':host['receiptDigest']}
                        result={k:v for k,v in result.items() if k not in ('contextBinding','controllerOutcome','deliveryOutcome')}
                        delivery=original.pop('deliveryOutcome',None)
                        if delivery is not None:result['deliveryOutcome']=delivery
                        if original.get('state')=='UNKNOWN' and context is not None:
                            original={'state':'UNKNOWN','attemptId':context['attemptId']}
                        result['controllerOutcome']=original
                        if result['state']=='CHECK_SEALED' and original.get('state')!='CHECK_SEALED':
                            result['state']='DISPATCHED'
                    else:
                        result.pop('contextBinding',None);result.pop('controllerOutcome',None);result.pop('deliveryOutcome',None)
                sc.need(self.base.core.policy_version==version
                        and self.base.core._policy(actor,request)=='ALLOW'
                        and self.binding.status_allowed(owner,actor,selector,ident) is True
                        and self.access.owner(self.base.auth.session(token))==actor,
                        'RELEASE_HANDOFF_STATUS_DENIED')
                result.pop('replacementBinding',None) # internal protected linkage, not browser input
                if result.get('state')!='CHECK_SEALED' or not result.get('deliveryOutcome'):
                    result.pop('deliveryOutcome',None)
                    result.pop('deliveryRecovery',None)
                return reply(start,200,result)
            sc.need(env.get('REQUEST_METHOD')=='POST' and env.get('HTTP_ORIGIN')==self.base.origin,
                    'ORIGIN_DENIED')
            csrf=env.get('HTTP_X_FORTIS_CSRF');sc.need(bool(csrf),'CSRF_REQUIRED')
            body=self.base._json(env)
            if path.endswith('/recover'):
                return reply(start,200,self.recover(token,csrf,body))
            if path.endswith('/continue'):
                return reply(start,200,self.continue_held(token,csrf,body,env))
            phase=body.get('phase')
            extra=('phase',) if 'phase' in body else ()
            sc.fields(body,(('job',) if path.endswith('/begin') else
                      ('job','approvalId','fingerprint','ceremonyId','response'))+extra)
            job=job_checked(body['job'])
            beginning=path.endswith('/begin')
            if extra:sc.need(phase in ('Apply','Backup','Promote'),'RELEASE_PHASE_APPROVAL_UNAVAILABLE')
            owner,actor,admission_digest,fingerprint=self.admission(token,csrf,job,
                approval_id=None if beginning else body['approvalId'],
                history_states=(('ABSENT','PENDING') if phase else ('ABSENT','EXECUTED')) if beginning else ('PENDING',),
                phase=phase)
            condition=self.binding.history.condition(job,phase,owner) if phase else None
            def request_for(ident):
                return self.approval.request(ident,owner,actor,job,admission_digest,
                    phase=phase,attempt_id=condition['attemptId'] if condition else None,
                    credential_digest=condition['credentialDigest'] if condition else None)
            if beginning:
                # Never replace a lost/unknown handoff after re-login. A
                # positive HELD read permits fresh approval of the same job.
                query={'service':'release','operation':'read_handoff','target':'fortis-approvals',
                       'params':{'releaseId':job['releaseId']}}
                sc.need(self.base.core._policy(actor,query)=='ALLOW'
                        and self.binding.status_allowed(owner,actor,'releaseId',job['releaseId']) is True,
                        'RELEASE_HANDOFF_STATUS_DENIED')
                prior=self.binding.client.status_release(job['releaseId'])
                if prior=={'releaseId':job['releaseId'],'state':'NOT_FOUND'}:
                    sc.need(not self.active_approvals(owner,actor,'releaseId',job['releaseId']),
                            'RELEASE_HANDOFF_OUTCOME_UNCONFIRMED')
                elif prior.get('state')=='STOP_BEFORE_EFFECT' and prior.get('stopReason')=='PROTECTED_UNUSED':
                    old=self.protected_unused(owner,actor,prior)
                    approvals=self.active_approvals(owner,actor,'releaseId',job['releaseId'])
                    sc.need(approvals and approvals[0]['request']['params']['job']==old
                            and job['releaseId']==old['releaseId'] and job['actionId']!=old['actionId']
                            and job['sourceSha']==old['sourceSha'] and job['controllerSha256']==old['controllerSha256']
                            and job['manifestDigest']!=old['manifestDigest'],
                            'RELEASE_HANDOFF_ORIGINAL_ACTION_REQUIRED')
                    # readiness/admission above must resolve a fresh exact
                    # stock replacement, not a second click on the old DTO.
                else:
                    sc.need(self.receipt(prior,job)['state']=='HELD','RELEASE_HANDOFF_ORIGINAL_ACTION_REQUIRED')
                    if not phase and self.binding.history is not None and self.binding.history.material(job)['intent']['schemaVersion']==2:
                        try:
                            self.approval.current(prior['approvalId'],owner,actor,job,admission_digest)
                        except Denied:
                            pass
                        else:
                            raise Denied('RELEASE_HANDOFF_CONTINUE_REQUIRED')
                # An interrupted ceremony may be resumed only on the same
                # pending phase row. No second phase decision is appended.
                row=None
                if phase:
                    sc.need(prior=={'releaseId':job['releaseId'],'state':'NOT_FOUND'} or
                            prior.get('state')=='STOP_BEFORE_EFFECT' and prior.get('stopReason')=='PROTECTED_UNUSED',
                            'RELEASE_HANDOFF_ORIGINAL_ACTION_REQUIRED')
                    with self.base.core._db() as db:
                        db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                        exact=self.binding.history.verify(db,owner,actor,job,version=self.base.core.policy_version,
                                    states=('ABSENT','PENDING'),phase=phase)
                        if exact['state']=='PENDING':
                            ident=exact['approvalIds'][-1]
                            row=self.base.core._view(db.execute('SELECT * FROM requests WHERE id=?',(ident,)).fetchone())
                            sc.need(row['request']==request_for(ident) and self.base.core.clock()<row['expiresAt'],
                                    'RELEASE_APPROVAL_CHANGED')
                if row is None:
                    ident=str(uuid.uuid4())
                    row=self.base.core.submit(actor,request_for(ident))
                sc.need(row['state']=='PENDING','RELEASE_APPROVAL_CHANGED')
                result=self.base.auth.begin_decision(token,ident,row['fingerprint'],'approve')
                return reply(start,200,{**result,'approvalId':ident,'fingerprint':row['fingerprint']})
            ident=body['approvalId'];sc.uuid_id(ident)
            row=self.base.core._read(ident)
            sc.need(row['state']=='PENDING' and row['request']==request_for(ident) and row['actor']==actor
                and body['fingerprint']==row['fingerprint'],'RELEASE_HANDOFF_CHANGED')
            proof={'session':token,'ceremonyId':body['ceremonyId'],'response':body['response']}
            decided=self.base.core.owner_decide(ident,'approve',proof)
            sc.need(decided['state']=='EXECUTED' and decided['owner']==owner,'RELEASE_HANDOFF_OWNER_PROOF_REQUIRED')
            sc.need(self.admission(token,csrf,job,approval_id=ident,history_states=('EXECUTED',),phase=phase)==(owner,actor,admission_digest,fingerprint),
                    'RELEASE_HANDOFF_CHANGED')
            if phase:
                # A conditional phase receipt is never an Executor CHECK
                # accept/release and does not execute any phase.
                return reply(start,200,{'state':'AUTHORIZED','condition':condition,'approvalId':ident})
            decision_digest=self.approval.current(ident,owner,actor,job,admission_digest)
            now=int(self.binding.clock())
            claims={'schemaVersion':1,'audience':AUDIENCE,'jobDigest':sc.digest(job),'owner':owner,
                    'actor':actor,'approvalId':ident,'admissionDigest':admission_digest,
                    'decisionDigest':decision_digest,'issuedAt':now,'expiresAt':now+60}
            result=self.receipt(self.binding.client.accept(job,signed(claims,self.binding.proof_key,'accept')),job)
            if result['state']=='HELD':
                sc.need(result['approvalId']==claims['approvalId'],'RELEASE_HANDOFF_APPROVAL_CHANGED')
                def after_close():
                    # Response is already produced. Any ambiguity is resolved
                    # by status of this action, never an automatic second send.
                    try:
                        if int(self.binding.clock())>=claims['expiresAt']:
                            return
                        if self.admission(token,csrf,job,approval_id=ident,history_states=('EXECUTED',))!=(owner,actor,admission_digest,fingerprint):
                            return
                        if self.approval.current(ident,owner,actor,job,admission_digest)!=decision_digest:
                            return
                        self.receipt(self.binding.client.release(job,signed(claims,self.binding.proof_key,'release')),job)
                    except Exception:
                        # May already be released. The original status is
                        # authoritative; no retry or invented HELD result.
                        return
                env[MARKER]=after_close
            return reply(start,200,result)
        except Denied as exc:
            code=str(exc)
            public={'HOST_DENIED','OWNER_SESSION_REQUIRED','CSRF_REQUIRED','CSRF_DENIED',
                    'ORIGIN_DENIED','OWNER_OPERATION_WRITE_NOT_ENABLED','RELEASE_MAINTENANCE',
                    'MAINTENANCE_STATE_UNKNOWN','RELEASE_HANDOFF_INVALID',
                    'RELEASE_HANDOFF_POLICY_DENIED','RELEASE_HANDOFF_POLICY_CHANGED','RELEASE_HANDOFF_NOT_READY',
                    'RELEASE_HANDOFF_STATUS_DENIED','RELEASE_HANDOFF_CHANGED','RELEASE_HANDOFF_OUTCOME_UNCONFIRMED','RELEASE_HANDOFF_ORIGINAL_ACTION_REQUIRED','RELEASE_HANDOFF_CONTINUE_REQUIRED',
                    'RELEASE_HANDOFF_OWNER_PROOF_REQUIRED','RELEASE_HANDOFF_RECEIPT_INVALID',
                    'RELEASE_HANDOFF_APPROVAL_CHANGED','RELEASE_APPROVAL_CHANGED','RELEASE_APPROVAL_AUDIT_REQUIRED','RELEASE_CHECK_HISTORY_CHANGED','WEBAUTHN_USER_VERIFICATION_REQUIRED',
                    'WEBAUTHN_ASSERTION_FAILED','DECISION_BINDING_MISMATCH','RELEASE_PHASE_APPROVAL_UNAVAILABLE','RELEASE_PHASE_APPROVAL_EXPIRED'}
            return reply(start,403,{'error':code if code in public else 'RELEASE_HANDOFF_DENIED'})
        except (ApprovalError,ValueError,TypeError,KeyError,UnicodeError):
            return reply(start,400,{'error':'RELEASE_HANDOFF_INVALID'})
        except Exception:
            return reply(start,500,{'error':'RELEASE_HANDOFF_OUTCOME_UNCONFIRMED'})

    def controller_readback(self,owner,actor,row):
        if self.binding.readback is None:
            return {'state':'UNKNOWN'}
        try:
            from .ordinary_handoff_readback import recover_original_begin,recover_original_delivery
            resolved=self.binding.readback(owner,actor,dict(row))
            fields=('job','manifest','context','observedRunId')
            link=row.get('replacementBinding')
            fields=fields+('previous',) if link is not None else fields
            has_delivery='deliveryOutcome' in row
            sc.fields(resolved,fields+('delivery',) if has_delivery else fields)
            job=job_checked(resolved['job'])
            sc.need(job['releaseId']==row['releaseId'] and job['actionId']==row['actionId']
                    and sc.digest(job)==row['jobDigest'],'RELEASE_HANDOFF_CONTEXT_CHANGED')
            def query(subject,operation):
                return {'requestId':str(uuid.uuid4()),'service':'registry','operation':'get_operation',
                        'target':'fortis-approvals','reason':'Exact original release handoff readback',
                        'params':{'subject':subject,'operationId':operation}}
            # Each exact subject/operation read independently requires ALLOW.
            # Never preflight random IDs or turn a missing grant into ASK.
            def read_operation(subject,operation):
                return self.access.read(actor,query(subject,operation),allow_only=True)['data']['data']
            replacement=None
            if link is not None:
                # The predecessor must be read from its original scoped
                # Executor status; the resolver cannot supply a fake STOP.
                current=self.original_approval(owner,actor,'actionId',job['actionId'],row['approvalId'])
                sc.need(current is not None and current[1]==job,'RELEASE_HANDOFF_CONTEXT_CHANGED')
                prior_id=link['priorActionId'];sc.uuid_id(prior_id)
                query_prior={'service':'release','operation':'read_handoff','target':'fortis-approvals',
                             'params':{'actionId':prior_id}}
                version=self.base.core.policy_version
                def allowed():
                    return (self.base.core.policy_version==version
                            and self.base.core._policy(actor,query_prior)=='ALLOW'
                            and self.binding.status_allowed(owner,actor,'actionId',prior_id) is True)
                sc.need(allowed(),'RELEASE_HANDOFF_STATUS_DENIED')
                prior=self.binding.client.status(prior_id)
                old=self.protected_unused(owner,actor,prior)
                previous=resolved['previous']
                drift='retirementDigest' in link
                sc.fields(previous,('job','manifest','intent','archive')+(('acceptedRetirement',) if drift else ()))
                sc.need(previous['job']==old and allowed(),'RELEASE_HANDOFF_CONTEXT_CHANGED')
                if drift:
                    from .ordinary_material_publication import accepted_retirement_checked
                    marker=accepted_retirement_checked(previous,previous['acceptedRetirement'],self.binding.proof_key)
                    sc.need(sc.digest(marker)==link['retirementDigest']
                            and marker['proof']['archive']==previous['archive']
                            and all(prior.get(k)==v for k,v in marker['proof']['status'].items()),
                            'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED')
                replacement={'link':link,'previous':{**previous,'status':prior}}
            outcome=recover_original_begin(job,resolved['manifest'],resolved['context'],
                observed_run_id=resolved['observedRunId'],read_operation=read_operation,replacement=replacement)
            if link is not None:sc.need(allowed(),'RELEASE_HANDOFF_STATUS_DENIED')
            if has_delivery:
                sc.need(outcome['state']=='BEGIN_RECEIPTS_VERIFIED' and row['state']=='CHECK_SEALED',
                        'RELEASE_HANDOFF_DELIVERY_CHANGED')
                delivery=recover_original_delivery(resolved['context'],resolved['delivery'],
                    check_digest=row['controllerOutcome']['receiptDigest'],read_operation=read_operation)
                sc.need(delivery==row['deliveryOutcome'],'RELEASE_HANDOFF_DELIVERY_CHANGED')
                outcome['deliveryOutcome']=delivery
            return outcome
        except Exception:
            # Unknown or inaccessible protected evidence is not a new job.
            return {'state':'UNKNOWN'}

    def take_after_response(self,env):
        return env.pop(MARKER,None)


def compose_release_owner(base,owner,access,gate,classify,binding=None):
    """Existing successor composition calls this. Absent explicit trusted
    binding, behavior remains identical and there is no new owner route.
    """
    if binding is None:
        return MaintenanceIngress(owner,gate,classify=classify)
    release=ReleaseOwnerPortal(base,owner,access,gate,binding)
    def route(env):
        if release.status_path(env):
            return RouteAdmission(True)
        return classify(env)
    return MaintenanceIngress(release,gate,classify=route,after_response=release.take_after_response)
