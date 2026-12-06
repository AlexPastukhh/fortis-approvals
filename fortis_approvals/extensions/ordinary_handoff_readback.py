"""Exact original ordinary begin recovery, no host/Registry effect.

Only a trusted stock context loader (existing Read-Private ACL/path contract)
and an already verified local manifest resolver may supply these inputs.
The helper checks content identity, not Windows file provenance or admission.
The read callback must enforce the existing scoped ALLOW on BOTH subjects.
No public new READ operation, no current-phase or Installed assertion.
"""
from ..integrations.registry_contracts import maintenance_contract as mc
from ..integrations.registry_contracts import semantic_contract as sc

from ..integrations.registry_contracts.maintenance_contract import MANIFEST_FIELDS,launch_pins_digest,resolve_launch_context,job_checked

def _check_context(job,manifest,context,intent,resolved):
    sc.need(type(context) is dict and context.get('schema')=='fortis-successor-maintenance-check-v2'
            and context['intent']==intent,'RELEASE_HANDOFF_CONTEXT_INVALID')
    pair=mc.ordinary_pair_intent(intent);auth=intent['authorization'];checked=intent['compatibility']
    sc.need(context['intentDigest']==resolved['intentDigest']
            and ('handoffIntentDigest' not in context or context['handoffIntentDigest']==resolved['intentDigest'])
            and context['pairDigest']==resolved['pairDigest']
            and context['sourceRecordHash'].lower()==auth['sourceRecordDigest']==manifest['sourceRecordDigest']
            and context['targetNonce']==auth['targetNonce']==manifest['targetNonce']
            and auth['normalDigest']==manifest['normalDigest']
            and context['targetSourceSha']==job['sourceSha']
            and all(item['source']['sourceSha']==job['sourceSha'] for item in pair['items'].values())
            and pair['items']==manifest['items'] and pair['checkpoint']==manifest['checkpoint']
            and pair['artifacts']==manifest['artifacts']
            and pair['items']['gateway']['subject']['repository']==job['repository']
            and context['targetImageId']=='sha256:'+pair['artifacts']['gateway']
            and context['targetRegistryImage']=='sha256:'+pair['artifacts']['registry']
            and checked['gateway']['profileDigest']==manifest['gatewayProfileDigest']
            and checked['registry']['profileDigest']==manifest['registryProfileDigest'],
            'RELEASE_HANDOFF_CONTEXT_CHANGED')


def verify_replacement(job,manifest,intent,absence,*,link,previous):
    """Validate the exact protected predecessor, not a caller-chosen absence.

    previous is supplied by a trusted stock archive/manifest loader plus the
    independently scoped original Executor status. The Portal also checks
    the old Core decision. Neither this nor a manifest grants a launch.
    """
    sc.fields(link,('releaseId','actionId','jobDigest','priorActionId','priorJobDigest',
                    'priorAttemptId','priorReceiptDigest','priorArchiveDigest'))
    sc.fields(previous,('job','manifest','intent','archive','status'))
    old=job_checked(previous['job'])
    new=resolve_launch_context(job,manifest,intent)
    prior=resolve_launch_context(old,previous['manifest'],previous['intent'])
    status=previous['status'];archive=previous['archive']
    sc.fields(archive,('context','absence'))
    proof=archive['absence']
    sc.need(type(status) is dict and status['state']=='STOP_BEFORE_EFFECT'
            and status['stopReason']=='PROTECTED_UNUSED'
            and status['releaseId']==job['releaseId']==old['releaseId']==link['releaseId']
            and job['actionId']==link['actionId']!=old['actionId']==link['priorActionId']==status['actionId']
            and sc.digest(job)==link['jobDigest']
            and sc.digest(old)==link['priorJobDigest']==status['jobDigest']
            and old['sourceSha']==job['sourceSha'] and old['controllerSha256']==job['controllerSha256']
            and old['manifestDigest']!=job['manifestDigest']
            and prior['attemptId']==link['priorAttemptId']!=new['attemptId']
            and all(prior[k]==new[k] for k in ('sourceRunId','sourceRecordDigest','targetNonce'))
            and status['contextBinding']==prior
            and proof==absence and sc.digest(proof)==link['priorReceiptDigest']
            and sc.digest(archive)==link['priorArchiveDigest'],
            'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED')
    outcome=status['controllerOutcome']
    sc.fields(outcome,('state','attemptId','intentDigest','pairDigest','receiptDigest','archiveDigest'))
    sc.need(outcome['state']=='STOP_BEFORE_EFFECT'
            and all(outcome[k]==prior[k] for k in ('attemptId','intentDigest','pairDigest'))
            and outcome['receiptDigest']==link['priorReceiptDigest']
            and outcome['archiveDigest']==link['priorArchiveDigest']
            and proof['result']=='PROTECTED_PAIR_BEGIN_NOT_APPLIED'
            and proof['intentDigest']==prior['intentDigest']
            and proof['exactPredecessor'] is True and proof['revoked'] is True
            and proof['expired'] is True and proof['receipts'] is None
            and proof['checkpoint']==previous['manifest']['checkpoint']
            and proof['holdSnapshot']==previous['intent']['compatibility']['registry']['holdSnapshot'],
            'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED')
    old_context=archive['context']
    if old_context is not None:
        _check_context(old,previous['manifest'],old_context,previous['intent'],prior)
        sc.need(all(old_context[k] is None for k in ('begin','registryDigest','draining','payload')),
                'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED')
    pair=mc.begin_replacement({'intent':previous['intent'],'revoked':True},proof,intent,historical_only=True)
    sc.need(sc.digest(pair)==new['pairDigest']
            and previous['manifest']['artifacts']==manifest['artifacts']
            and previous['manifest']['items']==manifest['items']
            and previous['intent']['compatibility']['roots']==intent['compatibility']['roots']
            and all(previous['manifest'][k]==manifest[k] for k in ('gatewayProfileDigest','registryProfileDigest')),
            'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED')
    return new


def recover_original_begin(job,manifest,context,*,observed_run_id,read_operation,replacement=None):
    """Return original attempt and receipt digests, including lost begin ACK.

    A missing receipt is UNKNOWN, not permission to re-launch. A replacement
    intent needs explicit owner-authorized recovery, never silent rebinding.
    The manifest identity projection binds the remaining trusted launch pins
    by digest; this function is not the launch-pin resolver.
    """
    job=job_checked(job)
    sc.fields(manifest,MANIFEST_FIELDS)
    sc.need(type(manifest['schemaVersion']) is int and manifest['schemaVersion']==1
            and sc.digest(manifest)==job['manifestDigest']
            and manifest['sourceSha']==job['sourceSha']
            and manifest['controllerSha256']==job['controllerSha256'],
            'RELEASE_HANDOFF_MANIFEST_CHANGED')
    sc.hex_id(manifest['sourceRunId'],32)
    sc.need(observed_run_id==manifest['sourceRunId'],'RELEASE_HANDOFF_CONTEXT_PATH_CHANGED')
    for k in ('sourceRecordDigest','normalDigest','gatewayProfileDigest',
              'registryProfileDigest','launchPinsDigest'):
        sc.hex_id(manifest[k],64)
    sc.uuid_id(manifest['targetNonce'])
    sc.need(callable(read_operation))
    sc.need(type(context) is dict and context.get('schema')=='fortis-successor-maintenance-check-v2',
            'RELEASE_HANDOFF_CONTEXT_INVALID')
    sc.need('replacement' in context,'RELEASE_HANDOFF_CONTEXT_INVALID')
    intent=context['intent'];resolved=resolve_launch_context(job,manifest,intent);pair=mc.ordinary_pair_intent(intent)
    auth=intent['authorization']
    _check_context(job,manifest,context,intent,resolved)
    recorded_at=mc.ordinary_begin_recorded_at(intent,context.get('checkAuthorization'))
    if context['replacement'] is None and 'driftPredecessor' not in context:
        sc.need(replacement is None,'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED')
    else:
        sc.need(replacement is not None,'RELEASE_HANDOFF_REPLACEMENT_REQUIRES_OWNER')
        sc.fields(replacement,('link','previous'))
        if 'driftPredecessor' in context:
            link= replacement['link'];previous=replacement['previous'];marker=previous['acceptedRetirement']
            old=previous['job'];prior=resolve_launch_context(old,previous['manifest'],previous['intent'])
            sc.fields(link,('releaseId','actionId','jobDigest','priorActionId','priorJobDigest',
                            'priorAttemptId','priorReceiptDigest','priorArchiveDigest','retirementDigest'))
            sc.need(context['replacement'] is None and context['driftPredecessor']=={k:link[k] for k in
                    ('priorActionId','priorAttemptId','retirementDigest')}
                    and link['releaseId']==job['releaseId'] and link['actionId']==job['actionId']
                    and link['jobDigest']==sc.digest(job) and link['priorActionId']==old['actionId']
                    and link['priorJobDigest']==sc.digest(old) and link['priorAttemptId']==prior['attemptId']
                    and link['retirementDigest']==sc.digest(marker)
                    and link['priorArchiveDigest']==sc.digest(previous['archive'])
                    and link['priorReceiptDigest']==sc.digest(previous['archive']['absence'])
                    and marker['proof']['archive']==previous['archive']
                    and all(previous['status'].get(k)==v for k,v in marker['proof']['status'].items())
                    and intent['normal']==previous['intent']['normal']
                    and resolved['sourceRunId']==prior['sourceRunId']
                    and resolved['sourceRecordDigest']==prior['sourceRecordDigest']
                    and resolved['targetNonce']!=prior['targetNonce'] and resolved['attemptId']!=prior['attemptId'],
                    'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED')
            mc.protected_unused_absence(marker['readback'],previous['intent'])
            mc.protected_unused_absence(previous['archive']['absence'],previous['intent'])
        else:
            sc.need(verify_replacement(job,manifest,intent,context['replacement'],**replacement)==resolved,
                    'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED')
        # A conflicting receipt on either exact old operation invalidates
        # the historical STOP. Absence alone is never the STOP proof.
        old_pair=mc.ordinary_pair_intent(replacement['previous']['intent'])
        for req in mc.paired_begin_requests(old_pair,job['repository'],actor='owner-release-controller'):
            data=read_operation(req['params']['subject'],req['operationId'])
            sc.fields(data,('found','receipt'))
            sc.need(data['found'] is False and data['receipt'] is None,
                    'RELEASE_HANDOFF_REPLACEMENT_RECEIPT_CONFLICT')
    result={'releaseId':job['releaseId'],'actionId':job['actionId'],'jobDigest':sc.digest(job),
            'attemptId':pair['attemptId'],'intentDigest':context['intentDigest'],
            'pairDigest':context['pairDigest']}
    expected=mc.paired_begin_requests(pair,job['repository'],actor='owner-release-controller')
    receipts=[]
    for req in expected:
        # Exact scoped original IDs; no history scan or mutable Desired lookup.
        data=read_operation(req['params']['subject'],req['operationId'])
        sc.fields(data,('found','receipt'))
        sc.need(type(data['found']) is bool)
        if not data['found']:
            sc.need(data['receipt'] is None,'RELEASE_HANDOFF_RECEIPT_CHANGED')
            return {**result,'state':'UNKNOWN','receipts':None}
        r=data['receipt']
        sc.fields(r,('schemaVersion','instanceId','operationId','eventKind','subject',
                     'snapshotRevision','targetRevision','eventDigest','requestDigest','recordedAt',
                     'integrityModel','technicalInstallationVerified'))
        sc.need(r['schemaVersion']==4 and r['instanceId']==intent['normal']['registryInstanceId']
                and r['operationId']==req['operationId'] and r['subject']==req['params']['subject']
                and r['eventKind']==req['kind'] and r['requestDigest']==sc.digest(req)
                and r['recordedAt']==recorded_at
                and r['technicalInstallationVerified'] is False
                and r['integrityModel']=='LOCAL_EVENT_CHAIN_ONLY',
                'RELEASE_HANDOFF_RECEIPT_CHANGED')
        sc.hex_id(r['eventDigest'],64)
        sc.revision(r['snapshotRevision']);sc.revision(r['targetRevision'])
        receipts.append(r)
    # Journal receipts count release events only; the projected checkpoint
    # also counts independent source registrations. Do not mix revisions.
    base_revision=pair['checkpoint']['snapshotRevision']-pair['checkpoint']['sourceRevision']
    sc.need([r['snapshotRevision'] for r in receipts]==[base_revision+1,base_revision+2]
            and all(r['targetRevision']==req['params']['expected']['targetRevision']+1
                    for r,req in zip(receipts,expected)),'RELEASE_HANDOFF_RECEIPT_CHANGED')
    saved=context['begin']
    if saved is not None:
        sc.need(saved['result']=='PROTECTED_PAIR_BEGIN_READBACK_ONLY'
                and saved['intentDigest']==context['intentDigest'] and saved['pair']==pair
                and saved['receipts']==receipts and saved['registryDigest']==sc.digest(saved['holdSnapshot'])
                and saved['registryDigest']==context['registryDigest']
                and saved['draining']==context['draining']==mc.paired_draining_record(
                    intent['normal'],pair,receipts,saved['holdSnapshot'],
                    target_generation=auth['targetGeneration'],recorded_at=recorded_at),
                'RELEASE_HANDOFF_RECEIPT_CHANGED')
    # Historical begin proof, not current interlock phase, CHECK_SEALED or NORMAL.
    return {**result,'state':'BEGIN_RECEIPTS_VERIFIED','receipts':[
        {'subject':r['subject'],'operationId':r['operationId'],'receiptDigest':sc.digest(r)}
        for r in receipts]}

def recover_original_delivery(context,delivery,*,check_digest,read_operation):
    """Only historical positive delivery evidence, independently scoped.

    Validate the original paired completion, not the current mutable Desired
    or a new journal write. A pending phase is never a retry permission.
    """
    from ..integrations.registry_contracts.maintenance_evidence import (
        paired_normal_record,paired_completion_params,paired_observation_id)
    extra=tuple(k for k in ('declined','gate','unused','returned') if k in delivery)
    sc.need(len(extra)<=1,'RELEASE_HANDOFF_DELIVERY_CHANGED')
    sc.fields(delivery,('confirmed','pending',*extra))
    phases=('CHECK_SEALED','STAGED_TARGET_FROZEN','BACKUP_FROZEN','NORMAL')
    actions=('Apply','Backup','Promote')
    rows=delivery['confirmed'];pending=delivery['pending']
    sc.need(type(rows) is list and 1<=len(rows)<=4
            and (pending is None or (len(rows)<4 and pending==actions[len(rows)-1])),
            'RELEASE_HANDOFF_DELIVERY_CHANGED')
    pair=mc.ordinary_pair_intent(context['intent'])
    attempt=pair['attemptId']
    for i,row in enumerate(rows):
        sc.fields(row,('phase','attemptId','checkDigest','recordDigest','backupDigest','completion'))
        sc.need(row['phase']==phases[i] and row['attemptId']==attempt and row['checkDigest']==check_digest,
                'RELEASE_HANDOFF_DELIVERY_CHANGED')
        sc.hex_id(row['recordDigest'],64)
        if i==0:sc.need(row['recordDigest']==check_digest,'RELEASE_HANDOFF_DELIVERY_CHANGED')
        if i>=2:
            sc.hex_id(row['backupDigest'],64)
            sc.need(row['recordDigest']==rows[1]['recordDigest'],'RELEASE_HANDOFF_DELIVERY_CHANGED')
        else:sc.need(row['backupDigest'] is None,'RELEASE_HANDOFF_DELIVERY_CHANGED')
        if i!=3:sc.need(row['completion'] is None,'RELEASE_HANDOFF_DELIVERY_CHANGED')
    last=rows[-1];completion=last['completion']
    summary={'phase':last['phase'],'attemptId':attempt,'pending':pending,
             'recordDigest':last['recordDigest'],'completionDigest':None}
    if 'gate' in delivery:
        sc.need(pending is not None,'RELEASE_HANDOFF_DELIVERY_CHANGED')
        sc.uuid_id(delivery['gate'])
    if 'unused' in delivery:
        sc.need(pending is None and len(rows)<4 and delivery['unused']=={
            'state':'UNUSED_BEFORE_EFFECT','action':actions[len(rows)-1],
            'predecessor':last},'RELEASE_HANDOFF_DELIVERY_CHANGED')
        summary['unused']=delivery['unused']['action']
    if 'declined' in delivery:
        sc.need(pending is None and len(rows)<4 and delivery['declined']=={
            'state':'DECLINED_BEFORE_EFFECT','action':actions[len(rows)-1],
            'predecessor':last},'RELEASE_HANDOFF_DELIVERY_CHANGED')
        summary['declined']=delivery['declined']['action']
    if 'returned' in delivery:
        r=delivery['returned']
        sc.fields(r,('phase','attemptId','checkDigest','recordDigest','publication','holdSnapshot','checkpoint'))
        sc.hex_id(r['recordDigest'],64)
        pub=r['publication']
        sc.fields(pub,('schema','state','sourceRecordHash','record','digest',
                       'registryDigest','previous','previousRegistryDigest'))
        record=mc.validate_record(pub['record'])
        prior=mc.validate_record(pub['previous'])
        holds=mc.hold_snapshot(r['holdSnapshot'])
        sc.need(len(rows)==1 and pending is None and r['phase']=='RETURNED_RECOVERY_HOLD'
                and r['attemptId']==attempt and r['checkDigest']==check_digest
                and pub['schema']=='fortis-successor-maintenance-publication-v2'
                and pub['state']=='Committed'
                and pub['sourceRecordHash'].lower()==context['intent']['authorization']['sourceRecordDigest']
                and pub['digest']==sc.digest(record)
                and record['phase']=='RECOVERY_HOLD'
                and record['generation']==context['intent']['normal']['generation']
                and record['attempt']==context['begin']['draining']['attempt']
                and prior['phase'] in ('CHECK_SEALED','APPLY_STOP','STAGED_TARGET_FROZEN')
                and mc.validate_transition(prior,record)==record
                and holds==context['begin']['holdSnapshot']
                and mc.matching_holds(holds['holds'],record['attempt'])
                and pub['previousRegistryDigest']==pub['registryDigest']==sc.digest(holds)
                and r['checkpoint']==context['begin']['checkpoint'],
                'RELEASE_HANDOFF_DELIVERY_CHANGED')
        summary.update(phase=r['phase'],recordDigest=r['recordDigest'],
                       holdDigest=pub['registryDigest'],installed=False)
        return summary
    if last['phase']!='NORMAL':return summary
    sc.fields(completion,('pending','evidence','readback','normal'))
    sc.need(last['backupDigest']==rows[2]['backupDigest'],'RELEASE_HANDOFF_DELIVERY_CHANGED')
    proof=completion['evidence'];readback=completion['readback'];record=completion['pending']
    sc.need(paired_normal_record(record,pair,proof,readback)==completion['normal'],
            'RELEASE_HANDOFF_DELIVERY_CHANGED')
    # Historical verification at the recorded observation time, never an
    # extension of the short-lived authorization for a new effect.
    now=max(v['observedAt'] for v in proof['observations'].values())
    params=paired_completion_params(record,pair,context['begin']['holdSnapshot'],proof,now=now)
    base=pair['checkpoint']['snapshotRevision']-pair['checkpoint']['sourceRevision']
    for i,role in enumerate(('registry','gateway')):
        ctrl=proof['controllers'][role]
        sc.need(ctrl['applyRecordDigest']==last['recordDigest']
                and ctrl['backupRecordDigest']==last['backupDigest'],'RELEASE_HANDOFF_DELIVERY_CHANGED')
        p=params[role]
        common={'actor':'owner-release-controller','assertionSource':'PROTECTED_CONTROLLER',
                'parentRequestId':None,'profileDigest':pair['checkpoint']['profileDigest']}
        observe={'operationId':paired_observation_id(attempt,role),'kind':'TECHNICAL_OBSERVATION_ACCEPTED',
                 **common,'params':p}
        close={'operationId':mc.paired_operation_id(attempt,role,closing=True),'kind':'PROTECTED_PAIRED_CLOSE',
               **common,'params':{**{k:v for k,v in p.items() if k!='coveredRecordIds'},
                                  'expected':{**p['expected'],'targetRevision':p['expected']['targetRevision']+1}},
               'pair':pair}
        for req,expected,revision in ((observe,readback['observationReceipts'][role],base+3+i),
                                       (close,readback['closeReceipts'][i],base+5+i)):
            actual=read_operation(p['subject'],req['operationId'])
            sc.fields(actual,('found','receipt'))
            sc.need(actual['found'] is True and actual['receipt']==expected
                    and expected['requestDigest']==sc.digest(req)
                    and expected['snapshotRevision']==revision
                    and expected['schemaVersion']==4
                    and expected['integrityModel']=='LOCAL_EVENT_CHAIN_ONLY',
                    'RELEASE_HANDOFF_COMPLETION_RECEIPT_UNKNOWN')
    summary['completionDigest']=sc.digest(readback)
    return summary
