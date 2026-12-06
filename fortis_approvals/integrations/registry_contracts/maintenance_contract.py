"""Pure controller interlock contract. No host writer or live admission.

Pins and evidence must come from the independently protected controller;
this module validates structure, identity and transitions, not provenance.
"""
import re
from . import semantic_contract as sc

PHASES = ('NORMAL','DRAINING','FROZEN_BEFORE_CHECK','CHECK_SEALED',
          'APPLY_STOP','STAGED_TARGET_FROZEN','BACKUP_FROZEN','PROMOTE_FROZEN',
          'COMPLETION_PENDING','RECOVERY_HOLD')
_NEXT = {
    'NORMAL': {'DRAINING'},
    'DRAINING': {'FROZEN_BEFORE_CHECK','RECOVERY_HOLD'},
    'FROZEN_BEFORE_CHECK': {'CHECK_SEALED','RECOVERY_HOLD'},
    'CHECK_SEALED': {'APPLY_STOP','RECOVERY_HOLD'},
    'APPLY_STOP': {'STAGED_TARGET_FROZEN','RECOVERY_HOLD'},
    'STAGED_TARGET_FROZEN': {'BACKUP_FROZEN','RECOVERY_HOLD'},
    'BACKUP_FROZEN': {'PROMOTE_FROZEN','RECOVERY_HOLD'},
    'PROMOTE_FROZEN': {'COMPLETION_PENDING','RECOVERY_HOLD'},
    'COMPLETION_PENDING': {'NORMAL','RECOVERY_HOLD'},
    'RECOVERY_HOLD': {'COMPLETION_PENDING'},
}


def paired_subjects(repository):
    from .transition_contract import REPOSITORY
    sc.need(repository==REPOSITORY,'MAINTENANCE_PAIRED_SCOPE')
    return {role:{'repository':repository,'targetId':target,'environment':env}
            for role,target,env in (('gateway','fortis-gateway','production'),
                                    ('registry','fortis-registry-pilot','non-production'))}


def paired_operation_id(attempt_id, role, *, closing=False):
    import uuid
    sc.uuid_id(attempt_id)
    sc.need(role in ('gateway','registry') and type(closing) is bool,'MAINTENANCE_PAIRED_SCOPE')
    if closing:
        return str(uuid.uuid5(uuid.UUID(attempt_id),role+'-paired-close-v1'))
    return attempt_id if role=='gateway' else str(uuid.uuid5(uuid.UUID(attempt_id),'registry-paired-begin-v1'))


def paired_begin(value, repository):
    """Exact two-target controller intent, not a public group or proof issuer."""
    sc.fields(value,('schemaVersion','attemptId','checkpoint','items','artifacts',
                     'controllerReceiptDigest','compatibilityReadbackDigest'))
    sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==1)
    sc.uuid_id(value['attemptId'])
    checkpoint=value['checkpoint']
    sc.fields(checkpoint,('sourceRevision','sourceCursor','snapshotRevision','eventDigest','profileDigest'))
    sc.revision(checkpoint['sourceRevision']);sc.revision(checkpoint['snapshotRevision'])
    sc.hex_id(checkpoint['sourceCursor'],40)
    for k in ('eventDigest','profileDigest'):sc.hex_id(checkpoint[k],64)
    sc.need(checkpoint['sourceRevision']>0 and checkpoint['snapshotRevision']>=checkpoint['sourceRevision'])
    roles=paired_subjects(repository)
    sc.fields(value['items'],roles);sc.fields(value['artifacts'],roles)
    for role,subject in roles.items():
        item=value['items'][role]
        sc.begin_item(item)
        sc.hex_id(value['artifacts'][role],64)
        sc.need(item['subject']==subject and item['source']['artifactSha256'] in
                (None,value['artifacts'][role]),'MAINTENANCE_PAIRED_SCOPE')
    a,b=(value['items'][role]['source'] for role in ('gateway','registry'))
    sc.need(all(a[k]==b[k] for k in ('sourceSha','catalogCommitSha','catalogSha256')),
            'MAINTENANCE_PAIRED_SOURCE_CHANGED')
    for k in ('controllerReceiptDigest','compatibilityReadbackDigest'):sc.hex_id(value[k],64)
    sc.need(value['controllerReceiptDigest']!=value['compatibilityReadbackDigest'])
    return sc.loads_strict(sc.canonical(value))


def paired_begin_requests(value, repository, *, actor):
    """Canonical requests whose digests identify the two original receipts.

    Shared by Registry writer and exact recovery verifier; not a write or an
    authority grant. The caller still validates actor/host admission.
    """
    pair=paired_begin(value,repository)
    return [{'operationId':paired_operation_id(pair['attemptId'],role),
             'kind':'PROTECTED_PAIRED_BEGIN','actor':actor,
             'assertionSource':'PROTECTED_CONTROLLER','parentRequestId':None,
             'profileDigest':pair['checkpoint']['profileDigest'],
             'params':pair['items'][role],'pair':pair}
            for role in ('registry','gateway')]


def validate_record(value):
    sc.fields(value, ('schemaVersion','registryInstanceId','scopeDigest','sequence',
                      'previousDigest','phase','generation','attempt','proofDigest'))
    sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==1)
    sc.uuid_id(value['registryInstanceId'])
    sc.hex_id(value['scopeDigest'],64)
    sc.revision(value['sequence'])
    sc.hex_id(value['generation'],64)
    sc.need(type(value['phase']) is str and value['phase'] in PHASES)
    if value['sequence']==0:
        sc.need(value['phase']=='NORMAL' and value['previousDigest'] is None
                and value['attempt'] is None and value['proofDigest'] is None)
    else:
        sc.hex_id(value['previousDigest'],64)
        sc.hex_id(value['proofDigest'],64)
        attempt=value['attempt']
        sc.fields(attempt,('attemptId','subject','source','restrictionDigest',
                           'sourceGeneration','targetGeneration'))
        sc.uuid_id(attempt['attemptId'])
        sc.subject(attempt['subject'])
        sc.source(attempt['source'])
        for k in ('restrictionDigest','sourceGeneration','targetGeneration'):
            sc.hex_id(attempt[k],64)
        sc.need(value['generation'] in (attempt['sourceGeneration'],attempt['targetGeneration']))
        if value['phase'] in ('DRAINING','FROZEN_BEFORE_CHECK','CHECK_SEALED','APPLY_STOP'):
            sc.need(value['generation']==attempt['sourceGeneration'])
        if value['phase'] in ('STAGED_TARGET_FROZEN','BACKUP_FROZEN','PROMOTE_FROZEN'):
            sc.need(value['generation']==attempt['targetGeneration'])
    return sc.loads_strict(sc.canonical(value))


def validate_transition(before, after, *, cancellation=None):
    a,b=validate_record(before),validate_record(after)
    # Keep the old record/projection schema. In particular an original #298
    # reader can restart under the new NORMAL, without understanding a new
    # phase or accepting a generic frozen->NORMAL transition.
    if cancellation is not None:
        sc.need(b==expanding_cancel_record(a,cancellation),
                'MAINTENANCE_EXPANDING_CANCEL_CHANGED')
        return b
    sc.need(b['sequence']==a['sequence']+1 and b['previousDigest']==sc.digest(a)
            and b['registryInstanceId']==a['registryInstanceId']
            and b['scopeDigest']==a['scopeDigest'] and b['phase'] in _NEXT[a['phase']],
            'MAINTENANCE_TRANSITION_INVALID')
    if a['phase']=='NORMAL':
        sc.need(b['attempt']['sourceGeneration']==a['generation']
                and (a['attempt'] is None or b['attempt']['attemptId']!=a['attempt']['attemptId']),
                'MAINTENANCE_ATTEMPT_CHANGED')
    else:
        sc.need(a['attempt']==b['attempt'],'MAINTENANCE_ATTEMPT_CHANGED')
        if b['phase'] not in ('STAGED_TARGET_FROZEN','RECOVERY_HOLD','COMPLETION_PENDING'):
            sc.need(a['generation']==b['generation'],'MAINTENANCE_GENERATION_CHANGED')
        if b['phase']=='RECOVERY_HOLD' and b['generation']==b['attempt']['targetGeneration']:
            sc.need(a['phase']=='COMPLETION_PENDING' and a['generation']==b['generation'],
                    'MAINTENANCE_GENERATION_CHANGED')
        if b['phase']=='COMPLETION_PENDING' and (a['phase']=='PROMOTE_FROZEN' or
                (a['phase']=='RECOVERY_HOLD' and a['generation']==a['attempt']['targetGeneration'])):
            sc.need(b['generation']==a['generation'],'MAINTENANCE_GENERATION_CHANGED')
    return b


def latest_projection(record, *, committed, registry_digest):
    """Projection of an independently durable controller publication.

    This is not a second authority or a signature. The controller must keep
    its protected host anchor outside rollback volumes, and publish this
    projection on a distinct fixed mount. Pending never admits a runtime.
    """
    rec=validate_record(record)
    sc.need(type(committed) is bool)
    if rec['phase']=='NORMAL':
        sc.need(registry_digest is None,'MAINTENANCE_LATEST_PIN_INVALID')
    else:
        sc.hex_id(registry_digest,64)
    return {'schemaVersion':1,'state':'Committed' if committed else 'Pending',
            'instanceId':rec['registryInstanceId'],'scopeDigest':rec['scopeDigest'],
            'sequence':rec['sequence'],'generation':rec['generation'],
            'phase':rec['phase'],'interlockDigest':sc.digest(rec),'registryDigest':registry_digest}


def context_fence_projection(record, fence):
    """Durable pre-context exclusion, not a maintenance phase or begin intent.

    Reuse the independent latest-pin record. Older readers reject Pending;
    only explicit passive readers may inspect this exact NORMAL fence.
    """
    rec=validate_record(record)
    sc.need(rec['phase']=='NORMAL','MAINTENANCE_CONTEXT_FENCE_PHASE')
    sc.fields(fence,('schemaVersion','releaseId','actionId','approvalId','jobDigest',
                    'admissionDigest','decisionDigest','owner','actor','intentDigest',
                    'pairDigest','contextDigest','issuedAt','expiresAt'))
    sc.need(type(fence['schemaVersion']) is int and fence['schemaVersion'] in (1,2)
            and type(fence['issuedAt']) is int and type(fence['expiresAt']) is int
            and 0<fence['expiresAt']-fence['issuedAt']<=(300 if fence['schemaVersion']==2 else 60)
            and type(fence['owner']) is str and 0<len(fence['owner'])<=128,
            'MAINTENANCE_CONTEXT_FENCE_INVALID')
    sc.name(fence['actor'])
    for k in ('releaseId','actionId','approvalId'):sc.uuid_id(fence[k])
    for k in ('jobDigest','admissionDigest','decisionDigest','intentDigest',
              'pairDigest','contextDigest'):sc.hex_id(fence[k],64)
    return {**latest_projection(rec,committed=False,registry_digest=None),
            'contextFence':sc.loads_strict(sc.canonical(fence))}


def bind_latest_projection(value, record):
    sc.fields(value,('schemaVersion','state','instanceId','scopeDigest','sequence','generation',
                     'phase','interlockDigest','registryDigest'))
    sc.revision(value['sequence'])
    sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==1
            and value['state']=='Committed'
            and value==latest_projection(record,committed=True,registry_digest=value['registryDigest']),
            'MAINTENANCE_LATEST_PIN_CHANGED')
    return value


def matching_holds(holds, attempt):
    """Exactly the ordinary single hold or the closed authenticated pair.

    Pair digest is part of the gateway hold restriction pin. Neither
    arbitrary additional holds nor a lone surviving pair member qualify.
    """
    if attempt is None:return False
    matches=[h for h in holds if h['stateFreeze'] and all(h[k]==attempt[k] for k in
                ('attemptId','subject','source','restrictionDigest'))]
    if len(matches)!=1:return False
    selected=matches[0]
    if 'pairId' not in selected:return len(holds)==1
    if len(holds)!=2 or selected['pairId']!=attempt['attemptId']:return False
    peer=next(h for h in holds if h is not selected)
    subjects=paired_subjects(attempt['subject']['repository'])
    return (selected['subject']==subjects['gateway'] and peer['subject']==subjects['registry']
            and peer.get('pairId')==selected['pairId'] and peer.get('pairDigest')==selected['pairDigest']
            and peer['attemptId']==paired_operation_id(selected['pairId'],'registry')
            and peer['stateFreeze'] and all(peer['source'][k]==selected['source'][k] for k in
                    ('sourceSha','catalogCommitSha','catalogSha256')))


def latest_startup(record, projection, holds):
    """Shared receiver proof against the independent current phase pin.

    This permits passive restart at the exact receiver phase only; it is not
    activation, compatibility verification or permission to write.
    """
    record=validate_record(record)
    bind_latest_projection(projection,record)
    phase=record['phase']
    if phase=='NORMAL':
        sc.need(not any(h['stateFreeze'] for h in holds['holds']),
                'MAINTENANCE_STARTUP_HANDOFF_REQUIRED')
    else:
        sc.need(phase in ('STAGED_TARGET_FROZEN','BACKUP_FROZEN','PROMOTE_FROZEN',
                         'COMPLETION_PENDING','RECOVERY_HOLD')
                and (phase!='RECOVERY_HOLD' or record['generation']==record['attempt']['sourceGeneration']
                     or (record['generation']==record['attempt']['targetGeneration']
                         and len(holds['holds'])==2 and all(h.get('pairDigest') for h in holds['holds']))),
                'MAINTENANCE_STARTUP_HANDOFF_REQUIRED')
        sc.need(sc.digest(holds)==projection['registryDigest'] and matching_holds(holds['holds'],record['attempt']),
                'MAINTENANCE_STARTUP_HOLD_CHANGED')
    return record


def startup_handoff(value):
    sc.fields(value,('role','attemptId','restrictionDigest','interlockDigest','registryDigest'))
    sc.need(value['role'] in ('staged_target','return_source'),'MAINTENANCE_STARTUP_HANDOFF_INVALID')
    sc.uuid_id(value['attemptId'])
    for field in ('restrictionDigest','interlockDigest','registryDigest'):
        sc.hex_id(value[field],64)
    return sc.loads_strict(sc.canonical(value))


def bind_startup_handoff(value,record):
    handoff=startup_handoff(value)
    current=validate_record(record)
    phase,generation=(('STAGED_TARGET_FROZEN','targetGeneration') if handoff['role']=='staged_target'
                      else ('RECOVERY_HOLD','sourceGeneration'))
    attempt=current['attempt']
    sc.need(current['phase']==phase and current['generation']==attempt[generation]
            and attempt['sourceGeneration']!=attempt['targetGeneration']
            and attempt['attemptId']==handoff['attemptId']
            and attempt['restrictionDigest']==handoff['restrictionDigest']
            and sc.digest(current)==handoff['interlockDigest'],
            'MAINTENANCE_STARTUP_HANDOFF_CHANGED')
    return current


def bind_record(value, *, instance_id, scope_digest, generation, expected_digest):
    record=validate_record(value)
    sc.hex_id(expected_digest,64)
    sc.need(record['registryInstanceId']==instance_id and record['scopeDigest']==scope_digest
            and record['generation']==generation and sc.digest(record)==expected_digest,
            'MAINTENANCE_INTERLOCK_MISMATCH')
    return record


def bootstrap_compatibility_digest(checked):
    sc.fields(checked,('gateway','registry','artifacts'))
    gateway,registry=checked['gateway'],checked['registry']
    sc.fields(registry,('result','profileDigest','binding','checkpoint','items','sourceMigrationReceipt','review'))
    review=registry['review']
    postmerge=review.get('reviewSchemaVersion')==5
    continuation=review.get('reviewSchemaVersion') in (3,4,5)
    delivery_fields=('deliveryProofDigest','deliveryWitnessDigest','deliverySourceSha')
    sc.fields(gateway,('result','profileDigest','sourceDigest','releaseNonce','incumbentProfileDigest','companion','binding')
              + (delivery_fields if continuation else ()))
    sc.fields(checked['artifacts'],('gateway','registry'))
    for v in checked['artifacts'].values():sc.hex_id(v,64)
    sc.need(gateway['result']=='BOOTSTRAP_GATEWAY_MATERIAL_ONLY'
            and registry['result']=='BOOTSTRAP_REGISTRY_MATERIAL_ONLY'
            and gateway['binding']==registry['binding'],
            'SOURCE_BOOTSTRAP_PAIR_COMPATIBILITY_CHANGED')
    if continuation:
        for k in delivery_fields:
            sc.hex_id(review[k],40 if k=='deliverySourceSha' else 64)
            sc.need(gateway[k]==review[k],'SOURCE_BOOTSTRAP_PAIR_COMPATIBILITY_CHANGED')
        sc.need(gateway['companion']['authorityWitnessDigest']==review['deliveryWitnessDigest']
                and registry['checkpoint']['sourceCursor']==review['deliverySourceSha']
                and registry['sourceMigrationReceipt']['sourceCursor']==review['deliverySourceSha']
                and registry['sourceMigrationReceipt']['kind']==('BOOTSTRAP_POSTMERGE' if postmerge else
                    'BOOTSTRAP_AUTHORITY_REBIND' if review['reviewSchemaVersion']==4 else 'BOOTSTRAP_DELIVERY_CORRECTION')
                and (review['reviewSchemaVersion']!=4 or registry['checkpoint']['sourceRevision']==registry['sourceMigrationReceipt']['sourceRevision']==7)
                and (not postmerge or (type(review['terminalRevision']) is int
                    and 7<=review['terminalRevision']<=64
                    and registry['checkpoint']['sourceRevision']==registry['sourceMigrationReceipt']['sourceRevision']==review['terminalRevision']
                    and review['authorityWitnessDigest']==review['deliveryWitnessDigest'])),
                'SOURCE_BOOTSTRAP_PAIR_COMPATIBILITY_CHANGED')
    else:
        sc.need(gateway['companion']['authorityWitnessDigest']==review['authorityWitnessDigest'],
                'SOURCE_BOOTSTRAP_PAIR_COMPATIBILITY_CHANGED')
    return sc.digest(checked)


def maintenance_coordinate(service, operation):
    for v in (service,operation):
        sc.need(type(v) is str and 0<len(v)<=64 and
                all(c.isascii() and (c.islower() or c.isdigit() or c in '_-') for c in v))
    return service,operation


def hold_snapshot(value):
    """Trusted Registry-derived aggregate, not a public filtered READ DTO."""
    sc.fields(value,('instanceId','scopeDigest','snapshotRevision','eventDigest','holds'))
    sc.uuid_id(value['instanceId'])
    sc.hex_id(value['scopeDigest'],64)
    sc.revision(value['snapshotRevision'])
    sc.hex_id(value['eventDigest'],64)
    sc.need(type(value['holds']) is list and len(value['holds'])<=200)
    seen=set()
    for hold in value['holds']:
        fields=('attemptId','subject','source','restrictionDigest','stateFreeze','blockedOperations')
        paired='pairId' in hold or 'pairDigest' in hold
        sc.fields(hold,fields+('pairId','pairDigest') if paired else fields)
        if paired:
            sc.uuid_id(hold['pairId']);sc.hex_id(hold['pairDigest'],64)
            subjects=paired_subjects(hold['subject']['repository'])
            role=next((r for r,s in subjects.items() if hold['subject']==s),None)
            sc.need(role is not None and hold['stateFreeze'] is True and
                    hold['attemptId']==paired_operation_id(hold['pairId'],role),
                    'MAINTENANCE_PAIRED_HOLD_INVALID')
        sc.uuid_id(hold['attemptId'])
        sc.subject(hold['subject'])
        sc.source(hold['source'])
        sc.hex_id(hold['restrictionDigest'],64)
        sc.need(hold['attemptId'] not in seen and type(hold['stateFreeze']) is bool)
        seen.add(hold['attemptId'])
        sc.need(type(hold['blockedOperations']) is list and len(hold['blockedOperations'])<=100)
        coords=set()
        for op in hold['blockedOperations']:
            sc.fields(op,('service','operation'))
            coord=maintenance_coordinate(op['service'],op['operation'])
            sc.need(coord not in coords)
            coords.add(coord)
    return sc.loads_strict(sc.canonical(value))


def bootstrap_pair_authorization(checked, owner_go, source_receipt, *,
                                 review_sha256, evidence_sha256, seed_digest):
    """Bind the existing host's durable GO and actual frozen source receipt.

    The host authenticates the protected record and independently verifies
    the physical freeze. This function only canonicalizes the exact binding.
    It cannot create a GO or certify that Docker is stopped.
    """
    sc.fields(owner_go,('schemaVersion','attemptId','checkDigest','compatibilityDigest',
        'sourceRecordDigest','reviewDigest','evidenceDigest','reviewProofDigest',
        'targetGeneration','recordedAt'))
    sc.need(type(owner_go['schemaVersion']) is int and owner_go['schemaVersion']==1)
    sc.uuid_id(owner_go['attemptId']);sc.revision(owner_go['recordedAt'])
    for k in ('checkDigest','compatibilityDigest','sourceRecordDigest','reviewDigest',
              'evidenceDigest','reviewProofDigest','targetGeneration'):
        sc.hex_id(owner_go[k],64)
    sc.hex_id(seed_digest,64)
    binding=checked['registry']['binding']
    sc.need(owner_go['compatibilityDigest']==bootstrap_compatibility_digest(checked)
            and owner_go['reviewDigest']==review_sha256
            and owner_go['evidenceDigest']==evidence_sha256
            and owner_go['reviewProofDigest']==checked['registry']['review'][
                'ownerPrepareProofDigest' if checked['registry']['review'].get('reviewSchemaVersion')==5 else 'ownerReviewProofDigest']
            and owner_go['targetGeneration']!=binding['generation']
            and seed_digest==binding['interlockDigest'],
            'SOURCE_BOOTSTRAP_OWNER_GO_CHANGED')
    sc.fields(source_receipt,('sha256','summary'))
    # Same full source receipt used by existing Check and physical freeze.
    return {'schemaVersion':1,'attemptId':owner_go['attemptId'],'checkDigest':owner_go['checkDigest'],
            'compatibilityDigest':owner_go['compatibilityDigest'],
            'sourceRecordDigest':owner_go['sourceRecordDigest'],
            'frozenSourceReceiptDigest':sc.digest(source_receipt),'seedDigest':seed_digest,
            'recordedAt':owner_go['recordedAt'],'ownerGoDigest':sc.digest(owner_go),
            'targetGeneration':owner_go['targetGeneration']}


def ordinary_pair_intent(value):
    """Exact owner-controller intent for a later paired maintenance window.

    The two package inspections and owner authorization are independently
    checked on the host. This contract does not authenticate supplied hashes.
    Only the protected owner mount may supply this intent to the live writer.
    """
    sc.fields(value,('schemaVersion','normal','authorization','compatibility'))
    sc.need(type(value['schemaVersion']) is int and value['schemaVersion'] in (1,2))
    normal=validate_record(value['normal']);auth=value['authorization'];checked=value['compatibility']
    sc.fields(auth,('attemptId','sourceRecordDigest','targetGeneration','targetNonce',
                    'recordedAt','normalDigest','compatibilityDigest')+
              (('historyPrefix',) if value['schemaVersion']==2 else ()))
    if value['schemaVersion']==2:
        prefix=auth['historyPrefix'];sc.fields(prefix,('requestRowid','eventSeq'))
        for pin in prefix.values():sc.revision(pin)
    sc.uuid_id(auth['attemptId']);sc.uuid_id(auth['targetNonce']);sc.revision(auth['recordedAt'])
    for k in ('sourceRecordDigest','targetGeneration','normalDigest','compatibilityDigest'):
        sc.hex_id(auth[k],64)
    sc.fields(checked,('gateway','registry','artifacts','roots'))
    sc.fields(checked['roots'],('gateway','registry','state','backup'))
    identities=[]
    for root in checked['roots'].values():
        sc.fields(root,('device','inode'))
        sc.need(all(type(root[k]) is int and 0<=root[k]<2**64 for k in ('device','inode')))
        identities.append((root['device'],root['inode']))
    sc.need(len(set(identities))==4,'MAINTENANCE_ORDINARY_TARGET_ALIAS')
    g,r=checked['gateway'],checked['registry']
    sc.fields(g,('result','profileDigest','sourceDigest','releaseNonce','incumbentProfileDigest','companion','binding'))
    sc.fields(r,('result','profileDigest','incumbentProfileDigest','binding','checkpoint','items','holdSnapshot'))
    for data in (g,r):
        for k in ('profileDigest','incumbentProfileDigest'):sc.hex_id(data[k],64)
    sc.hex_id(g['sourceDigest'],64)
    binding=r['binding']
    sc.fields(binding,('instanceId','scopeDigest','profileDigest','generation','internalActor',
                       'peerKeyDigest','frameKeyDigest','socketPath','readerUid','readerGid',
                       'authorityDigest','interlockDigest'))
    for k in ('scopeDigest','profileDigest','generation','peerKeyDigest','frameKeyDigest','authorityDigest','interlockDigest'):
        sc.hex_id(binding[k],64)
    sc.fields(g['companion'],('schemaDigest','companionDigest','authorityWitnessDigest'))
    for pin in g['companion'].values():sc.hex_id(pin,64)
    holds=hold_snapshot(r['holdSnapshot'])
    sc.need(normal['phase']=='NORMAL' and auth['normalDigest']==sc.digest(normal)
            and auth['targetGeneration']!=normal['generation']
            and (normal['attempt'] is None or normal['attempt']['attemptId']!=auth['attemptId'])
            and auth['compatibilityDigest']==sc.digest(checked)
            and g['result']=='ORDINARY_GATEWAY_MATERIAL_ONLY'
            and r['result']=='ORDINARY_REGISTRY_MATERIAL_ONLY'
            and g['binding']==binding and g['releaseNonce']==auth['targetNonce']
            and binding['instanceId']==normal['registryInstanceId']==holds['instanceId']
            and binding['scopeDigest']==normal['scopeDigest']==holds['scopeDigest']
            and binding['generation']==normal['generation']
            and binding['profileDigest']==r['checkpoint']['profileDigest']
            and binding['peerKeyDigest']!=binding['frameKeyDigest']
            and not holds['holds'] and holds['snapshotRevision']==r['checkpoint']['snapshotRevision']
            and holds['eventDigest']==r['checkpoint']['eventDigest'],
            'MAINTENANCE_ORDINARY_BEGIN_PROOF_CHANGED')
    return paired_begin({'schemaVersion':1,'attemptId':auth['attemptId'],
        'checkpoint':r['checkpoint'],'items':r['items'],'artifacts':checked['artifacts'],
        'controllerReceiptDigest':sc.digest(auth),
        'compatibilityReadbackDigest':auth['compatibilityDigest']},
        r['items']['gateway']['subject']['repository'])


def ordinary_effect_window(intent, authorization=None):
    """Stable material identity and separate bounded CHECK effect permit.

    The transport proof is historical once RELEASED is durable. The owning
    Executor signs one effect permit for its exact DISPATCHED mapping;
    the live authority peer independently checks both MACs, the current
    decision and policy at every owning effect. Recovery never issues GO.
    """
    ordinary_pair_intent(intent)
    created=intent['authorization']['recordedAt']
    if intent['schemaVersion']==1:return created,created+301
    sc.need(authorization is not None,'MAINTENANCE_CONTROLLER_BEGIN_AUTHORITY_REQUIRED')
    sc.fields(authorization,('job','manifest','owner','actor','approvalId','admissionDigest','decisionDigest','handoffProof')+
              (('effectProof',) if 'effectProof' in authorization else ()))
    resolve_launch_context(authorization['job'],authorization['manifest'],intent)
    def checked(proof,stages,limit):
        sc.fields(proof,('claims','mac'));claims=proof['claims']
        sc.fields(claims,('schemaVersion','audience','stage','jobDigest','owner','actor','approvalId',
                         'admissionDigest','decisionDigest','issuedAt','expiresAt'))
        sc.hex_id(proof['mac'],64)
        sc.need(type(claims['schemaVersion']) is int and claims['schemaVersion']==1
                and claims['audience']=='fortis-windows-release:handoff:v1'
                and claims['stage'] in stages and claims['jobDigest']==sc.digest(authorization['job'])
                and all(claims[k]==authorization[k] for k in ('owner','actor','approvalId','admissionDigest','decisionDigest'))
                and type(claims['issuedAt']) is int and type(claims['expiresAt']) is int
                and created<=claims['issuedAt']<claims['expiresAt']
                and claims['expiresAt']-claims['issuedAt']<=limit,'MAINTENANCE_CONTROLLER_BEGIN_AUTHORITY_REQUIRED')
        return claims
    claims=checked(authorization['handoffProof'],('accept','recover'),60)
    effect=authorization.get('effectProof')
    if effect is None:
        sc.need(claims['stage']=='recover','MAINTENANCE_CONTROLLER_BEGIN_AUTHORITY_REQUIRED')
        return None
    permit=checked(effect,('effect',),300)
    sc.need(permit['issuedAt']>=claims['issuedAt'] if claims['stage']=='accept' else permit['issuedAt']<=claims['issuedAt'],
            'MAINTENANCE_CONTROLLER_BEGIN_AUTHORITY_REQUIRED')
    return permit['issuedAt'],permit['expiresAt']


def ordinary_begin_recorded_at(intent, authorization=None):
    window=ordinary_effect_window(intent,authorization)
    sc.need(window is not None and (intent['schemaVersion']==1 or
            authorization['handoffProof']['claims']['stage']=='accept'),'MAINTENANCE_CONTROLLER_BEGIN_AUTHORITY_REQUIRED')
    return window[0]


def controller_begin_projection(value):
    """Fixed owner anchor: revocation forbids new effects, never readback."""
    sc.fields(value,('intent','revoked')+(('checkAuthorization',) if 'checkAuthorization' in value else ()))
    sc.need(type(value['revoked']) is bool,'MAINTENANCE_CONTROLLER_BEGIN_CHANGED')
    ordinary_pair_intent(value['intent'])
    if 'checkAuthorization' in value:
        auth=value['checkAuthorization']
        sc.fields(auth,('job','manifest','owner','actor','approvalId','admissionDigest','decisionDigest','handoffProof')+
                  (('effectProof',) if 'effectProof' in auth else ()))
        resolve_launch_context(auth['job'],auth['manifest'],value['intent'])
    if value['intent']['schemaVersion']==2:
        window=ordinary_effect_window(value['intent'],value.get('checkAuthorization'))
        sc.need(value['revoked'] or (window is not None and value['checkAuthorization']['handoffProof']['claims']['stage']=='accept'),
                'MAINTENANCE_CONTROLLER_BEGIN_AUTHORITY_REQUIRED')
    return value


def protected_unused_absence(absence,intent):
    # Only callers with owning journal replay or authenticated terminal
    # ledger proof may use this shape. It does not authenticate absence.
    pair=ordinary_pair_intent(intent);old=pair['checkpoint']
    sc.fields(absence,('result','intentDigest','exactPredecessor','receipts','checkpoint',
                      'holdSnapshot','revoked','expired'))
    cp=absence['checkpoint'];sc.fields(cp,old)
    sc.revision(cp['sourceRevision']);sc.revision(cp['snapshotRevision'])
    sc.hex_id(cp['sourceCursor'],40);sc.hex_id(cp['eventDigest'],64)
    holds=hold_snapshot(absence['holdSnapshot']);original=intent['compatibility']['registry']['holdSnapshot']
    sc.need(absence['result']=='PROTECTED_PAIR_BEGIN_NOT_APPLIED'
            and absence['intentDigest']==sc.digest(intent)
            and absence['revoked'] is True and absence['expired'] is True
            and absence['receipts'] is None and type(absence['exactPredecessor']) is bool
            and cp['profileDigest']==old['profileDigest']
            and holds['instanceId']==original['instanceId'] and holds['scopeDigest']==original['scopeDigest']
            and holds['snapshotRevision']==cp['snapshotRevision'] and holds['eventDigest']==cp['eventDigest']
            and holds['holds']==[], 'MAINTENANCE_PROTECTED_UNUSED_CHANGED')
    if absence['exactPredecessor']:
        sc.need(cp==old and holds==original,'MAINTENANCE_PROTECTED_UNUSED_CHANGED')
    else:
        sc.need(cp['snapshotRevision']>old['snapshotRevision'] and cp['sourceRevision']>=old['sourceRevision']
                and cp['snapshotRevision']-cp['sourceRevision']>=old['snapshotRevision']-old['sourceRevision']
                and cp['eventDigest']!=old['eventDigest'],'MAINTENANCE_PROTECTED_UNUSED_CHANGED')
    return absence


def begin_replacement(previous,absence,next_intent,*,historical_only=False):
    """Only a revoked, independently read back no-effect intent can be replaced."""
    if historical_only:
        # Used only by the already verified retained archive/ledger
        # reader; never by the live projection or effect writer.
        sc.fields(previous,('intent','revoked'))
        ordinary_pair_intent(previous['intent'])
        sc.need(previous['revoked'] is True,'MAINTENANCE_CONTROLLER_BEGIN_REPLACEMENT_CHANGED')
    else:previous=controller_begin_projection(previous)
    old=previous['intent'];new=ordinary_pair_intent(next_intent)
    sc.fields(absence,('result','intentDigest','exactPredecessor','receipts','checkpoint',
                      'holdSnapshot','revoked','expired'))
    sc.need(previous['revoked'] and absence['revoked'] is True
            and absence['result']=='PROTECTED_PAIR_BEGIN_NOT_APPLIED'
            and absence['intentDigest']==sc.digest(old)
            and absence['receipts'] is None
            and type(absence['expired']) is bool and type(absence['exactPredecessor']) is bool
            and next_intent['normal']==old['normal']
            and new['attemptId']!=old['authorization']['attemptId']
            and next_intent['authorization']['recordedAt']>old['authorization']['recordedAt']
            and absence['checkpoint']==new['checkpoint']
            and absence['holdSnapshot']==next_intent['compatibility']['registry']['holdSnapshot'],
            'MAINTENANCE_CONTROLLER_BEGIN_REPLACEMENT_CHANGED')
    return new


def paired_draining_record(normal, pair, receipts, holds, *, target_generation, recorded_at):
    """The ordinary DRAINING edge comes from actual atomic begin receipts."""
    normal=validate_record(normal);holds=hold_snapshot(holds)
    pair=paired_begin(pair,pair['items']['gateway']['subject']['repository'])
    sc.hex_id(target_generation,64);sc.revision(recorded_at)
    sc.need(normal['phase']=='NORMAL' and normal['generation']!=target_generation
            and normal['registryInstanceId']==holds['instanceId']
            and normal['scopeDigest']==holds['scopeDigest']
            and holds['snapshotRevision']==pair['checkpoint']['snapshotRevision']+2
            and type(receipts) is list and len(receipts)==2,
            'MAINTENANCE_PAIRED_BEGIN_READBACK_CHANGED')
    for role,receipt in zip(('registry','gateway'),receipts):
        sc.need(receipt['operationId']==paired_operation_id(pair['attemptId'],role)
                and receipt['eventKind']=='PROTECTED_PAIRED_BEGIN'
                and receipt['instanceId']==holds['instanceId']
                and receipt['subject']==pair['items'][role]['subject']
                and receipt['recordedAt']==recorded_at
                and receipt['technicalInstallationVerified'] is False,
                'MAINTENANCE_PAIRED_BEGIN_READBACK_CHANGED')
    selected=next((h for h in holds['holds'] if h['attemptId']==pair['attemptId']),None)
    sc.need(selected is not None and selected.get('pairDigest')==sc.digest(pair)
            and selected['source']==pair['items']['gateway']['source'],
            'MAINTENANCE_PAIRED_BEGIN_READBACK_CHANGED')
    attempt={k:selected[k] for k in ('attemptId','subject','source','restrictionDigest')}
    attempt.update(sourceGeneration=normal['generation'],targetGeneration=target_generation)
    sc.need(matching_holds(holds['holds'],attempt),'MAINTENANCE_PAIRED_BEGIN_READBACK_CHANGED')
    proof=sc.digest({'kind':'PROTECTED_PAIRED_BEGIN','pair':pair,'receipts':receipts,'holdSnapshot':holds})
    return validate_transition(normal,{**normal,'phase':'DRAINING','sequence':normal['sequence']+1,
        'previousDigest':sc.digest(normal),'attempt':attempt,'proofDigest':proof})


def bootstrap_phase_plan(seed, authorization, pair, receipts, holds):
    """Plan the bounded offline phase chain; never assert live drain.

    #289 cannot participate in operational DRAINING. All four source
    phases refer to the SAME physical freeze / original two-event proof.
    No publication or receiver startup is authorized by this projection.
    """
    seed=validate_record(seed)
    holds=hold_snapshot(holds)
    pair=paired_begin(pair,pair['items']['gateway']['subject']['repository'])
    sc.need(seed['sequence']==0 and seed['phase']=='NORMAL'
            and sc.digest(seed)==authorization['seedDigest']
            and seed['registryInstanceId']==holds['instanceId']
            and seed['scopeDigest']==holds['scopeDigest']
            and pair['attemptId']==authorization['attemptId']
            and pair['controllerReceiptDigest']==sc.digest(authorization)
            and pair['compatibilityReadbackDigest']==authorization['compatibilityDigest']
            and holds['snapshotRevision']==pair['checkpoint']['snapshotRevision']+2,
            'SOURCE_BOOTSTRAP_PHASE_PROOF_CHANGED')
    sc.need(type(receipts) is list and len(receipts)==2,
            'SOURCE_BOOTSTRAP_PHASE_PROOF_CHANGED')
    for role,receipt in zip(('registry','gateway'),receipts):
        sc.need(receipt['operationId']==paired_operation_id(pair['attemptId'],role)
                and receipt['eventKind']=='PROTECTED_PAIRED_BEGIN'
                and receipt['instanceId']==holds['instanceId']
                and receipt['subject']==pair['items'][role]['subject']
                and receipt['recordedAt']==authorization['recordedAt']
                and receipt['technicalInstallationVerified'] is False,
                'SOURCE_BOOTSTRAP_PHASE_PROOF_CHANGED')
    selected=next((h for h in holds['holds'] if h['attemptId']==pair['attemptId']),None)
    sc.need(selected is not None and selected.get('pairDigest')==sc.digest(pair)
            and selected['source']==pair['items']['gateway']['source'],
            'SOURCE_BOOTSTRAP_PHASE_PROOF_CHANGED')
    generation=authorization['targetGeneration']
    sc.hex_id(generation,64)
    sc.need(generation!=seed['generation'],'SOURCE_BOOTSTRAP_PHASE_PROOF_CHANGED')
    attempt={k:selected[k] for k in ('attemptId','subject','source','restrictionDigest')}
    attempt.update(sourceGeneration=seed['generation'],targetGeneration=generation)
    sc.need(matching_holds(holds['holds'],attempt),'SOURCE_BOOTSTRAP_PHASE_PROOF_CHANGED')
    proof=sc.digest({'kind':'BOOTSTRAP_PHYSICAL_FREEZE','authorization':authorization,
                     'pair':pair,'receipts':receipts,'holdSnapshot':holds})
    phases=[]
    current=seed
    for phase in ('DRAINING','FROZEN_BEFORE_CHECK','CHECK_SEALED','APPLY_STOP','STAGED_TARGET_FROZEN'):
        current=validate_transition(current,{**current,'phase':phase,'attempt':attempt,
            'generation':generation if phase=='STAGED_TARGET_FROZEN' else seed['generation'],
            'sequence':current['sequence']+1,'previousDigest':sc.digest(current),'proofDigest':proof})
        phases.append(current)
    return {'proofKind':'BOOTSTRAP_PHYSICAL_FREEZE','proofDigest':proof,'records':phases,
            'registryDigest':sc.digest(holds),
            'handoff':{'role':'staged_target','attemptId':attempt['attemptId'],
                'restrictionDigest':attempt['restrictionDigest'],'interlockDigest':sc.digest(current),
                'registryDigest':sc.digest(holds)}}


def bootstrap_final_handoff(checked, authorization, seed, begin, publication):
    """Exact next frozen material, NOT a phase publication or runtime GO.

    The caller must independently obtain the begin result from the actual
    inactive journal and the committed owner anchor and mounted projection.
    Recompute the complete chain; a saved plan is never itself authority.
    """
    sc.fields(begin,('result','pair','receipts','holdSnapshot','registryDigest',
                     'phasePlan','hostAccepted','admissionAllowed'))
    sc.need(begin['result']=='BOOTSTRAP_PAIR_BEGIN_ACCOUNTED_ONLY'
            and begin['hostAccepted'] is False and begin['admissionAllowed'] is False
            and authorization['compatibilityDigest']==bootstrap_compatibility_digest(checked),
            'SOURCE_BOOTSTRAP_FINAL_PROOF_CHANGED')
    registry=checked['registry']
    pair=paired_begin(begin['pair'],registry['items']['gateway']['subject']['repository'])
    sc.need(pair['checkpoint']==registry['checkpoint'] and pair['items']==registry['items']
            and pair['artifacts']==checked['artifacts'],
            'SOURCE_BOOTSTRAP_FINAL_PROOF_CHANGED')
    plan=bootstrap_phase_plan(seed,authorization,pair,begin['receipts'],begin['holdSnapshot'])
    sc.need(plan==begin['phasePlan'] and plan['registryDigest']==begin['registryDigest'],
            'SOURCE_BOOTSTRAP_FINAL_PROOF_CHANGED')
    sc.fields(publication,('schema','state','sourceRecordHash','record','digest',
                           'registryDigest','previous','previousRegistryDigest'))
    previous,stop,staged=plan['records'][-3:]
    source_hash=publication['sourceRecordHash']
    sc.need(type(source_hash) is str and source_hash.lower()==authorization['sourceRecordDigest']
            and publication['schema']=='fortis-successor-maintenance-publication-v2'
            and publication['state']=='Committed'
            and publication['record']==stop and publication['digest']==sc.digest(stop)
            and publication['previous']==previous
            and publication['previousRegistryDigest']==publication['registryDigest']==plan['registryDigest'],
            'SOURCE_BOOTSTRAP_FINAL_PUBLICATION_CHANGED')
    return {'record':staged,'handoff':plan['handoff']}


def staged_registry_profile(registry, *, handoff, staged_record):
    """Same exact Registry projection for Gateway planning and owner sealing."""
    record=bind_startup_handoff(handoff,staged_record)
    pins=registry['semantic']
    sc.need(handoff['role']=='staged_target' and registry['schemaVersion']==3
            and record['registryInstanceId']==registry['instanceId']
            and record['scopeDigest']==sc.digest(registry['scope'])
            and record['attempt']['sourceGeneration']==pins['generation'],
            'R7_REGISTRY_STAGED_PAIR_CHANGED')
    return {**registry,'semantic':{**pins,'generation':record['generation']},
            'sourceWrite':{**registry['sourceWrite'],'interlockDigest':handoff['interlockDigest'],
                           'latestPin':True}}

# Finite, physically fenced first enrollment handoff. The original Registry
# never receives the edge or the two begin events. The controller must prove
# exclusion and obtain the actual receipts on the inactive copy before
# publishing any of these records. Do not use this plan for ordinary delivery.
def expanding_pair(normal, authorization, checkpoint, items, artifacts):
    from .transition_contract import ENROLLMENT_BASE, ENROLLMENT_REVISION, enrollment_receipt_revision
    normal=validate_record(normal)
    auth=authorization
    sc.fields(auth,('schemaVersion','attemptId','sourceRecordDigest','targetGeneration',
                    'targetNonce','recordedAt','normalDigest','originalCheckpoint',
                    'gatewayReceiptDigest','reviewDigest','evidenceDigest',
                    'authorityWitnessDigest','predecessorAuthorityDigest','successorAuthorityDigest',
                    'edgeReceipt')+(('deliveryWitnessDigest',) if auth.get('schemaVersion') in (2,3) else ())
                    +( ('predecessorEdge',) if auth.get('schemaVersion')==3 else ()))
    sc.need(type(auth['schemaVersion']) is int and auth['schemaVersion'] in (1,2,3))
    if auth['schemaVersion']>=2:sc.hex_id(auth['deliveryWitnessDigest'],64)
    sc.uuid_id(auth['attemptId']);sc.uuid_id(auth['targetNonce']);sc.revision(auth['recordedAt'])
    for k in ('sourceRecordDigest','targetGeneration','normalDigest','gatewayReceiptDigest',
              'reviewDigest','evidenceDigest','authorityWitnessDigest',
              'predecessorAuthorityDigest','successorAuthorityDigest'):
        sc.hex_id(auth[k],64)
    cp=auth['originalCheckpoint']
    sc.fields(cp,('sourceRevision','sourceCursor','snapshotRevision','eventDigest','profileDigest',
                  'catalogSha256','instanceId','scopeDigest'))
    sc.revision(cp['snapshotRevision']);sc.revision(cp['sourceRevision']);sc.hex_id(cp['sourceCursor'],40)
    for k in ('eventDigest','profileDigest','catalogSha256','scopeDigest'):sc.hex_id(cp[k],64)
    receipt=auth['edgeReceipt']
    sc.fields(receipt,('schemaVersion','instanceId','operationId','sourceRevision','sourceCursor',
                       'eventDigest','requestDigest','kind','deploymentAuthorized','integrityModel'))
    enrollment_receipt_revision(receipt)
    if auth['schemaVersion']==3:
        from .transition_contract import enrollment_edge_pin
        old=enrollment_edge_pin(auth['predecessorEdge'])
        sc.need(old['kind']=='OWNER_REVIEWED_ENROLLMENT_EDGE'
                and old['instanceId']==cp['instanceId'] and old['sourceRevision']<=cp['sourceRevision']
                and 0<receipt['sourceRevision']-cp['sourceRevision']<=8 and receipt['schemaVersion']==6,
                'MAINTENANCE_EXPANDING_SOURCE_CHANGED')
    else:
        sc.need(receipt['schemaVersion'] in (4,5),
                'MAINTENANCE_EXPANDING_SOURCE_CHANGED')
    sc.uuid_id(receipt['operationId']);sc.hex_id(receipt['sourceCursor'],40)
    for k in ('eventDigest','requestDigest'):sc.hex_id(receipt[k],64)
    sc.need(normal['phase']=='NORMAL' and auth['normalDigest']==sc.digest(normal)
            and auth['targetGeneration']!=normal['generation']
            and (normal['attempt'] is None or normal['attempt']['attemptId']!=auth['attemptId'])
            and auth['predecessorAuthorityDigest']!=auth['successorAuthorityDigest']
            and (auth['schemaVersion']==3 or (cp['sourceRevision']==ENROLLMENT_REVISION and cp['sourceCursor']==ENROLLMENT_BASE))
            and cp['snapshotRevision']>=cp['sourceRevision']
            and cp['instanceId']==receipt['instanceId']==normal['registryInstanceId']
            and cp['scopeDigest']==normal['scopeDigest']
            and receipt['sourceCursor']!=cp['sourceCursor']
            and receipt['kind']=='OWNER_REVIEWED_ENROLLMENT_EDGE'
            and receipt['deploymentAuthorized'] is False
            and receipt['integrityModel']=='LOCAL_EVENT_CHAIN_ONLY',
            'MAINTENANCE_EXPANDING_SOURCE_CHANGED')
    sc.need(checkpoint['sourceRevision']==receipt['sourceRevision']
            and checkpoint['sourceCursor']==receipt['sourceCursor']
            and checkpoint['snapshotRevision']==cp['snapshotRevision']+receipt['sourceRevision']-cp['sourceRevision']
            and checkpoint['profileDigest']==cp['profileDigest'],
            'MAINTENANCE_EXPANDING_SOURCE_CHANGED')
    for item in items.values():
        sc.need(item['source']['sourceSha']==receipt['sourceCursor']
                and item['source']['catalogSha256']==cp['catalogSha256']
                and item['expected']['catalogSha256']==cp['catalogSha256'],
                'MAINTENANCE_EXPANDING_SOURCE_CHANGED')
    return paired_begin({'schemaVersion':1,'attemptId':auth['attemptId'],
        'checkpoint':checkpoint,'items':items,'artifacts':artifacts,
        'controllerReceiptDigest':sc.digest(auth),
        'compatibilityReadbackDigest':sc.digest({'edgeReceipt':receipt,'checkpoint':checkpoint,
                                                  'items':items,'artifacts':artifacts})},
        items['gateway']['subject']['repository'])


def expanding_phase_plan(normal, authorization, pair, receipts, holds):
    normal=validate_record(normal)
    sc.need(pair==expanding_pair(normal,authorization,pair['checkpoint'],pair['items'],pair['artifacts']),
            'MAINTENANCE_EXPANDING_PAIR_CHANGED')
    draining=paired_draining_record(normal,pair,receipts,holds,
        target_generation=authorization['targetGeneration'],recorded_at=authorization['recordedAt'])
    proof=sc.digest({'kind':'FIRST_ENROLLMENT_PHYSICAL_FREEZE','normal':normal,
                     'authorization':authorization,'pair':pair,'receipts':receipts,'holdSnapshot':holds})
    current=validate_transition(normal,{**draining,'proofDigest':proof})
    records=[current]
    for phase in ('FROZEN_BEFORE_CHECK','CHECK_SEALED','APPLY_STOP','STAGED_TARGET_FROZEN'):
        current=validate_transition(current,{**current,'phase':phase,
            'generation':authorization['targetGeneration'] if phase=='STAGED_TARGET_FROZEN' else normal['generation'],
            'sequence':current['sequence']+1,'previousDigest':sc.digest(current)})
        records.append(current)
    return {'proofKind':'FIRST_ENROLLMENT_PHYSICAL_FREEZE','proofDigest':proof,
            'records':records,'registryDigest':sc.digest(holds),
            'handoff':{'role':'staged_target','attemptId':pair['attemptId'],
                'restrictionDigest':current['attempt']['restrictionDigest'],
                'interlockDigest':sc.digest(current),'registryDigest':sc.digest(holds)}}


def expanding_cancel_record(previous, proof):
    """Only a specific first-expansion plan can terminate pre-activation.

    Physical fencing, activation-marker inspection and stopped-state replay
    are independent controller obligations. This validates their exact binding,
    not their authenticity. The publisher accepts this proof only on the
    protected latest-pin route. No journal closure or success event results.
    """
    previous=validate_record(previous)
    sc.fields(proof,('schemaVersion','normal','authorization','pair','receipts','holdSnapshot','readback'))
    sc.need(type(proof['schemaVersion']) is int and proof['schemaVersion']==1)
    auth=proof['authorization'];pair=proof['pair'];holds=proof['holdSnapshot']
    plan=expanding_phase_plan(proof['normal'],auth,pair,proof['receipts'],holds)
    sc.need(previous in plan['records'],'MAINTENANCE_EXPANDING_CANCEL_SCOPE')
    rb=proof['readback']
    sc.fields(rb,('originalCheckpoint','edgeReceipt','targetBegin','gateway','fencing','activation'))
    sc.fields(rb['targetBegin'],('receipts','checkpoint','holdSnapshot'))
    target_cp={**pair['checkpoint'],'snapshotRevision':holds['snapshotRevision'],'eventDigest':holds['eventDigest']}
    sc.need(rb['originalCheckpoint']==auth['originalCheckpoint']
            and rb['edgeReceipt']==auth['edgeReceipt']
            and rb['targetBegin']=={'receipts':proof['receipts'],'checkpoint':target_cp,'holdSnapshot':holds},
            'MAINTENANCE_EXPANDING_CANCEL_STATE_CHANGED')
    gateway=rb['gateway']
    sc.fields(gateway,('originalReceiptDigest','targetReceiptDigest','authorityWitnessDigest','targetAuthorityDigest')
              +( ('deliveryWitnessDigest',) if auth['schemaVersion']>=2 else ()))
    if auth['schemaVersion']>=2:
        sc.need(gateway['deliveryWitnessDigest']==auth['deliveryWitnessDigest'],'MAINTENANCE_EXPANDING_CANCEL_STATE_CHANGED')
    for k in ('originalReceiptDigest','authorityWitnessDigest'):sc.hex_id(gateway[k],64)
    sc.need(gateway['originalReceiptDigest']==auth['gatewayReceiptDigest']
            and gateway['authorityWitnessDigest']==auth['authorityWitnessDigest'],
            'MAINTENANCE_EXPANDING_CANCEL_STATE_CHANGED')
    if gateway['targetReceiptDigest'] is None:
        sc.need(gateway['targetAuthorityDigest'] is None,'MAINTENANCE_EXPANDING_CANCEL_STATE_CHANGED')
    else:
        sc.hex_id(gateway['targetReceiptDigest'],64)
        sc.need(gateway['targetAuthorityDigest'] in (auth['predecessorAuthorityDigest'],auth['successorAuthorityDigest'])
                and (gateway['targetAuthorityDigest']!=auth['predecessorAuthorityDigest']
                     or gateway['targetReceiptDigest']==gateway['originalReceiptDigest']),
                'MAINTENANCE_EXPANDING_CANCEL_STATE_CHANGED')
    fence=rb['fencing']
    sc.fields(fence,('sourceRecordDigest','attemptId','targetNonce','sourceGateway','sourceRegistry',
                     'targetGateway','targetRegistry'))
    sc.need(fence['sourceRecordDigest']==auth['sourceRecordDigest']
            and fence['attemptId']==auth['attemptId'] and fence['targetNonce']==auth['targetNonce'],
            'MAINTENANCE_EXPANDING_CANCEL_FENCE_CHANGED')
    ids=[];volumes=[]
    for role in ('sourceGateway','sourceRegistry','targetGateway','targetRegistry'):
        row=fence[role]
        sc.fields(row,('containerId','stateVolume','status','restart','writerExcluded'))
        sc.need(type(row['stateVolume']) is str and 1<=len(row['stateVolume'])<=128
                and row['writerExcluded'] is True and row['restart']=='no',
                'MAINTENANCE_EXPANDING_CANCEL_FENCE_CHANGED')
        volumes.append(row['stateVolume'])
        if row['containerId'] is None:
            sc.need(role.startswith('target') and row['status']=='absent',
                    'MAINTENANCE_EXPANDING_CANCEL_FENCE_CHANGED')
        else:
            sc.hex_id(row['containerId'],64);ids.append(row['containerId'])
            sc.need(row['status'] in (('created','exited') if role.startswith('target') else ('exited',)),
                    'MAINTENANCE_EXPANDING_CANCEL_FENCE_CHANGED')
    sc.need(len(ids)==len(set(ids)) and len(set(volumes))==4
            and (fence['targetGateway']['containerId'] is None or gateway['targetReceiptDigest'] is not None),
            'MAINTENANCE_EXPANDING_CANCEL_FENCE_CHANGED')
    activation=rb['activation']
    sc.fields(activation,('active','markerPresent'))
    sc.need(activation['active'] is False and activation['markerPresent'] is False,
            'MAINTENANCE_EXPANDING_CANCEL_ACTIVATED')
    # Retain the failed attempt in the NORMAL record. The original reader
    # requires no freeze holds and its own generation, not a success receipt.
    # Keeping attemptId prevents recycling the old attempt on the next begin.
    return validate_record({**previous,'phase':'NORMAL','generation':proof['normal']['generation'],
             'sequence':previous['sequence']+1,'previousDigest':sc.digest(previous),
             'proofDigest':sc.digest({'kind':'FIRST_ENROLLMENT_CANCELLED_BEFORE_ACTIVATION','proof':proof})})


# Shared exact ordinary CHECK material validation; no portal dependency.
UUID=re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z')
JOB_FIELDS=('schemaVersion','releaseId','actionId','action','repository',
            'sourceSha','manifestDigest','controllerSha256','expectedPhase')

def job_checked(job):
    sc.fields(job,JOB_FIELDS)
    sc.need(type(job['schemaVersion']) is int and job['schemaVersion']==1
            and job['action']=='CHECK' and job['expectedPhase']=='NORMAL'
            and job['repository']=='AlexPastukhh/fortis-approvals'
            and all(type(job[k]) is str and UUID.fullmatch(job[k])
                    for k in ('releaseId','actionId')),'RELEASE_HANDOFF_INVALID')
    sc.hex_id(job['sourceSha'],40)
    sc.hex_id(job['manifestDigest'],64)
    sc.hex_id(job['controllerSha256'],64)
    return dict(job)

# A narrow pre-host-action retirement witness. It is not a CHECK receipt,
# stock unused-begin proof, owner decision, or permission to launch.
PREPARATION_RETIRE_DOMAIN=b'fortis:ordinary-preparation-never-dispatched:v1\n'
PREPARATION_RETIRE_REASONS=('SOURCE_CHECKPOINT_CHANGED','CORE_HISTORY_CHANGED',
                           'PHASE_APPROVAL_EXPIRED','PHASE_APPROVAL_UNAVAILABLE')

def preparation_retirement(marker,job,*,key=None,now=None):
    import hashlib,hmac
    job=job_checked(job)
    sc.fields(marker,('proof','reason','witnessDigest'))
    sc.need(marker['reason'] in PREPARATION_RETIRE_REASONS,'RELEASE_PREPARATION_RETIREMENT_CHANGED')
    sc.hex_id(marker['witnessDigest'],64)
    proof=marker['proof'];sc.fields(proof,('claims','mac'))
    claims=proof['claims']
    sc.fields(claims,('schemaVersion','releaseId','actionId','jobDigest','ledgerPinDigest','issuedAt','expiresAt'))
    sc.need(type(claims['schemaVersion']) is int and claims['schemaVersion']==1
            and claims['releaseId']==job['releaseId'] and claims['actionId']==job['actionId']
            and claims['jobDigest']==sc.digest(job)
            and type(claims['issuedAt']) is int and type(claims['expiresAt']) is int
            and 0<claims['expiresAt']-claims['issuedAt']<=60,'RELEASE_PREPARATION_RETIREMENT_CHANGED')
    sc.hex_id(claims['ledgerPinDigest'],64);sc.hex_id(proof['mac'],64)
    if key is not None:
        sc.need(type(key) is bytes and 32<=len(key)<=4096 and
                hmac.compare_digest(proof['mac'],hmac.new(key,PREPARATION_RETIRE_DOMAIN+
                    sc.canonical(claims).encode(),hashlib.sha256).hexdigest()),'RELEASE_PREPARATION_RETIREMENT_CHANGED')
    if now is not None:
        sc.need(claims['issuedAt']<=now<claims['expiresAt'],'RELEASE_PREPARATION_RETIREMENT_EXPIRED')
    return marker


MANIFEST_FIELDS=('schemaVersion','sourceRunId','sourceRecordDigest','sourceSha',
    'controllerSha256','normalDigest','targetNonce','artifacts','checkpoint',
    'items','gatewayProfileDigest','registryProfileDigest','launchPinsDigest')


def launch_pins_digest(source_run_id,intent,controller_sha256):
    sc.hex_id(source_run_id,32);sc.hex_id(controller_sha256,64)
    pair=ordinary_pair_intent(intent)
    return sc.digest({'kind':'ORDINARY_CHECK_LAUNCH_V1','sourceRunId':source_run_id,
                      'controllerSha256':controller_sha256,'intentDigest':sc.digest(intent),
                      'pairDigest':sc.digest(pair)})


def resolve_launch_context(job,manifest,intent):
    """Validate exact owner-approved launch pins, before dispatch/readback.

    Trusted host composition still supplies file provenance and current
    observations; the manifest is not a bearer authorization.
    """
    job=job_checked(job);sc.fields(manifest,MANIFEST_FIELDS)
    pair=ordinary_pair_intent(intent);auth=intent['authorization'];checked=intent['compatibility']
    sc.need(type(manifest['schemaVersion']) is int and manifest['schemaVersion']==1
            and sc.digest(manifest)==job['manifestDigest']
            and manifest['controllerSha256']==job['controllerSha256']
            and manifest['sourceSha']==job['sourceSha']
            and manifest['sourceRecordDigest']==auth['sourceRecordDigest']
            and manifest['normalDigest']==auth['normalDigest']
            and manifest['targetNonce']==auth['targetNonce']
            and manifest['checkpoint']==pair['checkpoint'] and manifest['items']==pair['items']
            and manifest['artifacts']==pair['artifacts']
            and all(item['source']['sourceSha']==job['sourceSha']
                    and item['subject']['repository']==job['repository'] for item in pair['items'].values())
            and manifest['gatewayProfileDigest']==checked['gateway']['profileDigest']
            and manifest['registryProfileDigest']==checked['registry']['profileDigest']
            and manifest['launchPinsDigest']==launch_pins_digest(manifest['sourceRunId'],intent,job['controllerSha256']),
            'RELEASE_HANDOFF_LAUNCH_PINS_CHANGED')
    return {'sourceRunId':manifest['sourceRunId'],'sourceRecordDigest':auth['sourceRecordDigest'],
            'targetNonce':auth['targetNonce'],'attemptId':pair['attemptId'],
            'intentDigest':sc.digest(intent),'pairDigest':sc.digest(pair),'manifestDigest':sc.digest(manifest)}

def ordinary_check_material(release_id,source_run_id,controller_sha256,intent):
    """Project the stock prepared intent; never build a second intent or grant.

    The caller retains the original stock intent. Stable action identity for
    that exact release and intent avoids minting another action on export.
    The protected Gateway separately verifies the original registered parent,
    and all owning effects still perform fresh admission.
    """
    import uuid
    sc.uuid_id(release_id)
    pair=ordinary_pair_intent(intent)
    auth=intent['authorization'];checked=intent['compatibility']
    source=pair['items']['gateway']['source']['sourceSha']
    manifest={'schemaVersion':1,'sourceRunId':source_run_id,
        'sourceRecordDigest':auth['sourceRecordDigest'],'sourceSha':source,
        'controllerSha256':controller_sha256,'normalDigest':auth['normalDigest'],
        'targetNonce':auth['targetNonce'],'artifacts':pair['artifacts'],
        'checkpoint':pair['checkpoint'],'items':pair['items'],
        'gatewayProfileDigest':checked['gateway']['profileDigest'],
        'registryProfileDigest':checked['registry']['profileDigest'],
        'launchPinsDigest':launch_pins_digest(source_run_id,intent,controller_sha256)}
    action=str(uuid.uuid5(uuid.UUID(release_id),'fortis:ordinary-check:'+sc.digest(intent)))
    sc.need(action not in (release_id,auth['attemptId']),'RELEASE_HANDOFF_IDENTITY_COLLISION')
    job=job_checked({'schemaVersion':1,'releaseId':release_id,'actionId':action,
        'action':'CHECK','repository':pair['items']['gateway']['subject']['repository'],
        'sourceSha':source,'manifestDigest':sc.digest(manifest),
        'controllerSha256':controller_sha256,'expectedPhase':'NORMAL'})
    binding=resolve_launch_context(job,manifest,intent)
    gateway={'job':job,'manifest':manifest,'intent':intent}
    return {'gateway':gateway,'executor':{**gateway,'contextBinding':binding}}
