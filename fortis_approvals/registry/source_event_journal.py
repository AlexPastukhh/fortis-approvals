"""Same Registry DB, bounded independent source cursor and immutable receipts.

Release event anchors interleave source and target events without rewriting
the old v3 prefix or target revision sequence. No live ingress.
"""
import uuid

from ..core import Conflict, Denied, Stale
from ..integrations.registry_contracts import semantic_contract as sc
from ..integrations.registry_contracts import source_lineage_contract as lc
from ..integrations.registry_contracts import bootstrap_continuation as bc

DELIVERY_REPAIR = 'DELIVERY_REPAIR'
BOOTSTRAP_MIGRATION = 'BOOTSTRAP_MIGRATION'
BOOTSTRAP_EXTERNAL_291 = 'BOOTSTRAP_EXTERNAL_291'
BOOTSTRAP_RECOVERY_SUCCESSOR = 'BOOTSTRAP_RECOVERY_SUCCESSOR'
RECOVERY_KINDS = (BOOTSTRAP_EXTERNAL_291, BOOTSTRAP_RECOVERY_SUCCESSOR)
BOOTSTRAP_DELIVERY_CORRECTION = 'BOOTSTRAP_DELIVERY_CORRECTION'
CONTINUATION_KINDS = (*RECOVERY_KINDS, BOOTSTRAP_DELIVERY_CORRECTION)
BOOTSTRAP_AUTHORITY_REBIND = 'BOOTSTRAP_AUTHORITY_REBIND'
REBIND_KINDS = (*CONTINUATION_KINDS, BOOTSTRAP_AUTHORITY_REBIND)
# Every kind in either bounded offline route; never exposed as an RPC.
BOOTSTRAP_POSTMERGE = 'BOOTSTRAP_POSTMERGE'
OFFLINE_KINDS = (*REBIND_KINDS, BOOTSTRAP_POSTMERGE)
# One finite owner-reviewed successor of the accepted #298 source.
# Not a Core parent and not an RPC or reusable bootstrap recovery.
ENROLLMENT_EDGE = 'OWNER_REVIEWED_ENROLLMENT_EDGE'
MANUAL_MERGE = 'OWNER_ACCOUNTED_MANUAL_MERGE'
OFFLINE_ONLY = (*OFFLINE_KINDS, ENROLLMENT_EDGE, MANUAL_MERGE)
from ..integrations.registry_contracts.transition_contract import (
    ENROLLMENT_BASE as _ENROLLMENT_BASE, ENROLLMENT_REVISION as _ENROLLMENT_REVISION,
    MAX_MANUAL_ENROLLMENT_EDGES)


def continuation_kinds(version):
    sc.need(type(version) is int and version in (3,4),'SOURCE_BOOTSTRAP_CONTINUATION_SCOPE')
    return CONTINUATION_KINDS if version==3 else REBIND_KINDS


def continuation_prior_pins(version):
    continuation_kinds(version)
    return ((bc.REVIEW_292,bc.EVIDENCE_292),)*2 + (((bc.REVIEW_293,bc.EVIDENCE_293),) if version==4 else ())

_RECOVERY_291 = 'b237dc049a57dd62ff44ec3caa9ce6d0e8b80fbf'
_RECOVERY_291_HEAD = 'bd8eff5f948c453d91973f3ba89cb4004bd8d650'
_RECOVERY_291_TREE = '74c2d97eba75916905614d32c21d058f76cc4540'
# The reviewed #289 starting point, not a reusable historical repair route.
_BOOTSTRAP_BASE = '073d6f8701595e499eac5a1fa0cbe90accb05819'
_BOOTSTRAP_EVENT = '9a256ed2f8a9fd9e43806c8b756850936ee61a16adcde44be544a18f69f28658'
_DELIVERY_287 = '87867ef670b5f8ae16645dbc2c25ea19a5e15e0e'
_DELIVERY_288 = '5ab74dbd5f4f743b325bafd2444486180c3cdf7f'
_DELIVERY_288_EVENT = '50b368d0fb366fd2dffec1b15b2f1e6bdbfa8694275352f4dae6006952e0d6a3'
MAX_SOURCE_EVENTS=64
MAX_SOURCE_BYTES=4_000_000
SCHEMA="""CREATE TABLE source_events(revision INTEGER PRIMARY KEY CHECK(revision>=1),
    operation_id TEXT UNIQUE NOT NULL, release_revision INTEGER NOT NULL,
    release_digest TEXT NOT NULL, request TEXT NOT NULL, previous_digest TEXT NOT NULL,
    event_digest TEXT UNIQUE NOT NULL, receipt TEXT NOT NULL)"""


def postmerge_kinds(terminal_revision):
    """Fixed original three edges, bounded factual suffix; schema != count."""
    sc.need(type(terminal_revision) is int and 7<=terminal_revision<=MAX_SOURCE_EVENTS,
            'SOURCE_BOOTSTRAP_POSTMERGE_SCOPE')
    return (*CONTINUATION_KINDS, *((BOOTSTRAP_POSTMERGE,)*(terminal_revision-6)))


def _repair_base(revision):
    # Finite initial-delivery repair edges only.
    if revision == 1:
        return 'TRANSITION', 287, _DELIVERY_287, None
    if revision == 2:
        return DELIVERY_REPAIR, 288, _DELIVERY_288, _DELIVERY_288_EVENT
    raise Denied('SOURCE_DELIVERY_REPAIR_SCOPE')


def request(value,store):
    sc.fields(value,('operationId','kind','parentRequestId','proposal','observation',
                     'evidenceDigest','transition'))
    sc.uuid_id(value['operationId'])
    sc.need(value['kind'] in ('TRANSITION','MERGE','EXTERNAL_MERGE',DELIVERY_REPAIR,BOOTSTRAP_MIGRATION,*OFFLINE_ONLY))
    p=lc.proposal(value['proposal'])
    sc.need(p['repository']==store.scope['repository'])
    lc.observation(value['observation'],p)
    sc.hex_id(value['evidenceDigest'],64)
    if value['kind']=='TRANSITION':
        sc.need(value['parentRequestId'] is None)
        lc.transition(value['transition'],p,value['observation'],store.expected_legacy,
                      store.scope,store.transition_digest)
    elif value['kind'] in (ENROLLMENT_EDGE,MANUAL_MERGE):
        detail=value['transition']
        sc.need(type(detail) is dict,'SOURCE_ENROLLMENT_EDGE_SCOPE')
        version=detail.get('schemaVersion')
        batch=version in (2,3)
        terminal=value['kind']==ENROLLMENT_EDGE
        fields=('schemaVersion','predecessorOperationId','predecessorEventDigest','reviewDigest')
        if terminal:fields+=('predecessorAuthorityDigest','successorAuthorityDigest')
        if batch:fields+=('batchSize','batchIndex')
        if version==3:fields+=('epochPredecessor',)
        sc.fields(detail,fields)
        if version==3:
            from ..integrations.registry_contracts.transition_contract import enrollment_edge_pin
            receipt=enrollment_edge_pin(detail['epochPredecessor'])
            sc.need(type(detail['batchIndex']) is int,'SOURCE_MANUAL_ENROLLMENT_SCOPE')
            sc.need(receipt['kind']==ENROLLMENT_EDGE and receipt['instanceId']==store.instance_id
                    and receipt['sourceRevision']<=p['expectedSourceRevision']-detail['batchIndex'],
                    'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
        sc.uuid_id(detail['predecessorOperationId'])
        for k in fields:
            if k.endswith('Digest'):sc.hex_id(detail[k],64)
        sc.need(type(version) is int and (batch or (version==1 and terminal))
                and value['parentRequestId'] is None and (version==3 or p['number']>298)
                and (not terminal or detail['predecessorAuthorityDigest']!=detail['successorAuthorityDigest']),
                'SOURCE_ENROLLMENT_EDGE_SCOPE')
        if batch:
            count,index=detail['batchSize'],detail['batchIndex']
            sc.need(type(count) is int and type(index) is int
                    and 1<=count<=MAX_MANUAL_ENROLLMENT_EDGES and 0<=index<count
                    and terminal==(index==count-1)
                    and (version==3 or (p['expectedSourceRevision']==_ENROLLMENT_REVISION+index
                         and (index!=0 or p['baseSha']==_ENROLLMENT_BASE)))
                    and value['operationId']==manual_edge_id(detail['predecessorOperationId'],
                        value['kind'],value['observation']['mergeSha']),
                    'SOURCE_MANUAL_ENROLLMENT_SCOPE')
        else:
            sc.need(p['expectedSourceRevision']==_ENROLLMENT_REVISION
                    and p['baseSha']==_ENROLLMENT_BASE
                    and value['operationId']==enrollment_edge_id(detail['predecessorOperationId'],
                                                                value['observation']['mergeSha']),
                    'SOURCE_ENROLLMENT_EDGE_SCOPE')
    elif value['kind'] == DELIVERY_REPAIR:
        detail = value['transition']
        sc.fields(detail, ('predecessorOperationId', 'predecessorEventDigest'))
        sc.uuid_id(detail['predecessorOperationId'])
        sc.hex_id(detail['predecessorEventDigest'], 64)
        _, number, base, event = _repair_base(p['expectedSourceRevision'])
        sc.need(value['parentRequestId'] is None and p['baseSha'] == base
                and p['number'] > number
                and (event is None or detail['predecessorEventDigest'] == event)
                and value['operationId'] == delivery_repair_id(
                    detail['predecessorOperationId'], value['observation']['mergeSha']),
                'SOURCE_DELIVERY_REPAIR_SCOPE')
    elif value['kind'] == BOOTSTRAP_MIGRATION:
        detail = value['transition']
        sc.fields(detail, ('schemaVersion','predecessorOperationId','predecessorEventDigest','reviewDigest'))
        sc.uuid_id(detail['predecessorOperationId'])
        sc.hex_id(detail['reviewDigest'],64)
        sc.need(type(detail['schemaVersion']) is int and detail['schemaVersion']==1
                and value['parentRequestId'] is None and p['expectedSourceRevision']==3
                and p['baseSha']==_BOOTSTRAP_BASE and p['number']>289
                and detail['predecessorEventDigest']==_BOOTSTRAP_EVENT
                and value['operationId']==bootstrap_migration_id(
                    detail['predecessorOperationId'],value['observation']['mergeSha']),
                'SOURCE_BOOTSTRAP_SCOPE')
    elif value['kind'] in OFFLINE_KINDS and type(value['transition']) is dict and value['transition'].get('schemaVersion') == 5:
        detail=value['transition']
        sc.fields(detail,('schemaVersion','predecessorOperationId','predecessorEventDigest',
                          'reviewDigest','prepareDigest','batchEvidenceDigest','terminalRevision'))
        sc.uuid_id(detail['predecessorOperationId'])
        for k in ('predecessorEventDigest','prepareDigest','batchEvidenceDigest'):
            sc.hex_id(detail[k],64)
        terminal=detail['terminalRevision']
        index=p['expectedSourceRevision']-3
        kinds=postmerge_kinds(terminal)
        sc.need(type(detail['schemaVersion']) is int and value['parentRequestId'] is None
                and 0<=index<len(kinds) and value['kind']==kinds[index]
                and value['operationId']==recovery_id(detail['predecessorOperationId'],value['kind'],
                                                      value['observation']['mergeSha']),
                'SOURCE_BOOTSTRAP_POSTMERGE_SCOPE')
        if index<3:
            sc.need((detail['reviewDigest'],value['evidenceDigest'])==continuation_prior_pins(4)[index]
                    and p['classification']=='deployment'
                    and p['baseSha']==(_BOOTSTRAP_BASE,_RECOVERY_291,bc.MERGE_292)[index]
                    and (p['number'],p['headSha'],p['treeSha'],value['observation']['mergeSha'])==
                    ((291,_RECOVERY_291_HEAD,_RECOVERY_291_TREE,_RECOVERY_291),
                     (292,bc.HEAD_292,bc.TREE_292,bc.MERGE_292),
                     (293,bc.HEAD_293,bc.TREE_293,bc.MERGE_293))[index]
                    and (index!=0 or detail['predecessorEventDigest']==_BOOTSTRAP_EVENT),
                    'SOURCE_BOOTSTRAP_POSTMERGE_SCOPE')
        else:
            sc.need(detail['reviewDigest'] is None and p['number']>293
                    and (index!=3 or p['baseSha']==bc.MERGE_293),
                    'SOURCE_BOOTSTRAP_POSTMERGE_SCOPE')
    elif value['kind'] in OFFLINE_KINDS and type(value['transition']) is dict and value['transition'].get('schemaVersion') in (3,4):
        detail=value['transition']
        sc.fields(detail,('schemaVersion','predecessorOperationId','predecessorEventDigest','reviewDigest',
                          'continuationReviewDigest','continuationEvidenceDigest'))
        sc.uuid_id(detail['predecessorOperationId'])
        for key in ('predecessorEventDigest','reviewDigest','continuationReviewDigest','continuationEvidenceDigest'):
            sc.hex_id(detail[key],64)
        version=detail['schemaVersion']
        kinds=continuation_kinds(version)
        sc.need(value['kind'] in kinds,'SOURCE_BOOTSTRAP_CONTINUATION_SCOPE')
        index=kinds.index(value['kind'])
        sc.need(value['parentRequestId'] is None
                and p['expectedSourceRevision']==3+index and p['classification']=='deployment'
                and p['baseSha']==(_BOOTSTRAP_BASE,_RECOVERY_291,bc.MERGE_292,bc.MERGE_293)[index]
                and value['operationId']==recovery_id(detail['predecessorOperationId'],value['kind'],
                                                      value['observation']['mergeSha']),
                'SOURCE_BOOTSTRAP_CONTINUATION_SCOPE')
        prior=continuation_prior_pins(version)
        if index<len(prior):
            sc.need((detail['reviewDigest'],value['evidenceDigest'])==prior[index]
                    and (p['number'],p['headSha'],p['treeSha'],value['observation']['mergeSha'])==
                    ((291,_RECOVERY_291_HEAD,_RECOVERY_291_TREE,_RECOVERY_291),
                     (292,bc.HEAD_292,bc.TREE_292,bc.MERGE_292),
                     (293,bc.HEAD_293,bc.TREE_293,bc.MERGE_293))[index]
                    and (index!=0 or detail['predecessorEventDigest']==_BOOTSTRAP_EVENT),
                    'SOURCE_BOOTSTRAP_CONTINUATION_SCOPE')
        else:
            sc.need(p['number']>(292 if version==3 else 293)
                    and detail['reviewDigest']==detail['continuationReviewDigest']
                    and value['evidenceDigest']==detail['continuationEvidenceDigest'],
                    'SOURCE_BOOTSTRAP_CONTINUATION_SCOPE')
    elif value['kind'] in RECOVERY_KINDS:
        detail = value['transition']
        sc.fields(detail, ('schemaVersion','predecessorOperationId','predecessorEventDigest','reviewDigest'))
        sc.uuid_id(detail['predecessorOperationId'])
        for key in ('predecessorEventDigest','reviewDigest'):
            sc.hex_id(detail[key],64)
        first = value['kind']==BOOTSTRAP_EXTERNAL_291
        sc.need(type(detail['schemaVersion']) is int and detail['schemaVersion']==2
                and value['parentRequestId'] is None
                and p['expectedSourceRevision']==(3 if first else 4)
                and p['baseSha']==(_BOOTSTRAP_BASE if first else _RECOVERY_291)
                and p['classification']=='deployment'
                and value['operationId']==recovery_id(detail['predecessorOperationId'],
                    value['kind'],value['observation']['mergeSha'])
                and ((p['number']==291 and p['headSha']==_RECOVERY_291_HEAD
                      and p['treeSha']==_RECOVERY_291_TREE
                      and value['observation']['mergeSha']==_RECOVERY_291
                      and detail['predecessorEventDigest']==_BOOTSTRAP_EVENT)
                     if first else p['number']>291),
                'SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
    else:
        sc.uuid_id(value['parentRequestId'])
        sc.need(value['transition'] is None)
        if value['kind']=='EXTERNAL_MERGE':
            sc.need(value['operationId']==lc.external_operation(value['parentRequestId']))
    sc.need(len(sc.canonical(value).encode())<=131072)
    return sc.loads_strict(sc.canonical(value))


def delivery_repair_id(predecessor_id, merge_sha):
    return str(uuid.uuid5(uuid.UUID(predecessor_id), 'registry-delivery-repair-v1:' + merge_sha))


def delivery_repair_predecessor(events, revision=1):
    kind, number, cursor, event = _repair_base(revision)
    prior = next((row for row in events.values()
                  if row[1]['sourceRevision'] == revision), None)
    sc.need(prior is not None and prior[0]['kind'] == kind
            and prior[0]['proposal']['number'] == number
            and prior[1]['sourceCursor'] == cursor and prior[2] == 0
            and (event is None or prior[1]['eventDigest'] == event),
            'SOURCE_DELIVERY_REPAIR_PREDECESSOR')
    return prior


def bootstrap_migration_id(predecessor_id, merge_sha):
    return str(uuid.uuid5(uuid.UUID(predecessor_id), 'registry-bootstrap-migration-v1:' + merge_sha))


def bootstrap_predecessor(events):
    prior = next((row for row in events.values() if row[1]['sourceRevision']==3),None)
    sc.need(prior is not None and prior[0]['kind']==DELIVERY_REPAIR
            and prior[0]['proposal']['number']==289 and prior[1]['sourceCursor']==_BOOTSTRAP_BASE
            and prior[1]['eventDigest']==_BOOTSTRAP_EVENT and prior[2]==0,
            'SOURCE_BOOTSTRAP_PREDECESSOR')
    return prior


def enrollment_edge_id(predecessor_id, merge_sha):
    return str(uuid.uuid5(uuid.UUID(predecessor_id),ENROLLMENT_EDGE+':'+merge_sha))


def manual_edge_id(predecessor_id, kind, merge_sha):
    sc.need(kind in (MANUAL_MERGE,ENROLLMENT_EDGE),'SOURCE_MANUAL_ENROLLMENT_SCOPE')
    return str(uuid.uuid5(uuid.UUID(predecessor_id),'manual-delivery-v2:'+kind+':'+merge_sha))


def recovery_id(predecessor_id, kind, merge_sha):
    sc.need(kind in OFFLINE_KINDS,'SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
    return str(uuid.uuid5(uuid.UUID(predecessor_id),kind+':'+merge_sha))


def release_anchor(store,seen,revision):
    sc.revision(revision)
    sc.need(revision<=len(seen),'SOURCE_RELEASE_ANCHOR_CHANGED')
    if revision==0:
        return sc.digest(['registry-v4-release-genesis',store.instance_id,
                          store.expected_legacy,store.transition_digest])
    return list(seen.values())[revision-1][1]['eventDigest']


def replay(store,db,seen):
    return _replay(store,db,seen)


def _replay(store,db,seen,*,pending_recovery=False):
    count, byte_count = db.execute(
        'SELECT COUNT(*),COALESCE(SUM(length(CAST(request AS BLOB)) + '
        'length(CAST(receipt AS BLOB))),0) FROM source_events'
    ).fetchone()
    sc.need(count <= MAX_SOURCE_EVENTS and byte_count <= MAX_SOURCE_BYTES,
            'SOURCE_EVENT_CAPACITY')
    previous=sc.digest(['registry-v4-source-genesis',store.instance_id,
                        store.expected_legacy,store.transition_digest])
    cursor=store.expected_legacy['cursorSha']
    catalog=store.scope['catalogSha256']
    profile=None
    last_anchor=0
    events={}
    numbers=set()
    merges={cursor}
    pending=None
    manual_pending=None
    for rev,ident,anchor,anchor_digest,raw,prev,event,receipt in db.execute(
            'SELECT * FROM source_events ORDER BY revision'):
        try:
            req=request(sc.loads_strict(raw),store)
        except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
            raise Denied('SOURCE_EVENT_CHAIN') from None
        p=req['proposal'];o=req['observation']
        sc.need(rev==len(events)+1 and ident==req['operationId'] and raw==sc.canonical(req)
                and ident not in seen and ident not in events and
                not db.execute('SELECT 1 FROM operations WHERE operation_id=?',(ident,)).fetchone()
                and prev==previous and anchor>=last_anchor and
                anchor_digest==release_anchor(store,seen,anchor) and
                p['expectedSourceRevision']==rev-1 and p['number'] not in numbers
                and o['mergeSha'] not in merges,'SOURCE_EVENT_CHAIN')
        if manual_pending is not None:
            detail=req['transition']
            sc.need(req['kind'] in (MANUAL_MERGE,ENROLLMENT_EDGE)
                    and type(detail) is dict and detail.get('schemaVersion') in (2,3)
                    and (detail['batchSize'],detail['batchIndex'],detail['reviewDigest'],
                         req['evidenceDigest'],anchor,detail['schemaVersion'],detail.get('epochPredecessor'))==manual_pending,
                    'SOURCE_MANUAL_ENROLLMENT_PAIR_REQUIRED')
            manual_pending=None
        if pending is not None:
            expected_kind,expected_schema,expected_pins=pending
            fields=(('prepareDigest','batchEvidenceDigest','terminalRevision') if expected_schema==5
                    else ('continuationReviewDigest','continuationEvidenceDigest'))
            detail=req['transition']
            sc.need(req['kind']==expected_kind and type(detail) is dict
                    and detail.get('schemaVersion')==expected_schema
                    and tuple(detail.get(k) for k in fields)==expected_pins,
                    'SOURCE_BOOTSTRAP_RECOVERY_PAIR_REQUIRED')
            pending=None
        if rev==1:
            sc.need(req['kind']=='TRANSITION' and anchor==0,'SOURCE_TRANSITION_FIRST_REQUIRED')
        else:
            sc.need(p['baseSha']==cursor and p['catalogSha256']==catalog and
                    p['profileDigest']==profile, 'SOURCE_CURSOR_OR_EPOCH_CHANGED')
            if req['kind'] in (ENROLLMENT_EDGE,MANUAL_MERGE):
                prior=list(events.values())[-1]
                detail=req['transition']
                index=detail.get('batchIndex',0)
                if index==0:
                    if detail['schemaVersion']==3:
                        verify_epoch_predecessor(events,detail['epochPredecessor'])
                    else:
                        sc.need(prior[0]['proposal']['number']==298
                                and prior[1]['sourceRevision']==_ENROLLMENT_REVISION
                                and prior[1]['sourceCursor']==_ENROLLMENT_BASE,
                                'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
                else:
                    old=prior[0]['transition']
                    sc.need(prior[0]['kind']==MANUAL_MERGE and prior[2]==anchor
                            and old['batchSize']==detail['batchSize'] and old['batchIndex']==index-1
                            and old['reviewDigest']==detail['reviewDigest']
                            and prior[0]['evidenceDigest']==req['evidenceDigest'],
                            'SOURCE_MANUAL_ENROLLMENT_PAIR_REQUIRED')
                sc.need(detail['predecessorOperationId']==prior[1]['operationId']
                        and detail['predecessorEventDigest']==prior[1]['eventDigest'],
                        'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
                if detail['schemaVersion']==3 and req['kind']==ENROLLMENT_EDGE:
                    old_epoch=verify_epoch_predecessor(events,detail['epochPredecessor'])
                    sc.need(old_epoch[0]['transition']['successorAuthorityDigest']==detail['predecessorAuthorityDigest'],
                            'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
                if req['kind']==MANUAL_MERGE:
                    manual_pending=(detail['batchSize'],index+1,detail['reviewDigest'],
                                    req['evidenceDigest'],anchor,detail['schemaVersion'],detail.get('epochPredecessor'))
            elif req['kind'] == DELIVERY_REPAIR:
                _, predecessor, _ = delivery_repair_predecessor(events, rev-1)
                sc.need(anchor == 0 and req['transition'] == {
                    'predecessorOperationId': predecessor['operationId'],
                    'predecessorEventDigest': predecessor['eventDigest'],
                }, 'SOURCE_DELIVERY_REPAIR_PREDECESSOR')
            elif req['kind']==BOOTSTRAP_MIGRATION:
                _, predecessor, _ = bootstrap_predecessor(events)
                sc.need(anchor==0 and req['transition']['predecessorOperationId']==predecessor['operationId']
                        and req['transition']['predecessorEventDigest']==predecessor['eventDigest'],
                        'SOURCE_BOOTSTRAP_PREDECESSOR')
            elif req['kind'] in OFFLINE_KINDS and req['transition']['schemaVersion']==5:
                detail=req['transition']
                kinds=postmerge_kinds(detail['terminalRevision'])
                index=rev-4
                prior=bootstrap_predecessor(events) if index==0 else list(events.values())[-1]
                predecessor=prior[1]
                fields=('prepareDigest','batchEvidenceDigest','terminalRevision')
                sc.need(anchor==0 and 0<=index<len(kinds) and req['kind']==kinds[index]
                        and (index==0 or (
                            prior[0]['kind']==kinds[index-1]
                            and prior[0]['transition']['schemaVersion']==5
                            and all(prior[0]['transition'][k]==detail[k] for k in fields)))
                        and detail['predecessorOperationId']==predecessor['operationId']
                        and detail['predecessorEventDigest']==predecessor['eventDigest'],
                        'SOURCE_BOOTSTRAP_POSTMERGE_PREDECESSOR')
                if index<len(kinds)-1:
                    pending=(kinds[index+1],5,tuple(detail[k] for k in fields))
            elif req['kind'] in OFFLINE_KINDS and req['transition']['schemaVersion'] in (3,4):
                version=req['transition']['schemaVersion']
                kinds=continuation_kinds(version)
                index=kinds.index(req['kind'])
                prior=bootstrap_predecessor(events) if index==0 else list(events.values())[-1]
                predecessor=prior[1]
                sc.need(anchor==0 and (index==0 or (
                    prior[0]['kind']==kinds[index-1]
                    and prior[0]['transition']['schemaVersion']==version
                    and all(prior[0]['transition'][k]==req['transition'][k]
                            for k in ('continuationReviewDigest','continuationEvidenceDigest'))))
                    and req['transition']['predecessorOperationId']==predecessor['operationId']
                    and req['transition']['predecessorEventDigest']==predecessor['eventDigest'],
                    'SOURCE_BOOTSTRAP_CONTINUATION_PREDECESSOR')
                if index<len(kinds)-1:
                    pending=(kinds[index+1],version,
                             tuple(req['transition'][k] for k in ('continuationReviewDigest','continuationEvidenceDigest')))
            elif req['kind'] in RECOVERY_KINDS:
                first=req['kind']==BOOTSTRAP_EXTERNAL_291
                if first:pending=(BOOTSTRAP_RECOVERY_SUCCESSOR,2,(None,None))
                prior=bootstrap_predecessor(events) if first else list(events.values())[-1]
                predecessor=prior[1]
                sc.need(anchor==0 and (first or (
                    prior[0]['kind']==BOOTSTRAP_EXTERNAL_291
                    and prior[0]['evidenceDigest']==req['evidenceDigest']
                    and prior[0]['transition']['reviewDigest']==req['transition']['reviewDigest']))
                    and req['transition']['predecessorOperationId']==predecessor['operationId']
                    and req['transition']['predecessorEventDigest']==predecessor['eventDigest'],
                    'SOURCE_BOOTSTRAP_RECOVERY_PREDECESSOR')
            else:
                sc.need(req['kind'] in ('MERGE','EXTERNAL_MERGE'), 'SOURCE_CURSOR_OR_EPOCH_CHANGED')
            if rev==5 and list(events.values())[-1][0]['kind']==BOOTSTRAP_EXTERNAL_291:
                sc.need(req['kind']==BOOTSTRAP_RECOVERY_SUCCESSOR,'SOURCE_BOOTSTRAP_RECOVERY_PAIR_REQUIRED')
        result=source_receipt(store,req,previous=previous,revision=rev,
                              anchor=anchor,anchor_digest=anchor_digest)
        calculated=result['eventDigest']
        sc.need(event==calculated and receipt==sc.canonical(result),'SOURCE_EVENT_CHAIN')
        events[ident]=(req,result,anchor)
        numbers.add(p['number']);merges.add(o['mergeSha'])
        previous,cursor,catalog,profile,last_anchor=calculated,o['mergeSha'],p['catalogSha256'],p['profileDigest'],anchor
    sc.need(pending_recovery or pending is None,
            'SOURCE_BOOTSTRAP_RECOVERY_PAIR_REQUIRED')
    sc.need(pending_recovery or manual_pending is None,'SOURCE_MANUAL_ENROLLMENT_PAIR_REQUIRED')
    return {'sourceRevision':len(events),'cursor':cursor,'eventDigest':previous,
            'catalogSha256':catalog,'profileDigest':profile,'events':events,
            'eventBytes':byte_count}


def require_merge_capacity(view, proposal):
    # A MERGE stores the canonical proposal once. The remaining request
    # fields (including the fixed-shape observation) and bounded receipt
    # fit in 4096 bytes even with the longest admitted repository name.
    maximum_bytes = len(sc.canonical(proposal).encode()) + 4096
    sc.need(view['sourceRevision'] < MAX_SOURCE_EVENTS and
            view['eventBytes'] + maximum_bytes <= MAX_SOURCE_BYTES,
            'SOURCE_EVENT_CAPACITY')


def append(store,db,req,seen):
    sc.need(req['kind'] not in OFFLINE_ONLY,'SOURCE_BOOTSTRAP_RECOVERY_OFFLINE_REQUIRED')
    return _append(store,db,req,seen)


def append_bootstrap_recovery(store,db,edges,seen,*,review_digest,evidence_digest):
    # Both verified edges belong to the same existing owner-only transaction.
    # No public method can append either edge, and normal replay rejects a half.
    sc.need(db.in_transaction and not seen and len(edges)==2,'SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
    current=replay(store,db,seen)
    sc.need(current['sourceRevision'] in (3,5),'SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
    predecessor=bootstrap_predecessor(current['events'])[1]
    result=[]
    for kind,edge in zip(RECOVERY_KINDS,edges):
        req=request({'operationId':recovery_id(predecessor['operationId'],kind,edge['observation']['mergeSha']),
            'kind':kind,'parentRequestId':None,'proposal':edge['proposal'],'observation':edge['observation'],
            'evidenceDigest':evidence_digest,'transition':{'schemaVersion':2,
            'predecessorOperationId':predecessor['operationId'],
            'predecessorEventDigest':predecessor['eventDigest'],'reviewDigest':review_digest}},store)
        predecessor=_append(store,db,req,seen,pending_recovery=True)
        result.append(predecessor)
    final=replay(store,db,seen)
    sc.need(final['sourceRevision']==5 and final['cursor']==result[-1]['sourceCursor'],
            'SOURCE_BOOTSTRAP_RECOVERY_PAIR_REQUIRED')
    return result


def append_bootstrap_continuation(store,db,edges,seen,*,review_digest,evidence_digest,version=3):
    """One atomic bounded sequence, selected by the authenticated review version."""
    kinds=continuation_kinds(version)
    prior=continuation_prior_pins(version)
    revision=3+len(kinds)
    sc.need(db.in_transaction and not seen and len(edges)==len(kinds),'SOURCE_BOOTSTRAP_CONTINUATION_SCOPE')
    current=replay(store,db,seen)
    sc.need(current['sourceRevision'] in (3,revision),'SOURCE_BOOTSTRAP_CONTINUATION_SCOPE')
    predecessor=bootstrap_predecessor(current['events'])[1]
    result=[]
    for index,(kind,edge) in enumerate(zip(kinds,edges)):
        review,evidence=prior[index] if index<len(prior) else (review_digest,evidence_digest)
        req=request({'operationId':recovery_id(predecessor['operationId'],kind,edge['observation']['mergeSha']),
            'kind':kind,'parentRequestId':None,'proposal':edge['proposal'],'observation':edge['observation'],
            'evidenceDigest':evidence,'transition':{'schemaVersion':version,
            'predecessorOperationId':predecessor['operationId'],'predecessorEventDigest':predecessor['eventDigest'],
            'reviewDigest':review,'continuationReviewDigest':review_digest,
            'continuationEvidenceDigest':evidence_digest}},store)
        predecessor=_append(store,db,req,seen,pending_recovery=True)
        result.append(predecessor)
    final=replay(store,db,seen)
    sc.need(final['sourceRevision']==revision and final['cursor']==result[-1]['sourceCursor'],
            'SOURCE_BOOTSTRAP_CONTINUATION_SCOPE')
    return result


def append_bootstrap_postmerge(store,db,edges,seen,*,prepare_digest,evidence_digest):
    """Only the protected offline entrypoint may supply independently verified edges."""
    sc.need(type(edges) is list and db.in_transaction and not seen,
            'SOURCE_BOOTSTRAP_POSTMERGE_SCOPE')
    terminal=3+len(edges)
    kinds=postmerge_kinds(terminal)
    current=replay(store,db,seen)
    sc.need(current['sourceRevision'] in (3,terminal),'SOURCE_BOOTSTRAP_POSTMERGE_SCOPE')
    predecessor=bootstrap_predecessor(current['events'])[1]
    result=[]
    for index,(kind,edge) in enumerate(zip(kinds,edges)):
        sc.fields(edge,('proposal','observation','evidenceDigest'))
        historical=continuation_prior_pins(4)
        review,expected_evidence=historical[index] if index<3 else (None,edge['evidenceDigest'])
        sc.need(edge['evidenceDigest']==expected_evidence,'SOURCE_BOOTSTRAP_POSTMERGE_SCOPE')
        req=request({'operationId':recovery_id(predecessor['operationId'],kind,edge['observation']['mergeSha']),
            'kind':kind,'parentRequestId':None,'proposal':edge['proposal'],'observation':edge['observation'],
            'evidenceDigest':expected_evidence,'transition':{'schemaVersion':5,
            'predecessorOperationId':predecessor['operationId'],'predecessorEventDigest':predecessor['eventDigest'],
            'reviewDigest':review,'prepareDigest':prepare_digest,
            'batchEvidenceDigest':evidence_digest,'terminalRevision':terminal}},store)
        predecessor=_append(store,db,req,seen,pending_recovery=True)
        result.append(predecessor)
    final=replay(store,db,seen)
    sc.need(final['sourceRevision']==terminal and final['cursor']==result[-1]['sourceCursor'],
            'SOURCE_BOOTSTRAP_POSTMERGE_SCOPE')
    return result


def source_receipt(store, req, *, previous, revision, anchor, anchor_digest):
    event=sc.digest([previous,revision,anchor,anchor_digest,sc.digest(req)])
    version=req['transition']['schemaVersion'] if req['kind'] in (MANUAL_MERGE,ENROLLMENT_EDGE) else 1
    return {'schemaVersion':{1:4,2:5,3:6}[version],'instanceId':store.instance_id,'operationId':req['operationId'],
            'sourceRevision':revision,'sourceCursor':req['observation']['mergeSha'],'eventDigest':event,
            'requestDigest':sc.digest(req),'kind':req['kind'],'deploymentAuthorized':False,
            'integrityModel':'LOCAL_EVENT_CHAIN_ONLY'}


def verify_epoch_predecessor(events, pin):
    # The latest actual enrollment edge, not any caller-supplied historical
    # authority, must be the predecessor. Ordinary source events may follow.
    rows=[r for r in events.values() if r[0]['kind']==ENROLLMENT_EDGE]
    sc.need(bool(rows),'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
    row=rows[-1];detail=row[0]['transition']
    sc.need(pin=={'reviewDigest':detail['reviewDigest'],'evidenceDigest':row[0]['evidenceDigest'],
                  'sourceReceipt':row[1],'predecessorAuthorityDigest':detail['predecessorAuthorityDigest']},
            'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
    return row


def manual_enrollment_requests(store, view, edges, *, review_digest, evidence_digest, review):
    """Derive the whole immutable batch using the same receipt formula as append."""
    version=review['schemaVersion']
    sc.need(type(edges) is list and 1<=len(edges)<=MAX_MANUAL_ENROLLMENT_EDGES
            and version in (2,3)
            and (version==3 or (view['sourceRevision']==_ENROLLMENT_REVISION and view['sourceCursor']==_ENROLLMENT_BASE)),
            'SOURCE_MANUAL_ENROLLMENT_SCOPE')
    if version==3:
        old=verify_epoch_predecessor(view['sourceOperations'],review['predecessorEdge'])
        sc.need(old[0]['transition']['successorAuthorityDigest']==review['predecessorAuthorityDigest'],
                'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
    prior=list(view['sourceOperations'].values())[-1][1]
    seen=view['operations'];anchor=len(seen);ad=release_anchor(store,seen,anchor)
    requests=[]
    for index,edge in enumerate(edges):
        p,o=edge['proposal'],edge['observation']
        terminal=index==len(edges)-1
        kind=ENROLLMENT_EDGE if terminal else MANUAL_MERGE
        detail={'schemaVersion':version,'batchSize':len(edges),'batchIndex':index,
                'predecessorOperationId':prior['operationId'],'predecessorEventDigest':prior['eventDigest'],
                'reviewDigest':review_digest}
        if version==3:detail['epochPredecessor']=review['predecessorEdge']
        if terminal:
            detail.update({k:review[k] for k in ('predecessorAuthorityDigest','successorAuthorityDigest')})
        req=request({'operationId':manual_edge_id(prior['operationId'],kind,o['mergeSha']),
            'kind':kind,'parentRequestId':None,'proposal':p,'observation':o,
            'evidenceDigest':evidence_digest,'transition':detail},store)
        prior=source_receipt(store,req,previous=prior['eventDigest'],
                            revision=prior['sourceRevision']+1,anchor=anchor,anchor_digest=ad)
        requests.append(req)
    return requests


def append_manual_enrollment(store,db,requests,seen):
    """All edges or none; replay rejects a partial batch outside this transaction."""
    sc.need(db.in_transaction and type(requests) is list
            and 1<=len(requests)<=MAX_MANUAL_ENROLLMENT_EDGES
            and all(r['kind']==MANUAL_MERGE for r in requests[:-1])
            and requests[-1]['kind']==ENROLLMENT_EDGE
            and all(r['transition'].get('schemaVersion') in (2,3) and r['transition']['schemaVersion']==requests[-1]['transition']['schemaVersion'] and r['transition']['batchSize']==len(requests)
                    and r['transition']['batchIndex']==i for i,r in enumerate(requests)),
            'SOURCE_MANUAL_ENROLLMENT_SCOPE')
    out=[]
    # _append permits intermediate replay only inside this protected transaction.
    for i,req in enumerate(requests):
        out.append(_append(store,db,req,seen,pending_recovery=True))
    replay(store,db,seen)
    return out


def _append(store,db,req,seen,*,pending_recovery=False):
    view=_replay(store,db,seen,pending_recovery=pending_recovery)
    ident=req['operationId']
    prior=view['events'].get(ident)
    if prior:
        if prior[0]!=req:raise Conflict('SOURCE_OPERATION_CONFLICT')
        return prior[1]
    p=req['proposal']
    if p['expectedSourceRevision']!=view['sourceRevision']:
        raise Stale('SOURCE_REVISION_CHANGED')
    if view['sourceRevision'] and p['baseSha']!=view['cursor']:
        raise Stale('SOURCE_CURSOR_CHANGED')
    sc.need(view['sourceRevision']<MAX_SOURCE_EVENTS and ident not in seen,'SOURCE_EVENT_CAPACITY_OR_COLLISION')
    rev=view['sourceRevision']+1
    anchor=len(seen);ad=release_anchor(store,seen,anchor)
    result=source_receipt(store,req,previous=view['eventDigest'],revision=rev,
                          anchor=anchor,anchor_digest=ad)
    event=result['eventDigest']
    raw,receipt=sc.canonical(req),sc.canonical(result)
    sc.need(view['eventBytes']+len(raw.encode())+len(receipt.encode())<=MAX_SOURCE_BYTES,
            'SOURCE_EVENT_CAPACITY')
    db.execute('INSERT INTO source_events VALUES(?,?,?,?,?,?,?,?)',
               (rev,ident,anchor,ad,raw,view['eventDigest'],event,receipt))
    _replay(store,db,seen,pending_recovery=pending_recovery)
    return result
