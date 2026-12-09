"""Bounded #292 continuation: authenticate history extension, not an execution route.

Only a caller-owned read-only SQLite snapshot is admitted. The finite
first-enrollment verifier also reads its sibling native worker receipt DB.
No writes, credential access, generic history exceptions, or retry.
"""
import re
from ..core import Core
from ..integrations.registry_contracts import semantic_contract as sc
from .transition_authority import stored_authority_witness, _rows_digest

ACTOR='repo-sonar-read-proposal-actor'
REPO='fortis-approvals'
from ..integrations.registry_contracts import source_lineage_contract as bc

PUBLICATION=(
    ('workspace','create_task'),('workspace','inspect'),('workspace','stage'),
    ('workspace','commit'),('github','push_commits'),('github','create_pull_request'))
NORMAL_EVENTS=(('APPROVED',{'policy':'ALLOW'}),('DISPATCHED',{}),('EXECUTED',{}))
CREATE_EVENTS=NORMAL_EVENTS[:2]+tuple((state,{'origin':'GITHUB_ADAPTER',
    'effectAssessment':'OUTCOME_UNCONFIRMED','providerAcknowledged':ack}) for state,ack in (
        ('PR_CREATE_POST_STARTED',False),('PR_CREATE_POST_ACKNOWLEDGED',True)))+NORMAL_EVENTS[2:]
ERROR='SOURCE_BOOTSTRAP_HISTORY_CONTINUITY_CHANGED'


receipt_pin=bc.receipt_pin

def _row(db,pin,coordinate,policy_version):
    bc.receipt_pin_contract(pin)
    found=db.execute('SELECT rowid AS _rowid,* FROM requests WHERE id=?',(pin['requestId'],)).fetchone()
    sc.need(found is not None,ERROR)
    row=Core._view(None,found);req=row['request'];result=row['result']
    if coordinate is None:
        coordinate=(req['service'],req['operation'])
        sc.need(coordinate in PUBLICATION,ERROR)
    sc.need(row['actor']==ACTOR and row['state']=='EXECUTED'
            and row['decision'] is None and row['owner'] is None and row['failure'] is None
            and row['policyVersion']==policy_version
            and (req['service'],req['operation'])==coordinate
            and req['requestId']==row['requestId']==pin['requestId']
            and req['target']==REPO and req['expectedVersion']==0
            and Core._payload(req)==found['payload']
            and sc.canonical(row['preview'])==found['snapshot']
            and type(result) is dict and sc.canonical(result)==found['result']
            and result['requestId']==req['requestId'] and result['operation']==req['operation']
            and result['repository']==REPO
            and row['fingerprint']==sc.digest({'actor':row['actor'],'request':req,
                'policyVersion':row['policyVersion'],'preview':row['preview']})
            and sc.digest(row)==pin['requestDigest']
            and sc.digest({'source':'native-worker-job' if coordinate[0]=='workspace' else 'github-receipts',
                           'result':result})==pin['receiptDigest'],ERROR)
    events=[]
    for event in db.execute('SELECT seq,at,state,detail FROM events WHERE request_id=? ORDER BY seq LIMIT 7',
                            (req['requestId'],)):
        detail=sc.loads_strict(event['detail'])
        sc.need(sc.canonical(detail)==event['detail'],ERROR)
        events.append({'seq':event['seq'],'at':event['at'],'state':event['state'],'detail':detail})
    expected=CREATE_EVENTS if coordinate==PUBLICATION[-1] else NORMAL_EVENTS
    # Existing Core.reconcile may confirm the original durable receipt
    # directly from DISPATCHED or after UNCERTAIN. No re-dispatch, owner
    # closure, new attempt row or goal-only inference is accepted.
    recovered=expected[:-1]+(('EXECUTED',{'recovered':True}),)
    recovered_uncertain=expected[:-1]+(('UNCERTAIN',{}),('EXECUTED',{'recovered':True}))
    allowed=(expected,recovered,recovered_uncertain)
    if coordinate==('workspace','update_main_from_pr'):
        # Incumbent WorkspaceAdapter timeout is observed while DISPATCHED,
        # before Core records UNCERTAIN. Reconcile may win that race.
        # This event is diagnostic ONLY; both shapes still require the
        # exact original EXECUTED receipt, never a new attempt or no-effect claim.
        observed=expected[:-1]+(('ERROR_OBSERVED',{'stage':'WORKSPACE_ADAPTER','code':'RUNTIME_ERROR'}),)
        allowed+=(observed+recovered[-1:],observed+recovered_uncertain[-2:])
    # Canonical comparison also distinguishes JSON true from integer 1.
    sc.need(sc.canonical([(e['state'],e['detail']) for e in events]) in
            tuple(sc.canonical(sequence) for sequence in allowed)
            and sc.digest(events)==pin['eventsDigest']
            and row['createdAt']<=events[0]['at']
            and all(a['at']<=b['at'] and a['seq']<b['seq'] for a,b in zip(events,events[1:]))
            and events[1]['at']<row['expiresAt'],ERROR)
    return found['_rowid'],row,events


def _prefix(db,current,rowid,seq):
    """Same row framing and schema as stored_authority_witness, no DB edits."""
    schema=[list(r) for r in db.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE tbl_name IN ('requests','events') ORDER BY type,name")]
    rows={'requests':_rows_digest(db.execute('SELECT rowid,* FROM requests WHERE rowid<=? ORDER BY rowid',(rowid,))),
          'events':_rows_digest(db.execute('SELECT rowid,* FROM events WHERE seq<=? ORDER BY rowid',(seq,))),
          'eventsSequence':_rows_digest([('events',seq)] if seq else [])}
    return sc.digest({**current,'coreHistoryDigest':sc.digest({'schema':schema,'tables':rows})})


def _suffix(db,before,after,rows):
    """Exact append only: no extra requests, events, or changes to older rows."""
    start_row,start_event=before; end_row,end_event=after
    sc.need([r[0] for r in rows]==[x[0] for x in db.execute(
        'SELECT rowid FROM requests WHERE rowid>? AND rowid<=? ORDER BY rowid',(start_row,end_row))]
        and [(e['seq'],r[1]['requestId']) for r in rows for e in r[2]]==
        [tuple(x) for x in db.execute('SELECT seq,request_id FROM events WHERE seq>? AND seq<=? ORDER BY seq',
                                    (start_event,end_event))]
        and all(r[0]>start_row and r[2][0]['seq']>start_event for r in rows),ERROR)


def _sync(row,*,number,base,head,merge,merged_at):
    _,r,events=row;req=r['request'];params=req['params'];data=r['result']['data']
    sc.need(params=={'number':number,'expectedHeadSha':base,'expectedPrHeadSha':head,'expectedMergeSha':merge}
            and r['preview']=={'operation':'update_main_from_pr','repository':REPO,'params':params,
                              'mergeSha':merge,'externalPullNumber':number}
            and r['createdAt']>=merged_at
            and data['branch']=='main' and data['headSha']==merge and data['clean'] is True
            and data['status']==data['diff']=='' and data['untracked']=={}
            and data['diffTruncated'] is False,ERROR)
    for k in ('treeSha256','indexSha256'):sc.hex_id(data[k],64)


def _publication(rows,proposal,task,*,base=None):
    """One task/PR, up to two successful same-scope pre-Review CI repairs.

    Inspects may occur between steps but cannot change the expected HEAD.
    All requests still require exact native successful receipt/event pins.
    No unconfirmed/persisted failed attempt, owner ASK, body edit, new task, or arbitrary write.
    """
    import hashlib
    sc.need(type(task) is str and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,99}',task)
            and bc.publication_size(rows),ERROR)
    base=bc.MERGE_292 if base is None else base
    sc.need(proposal['baseSha']==base,ERROR)
    head=base; remote=None; branch='task/'+task
    phase='create'; latest=None; staged=None; allowed_paths=None; pr_seen=False; pushes=0
    for _,r,_ in rows:
        req=r['request'];p=req['params'];result=r['result'];preview=r['preview']
        coord=(req['service'],req['operation'])
        sc.need(coord in PUBLICATION,ERROR)
        op=coord[1]
        if op in ('create_task','inspect','stage','commit'):
            data=result['data']
            sc.need(data['branch']==branch and p['task']==task,ERROR)
            for k in ('treeSha256','indexSha256'):sc.hex_id(data[k],64)
            if op!='commit':sc.need(data['headSha']==head,ERROR)
        if op=='create_task':
            sc.need(phase=='create' and p=={'task':task,'baseSha':base,'adoptHeadSha':None}
                    and data['clean'] is True,ERROR)
            phase='inspect'
        elif op=='inspect':
            sc.need(phase!='create' and p=={'task':task},ERROR)
            if phase=='inspect':phase='stage'
            if phase=='commit':sc.need(data['indexSha256']==staged['indexSha256'],ERROR)
            latest=data
        elif op=='stage':
            sc.fields(p,('task','expectedHeadSha','expectedTreeSha256','paths'))
            paths=p['paths']
            sc.need(phase in ('stage','done') and latest is not None
                    and p['expectedHeadSha']==head and p['expectedTreeSha256']==latest['treeSha256']
                    and type(paths) is list and bool(paths) and len(paths)==len(set(paths))
                    and (allowed_paths is None or set(paths)<=allowed_paths),ERROR)
            staged=data;stage_paths=sorted(paths);phase='commit'
        elif op=='commit':
            sc.fields(p,('task','expectedHeadSha','expectedIndexSha256','message'))
            sc.need(phase=='commit' and p['expectedHeadSha']==head
                    and p['expectedIndexSha256']==staged['indexSha256']
                    and data['clean'] is True and data['headSha']!=head,ERROR)
            new=data['headSha'];sc.hex_id(new,40);phase='push';head=new;latest=None
        elif op=='push_commits':
            sc.fields(p,('task','artifactSha256','expectedHeadSha','newSha'))
            sc.need(phase=='push' and pushes<3 and p['task']==task
                    and p['expectedHeadSha']==remote and p['newSha']==head
                    and result['branch']==branch and result['sha']==head
                    and result['bundleSha256']==p['artifactSha256']
                    and preview['baseSha']==base and preview['branch']==branch
                    and preview['newSha']==head and preview['expectedHeadSha']==remote
                    and preview['bundleSha256']==p['artifactSha256']
                    and preview['task']==task and preview['commits']==[head]
                    and preview['sensitivePaths']==preview['sensitivePreview']==[]
                    and preview['paths']==result['paths']==stage_paths,ERROR)
            if allowed_paths is None:allowed_paths=set(stage_paths)
            remote=head;pushes+=1;phase='done' if pr_seen else 'pr'
            # Require a fresh inspect at the pushed HEAD for a repair cycle.
            latest=None
        elif op=='create_pull_request':
            sc.fields(p,('head','base','title','body','draft'))
            observed=result['pullRequest']
            sc.need(phase=='pr' and not pr_seen and preview['headSha']==head and preview['baseSha']==base
                    and p['head']==branch and p['base']=='main' and p['draft'] is False
                    and hashlib.sha256(p['body'].encode()).hexdigest()==proposal['bodyDigest']
                    and observed['number']==proposal['number']
                    and observed['head']=={'ref':branch,'sha':head}
                    and observed['base']=={'ref':'main','sha':base} and observed['state']=='open'
                    and observed['draft'] is False and observed['merged'] is False,ERROR)
            pr_seen=True;phase='done'
    sc.need(phase=='done' and pr_seen and head==remote==proposal['headSha'],ERROR)


def _review_history(db, current, *, original_sync, publication, proposal, authority_digest, task):
    sc.need(sc.digest(original_sync)==bc.ORIGINAL_SYNC_DETAILS
            and current['policy']['revision']==11
            and current['policy']['authorityDigest']==authority_digest
            and proposal['baseSha']==bc.MERGE_292 and proposal['number']>292,ERROR)
    policy=original_sync['request']['policyVersion']
    original=_row(db,receipt_pin(original_sync),('workspace','update_main_from_pr'),policy)
    sc.need(original[1]['requestId']==bc.ORIGINAL_SYNC_ID,ERROR)
    _sync(original,number=292,base=bc.BASE_292,head=bc.HEAD_292,merge=bc.MERGE_292,
          merged_at=bc.ORIGINAL_MERGED_AT)
    old=(original[0]-1,original[2][0]['seq']-1)
    after_original=(original[0],original[2][-1]['seq'])
    sc.need(_prefix(db,current,*old)==bc.ORIGINAL_WITNESS
            and _prefix(db,current,*after_original)==bc.AFTER_SYNC_WITNESS,ERROR)
    _suffix(db,old,after_original,[original])
    sc.need(bc.publication_size(publication),ERROR)
    pub=[_row(db,pin,None,policy) for pin in publication]
    _publication(pub,proposal,task,base=bc.MERGE_292)
    boundary=(pub[-1][0],pub[-1][2][-1]['seq'])
    sc.need(pub[0][1]['createdAt']>=original[2][-1]['at']
            and all(a[2][-1]['at']<=b[1]['createdAt'] for a,b in zip(pub,pub[1:])),ERROR)
    _suffix(db,after_original,boundary,pub)
    return boundary,policy,pub[-1][2][-1]['at']


def _tip(db):
    return (db.execute('SELECT MAX(rowid) FROM requests').fetchone()[0],
            db.execute('SELECT MAX(seq) FROM events').fetchone()[0])


def review_history(db, *, original_sync, publication, proposal, authority_digest, task, sync_request_id):
    """Pre-merge observation. The host must authenticate the subsequent owner Review."""
    current=stored_authority_witness(db)
    boundary,_,last_at=_review_history(db,current,original_sync=original_sync,
        publication=publication,proposal=proposal,authority_digest=authority_digest,task=task)
    sc.uuid_id(sync_request_id)
    sc.need(_tip(db)==boundary and _prefix(db,current,*boundary)==sc.digest(current)
            and db.execute('SELECT 1 FROM requests WHERE id=?',(sync_request_id,)).fetchone() is None,ERROR)
    return {'authorityWitnessDigest':sc.digest(current),'lastPublicationAt':last_at,
            'continuity':{'publicationDigest':sc.digest(publication),'task':task,
                          'requestRowid':boundary[0],'eventSeq':boundary[1],'syncRequestId':sync_request_id}}


def _verified_delivery_boundary(db,current,*,review,delivery):
    """Prove original Review and sync through its exact closed boundary."""
    bc.delivery_contract(review,delivery)
    c=review['continuity']
    boundary,policy,last_at=_review_history(db,current,original_sync=delivery['originalSync'],
        publication=delivery['publication'],proposal=review['proposal'],
        authority_digest=review['authorityDigest'],task=c['task'])
    sc.need(boundary==(c['requestRowid'],c['eventSeq'])
            and last_at<=delivery['reviewedAt']
            and _prefix(db,current,*boundary)==review['authorityWitnessDigest'],ERROR)
    return _verified_sync_boundary(db,current,boundary,policy,proposal=review['proposal'],
        continuity=c,base=bc.MERGE_292,sync=delivery['sync'],merge_sha=delivery['mergeSha'],
        merged_at=delivery['mergedAt'],delivery_witness=delivery['deliveryWitnessDigest'])


def _verified_sync_boundary(db,current,boundary,policy,*,proposal,continuity,base,sync,
                            merge_sha,merged_at,delivery_witness):
    """One positive receipt, exact suffix, same original retry rules."""
    # The native coordinator may retry a PRE-CORE transport failure with
    # a new UUID. Permit only a single exact successful row, and require
    # the reviewed first UUID to be absent if it differs. The exact suffix
    # below rejects every persisted failed/extra attempt; exact same-row
    # positive-receipt reconciliation is independently validated by _row.
    if sync['requestId']!=continuity['syncRequestId']:
        sc.need(db.execute('SELECT 1 FROM requests WHERE id=?',(continuity['syncRequestId'],)).fetchone() is None,ERROR)
    new=_row(db,sync,('workspace','update_main_from_pr'),policy)
    _sync(new,number=proposal['number'],base=base,
          head=proposal['headSha'],merge=merge_sha,merged_at=merged_at)
    boundary_after_sync=(new[0],new[2][-1]['seq'])
    sc.need(_prefix(db,current,*boundary_after_sync)==delivery_witness,ERROR)
    _suffix(db,boundary,boundary_after_sync,[new])
    return boundary_after_sync,policy,new[2][-1]['at']


def verify_delivery_history(db, *, review, delivery):
    """Existing strict terminal C292 route. No additional history allowed."""
    current=stored_authority_witness(db)
    boundary,_,_=_verified_delivery_boundary(db,current,review=review,delivery=delivery)
    sc.need(_tip(db)==boundary and sc.digest(current)==delivery['deliveryWitnessDigest'],ERROR)
    return bc.delivery_projection(review,delivery)


def _closed_recovery_prefix(db,current,prior):
    """Internal proof of the exact accepted #293 prefix, not live admission."""
    bc.closed_293_contract(prior)
    return _verified_delivery_boundary(db,current,**prior)


def _recovery_publication(db,current,*,prior,publication,proposal,task):
    """One exact additional publication segment. No terminal/owner GO implied."""
    from ..integrations.registry_contracts import source_lineage_contract as lc
    p=lc.proposal(proposal)
    previous=prior['review']['proposal']
    sc.need(p['baseSha']==bc.MERGE_293 and p['expectedSourceRevision']==6
            and p['number']>293 and p['classification']=='deployment'
            and all(p[k]==previous[k] for k in ('repository','catalogSha256','profileDigest')),ERROR)
    old,policy,last_at=_closed_recovery_prefix(db,current,prior)
    sc.need(bc.publication_size(publication),ERROR)
    pub=[_row(db,pin,None,policy) for pin in publication]
    _publication(pub,p,task,base=bc.MERGE_293)
    boundary=(pub[-1][0],pub[-1][2][-1]['seq'])
    sc.need(pub[0][1]['createdAt']>=last_at
            and all(a[2][-1]['at']<=b[1]['createdAt'] for a,b in zip(pub,pub[1:])),ERROR)
    _suffix(db,old,boundary,pub)
    return boundary,policy,pub[-1][2][-1]['at']


def _recovery_review_history(db,*,prior,publication,proposal,task,sync_request_id):
    """Internal pre-Review observation for the finite extra segment."""
    current=stored_authority_witness(db)
    boundary,_,last_at=_recovery_publication(db,current,prior=prior,
        publication=publication,proposal=proposal,task=task)
    sc.uuid_id(sync_request_id)
    sc.need(_tip(db)==boundary and _prefix(db,current,*boundary)==sc.digest(current)
            and db.execute('SELECT 1 FROM requests WHERE id=?',(sync_request_id,)).fetchone() is None,ERROR)
    return {'authorityWitnessDigest':sc.digest(current),'lastPublicationAt':last_at,
            'continuity':{'publicationDigest':sc.digest(publication),'task':task,
                          'requestRowid':boundary[0],'eventSeq':boundary[1],'syncRequestId':sync_request_id}}


def _recovery_sync_history(db,*,prior,proposal,authority_digest,reviewed_witness,continuity,
                           publication,sync,reviewed_at,merged_at,merge_sha,delivery_witness):
    """Internal history component only; caller must authenticate new Review,
    exact provider merge and protected delivery record. No host entrypoint.
    """
    current=stored_authority_witness(db)
    sc.fields(continuity,('publicationDigest','task','requestRowid','eventSeq','syncRequestId'))
    sc.uuid_id(continuity['syncRequestId'])
    for k in ('requestRowid','eventSeq'):
        sc.revision(continuity[k]);sc.need(continuity[k]>0,ERROR)
    for pin in (authority_digest,reviewed_witness,delivery_witness):sc.hex_id(pin,64)
    sc.hex_id(merge_sha,40)
    sc.need(type(reviewed_at) is int and type(merged_at) is int
            and prior['delivery']['mergedAt']<reviewed_at<merged_at
            and authority_digest==prior['review']['authorityDigest']==current['policy']['authorityDigest']
            and sc.digest(publication)==continuity['publicationDigest'],ERROR)
    boundary,policy,last_at=_recovery_publication(db,current,prior=prior,
        publication=publication,proposal=proposal,task=continuity['task'])
    sc.need(boundary==(continuity['requestRowid'],continuity['eventSeq'])
            and last_at<=reviewed_at and _prefix(db,current,*boundary)==reviewed_witness,ERROR)
    tip,_,_=_verified_sync_boundary(db,current,boundary,policy,proposal=proposal,
        continuity=continuity,base=bc.MERGE_293,sync=sync,merge_sha=merge_sha,
        merged_at=merged_at,delivery_witness=delivery_witness)
    sc.need(_tip(db)==tip and sc.digest(current)==delivery_witness,ERROR)
    return {'deliveryWitnessDigest':delivery_witness,'deliverySourceSha':merge_sha}


def verify_rebind_delivery_history(db,*,review,delivery):
    """New finite version; original terminal verifier remains strict."""
    bc.rebind_delivery_contract(review,delivery)
    actual=_recovery_sync_history(db,prior=delivery['prior'],proposal=review['proposal'],
        authority_digest=review['authorityDigest'],reviewed_witness=review['authorityWitnessDigest'],
        continuity=review['continuity'],publication=delivery['publication'],sync=delivery['sync'],
        reviewed_at=delivery['reviewedAt'],merged_at=delivery['mergedAt'],merge_sha=delivery['mergeSha'],
        delivery_witness=delivery['deliveryWitnessDigest'])
    return {**actual,'deliveryProofDigest':sc.digest({'review':review,'delivery':delivery})}



def verify_postmerge_delivery_history(db,*,review,delivery):
    """Authenticate the complete factual suffix from the exact closed #293.

    No new Review or effect: same original native rows, policy, owner-merge
    sync predicates and complete Core prefix. Historical proof stays strict.
    """
    bc.postmerge_delivery_contract(review,delivery)
    current=stored_authority_witness(db)
    sc.need(current['policy']['authorityDigest']==review['authorityDigest'],ERROR)
    boundary,policy,last_at=_closed_recovery_prefix(db,current,delivery['prior'])
    for edge in delivery['edges']:
        p=edge['proposal']
        pub=[_row(db,pin,None,policy) for pin in edge['publication']]
        _publication(pub,p,edge['task'],base=p['baseSha'])
        end=(pub[-1][0],pub[-1][2][-1]['seq'])
        sc.need(pub[0][1]['createdAt']>=last_at
                and all(a[2][-1]['at']<=b[1]['createdAt'] for a,b in zip(pub,pub[1:]))
                and pub[-1][2][-1]['at']<=edge['mergedAt'],ERROR)
        _suffix(db,boundary,end,pub)
        sync=_row(db,edge['sync'],('workspace','update_main_from_pr'),policy)
        _sync(sync,number=p['number'],base=p['baseSha'],head=p['headSha'],
              merge=edge['observation']['mergeSha'],merged_at=edge['mergedAt'])
        boundary=(sync[0],sync[2][-1]['seq'])
        _suffix(db,end,boundary,[sync])
        last_at=sync[2][-1]['at']
    sc.need(_tip(db)==boundary and _prefix(db,current,*boundary)==sc.digest(current)
            ==delivery['deliveryWitnessDigest'],ERROR)
    return bc.postmerge_delivery_projection(review,delivery)


def enrollment_sync_binding(binding):
    """Versioned distinction: review before merge vs. review after actual sync."""
    manual='reviewedAfterSync' in binding
    sc.fields(binding,('number','baseSha','headSha','mergeSha','mergedAt')+
              (('reviewedAfterSync',) if manual else ()))
    sc.need(not manual or binding['reviewedAfterSync'] is True,ERROR)
    return manual


def _enrollment_sync_row(db, binding, pin=None):
    """One exact native source-only sync, independently backed by its job.

    No publication replay, historic bootstrap pins or new execution route.
    The worker DB is the actual sibling of the protected Core snapshot.
    """
    import sqlite3
    from pathlib import Path
    from contextlib import closing
    enrollment_sync_binding(binding)
    sc.need(type(binding['number']) is int and binding['number']>0
            and type(binding['mergedAt']) is int and binding['mergedAt']>0,ERROR)
    for key in ('baseSha','headSha','mergeSha'):sc.hex_id(binding[key],40)
    sc.need(db.in_transaction and db.execute('PRAGMA query_only').fetchone()[0]==1,ERROR)
    # At initial delivery the only admissible suffix is the final request.
    # On sealed reentry the independently pinned original UUID is used.
    found=(db.execute('SELECT * FROM requests ORDER BY rowid DESC LIMIT 1').fetchone()
           if pin is None else db.execute('SELECT * FROM requests WHERE id=?',(pin['requestId'],)).fetchone())
    sc.need(found is not None,ERROR)
    row=Core._view(None,found)
    sc.need(type(row['policyVersion']) is str,ERROR)
    events=[{'seq':r['seq'],'at':r['at'],'state':r['state'],'detail':sc.loads_strict(r['detail'])}
            for r in db.execute('SELECT seq,at,state,detail FROM events WHERE request_id=? ORDER BY seq LIMIT 7',(row['requestId'],))]
    path=Path(db.execute('PRAGMA database_list').fetchone()[2])
    worker=path.parent/'native-git/workflow.sqlite'
    sc.need(path.is_absolute() and worker.is_file() and not worker.is_symlink()
            and worker.resolve()==worker,ERROR)
    with closing(sqlite3.connect(worker.as_uri()+'?mode=ro',uri=True)) as jobs:
        jobs.row_factory=sqlite3.Row
        jobs.execute('PRAGMA query_only=ON');jobs.execute('BEGIN')
        job=jobs.execute('SELECT * FROM jobs WHERE id=?',(row['requestId'],)).fetchone()
        sc.need(job is not None and job['state']=='DONE' and job['actor']==row['actor']
                and job['error'] is None and job['diagnostic'] is None and bool(job['claim'])
                and job['payload']==sc.canonical({**row['request'],'approvedPreview':row['preview']})
                and job['result']==sc.canonical(row['result']),ERROR)
        observed=receipt_pin({'schemaVersion':1,'request':row,'events':events,
            'eventOffset':0,'eventsTruncated':False,'eventTotal':len(events),'incidentClosure':None,
            'worker':{'state':job['state'],'actor':job['actor'],'error':job['error'],
                      'hasClaim':bool(job['claim']),'result':sc.loads_strict(job['result'])},
            'receipt':{'source':'native-worker-job','result':sc.loads_strict(job['result'])}})
    sc.need(pin is None or observed==pin,ERROR)
    sync=_row(db,observed,('workspace','update_main_from_pr'),row['policyVersion'])
    _sync(sync,number=binding['number'],base=binding['baseSha'],head=binding['headSha'],
          merge=binding['mergeSha'],merged_at=binding['mergedAt'])
    return sync,observed


def _enrollment_sync_policy(row, revision):
    sc.need(re.fullmatch(r'r7-p1-sonar-accept-issue-write-v1:extensions-[0-9a-f]{64}'
                         r':registry-functional-[0-9a-f]{64}\|owner-policy-v2:'+str(revision),
                         row['policyVersion']) is not None,ERROR)


def verify_enrollment_delivery(db, *, reviewed, binding, expected=None, terminal=True):
    """Verify the #298 first-enrollment sync suffix, not the D291 route.

    Both complete witnesses retain coreHistoryDigest. The original review
    remains immutable; the delivery witness is derived from actual storage.
    On sealed reentry use the already pinned policy bytes to prove the same
    historical Core prefix, even after the reviewed authority epoch append.
    """
    current=stored_authority_witness(db)
    if expected is not None:
        sc.fields(expected,('binding','sync','witness'))
        sc.need(expected['binding']==binding,ERROR)
    witness=({**current,'choicesDigest':reviewed['choicesDigest']} if terminal
             else expected['witness'])
    sc.need({k:v for k,v in witness.items() if k!='coreHistoryDigest'}==
            {k:v for k,v in reviewed.items() if k!='coreHistoryDigest'},ERROR)
    row,pin=_enrollment_sync_row(db,binding,None if expected is None else expected['sync'])
    _enrollment_sync_policy(row[1],reviewed['policy']['revision'])
    before=(row[0]-1,row[2][0]['seq']-1)
    after=(row[0],row[2][-1]['seq'])
    if enrollment_sync_binding(binding):
        # Manual review observes the already completed final sync. No mutation
        # is allowed between that observation and activation, and no historical
        # receipt is fabricated or excluded from the reviewed prefix.
        sc.need(witness==reviewed and _prefix(db,witness,*after)==sc.digest(reviewed),ERROR)
    else:
        sc.need(_prefix(db,witness,*before)==sc.digest(reviewed)
                and _prefix(db,witness,*after)==sc.digest(witness),ERROR)
    _suffix(db,before,after,[row])
    if terminal:sc.need(_tip(db)==after,ERROR)
    result={'binding':binding,'sync':pin,'witness':witness}
    sc.need(expected is None or expected==result,ERROR)
    return result


def verify_retained_enrollment_sync(db, proof):
    """After activation retain the exact sync receipt and existing policy replay.

    Do not freeze unrelated historical requests forever: lawful resolution of
    a preserved claim or new work changes the live Core history. The sealed
    cutover witnesses remain unchanged and are required at staged reentry.
    """
    sc.fields(proof,('binding','sync','witness'))
    row,_=_enrollment_sync_row(db,proof['binding'],proof['sync'])
    _enrollment_sync_policy(row[1],proof['witness']['policy']['revision'])
