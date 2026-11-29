"""Bounded #292 continuation: authenticate history extension, not an execution route.

Only a caller-owned read-only SQLite snapshot is admitted. No DB opening,
writes, credential access, generic history exceptions, or retry.
"""
import re
from ..core import Core
from ..integrations.registry_contracts import semantic_contract as sc
from .transition_authority import stored_authority_witness, _rows_digest

ACTOR='repo-sonar-read-proposal-actor'
REPO='fortis-approvals'
from ..integrations.registry_contracts import bootstrap_continuation as bc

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


def _publication(rows,proposal,task):
    """One task/PR, up to two successful same-scope pre-Review CI repairs.

    Inspects may occur between steps but cannot change the expected HEAD.
    All requests still require exact native successful receipt/event pins.
    No unconfirmed/persisted failed attempt, owner ASK, body edit, new task, or arbitrary write.
    """
    import hashlib
    sc.need(type(task) is str and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,99}',task)
            and bc.publication_size(rows),ERROR)
    base=bc.MERGE_292; head=base; remote=None; branch='task/'+task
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
    _publication(pub,proposal,task)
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


def verify_delivery_history(db, *, review, delivery):
    """Verify exact original history, new Review, and one admitted post-merge sync.

    Inputs come from authenticated owner records and typed native readback.
    This is not authorization or proof of host freeze.
    """
    bc.delivery_contract(review,delivery)
    current=stored_authority_witness(db)
    c=review['continuity']
    boundary,policy,last_at=_review_history(db,current,original_sync=delivery['originalSync'],
        publication=delivery['publication'],proposal=review['proposal'],
        authority_digest=review['authorityDigest'],task=c['task'])
    sc.need(boundary==(c['requestRowid'],c['eventSeq'])
            and last_at<=delivery['reviewedAt']
            and _prefix(db,current,*boundary)==review['authorityWitnessDigest'],ERROR)
    # The native coordinator may retry a PRE-CORE transport failure with
    # a new UUID. Permit only a single exact successful row, and require
    # the reviewed first UUID to be absent if it differs. The exact suffix
    # below rejects every persisted failed/extra attempt; exact same-row
    # positive-receipt reconciliation is independently validated by _row.
    if delivery['sync']['requestId']!=c['syncRequestId']:
        sc.need(db.execute('SELECT 1 FROM requests WHERE id=?',(c['syncRequestId'],)).fetchone() is None,ERROR)
    new=_row(db,delivery['sync'],('workspace','update_main_from_pr'),policy)
    _sync(new,number=review['proposal']['number'],base=bc.MERGE_292,
          head=review['proposal']['headSha'],merge=delivery['mergeSha'],merged_at=delivery['mergedAt'])
    tip=_tip(db)
    sc.need(tip==(new[0],new[2][-1]['seq'])
            and _prefix(db,current,*tip)==sc.digest(current)==delivery['deliveryWitnessDigest'],ERROR)
    _suffix(db,boundary,tip,[new])
    return bc.delivery_projection(review,delivery)
