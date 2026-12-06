"""Private Core ASK for one exact ordinary CHECK, not a controller executor.

Uses the same durable Core request/decision/event lifecycle as owner read
approval. Core EXECUTED here means the *authorization receipt* is recorded;
it never means the controller ran. The only consumer is the exact owner
handoff route. No external provider effect or policy grant is installed.
"""
from ..core import Denied, Stale
from ..integrations.registry_contracts import semantic_contract as sc

SERVICE='release-check-authorization'
OPERATION='approve'
PHASES=('Apply','Backup','Promote')
PREDECESSORS=dict(zip(PHASES,('CHECK_SEALED','STAGED_TARGET_FROZEN','BACKUP_FROZEN')))
PHASE_OPERATIONS={phase:'approve_'+phase.lower() for phase in PHASES}
POLICY_OPERATIONS={phase:phase.lower()+'_ordinary' for phase in PHASES}
OPERATIONS=frozenset((OPERATION,*PHASE_OPERATIONS.values()))


def owner_credential_digest(path,owner):
    # Stable identity of the complete active WebAuthn credential set,
    # independent of counter increments; revocation/enrollment invalidates.
    import hashlib,sqlite3
    from contextlib import closing
    from pathlib import Path
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
        sc.need(db.execute("SELECT value FROM config WHERE setting='owner'").fetchall()==[(owner,)],HISTORY_ERROR)
        rows=db.execute('SELECT id,data FROM credentials WHERE active=1 ORDER BY id LIMIT 129').fetchall()
        sc.need(0<len(rows)<=128 and all(type(i) is str and type(d) is bytes for i,d in rows),HISTORY_ERROR)
        return sc.digest([[i,hashlib.sha256(d).hexdigest()] for i,d in rows])


def phase_of(payload):
    return next((phase for phase,op in PHASE_OPERATIONS.items() if payload.get('operation')==op),None)


def preview_for(payload):
    p=payload['params']
    result={'kind':'OWNER_ORDINARY_CHECK_AUTHORIZATION_V1',
            'jobDigest':sc.digest(p['job']),'admissionDigest':p['admissionDigest']}
    if phase_of(payload) is not None:
        result.update(kind='OWNER_ORDINARY_PHASE_AUTHORIZATION_V1',condition=p['condition'])
    return result


def receipt_for(payload):
    preview=preview_for(payload)
    result={'requestId':payload['requestId'],'authorizationRecorded':True,
            'jobDigest':preview['jobDigest'],'admissionDigest':preview['admissionDigest']}
    if 'condition' in preview:result['condition']=preview['condition']
    return result


HISTORY_ERROR='RELEASE_CHECK_HISTORY_CHANGED'
CHECK_STATES=('PENDING','APPROVED','DISPATCHED','EXECUTED')


def _history_row(db,stored,*,job,owner,actor,policy_version,admission,attempt_id=None,interleaved=False):
    """The one existing Core lifecycle; no new receipts or history exceptions."""
    from ..core import Core
    row=Core._view(None,stored)
    ident=row['requestId'];sc.uuid_id(ident)
    phase=phase_of(row['request'])
    req=ReleaseCheckApproval.request(ident,owner,actor,job,admission,phase=phase,attempt_id=attempt_id,credential_digest=row['request']['params']['condition']['credentialDigest'] if phase else None)
    preview=preview_for(req)
    sc.need(row['request']==req and row['actor']==actor and row['policyVersion']==policy_version
            and stored['payload']==sc.canonical(req) and row['preview']==preview
            and stored['snapshot']==sc.canonical(preview)
            and row['fingerprint']==sc.digest({'actor':actor,'request':req,
                 'policyVersion':policy_version,'preview':preview})
            and row['failure'] is None and row['state'] in CHECK_STATES
            and type(row['createdAt']) is int and type(row['expiresAt']) is int
            and row['createdAt']<row['expiresAt'],HISTORY_ERROR)
    states=CHECK_STATES[:CHECK_STATES.index(row['state'])+1]
    events=[]
    for event in db.execute('SELECT seq,at,state,detail FROM events WHERE request_id=? ORDER BY seq LIMIT 5',(ident,)):
        detail=sc.loads_strict(event['detail'])
        sc.need(sc.canonical(detail)==event['detail'],HISTORY_ERROR)
        events.append({'seq':event['seq'],'at':event['at'],'state':event['state'],'detail':detail})
    sc.need(tuple(e['state'] for e in events)==states
            and events[0]['detail']=={'policy':'ASK'}
            and row['createdAt']<=events[0]['at']<row['expiresAt']
            and all(a['at']<=b['at'] and (a['seq']<b['seq'] if interleaved else a['seq']+1==b['seq']) for a,b in zip(events,events[1:]))
            and all(e['detail']=={} for e in events[2:]),HISTORY_ERROR)
    audit=None
    if row['state']=='PENDING':
        sc.need(row['owner'] is None and row['decision'] is None,HISTORY_ERROR)
    else:
        event=events[1]['detail'];sc.fields(event,('owner','proofSHA256','requestSHA256'))
        sc.hex_id(event['proofSHA256'],64)
        sc.need(row['owner']==event['owner']==owner and row['decision']=='approve'
                and event['requestSHA256']==row['fingerprint'] and events[1]['at']<row['expiresAt']
                and (len(events)<3 or events[2]['at']<row['expiresAt']),HISTORY_ERROR)
        audit=sc.digest({'requestId':ident,'fingerprint':row['fingerprint'],
                         'approvalEvent':event,'policyVersion':policy_version})
    result=receipt_for(req) if row['state']=='EXECUTED' else None
    sc.need(row['result']==result and stored['result']==(sc.canonical(result) if result is not None else None),HISTORY_ERROR)
    return (stored['_rowid'],row,events),audit


def _independent_terminal_row(db,stored,*,policy_version):
    """Account for a simple, closed Core request in the append-only suffix.

    This validates stored Core audit, not the external effect or a provider
    permission. Composite/maintenance/source operations remain separately
    pinned by the existing companion and Registry checkpoint checks.
    Unknown or incomplete chains do not become accepted history.
    """
    from ..core import Core
    row=Core._view(None,stored);req=row['request']
    sc.need(req['requestId']==row['requestId'] and Core._payload(req)==stored['payload']
            and sc.canonical(row['preview'])==stored['snapshot']
            and row['policyVersion']==policy_version
            and row['fingerprint']==sc.digest({'actor':row['actor'],'request':req,
                'policyVersion':row['policyVersion'],'preview':row['preview']})
            and type(row['createdAt']) is int and type(row['expiresAt']) is int
            and row['createdAt']<row['expiresAt']
            and req['service'] not in (SERVICE,'release','registry'),HISTORY_ERROR)
    events=[]
    for event in db.execute('SELECT seq,at,state,detail FROM events WHERE request_id=? ORDER BY seq LIMIT 9',(row['requestId'],)):
        detail=sc.loads_strict(event['detail'])
        sc.need(sc.canonical(detail)==event['detail'],HISTORY_ERROR)
        events.append({'seq':event['seq'],'at':event['at'],'state':event['state'],'detail':detail})
    sc.need(events and row['createdAt']<=events[0]['at']<row['expiresAt']
            and all(a['at']<=b['at'] and a['seq']<b['seq'] for a,b in zip(events,events[1:])),HISTORY_ERROR)
    if row['state'] not in ('EXECUTED','REJECTED','EXPIRED'):
        raise Denied('RELEASE_CHECK_HISTORY_PENDING')
    first=events[0]
    if first['state']=='APPROVED':
        sc.need(first['detail']=={'policy':'ALLOW'} and row['decision'] is None and row['owner'] is None,HISTORY_ERROR)
        start=1
    else:
        sc.need(first['state']=='PENDING' and first['detail']=={'policy':'ASK'},HISTORY_ERROR)
        if row['state']=='EXPIRED':
            sc.need(row['decision'] is None and row['owner'] is None and row['failure'] is None
                    and row['result'] is None and stored['result'] is None
                    and len(events)==2 and events[1]['state']=='EXPIRED' and events[1]['detail']=={}
                    and events[1]['at']>=row['expiresAt'],HISTORY_ERROR)
            return stored['_rowid'],row,events
        sc.need(len(events)>=2 and row['decision'] in ('approve','reject')
                and type(row['owner']) is str and bool(row['owner']),HISTORY_ERROR)
        decision=events[1];detail=decision['detail']
        sc.fields(detail,('owner','proofSHA256','requestSHA256'));sc.hex_id(detail['proofSHA256'],64)
        sc.need(detail['owner']==row['owner'] and detail['requestSHA256']==row['fingerprint']
                and decision['at']<row['expiresAt']
                and decision['state']==('APPROVED' if row['decision']=='approve' else 'REJECTED'),HISTORY_ERROR)
        if row['decision']=='reject':
            sc.need(row['state']=='REJECTED' and len(events)==2 and row['failure'] is None
                    and row['result'] is None and stored['result'] is None,HISTORY_ERROR)
            return stored['_rowid'],row,events
        start=2
    sc.need(row['state']=='EXECUTED' and row['failure'] is None
            and row['result'] is not None and sc.canonical(row['result'])==stored['result']
            and len(events)==start+2 and events[start]['at']<row['expiresAt']
            and [(e['state'],e['detail']) for e in events[start:]]==[('DISPATCHED',{}),('EXECUTED',{})],HISTORY_ERROR)
    return stored['_rowid'],row,events


def _historical_merge_row(db,stored,*,owner,actor,policy_version,repository,target):
    # Local historical receipt audit only. No Registry/provider request
    # while the original recovery caller owns the interlock exclusion.
    from ..core import Core
    from .merge_register import completed_parent_readback
    row=Core._view(None,stored);req=row['request']
    sc.need(row['policyVersion']==policy_version and req['requestId']==row['requestId']
            and req['service']=='release' and req['operation']=='merge_and_register'
            and Core._payload(req)==stored['payload'] and sc.canonical(row['preview'])==stored['snapshot']
            and row['failure'] is None,HISTORY_ERROR)
    completed_parent_readback(db,owner,actor,row['requestId'],repository,target)
    events=[]
    for event in db.execute('SELECT seq,at,state,detail FROM events WHERE request_id=? ORDER BY seq LIMIT 5',(row['requestId'],)):
        detail=sc.loads_strict(event['detail'])
        sc.need(sc.canonical(detail)==event['detail'],HISTORY_ERROR)
        events.append({'seq':event['seq'],'at':event['at'],'state':event['state'],'detail':detail})
    sc.need([e['state'] for e in events]==['PENDING','APPROVED','DISPATCHED','EXECUTED']
            and events[-2]['detail']==events[-1]['detail']=={}
            and row['createdAt']==events[0]['at']
            and events[1]['at']<row['expiresAt']
            and all(a['at']<=b['at'] and a['seq']<b['seq'] for a,b in zip(events,events[1:])),HISTORY_ERROR)
    return stored['_rowid'],row,events


def _account_interleaved_history(db,current,tip,boundary,checked,*,policy_version,pre_witness_digest,
                                 historical_merge=None):
    from .bootstrap_delivery_history import _prefix
    sc.need(0<=boundary[0]<=tip[0] and 0<=boundary[1]<=tip[1]
            and tip[0]-boundary[0]<=10000 and tip[1]-boundary[1]<=50000
            and _prefix(db,current,*boundary)==pre_witness_digest,HISTORY_ERROR)
    own={r[0]:r for r in checked}
    sc.need(all(i>boundary[0] and all(e['seq']>boundary[1] for e in r[2])
                for i,r in own.items()),HISTORY_ERROR)
    raw=db.execute('SELECT rowid AS _rowid,* FROM requests WHERE rowid>? ORDER BY rowid LIMIT 10001',(boundary[0],)).fetchall()
    sc.need(len(raw)<=10000 and [r['_rowid'] for r in raw]==list(range(boundary[0]+1,tip[0]+1)),HISTORY_ERROR)
    def other(r):
        req=sc.loads_strict(r['payload'])
        if historical_merge is not None and req['service']=='release' and req['operation']=='merge_and_register':
            return _historical_merge_row(db,r,policy_version=policy_version,**historical_merge)
        return _independent_terminal_row(db,r,policy_version=policy_version)
    accounted=[own[r['_rowid']] if r['_rowid'] in own else other(r) for r in raw]
    observed=sorted((e['seq'],r[1]['requestId']) for r in accounted for e in r[2])
    expected=[tuple(r) for r in db.execute('SELECT seq,request_id FROM events WHERE seq>? ORDER BY seq LIMIT 50001',(boundary[1],))]
    sc.need(len(expected)<=50000 and observed==expected
            and [r[0] for r in expected]==list(range(boundary[1]+1,tip[1]+1)),HISTORY_ERROR)
    return accounted


def preparation_history_witness(db,receipt,core_sha,*,prior=None):
    """Exact append-only original PREPARING readback; not a new permit.

    The caller obtains the full state receipt and hashes the actual mounted
    Core before/after this read transaction. No other database, table, policy
    or resource is normalized. Only complete independent request/event rows
    can extend the original Core prefix; all other receipt fields remain exact.
    """
    from .transition_authority import stored_authority_witness,_rows_digest
    from .bootstrap_delivery_history import _prefix,_tip
    sc.fields(receipt,('sha256','summary'))
    sc.hex_id(core_sha,64)
    sc.need(receipt['sha256']['approvals.sqlite']==core_sha,HISTORY_ERROR)
    current=stored_authority_witness(db);tip=tuple(x or 0 for x in _tip(db))
    sc.need(_prefix(db,current,*tip)==sc.digest(current),HISTORY_ERROR)
    summary=receipt['summary']
    counts=dict(db.execute('SELECT state,COUNT(*) FROM requests GROUP BY state'))
    sc.need(summary['requestStates']==counts and summary['requests']==sum(counts.values())
            and summary['events']==db.execute('SELECT COUNT(*) FROM events').fetchone()[0],HISTORY_ERROR)
    schema=[list(r) for r in db.execute('SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name')]
    other={}
    for kind,name,_,_ in schema:
        if kind!='table' or name in ('requests','events'):continue
        quoted='"'+name.replace('"','""')+'"'
        if name=='sqlite_sequence':
            rows=db.execute("SELECT * FROM sqlite_sequence WHERE name!='events' ORDER BY name")
        else:
            columns=[r[1] for r in db.execute('PRAGMA table_info('+quoted+')')]
            sc.need(bool(columns),HISTORY_ERROR)
            order=','.join(str(i+1) for i in range(len(columns)))
            rows=db.execute('SELECT * FROM '+quoted+' ORDER BY '+order)
        other[name]=_rows_digest(rows)
    stable=sc.digest({'schema':schema,'other':other,
        'receipt':{'sha256':{k:v for k,v in receipt['sha256'].items() if k!='approvals.sqlite'},
                   'summary':{k:v for k,v in summary.items() if k not in ('requests','events','requestStates')}}})
    if prior is not None:
        sc.fields(prior,('requestRowid','eventSeq','authorityWitnessDigest','stableDigest'))
        sc.need(stable==prior['stableDigest'],HISTORY_ERROR)
        boundary=(prior['requestRowid'],prior['eventSeq'])
        versions=db.execute('SELECT DISTINCT policy_version FROM requests WHERE rowid>? LIMIT 2',(boundary[0],)).fetchall()
        sc.need(len(versions)<=1,HISTORY_ERROR)
        _account_interleaved_history(db,current,tip,boundary,[],policy_version=versions[0][0] if versions else '',
                                    pre_witness_digest=prior['authorityWitnessDigest'])
        return prior
    return {'requestRowid':tip[0],'eventSeq':tip[1],'authorityWitnessDigest':sc.digest(current),'stableDigest':stable}


def _latest_phase_rows(rows,*,renewable=False):
    latest={}
    for entry in rows:
        row=entry[1];phase=phase_of(row['request'])
        if phase in latest:
            previous=latest[phase][1]
            sc.need(renewable and previous['state']=='EXECUTED' and
                    (previous['expiresAt']<=row['createdAt'] or
                     previous['request']['params']['condition']['credentialDigest']!=
                     row['request']['params']['condition']['credentialDigest']),HISTORY_ERROR)
        else:
            sc.need(len(latest)<len(PHASES) and phase==PHASES[len(latest)],HISTORY_ERROR)
        latest[phase]=entry
    return latest


def verify_check_history(db,*,job,owner,actor,policy_version,pre_witness_digest,
                         approval_id=None,states=('ABSENT','EXECUTED'),attempt_id=None,phase=None,
                         require_phases=False,allow_partial=False,history_prefix=None,renew_at=None,credential_digest=None,
                         historical_merge=None):
    """Verify exact original pre-ASK witness + only this immutable job's suffix.

    No filtering of historical rows: the first exact action row establishes
    the boundary, every subsequent row/event must be accounted for. A fresh
    replacement uses a new immutable action and pins the *entire* old history.
    Earlier HELD reapprovals must be complete authorization chains; transport
    proof of HELD is independently mandatory at the existing Portal route.
    The returned full witness is NOT substituted for the immutable intent.
    """
    from .owner_release_handoff import job_checked
    from .transition_authority import stored_authority_witness
    from .bootstrap_delivery_history import _prefix,_suffix,_tip
    job=job_checked(job);sc.hex_id(pre_witness_digest,64)
    sc.need(type(policy_version) is str and bool(policy_version)
            and type(owner) is str and bool(owner) and type(actor) is str and bool(actor)
            and set(states)<={'ABSENT',*CHECK_STATES},HISTORY_ERROR)
    current=stored_authority_witness(db)
    admission=sc.digest([owner,actor,policy_version,pre_witness_digest])
    tip=tuple(x or 0 for x in _tip(db))
    # Also check the actual sqlite_sequence, including a deleted tail.
    sc.need(_prefix(db,current,*tip)==sc.digest(current),HISTORY_ERROR)
    rows=db.execute("SELECT rowid AS _rowid,* FROM requests WHERE "
                    "json_extract(payload,'$.params.job.actionId')=? ORDER BY rowid LIMIT 10001",
                    (job['actionId'],)).fetchall()
    sc.need(len(rows)<=10000,HISTORY_ERROR)
    checked=[];audit=None
    for stored in rows:
        item,audit=_history_row(db,stored,job=job,owner=owner,actor=actor,
                               policy_version=policy_version,admission=admission,attempt_id=attempt_id,
                               interleaved=history_prefix is not None)
        checked.append(item)
    accounted=checked
    if history_prefix is not None:
        sc.fields(history_prefix,('requestRowid','eventSeq'))
        boundary=(history_prefix['requestRowid'],history_prefix['eventSeq'])
        accounted=_account_interleaved_history(db,current,tip,boundary,checked,
                    policy_version=policy_version,pre_witness_digest=pre_witness_digest,historical_merge=historical_merge)
        sc.need(all(r[1]['state']=='EXECUTED' for r in checked[:-1])
                and all(a[2][-1]['at']<=b[1]['createdAt'] for a,b in zip(checked,checked[1:])),HISTORY_ERROR)
    elif not checked:
        sc.need(approval_id is None and 'ABSENT' in states and sc.digest(current)==pre_witness_digest,HISTORY_ERROR)
    else:
        first,last=checked[0],checked[-1]
        boundary=(first[0]-1,first[2][0]['seq']-1)
        sc.need(_prefix(db,current,*boundary)==pre_witness_digest
                and (last[0],last[2][-1]['seq'])==tip
                and all(r[1]['state']=='EXECUTED' for r in checked[:-1])
                and all(a[2][-1]['at']<=b[1]['createdAt'] for a,b in zip(checked,checked[1:]))
                ,HISTORY_ERROR)
        _suffix(db,boundary,tip,checked)
    phase_rows=[r for r in checked if phase_of(r[1]['request']) is not None]
    check_rows=[r for r in checked if phase_of(r[1]['request']) is None]
    latest=_latest_phase_rows(phase_rows,renewable=history_prefix is not None)
    phases=tuple(latest)
    sc.need(phase_rows+check_rows==checked and (not check_rows or not phases or phases==PHASES),HISTORY_ERROR)
    if phase is not None:
        sc.need(phase in PHASES and not check_rows and PHASES.index(phase)<=len(phases),HISTORY_ERROR)
        target=latest.get(phase)
        sc.need(all(r[1]['state']=='EXECUTED' for r in phase_rows if r is not target),HISTORY_ERROR)
        if history_prefix is not None and renew_at is not None and approval_id is None and target is not None:
            row=target[1]
            if row['state']=='EXECUTED' and (row['expiresAt']<=renew_at or
                    row['request']['params']['condition']['credentialDigest']!=credential_digest):
                # New explicit ASK for this invalid decision only. No
                # rewriting old approvals and no effect from expiry itself.
                target=None
    elif allow_partial:
        target=checked[-1] if checked else None
    else:
        sc.need(not require_phases or (phases==PHASES and all(r[1]['state']=='EXECUTED' for r in phase_rows)),HISTORY_ERROR)
        target=check_rows[-1] if check_rows else None
    sc.need((target is None and approval_id is None and 'ABSENT' in states)
            or (target is not None and (approval_id is None or target[1]['requestId']==approval_id)
                and target[1]['state'] in states),HISTORY_ERROR)
    return {'preWitnessDigest':pre_witness_digest,'postWitnessDigest':sc.digest(current),
            'admissionDigest':admission,'approvalIds':[r[1]['requestId'] for r in checked],
            'suffixDigest':sc.digest([[r[0],r[1],r[2]] for r in accounted]),
            'decisionDigest':audit,
            'state':target[1]['state'] if target is not None else 'ABSENT'}


def sealed_check_history(db,intent,authorization,*,historical_merge=False):
    """Stock freeze/material/recovery verification, independent of Portal session."""
    from .ordinary_handoff_readback import resolve_launch_context
    sc.fields(authorization,('job','manifest','owner','actor','approvalId','admissionDigest','decisionDigest')+
              (('handoffProof',) if 'handoffProof' in authorization else ())+
              (('effectProof',) if 'effectProof' in authorization else ()))
    job=authorization['job']
    resolve_launch_context(job,authorization['manifest'],intent)
    ident=authorization['approvalId'];sc.uuid_id(ident)
    row=db.execute('SELECT policy_version FROM requests WHERE id=?',(ident,)).fetchone()
    sc.need(row is not None,HISTORY_ERROR)
    proof=verify_check_history(db,job=job,owner=authorization['owner'],actor=authorization['actor'],
        policy_version=row[0],pre_witness_digest=intent['compatibility']['gateway']['companion']['authorityWitnessDigest'],
        approval_id=ident,states=('EXECUTED',),attempt_id=intent['authorization']['attemptId'],
        history_prefix=intent['authorization'].get('historyPrefix'),
        historical_merge={'owner':authorization['owner'],'actor':authorization['actor'],
            'repository':job['repository'],'target':'fortis-approvals'} if historical_merge else None)
    sc.need(proof['decisionDigest']==authorization['decisionDigest']
            and proof['admissionDigest']==authorization['admissionDigest'],HISTORY_ERROR)
    return {'schemaVersion':1,'authorization':authorization,**proof}


class CheckHistory:
    """Bound to a trusted immutable material resolver, not browser paths.

    The resolver must be passive and local: no Registry call or reservation
    under an owning exclusive effect lock.
    """
    def __init__(self,core,material,*,portal_phases=False):
        sc.need(callable(material) and type(portal_phases) is bool)
        self.core,self.material,self.portal_phases=core,material,portal_phases

    def verify(self,db,owner,actor,job,*,version,approval_id=None,states=('ABSENT','EXECUTED'),phase=None,allow_partial=False):
        from .ordinary_handoff_readback import resolve_launch_context
        material=self.material(job)
        sc.fields(material,('manifest','intent'))
        resolve_launch_context(job,material['manifest'],material['intent'])
        return verify_check_history(db,job=job,owner=owner,actor=actor,policy_version=version,
            pre_witness_digest=material['intent']['compatibility']['gateway']['companion']['authorityWitnessDigest'],
            approval_id=approval_id,states=states,attempt_id=material['intent']['authorization']['attemptId'],
            phase=phase,require_phases=self.portal_phases,allow_partial=allow_partial,
            history_prefix=material['intent']['authorization'].get('historyPrefix'),
            renew_at=int(self.core.clock()),credential_digest=owner_credential_digest(self.core.owner_verifier.path,owner) if phase else None)

    def condition(self,job,phase,owner):
        sc.need(self.portal_phases and phase in PHASES,'RELEASE_PHASE_APPROVAL_UNAVAILABLE')
        from .ordinary_handoff_readback import resolve_launch_context
        material=self.material(job)
        resolve_launch_context(job,material['manifest'],material['intent'])
        return {'phase':phase,'attemptId':material['intent']['authorization']['attemptId'],
                'predecessor':PREDECESSORS[phase],
                'credentialDigest':owner_credential_digest(self.core.owner_verifier.path,owner)}

    def phase_status(self,owner,actor,job):
        # Pure readback of the exact authorized suffix, not an effect.
        with self.core._db() as db:
            db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            proof=self.verify(db,owner,actor,job,version=self.core.policy_version,
                states=('ABSENT',*CHECK_STATES),allow_partial=True)
            rows=[self.core._view(db.execute('SELECT * FROM requests WHERE id=?',(i,)).fetchone())
                  for i in proof['approvalIds']]
            for phase in PHASES:
                coord=(actor,'release',POLICY_OPERATIONS[phase],'fortis-approvals')
                from .composite_authority import _explicit_decision
                rev,overlay,legacy=self.core._snapshot(db)
                sc.need(_explicit_decision(self.core,coord,overlay,legacy)=='ASK','RELEASE_PHASE_APPROVAL_UNAVAILABLE')
                row=next((r for r in reversed(rows) if phase_of(r['request'])==phase),None)
                if row is None:return {'nextPhase':phase,'condition':self.condition(job,phase,owner),'state':'REQUIRED'}
                condition=self.condition(job,phase,owner)
                valid=row['request']['params']['condition']==condition and self.core.clock()<row['expiresAt']
                if not valid and row['state']=='EXECUTED' and self.material(job)['intent']['schemaVersion']==2 and not any(phase_of(r['request']) is None for r in rows):
                    return {'nextPhase':phase,'condition':condition,'state':'REQUIRED'}
                sc.need(row['request']['params']['condition']==condition,HISTORY_ERROR)
                sc.need(self.core.clock()<row['expiresAt'],'RELEASE_PHASE_APPROVAL_EXPIRED')
                if row['state']!='EXECUTED':
                    return {'nextPhase':phase,'condition':self.condition(job,phase,owner),'state':row['state']}
            return {'nextPhase':None,'condition':None,'state':'AUTHORIZED'}

    def admission(self,owner,actor,job):
        # The same immutable digest is returned only after proving current
        # storage, including the exact own suffix, from a fresh read snapshot.
        with self.core._db() as db:
            db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            return self.verify(db,owner,actor,job,version=self.core.policy_version,
                states=('ABSENT',*CHECK_STATES),allow_partial=True)['preWitnessDigest']


class ReleaseCheckApproval:
    def __init__(self,core,resolve,history=None):
        self.core,self.resolve,self.history=core,resolve,history

    @staticmethod
    def request(ident,owner,actor,job,admission,*,phase=None,attempt_id=None,credential_digest=None):
        request= {'requestId':ident,'service':SERVICE,'operation':OPERATION,
                'target':'fortis-approvals','expectedVersion':0,
                'reason':'Authorize exact ordinary CHECK handoff (not deployment)',
                'params':{'owner':owner,'actor':actor,'job':job,'admissionDigest':admission}}
        if phase is not None:
            sc.need(phase in PHASES,HISTORY_ERROR);sc.uuid_id(attempt_id);sc.hex_id(credential_digest,64)
            request['operation']=PHASE_OPERATIONS[phase]
            request['reason']='Authorize conditional ordinary '+phase+' (only after exact '+PREDECESSORS[phase]+')'
            request['params']['condition']={'phase':phase,'attemptId':attempt_id,'predecessor':PREDECESSORS[phase],'credentialDigest':credential_digest}
        return request

    def _checked(self,payload):
        from .owner_release_handoff import job_checked
        p=payload['params']
        phase=phase_of(payload)
        sc.fields(p,('owner','actor','job','admissionDigest')+(('condition',) if phase else ()))
        if phase:
            sc.need(self.history is not None and p['condition']==self.history.condition(p['job'],phase,p['owner']),HISTORY_ERROR)
        job=job_checked(p['job'])
        sc.uuid_id(payload['requestId'])
        sc.need(payload==self.request(payload['requestId'],p['owner'],p['actor'],job,p['admissionDigest'],
                    phase=phase,attempt_id=p['condition']['attemptId'] if phase else None,
                    credential_digest=p['condition']['credentialDigest'] if phase else None),
                'RELEASE_APPROVAL_SCOPE_DENIED')
        sc.need(self.core.auth.active(p['actor']) and
                self.core.auth.owner_actor(p['owner'])==p['actor'],
                'RELEASE_APPROVAL_SCOPE_DENIED')
        sc.hex_id(p['admissionDigest'],64)
        return p

    def policy(self,actor,payload):
        try:
            sc.need(_release_composition_matches(self.core,self),
                    'RELEASE_APPROVAL_COMPOSITION_CHANGED')
            p=self._checked(payload)
            sc.need(actor==p['actor'])
            from .owner_policy_engine_v2 import UnifiedPolicyCore
            if isinstance(self.core,UnifiedPolicyCore):
                sc.need(not self.core._constructing and not self.core._composing
                        and self.core.authority is not None)
                with self.core._db() as db:
                    db.execute('BEGIN')
                    _,overlay,legacy=self.core._snapshot(db)
                    sc.need(_private_rule_absent(actor,payload['operation'],overlay,legacy))
            query={'service':'release','operation':POLICY_OPERATIONS.get(phase_of(payload),'check_ordinary'),
                   'target':'fortis-approvals','params':p['job']}
            sc.need(self.core._policy(actor,query)=='ASK')
            return 'ASK'
        except (Denied,TypeError,KeyError,AttributeError,ValueError):
            return 'DENY'

    def prepare(self,payload):
        p=self._checked(payload)
        sc.need(self.policy(p['actor'],payload)=='ASK','RELEASE_APPROVAL_POLICY_CHANGED')
        if self.history is not None:
            # Core calls prepare before insertion and again while APPROVED;
            # apply calls it after the durable DISPATCHED marker. A different
            # pending/approved row must never authorize this payload.
            with self.core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                ident=payload['requestId']
                stored=db.execute('SELECT state FROM requests WHERE id=?',(ident,)).fetchone()
                self.history.verify(db,p['owner'],p['actor'],p['job'],version=self.core.policy_version,
                    approval_id=ident if stored is not None else None,
                    states=('APPROVED','DISPATCHED') if stored is not None else (('ABSENT',) if phase_of(payload) else ('ABSENT','EXECUTED')),
                    phase=phase_of(payload))
        observed=self.resolve(p['owner'],p['actor'],p['job'])
        sc.hex_id(observed,64)
        sc.need(sc.digest([p['owner'],p['actor'],self.core.policy_version,observed])==p['admissionDigest'],
                'RELEASE_APPROVAL_INPUTS_CHANGED')
        return preview_for(payload)

    def apply(self,payload):
        preview=self.prepare(payload)
        row=self.core._read(payload['requestId'])
        if (row['state']!='DISPATCHED' or row['decision']!='approve' or
                row['owner']!=payload['params']['owner'] or row['request']!=payload or row['preview']!=preview):
            raise Stale('RELEASE_APPROVAL_CHANGED')
        return receipt_for(payload)

    def confirm(self,ident,result):
        return result==self.receipt(ident)

    def receipt(self,ident):
        row=self.core._read(ident)
        sc.need(row['request']['service']==SERVICE and row['request']['operation'] in OPERATIONS
                and row['decision']=='approve' and row['owner']==row['request']['params']['owner']
                and row['state'] in ('DISPATCHED','EXECUTED'),
                'RELEASE_APPROVAL_RECEIPT_DENIED')
        return receipt_for(row['request'])

    def approved_for(self,owner,actor,selector,ident):
        """Read immutable approved jobs, including expired historical decisions."""
        sc.need(selector in ('releaseId','actionId'))
        with self.core._db() as db:
            db.execute('PRAGMA query_only=ON')
            rows=db.execute("SELECT id FROM requests WHERE actor=? AND decision='approve' "
                            "AND json_extract(payload,'$.service')=? AND json_extract(payload,'$.operation')='approve' "
                            "AND json_extract(payload,'$.params.owner')=? "
                            "AND json_extract(payload,?)=? ORDER BY rowid DESC",
                            (actor,SERVICE,owner,'$.params.job.'+selector,ident)).fetchall()
        return [self.core._read(r['id']) for r in rows]

    def possible_handoff(self,owner,actor,release_id):
        return bool(self.approved_for(owner,actor,'releaseId',release_id))

    def _audit(self,db,ident,owner,actor,job,admission):
        # Both the immutable request and its approval event come from the
        # caller's one read transaction, never a provider/readiness callback.
        stored=db.execute('SELECT * FROM requests WHERE id=?',(ident,)).fetchone()
        sc.need(stored is not None,'RELEASE_APPROVAL_CHANGED')
        row=self.core._view(stored)
        sc.need(row['request']==self.request(ident,owner,actor,job,admission)
                and row['actor']==actor and row['owner']==owner and row['decision']=='approve'
                and row['state'] not in ('PENDING','REJECTED','EXPIRED'),
                'RELEASE_APPROVAL_CHANGED')
        # Approval may have survived a Core crash before its technical
        # authorization receipt. That is history only; never launch from it.
        preview={'kind':'OWNER_ORDINARY_CHECK_AUTHORIZATION_V1',
                 'jobDigest':sc.digest(job),'admissionDigest':admission}
        sc.need(row['preview']==preview and row['fingerprint']==sc.digest({
                    'actor':actor,'request':row['request'],'policyVersion':row['policyVersion'],'preview':preview})
                and (row['state']!='EXECUTED' or row['result']=={
                    'requestId':ident,'authorizationRecorded':True,
                    'jobDigest':preview['jobDigest'],'admissionDigest':admission}),
                'RELEASE_APPROVAL_CHANGED')
        approvals=db.execute("SELECT detail FROM events WHERE request_id=? AND state='APPROVED'",(ident,)).fetchall()
        sc.need(len(approvals)==1,'RELEASE_APPROVAL_AUDIT_REQUIRED')
        event=sc.loads_strict(approvals[0]['detail'])
        sc.need(event['owner']==owner and event['requestSHA256']==row['fingerprint'],
                'RELEASE_APPROVAL_AUDIT_REQUIRED')
        sc.hex_id(event['proofSHA256'],64)
        return row,sc.digest({'requestId':ident,'fingerprint':row['fingerprint'],
                          'approvalEvent':event,'policyVersion':row['policyVersion']})

    def historical(self,ident,owner,actor,job,admission):
        """Original audit, not a renewed effect authorization."""
        with self.core._db() as db:
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
            return self._audit(db,ident,owner,actor,job,admission)[1]

    def current(self,ident,owner,actor,job,admission):
        """Passive exact Core audit + current policy. No gate reservation or
        Registry/provider/readiness callback. The owning effect must still
        validate local pins, credential epoch and its exclusion separately.
        """
        from .owner_policy_engine_v2 import UnifiedPolicyCore
        from .composite_authority import _explicit_decision
        core=self.core
        with core._db() as db:
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
            row,audit=self._audit(db,ident,owner,actor,job,admission)
            self._checked(row['request'])
            if isinstance(core,UnifiedPolicyCore):
                # The actual reviewed policy and event chain are verified in
                # the same SQLite snapshot as the approval. No actor/global
                # fallback, and no recursion into a provider under its lock.
                rev,overlay,legacy=core._snapshot(db)
                version=core._version(rev)
                for operation,required in (('check_ordinary','ASK'),('read_handoff','ALLOW')):
                    coord=(actor,'release',operation,'fortis-approvals')
                    sc.need(_explicit_decision(core,coord,overlay,legacy)==required,
                            'RELEASE_APPROVAL_POLICY_CHANGED')
                sc.need(_release_composition_matches(core,self),
                        'RELEASE_APPROVAL_COMPOSITION_CHANGED')
                sc.need(_private_rule_absent(actor,OPERATION,overlay,legacy),
                        'RELEASE_APPROVAL_POLICY_CHANGED')
                allowed=True
            else:
                # The base Core is used by existing local fixtures, never
                # the reviewed production startup. Preserve its behavior.
                version=core.policy_version
                allowed=self.policy(actor,row['request'])=='ASK'
            sc.need(row['state']=='EXECUTED' and row['policyVersion']==version
                    and core.clock()<row['expiresAt'] and allowed,
                    'RELEASE_APPROVAL_CHANGED')
            if self.history is not None:
                if self.history.portal_phases:
                    sc.need(isinstance(core,UnifiedPolicyCore),'RELEASE_PHASE_APPROVAL_UNAVAILABLE')
                    for phase in PHASES:
                        coord=(actor,'release',POLICY_OPERATIONS[phase],'fortis-approvals')
                        sc.need(_explicit_decision(core,coord,overlay,legacy)=='ASK'
                                and _private_rule_absent(actor,PHASE_OPERATIONS[phase],overlay,legacy),
                                'RELEASE_APPROVAL_POLICY_CHANGED')
                    phase_rows=db.execute("SELECT expires_at,payload FROM requests WHERE json_extract(payload,'$.params.job.actionId')=? AND json_extract(payload,'$.operation') IN (?,?,?)",
                        (job['actionId'],*PHASE_OPERATIONS.values())).fetchall()
                    if self.history.material(job)['intent']['schemaVersion']==2:
                        phase_rows=db.execute("SELECT expires_at,payload FROM requests WHERE json_extract(payload,'$.params.job.actionId')=? AND json_extract(payload,'$.operation') IN (?,?,?) ORDER BY rowid",
                            (job['actionId'],*PHASE_OPERATIONS.values())).fetchall()
                        phase_rows=list({phase_of(sc.loads_strict(r[1])):r for r in phase_rows}.values())
                    sc.need(len(phase_rows)==3 and all(core.clock()<r[0] and sc.loads_strict(r[1])['params']['condition']['credentialDigest']==owner_credential_digest(core.owner_verifier.path,owner) for r in phase_rows),'RELEASE_PHASE_APPROVAL_EXPIRED')
                exact=self.history.verify(db,owner,actor,job,version=version,
                    approval_id=ident,states=('EXECUTED',))
                sc.need(exact['decisionDigest']==audit and exact['admissionDigest']==admission,HISTORY_ERROR)
            return audit


def _private_rule_absent(actor,operation,overlay,legacy):
    coord=(actor,SERVICE,operation,'fortis-approvals')
    return coord not in legacy and coord not in overlay and coord[:3] not in overlay


def _private_policy_rows(core):
    # The private technical service must not have a shadow rule at any
    # Core policy specificity. Production authority remains unchanged.
    return {k:v for k,v in core.policies.items()
            if isinstance(k,tuple) and len(k) in (2,3,4)
            and k[0 if len(k)==2 else 1]==SERVICE}


def _release_composition_matches(core,adapter):
    from ..core import Core
    from .owner_policy_engine_v2 import UnifiedPolicyCore
    if (type(adapter) is not ReleaseCheckApproval or adapter.core is not core
            or getattr(core,'_release_check_approval',None) is not adapter
            or core.adapters.get(SERVICE) is not adapter):
        return False
    rows=_private_policy_rows(core)
    if type(core) is Core:
        from types import MethodType
        return (set(rows)=={(SERVICE,op) for op in OPERATIONS}
                and all(type(rule) is MethodType and rule.__self__ is adapter
                        and rule.__func__ is ReleaseCheckApproval.policy
                        for rule in rows.values()))
    return isinstance(core,UnifiedPolicyCore) and not rows


def install_release_check_approval(core,base,resolve,history=None):
    from ..core import Core
    from .owner_policy_engine_v2 import UnifiedPolicyCore
    sc.need(base.core is core and (type(core) is Core or isinstance(core,UnifiedPolicyCore)),
            'RELEASE_APPROVAL_COMPOSITION_CHANGED')
    if hasattr(core,'_release_check_approval'):
        prior=core._release_check_approval
        sc.need(_release_composition_matches(core,prior)
                and prior.resolve==resolve and prior.history is history,
                'RELEASE_APPROVAL_COMPOSITION_CHANGED')
        adapter=prior
    else:
        sc.need(SERVICE not in core.adapters and not _private_policy_rows(core),
                'RELEASE_APPROVAL_COMPOSITION_CHANGED')
        adapter=ReleaseCheckApproval(core,resolve,history)
        # Plain Core uses its existing trusted predicate mechanism. The
        # reviewed UnifiedPolicyCore owns its private dispatch itself; never
        # add technical coordinates to its pinned authority baseline.
        if type(core) is Core:
            core.policies.update({(SERVICE,op):adapter.policy for op in OPERATIONS})
        core.adapters[SERVICE]=adapter
        core._release_check_approval=adapter
    base.strong_operations |= {(SERVICE,op) for op in OPERATIONS}
    base.blocked_approvals |= {(SERVICE,op) for op in OPERATIONS}
    return adapter


def frozen_phase_authorization(db,intent,authorization,seal,phase,predecessor,*,now,credential_digest):
    sc.need(phase in PHASES and predecessor['phase']==PREDECESSORS[phase]
            and predecessor['attemptId']==intent['authorization']['attemptId'],HISTORY_ERROR)
    history=sealed_check_history(db,intent,authorization)
    sc.need(history==seal,HISTORY_ERROR)
    rows=[db.execute('SELECT * FROM requests WHERE id=?',(i,)).fetchone() for i in history['approvalIds']]
    from ..core import Core
    phases=[Core._view(None,r) for r in rows if phase_of(sc.loads_strict(r['payload'])) is not None]
    if intent['schemaVersion']==2:
        phases=list({phase_of(r['request']):r for r in phases}.values())
    sc.need(tuple(phase_of(r['request']) for r in phases)==PHASES,HISTORY_ERROR)
    row=phases[PHASES.index(phase)]
    sc.need(row['state']=='EXECUTED' and row['createdAt']<=now<row['expiresAt']
            and row['request']['params']['condition']['credentialDigest']==credential_digest,
            'RELEASE_PHASE_APPROVAL_EXPIRED_OR_REVOKED')
    return {'state':'AUTHORIZED_BEFORE_EFFECT','approvalId':row['requestId'],'phase':phase,
            'attemptId':predecessor['attemptId'],'predecessorDigest':sc.digest(predecessor),
            'expiresAt':row['expiresAt']}
