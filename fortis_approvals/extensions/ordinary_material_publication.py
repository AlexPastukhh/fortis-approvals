"""One exact prepared material, two existing inventories, Windows first.

Called by the stock owner controller under host and controller exclusions.
The retained PREPARED record is the only replay input. No provisioning,
approval or grant is supplied by this module. A replacement publication
requires the existing host ledger terminal proof and the stock archive.
"""
import hashlib
import hmac
import os
from pathlib import Path
import stat
import time

from ..integrations.registry_contracts import semantic_contract as sc
from ..integrations.registry_contracts.maintenance_contract import resolve_launch_context, preparation_retirement
from ..powershell_owner_mount import _private_file
from ..r7_registry_reader_mount import _exact_mountinfo,_check_owner_readonly_mount
from .release_handoff_owner_mount import MOUNT,FILES,validate_inventory

LIMIT=524288
ERROR='RELEASE_MATERIAL_PUBLICATION_CHANGED'
PENDING='materials.pending'
REPLACEMENT_DOMAIN=b'fortis:ordinary-protected-unused-publication:v1\n'
ACCEPTED_RETIRE_DOMAIN=b'fortis:ordinary-accepted-drift-retirement:v1\n'


def project_windows(value):
    sc.fields(value,('schemaVersion','actions','current'))
    sc.need(type(value['actions']) is list,ERROR)
    projected=[]
    for entry in value['actions']:
        extra=('replacement','replacementAttemptId') if 'replacement' in entry else ()
        if 'retired' in entry:
            sc.need(not extra,ERROR);extra=('retired',)
        if 'acceptedRetirement' in entry:extra+=('acceptedRetirement',)
        if 'driftPredecessor' in entry:extra+=('driftPredecessor',)
        sc.fields(entry,('job','manifest','intent','contextBinding',*extra))
        item={k:entry[k] for k in ('job','manifest','intent')}
        sc.need(entry['contextBinding']==resolve_launch_context(**item),ERROR)
        for name in ('retired','acceptedRetirement','driftPredecessor'):
            if name in entry:item[name]=entry[name]
        projected.append(item)
    result={**value,'actions':projected}
    validate_inventory(result)
    return result


def replacement_previous(windows,proof,key,*,allow_drift=False):
    """Authenticate an immutable terminal observation, never an effect permit."""
    sc.fields(proof,('claims','mac','status','archive'))
    claims=proof['claims'];status=proof['status'];archive=proof['archive']
    sc.fields(claims,('schemaVersion','jobDigest','ledgerPinDigest','statusDigest'))
    sc.fields(status,('releaseId','actionId','jobDigest','state','approvalId','stopReason',
                      'contextBinding','controllerOutcome'))
    sc.fields(archive,('context','absence'))
    sc.need(type(claims['schemaVersion']) is int and claims['schemaVersion']==1
            and claims['statusDigest']==sc.digest(status)
            and claims['jobDigest']==status['jobDigest']
            and type(key) is bytes and 32<=len(key)<=4096,ERROR)
    for k in ('jobDigest','ledgerPinDigest','statusDigest'):sc.hex_id(claims[k],64)
    sc.hex_id(proof['mac'],64)
    sc.need(hmac.compare_digest(proof['mac'],hmac.new(key,REPLACEMENT_DOMAIN+
            sc.canonical(claims).encode(),hashlib.sha256).hexdigest()),ERROR)
    entries=[e for e in windows['actions'] if e['job']['actionId']==status['actionId']]
    sc.need(len(entries)==1 and 'retired' not in entries[0]
            and (allow_drift or 'acceptedRetirement' not in entries[0]),ERROR)
    old=entries[0];job=old['job'];ctx=old.get('contextBinding') or resolve_launch_context(
        job,old['manifest'],old['intent'])
    outcome=status['controllerOutcome'];absence=archive['absence']
    sc.fields(outcome,('state','attemptId','intentDigest','pairDigest','receiptDigest','archiveDigest'))
    sc.need(status['releaseId']==job['releaseId'] and status['jobDigest']==sc.digest(job)
            and status['state']=='STOP_BEFORE_EFFECT' and status['stopReason']=='PROTECTED_UNUSED'
            and status['contextBinding']==ctx and outcome['state']=='STOP_BEFORE_EFFECT'
            and all(outcome[k]==ctx[k] for k in ('attemptId','intentDigest','pairDigest'))
            and outcome['archiveDigest']==sc.digest(archive)
            and outcome['receiptDigest']==sc.digest(absence)
            and absence['intentDigest']==ctx['intentDigest']
            and absence['result']=='PROTECTED_PAIR_BEGIN_NOT_APPLIED'
            and absence['revoked'] is True and absence['expired'] is True
            and (allow_drift or absence['exactPredecessor'] is True) and absence['receipts'] is None,ERROR)
    if allow_drift:
        from ..integrations.registry_contracts.maintenance_contract import protected_unused_absence
        protected_unused_absence(absence,old['intent'])
        if archive['context'] is not None:
            from .ordinary_handoff_readback import _check_context
            _check_context(job,old['manifest'],archive['context'],old['intent'],ctx)
            sc.need(all(archive['context'][k] is None for k in ('begin','registryDigest','draining','payload')),ERROR)
    return {**{k:old[k] for k in ('job','manifest','intent')},'archive':archive,'status':status}


def retained_context_predecessor(entry,proof,predecessor,key):
    from .ordinary_handoff_readback import verify_replacement
    sc.fields(predecessor,('link','proof'))
    sc.need(proof['archive']['context'] is None,ERROR)
    prior=predecessor['proof'];context=prior['archive']['context']
    sc.need(context is not None,ERROR)
    previous={'job':context['checkAuthorization']['job'],
              'manifest':context['checkAuthorization']['manifest'],'intent':context['intent']}
    original=replacement_previous({'actions':[previous]},prior,key,allow_drift=True)
    sc.need(prior['archive']['absence']['exactPredecessor'] is True,ERROR)
    verify_replacement(entry['job'],entry['manifest'],entry['intent'],prior['archive']['absence'],
        link=predecessor['link'],previous={**previous,'archive':original['archive'],'status':original['status']})
    return context


def accepted_retirement_marker(entry,proof,readback,witness,key,*,context_predecessor=None,same_checkpoint=False):
    # The current scoped authority peer issues this only after original
    # registration/Registry readback and current policy checks. Its MAC
    # is historical on publication/restart, not an effect permission.
    from ..integrations.registry_contracts.maintenance_contract import protected_unused_absence
    previous=replacement_previous({'actions':[entry]},proof,key,allow_drift=True)
    protected_unused_absence(readback,entry['intent'])
    old=previous['archive']['absence']['checkpoint'];new=readback['checkpoint']
    initial=entry['manifest']['checkpoint']
    if same_checkpoint:
        sc.need(context_predecessor is not None and readback['exactPredecessor'] is True
                and readback==previous['archive']['absence'] and new==initial,ERROR)
    else:
        sc.need(readback['exactPredecessor'] is False
            and new['sourceRevision']>initial['sourceRevision']
            and new['snapshotRevision']-new['sourceRevision']==initial['snapshotRevision']-initial['sourceRevision']
            and new['snapshotRevision']>=old['snapshotRevision']
            and new['sourceRevision']>=old['sourceRevision']
            and (new['snapshotRevision']!=old['snapshotRevision'] or new==old),ERROR)
    sc.hex_id(witness,64)
    body={'proof':proof,'readback':readback,'witnessDigest':witness}
    if context_predecessor is not None:
        retained_context_predecessor(entry,proof,context_predecessor,key)
        body['contextPredecessor']=context_predecessor
    return {**body,'mac':hmac.new(key,ACCEPTED_RETIRE_DOMAIN+sc.canonical(body).encode(),hashlib.sha256).hexdigest()}


def accepted_retirement_checked(entry,marker,key,*,same_checkpoint=False):
    sc.fields(marker,('proof','readback','witnessDigest','mac')+
              (('contextPredecessor',) if 'contextPredecessor' in marker else ()))
    expected=accepted_retirement_marker(entry,marker['proof'],marker['readback'],marker['witnessDigest'],key,
                                       context_predecessor=marker.get('contextPredecessor'),same_checkpoint=same_checkpoint)
    sc.need(type(marker['mac']) is str and hmac.compare_digest(expected['mac'],marker['mac']),ERROR)
    return marker


def drift_predecessor(value,normal_digest,source_digest):
    # The last accepted retirement at this incumbent is the anchor
    # predecessor. Never pick an old prepared resource or old approval.
    candidates=[e for e in value['actions'] if 'acceptedRetirement' in e
                and e['manifest']['normalDigest']==normal_digest
                and e['manifest']['sourceRecordDigest']==source_digest]
    if not candidates:return None
    old=candidates[-1];status=old['acceptedRetirement']['proof']['status']
    return {'priorActionId':old['job']['actionId'],'priorAttemptId':status['contextBinding']['attemptId'],
            'retirementDigest':sc.digest(old['acceptedRetirement'])}


def unselected(value,release):
    rows=[e for e in value['actions'] if e['job']['releaseId']==release]
    # Older same-checkpoint ancestors are non-current, not a second
    # preparation. Their actual links are checked by the owning ledger.
    return release not in value['current'] and (not rows or
        all('retired' in e for e in rows) or 'acceptedRetirement' in rows[-1])


def preflight(gateway,windows,release,*,replacement=None,key=None):
    sc.uuid_id(release)
    validate_inventory(gateway)
    sc.need(project_windows(windows)==gateway and len(gateway['actions'])<32,ERROR)
    if replacement is None:
        sc.need(unselected(gateway,release),ERROR)
    else:
        previous=replacement_previous(windows,replacement,key)
        sc.need(previous['job']['releaseId']==release
                and gateway['current'].get(release)==previous['job']['actionId'],ERROR)
    return sc.digest(gateway)


def plan(gateway,windows,material,base_digest,*,replacement=None,key=None):
    """Either original base or an exact prefix of the same publication."""
    validate_inventory(gateway)
    projected=project_windows(windows)
    sc.fields(material,('gateway','executor'))
    g,w=material['gateway'],material['executor']
    drift=('driftPredecessor',) if 'driftPredecessor' in g else ()
    sc.fields(g,('job','manifest','intent',*drift))
    sc.fields(w,('job','manifest','intent','contextBinding',*drift)+
              (('replacement','replacementAttemptId') if replacement is not None else ()))
    sc.need({k:w[k] for k in g}==g and w['contextBinding']==resolve_launch_context(
        **{k:g[k] for k in ('job','manifest','intent')}),ERROR)
    job=g['job'];release,action=job['releaseId'],job['actionId']
    prior_action=None
    if replacement is not None:
        from .ordinary_handoff_readback import verify_replacement
        previous=replacement_previous(windows,replacement,key)
        old=previous['job'];outcome=previous['status']['controllerOutcome']
        prior_action=old['actionId']
        link={'releaseId':release,'actionId':action,'jobDigest':sc.digest(job),
              'priorActionId':prior_action,'priorJobDigest':sc.digest(old),
              'priorAttemptId':outcome['attemptId'],'priorReceiptDigest':outcome['receiptDigest'],
              'priorArchiveDigest':outcome['archiveDigest']}
        sc.need(w['replacementAttemptId']==outcome['attemptId']
                and w['replacement']==previous['archive']['absence'],ERROR)
        verify_replacement(job,g['manifest'],g['intent'],w['replacement'],link=link,previous=previous)
        # This branch reuses the actual unchanged prepared profiles/roots.
        # Only the freshly observed Core authority witness may differ.
        prior=previous['intent']['compatibility'];fresh=g['intent']['compatibility']
        companion={**prior['gateway']['companion'],
                   'authorityWitnessDigest':fresh['gateway']['companion']['authorityWitnessDigest']}
        sc.need(g['intent']['schemaVersion']==2
                and fresh=={**prior,'gateway':{**prior['gateway'],'companion':companion}},ERROR)

    def reconcile(value,entry):
        matches=[e for e in value['actions'] if e['job']['actionId']==action]
        if matches:
            sc.need(matches==[entry] and value['actions'][-1]==entry
                    and value['current'].get(release)==action,ERROR)
            pointers={k:v for k,v in value['current'].items() if k!=release}
            if prior_action is not None:pointers[release]=prior_action
            prior={**value,'actions':value['actions'][:-1],'current':pointers}
            return prior,value,True
        if prior_action is None:
            sc.need(unselected(value,release),ERROR)
        else:
            sc.need(value['current'].get(release)==prior_action,ERROR)
        return value,{**value,'actions':value['actions']+[entry],
                      'current':{**value['current'],release:action}},False

    gb,gn,gdone=reconcile(gateway,g)
    wb,wn,wdone=reconcile(windows,w)
    sc.need(gb==project_windows(wb) and sc.digest(gb)==base_digest
            and (not gdone or wdone),ERROR)
    expected=drift_predecessor(gb,g['manifest']['normalDigest'],g['manifest']['sourceRecordDigest'])
    if replacement is None:sc.need(g.get('driftPredecessor')==expected,ERROR)
    else:sc.need(not drift,ERROR)
    validate_inventory(gn)
    sc.need(project_windows(wn)==gn,ERROR)
    for value in (gn,wn):
        sc.need(len(sc.canonical(value).encode('utf-8'))<=LIMIT,ERROR)
    return {'gateway':gn,'windows':wn,'windowsDone':wdone,'gatewayDone':gdone}


def retirement_plan(gateway,windows,job,marker,*,key,now):
    """Retain the immutable entry, remove only its current pointer.

    The host's signed never-dispatched proof is distinct from a missing
    action status. Windows first, exact same historical prefix on restart.
    No new action, roots, audit rewrite or stock effect is authorized here.
    """
    validate_inventory(gateway);project_windows(windows)
    accepted='readback' in marker
    field='acceptedRetirement' if accepted else 'retired'
    if not accepted:preparation_retirement(marker,job,key=key)
    action=job['actionId'];release=job['releaseId']
    def reconcile(value):
        matches=[e for e in value['actions'] if e['job']['actionId']==action]
        sc.need(len(matches)==1 and matches[0]['job']==job
                and (accepted or 'replacement' not in matches[0]),ERROR)
        old=matches[0]
        if accepted:
            sc.need('retired' not in old,ERROR)
            accepted_retirement_checked(old,marker,key)
        else:sc.need('acceptedRetirement' not in old,ERROR)
        def replace(entry,current):
            return {**value,'actions':[entry if e is old else e for e in value['actions']], 'current':current}
        if field in old:
            sc.need(old[field]==marker and release not in value['current'],ERROR)
            prior=replace({k:v for k,v in old.items() if k!=field},{**value['current'],release:action})
            return prior,value,True
        sc.need(value['current'].get(release)==action,ERROR)
        return value,replace({**old,field:marker},{k:v for k,v in value['current'].items() if k!=release}),False
    gb,gn,gdone=reconcile(gateway);wb,wn,wdone=reconcile(windows)
    sc.need(gb==project_windows(wb) and (not gdone or wdone),ERROR)
    if not wdone and not accepted:preparation_retirement(marker,job,key=key,now=now)
    validate_inventory(gn);sc.need(project_windows(wn)==gn,ERROR)
    for value in (gn,wn):sc.need(len(sc.canonical(value).encode())<=LIMIT,ERROR)
    return {'gateway':gn,'windows':wn,'windowsDone':wdone,'gatewayDone':gdone}


def _mount(root,writable):
    if writable:
        sc.need(_exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),root,b'rw')
                and not os.statvfs(root).f_flag & os.ST_RDONLY,ERROR)
    else:_check_owner_readonly_mount(root)
    row=root.lstat()
    sc.need(root.resolve()==root and stat.S_ISDIR(row.st_mode) and row.st_uid==os.geteuid()
            and stat.S_IMODE(row.st_mode)==0o700,ERROR)
    names={p.name for p in root.iterdir()}
    sc.need(names in (FILES,FILES|{PENDING}),ERROR)
    return row


def _pending_prefix(root,raw):
    """Read the exact private prefix; never trust it as loader material."""
    path=root/PENDING
    if not (path.exists() or path.is_symlink()):return None
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        sc.need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1
                and st.st_size<=len(raw),ERROR)
        part=f.read(LIMIT+1);again=os.fstat(f.fileno())
        sc.need(len(part)==st.st_size and raw.startswith(part)
                and (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
                    (again.st_dev,again.st_ino,again.st_size,again.st_mtime_ns,again.st_ctime_ns),ERROR)
        return st,part


def publish(request,root=MOUNT):
    mode=request['mode']
    root=Path(root)
    sc.need(mode in ('preflight','plan','publish','verify','retire-plan','retire-publish','retire-verify'),ERROR)
    row=_mount(root,mode in ('publish','retire-publish'))
    current=sc.loads_strict(_private_file(root,'materials.json',LIMIT))
    temp=root/PENDING
    projected=project_windows(request['windows'])
    retired=[e for value in (current,projected) for e in value['actions'] if 'retired' in e]
    accepted=[e for value in (current,projected) for e in value['actions'] if 'acceptedRetirement' in e]
    replacement=request.get('replacement')
    key=_private_file(root,'proof-key',4096) if retired or accepted or mode.startswith('retire-') or replacement is not None else None
    for entry in accepted:accepted_retirement_checked(entry,entry['acceptedRetirement'],key)
    extra=('replacement',) if replacement is not None else ()
    for entry in retired:
        preparation_retirement(entry['retired'],entry['job'],key=key)
    if mode=='preflight':
        pins=('normalDigest','sourceRecordDigest') if 'normalDigest' in request else ()
        sc.fields(request,('mode','windows','releaseId',*pins)+extra)
        sc.need(not (temp.exists() or temp.is_symlink()),ERROR)
        result={'baseDigest':preflight(current,request['windows'],request['releaseId'],replacement=replacement,key=key)}
        if pins:
            for k in pins:sc.hex_id(request[k],64)
            prior=drift_predecessor(current,request['normalDigest'],request['sourceRecordDigest'])
            if prior is not None:result['driftPredecessor']=prior
        return result
    if mode.startswith('retire-'):
        sc.fields(request,('mode','windows','job','retirement'))
        result=retirement_plan(current,request['windows'],request['job'],request['retirement'],key=key,now=int(time.time()))
        mode=mode[len('retire-'):]
    else:
        sc.fields(request,('mode','windows','material','baseDigest')+extra)
        result=plan(current,request['windows'],request['material'],request['baseDigest'],replacement=replacement,key=key)
    raw=sc.canonical(result['gateway']).encode('utf-8')
    prefix=_pending_prefix(root,raw)
    # A legitimate pending file is only possible AFTER Windows publication
    # and BEFORE the atomic Gateway replace. Check even in RO plan mode,
    # before the caller can mutate its Windows inventory.
    sc.need(prefix is None or (result['windowsDone'] and not result['gatewayDone']),ERROR)
    if mode=='plan':return {'windows':result['windows'],'windowsDone':result['windowsDone']}
    sc.need(result['windowsDone'],ERROR)
    if mode=='verify':
        sc.need(result['gatewayDone'] and prefix is None,ERROR)
        return {'published':True}
    if not result['gatewayDone']:
        flags=os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC
        flags|=os.O_APPEND if prefix is not None else os.O_CREAT|os.O_EXCL
        fd=os.open(temp,flags,0o600)
        with os.fdopen(fd,'ab' if prefix is not None else 'wb') as f:
            if prefix is not None:
                st,part=prefix;actual=os.fstat(f.fileno())
                sc.need((actual.st_dev,actual.st_ino,actual.st_size,actual.st_mtime_ns,actual.st_ctime_ns)==
                        (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns),ERROR)
            else:part=b''
            f.write(raw[len(part):]);f.flush();os.fsync(f.fileno())
        sc.need(_pending_prefix(root,raw)[1]==raw
                and sc.loads_strict(_private_file(root,'materials.json',LIMIT))==current,ERROR)
        os.replace(temp,root/'materials.json')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    again=root.lstat()
    sc.need((row.st_dev,row.st_ino)==(again.st_dev,again.st_ino)
            and sc.loads_strict(_private_file(root,'materials.json',LIMIT))==result['gateway'],ERROR)
    if 'retirement' in request:return {'published':True}
    return {'materialDigest':sc.digest(request['material']),'published':True}
