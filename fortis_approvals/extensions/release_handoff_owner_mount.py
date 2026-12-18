"""Owner-provisioned CHECK composition, disabled unless the exact RO mount exists.

The mount contains only reviewed job material and dedicated credentials.
No owner session, policy or Registry authority is created by loading it.
The host's read-only stock preflight is required independently of the manifest.
"""
import hashlib
from contextlib import contextmanager, closing
import os
from pathlib import Path
import stat

from ..core import Denied
from ..integrations.registry_contracts import semantic_contract as sc, maintenance_contract as mc
from ..powershell_owner_mount import _private_file
from ..r7_registry_reader_mount import _check_owner_readonly_mount
from .owner_release_transport import OwnerReleaseClient
from .owner_release_handoff import ReleaseHandoffBinding,job_checked
from .ordinary_handoff_readback import resolve_launch_context
from .release_check_approval import CheckHistory
from .release_authority_peer import AuthorityPeer,_key,_directory,KEY_MOUNT,SOCKET_MOUNT,validate_peer_material
from .maintenance_interlock_reader import read_context_anchor

MOUNT=Path('/run/fortis-release-handoff')
FILES={'profile.json','materials.json','server-ca.pem','client-cert.pem','client-key.pem','bearer','proof-key'}
ERROR='RELEASE_HANDOFF_PROTECTED_MOUNT_REQUIRED'


def validate_profile(profile):
    sc.fields(profile,('schemaVersion','owner','actor','authorityDigest','credentialGeneration','port','peerKeyDigest'))
    # V1 meant the full source-dependent policy generation. Never silently
    # reinterpret an old private profile as a V2 handoff credential binding.
    sc.need(type(profile['schemaVersion']) is int and profile['schemaVersion']==2
            and type(profile['port']) is int and 1024<=profile['port']<=65535,ERROR)
    sc.name(profile['actor']);sc.need(type(profile['owner']) is str and 0<len(profile['owner'])<=128,ERROR)
    for k in ('authorityDigest','credentialGeneration','peerKeyDigest'):sc.hex_id(profile[k],64)
    return profile


def _require_preflight_process():
    sc.need(os.geteuid()==10001 and os.getegid()==10001
            and os.statvfs('/').f_flag & os.ST_RDONLY,ERROR)
    for path in ('/state','/run/r7-grant','/run/r7-sonar-token','/run/github-token',
                 '/run/fortis-secrets','/run/fortis-check-authority'):
        _check_owner_readonly_mount(Path(path))


@contextmanager
def _preflight_stage(code):
    try:
        yield
    except Denied:
        raise
    except Exception:
        # Filesystem, TLS and parser exceptions can contain private paths or
        # material. Emit only this fixed stage code.
        raise Denied(code) from None


def _validate_reviewed_identity(profile, owner_principal, authority_digest):
    sc.need(profile['actor']==owner_principal,'RELEASE_HANDOFF_OWNER_PRINCIPAL_CHANGED')
    sc.need(profile['authorityDigest']==authority_digest,'RELEASE_HANDOFF_AUTHORITY_CHANGED')


def reviewed_ordinary_principal(profile_digest, nonce, authority_digest):
    # Exact prepared Gateway profile already bound by the paired compatibility
    # intent. Do not use the protected handoff profile's own actor as input.
    from ..r7_registry_reader_mount import _load_sealed_registry_reader, MOUNT as READER
    from ..r7_unified_server import _installed_policy_source_digest
    with _preflight_stage('RELEASE_HANDOFF_REVIEWED_PRINCIPAL_INVALID'):
        sc.hex_id(profile_digest,64);sc.uuid_id(nonce)
        loaded=_load_sealed_registry_reader(READER,nonce,_installed_policy_source_digest())
        sc.need(loaded is not None and loaded[2]==profile_digest,
                'RELEASE_HANDOFF_REVIEWED_PRINCIPAL_INVALID')
        composition=sc.loads_strict(loaded[0]._successor_config._raw)
        sc.need(composition['repository']=='AlexPastukhh/fortis-approvals'
                and composition['target']=='fortis-approvals'
                and composition['successorDigest']==authority_digest,
                'RELEASE_HANDOFF_REVIEWED_PRINCIPAL_INVALID')
        sc.name(composition['ownerPrincipal'])
        return composition['ownerPrincipal']


def preflight_credentials(runtime, authority_digest, *, owner_principal,
                          machine_digest='', publisher_digest='',
                          owner_path=Path('/state/private/owner.sqlite')):
    with _preflight_stage('RELEASE_HANDOFF_CREDENTIAL_INPUT_INVALID'):
        return _preflight_credentials(runtime,authority_digest,owner_principal=owner_principal,
            machine_digest=machine_digest,publisher_digest=publisher_digest,owner_path=owner_path)


def _preflight_credentials(runtime, authority_digest, *, owner_principal,
                          machine_digest='', publisher_digest='',
                          owner_path=Path('/state/private/owner.sqlite')):
    """Check the target epoch on the actual source owner DB and RO mounts."""
    sc.hex_id(authority_digest,64);sc.name(owner_principal)
    for digest in (machine_digest,publisher_digest):
        if digest != '': sc.hex_id(digest,64)
    with _preflight_stage('RELEASE_HANDOFF_PREFLIGHT_MOUNT_INVALID'):
        _require_preflight_process()
        loader=object.__new__(ProtectedReleaseMount);loader.root=MOUNT
        profile,_,keys=loader._load()
    _validate_reviewed_identity(profile,owner_principal,authority_digest)
    with _preflight_stage('RELEASE_HANDOFF_STATIC_MATERIAL_INVALID'):
        _,socket_identity=loader._static_client(profile,keys,writer=False)
    def confirm_static():
        with _preflight_stage('RELEASE_HANDOFF_STATIC_MATERIAL_INVALID'):
            after,_,after_keys=loader._load()
            sc.need(after==profile and after_keys==keys,'RELEASE_HANDOFF_STATIC_MATERIAL_CHANGED')
            validate_peer_material(_key(),profile['peerKeyDigest'],keys['proof-key'])
            sc.need(_directory(SOCKET_MOUNT,writer=False)==socket_identity,
                    'RELEASE_HANDOFF_SOCKET_IDENTITY_CHANGED')
    epoch=_read_handoff_epoch(runtime,owner_name=profile['owner'],machine_digest=machine_digest,
        publisher_digest=publisher_digest,owner_path=owner_path,between_reads=confirm_static)
    sc.need(epoch==profile['credentialGeneration'],'RELEASE_HANDOFF_CREDENTIAL_EPOCH_CHANGED')
    # The inventory is intentionally not an immutable file; both reads use
    # the full inventory/retirement contract independently.
    return sc.digest({'schemaVersion':1,'files':{
        name:hashlib.sha256(raw).hexdigest() for name,raw in keys.items()},
        'socketRoot':list(socket_identity)})



def _read_handoff_epoch(runtime, *, owner_name, machine_digest, publisher_digest,
                        owner_path=Path('/state/private/owner.sqlite'), between_reads=lambda:None):
    """Private RO projection shared with the one-time owner-local continuity proof.

    No profile version fallback, no write, no public API or CLI exposing the epoch.
    Caller must independently establish exact image/config/source and holder scope.
    """
    from types import SimpleNamespace
    import sqlite3
    from ..r7_unified_server import _runtime_policy_generation, _private_ascii
    from ..r7_unified_candidate import ACTOR
    from ..integrations.github.gateway.transport import GitHubHTTPTransport
    from ..integrations.github.publisher_owner_mount import load_owner_publisher_mount
    from ..integrations.github.publisher_mount_digest import reviewed_mount_digest
    from ..powershell_owner_mount import (load_machine_shell_mount, reviewed_machine_mount_digest,
                                          MOUNT as MACHINE_MOUNT)

    _require_preflight_process()
    sc.need(type(owner_name) is str and 0<len(owner_name)<=128,ERROR)
    for digest in (machine_digest,publisher_digest):
        if digest != '': sc.hex_id(digest,64)
    def materials():
        machine=load_machine_shell_mount(expected_actor=ACTOR)
        publisher,grant=load_owner_publisher_mount()
        sc.need((machine is not None)==bool(machine_digest)
                and (publisher is not None)==bool(publisher_digest),ERROR)
        if machine_digest:
            _check_owner_readonly_mount(MACHINE_MOUNT)
            sc.need(reviewed_machine_mount_digest(expected_actor=ACTOR)==machine_digest,
                    'RELEASE_HANDOFF_MACHINE_MATERIAL_CHANGED')
        if publisher_digest:
            _check_owner_readonly_mount(Path('/run/r7-publisher-activation'))
            sc.need(reviewed_mount_digest()==publisher_digest,
                    'RELEASE_HANDOFF_PUBLISHER_MATERIAL_CHANGED')
        return machine,grant
    with _preflight_stage('RELEASE_HANDOFF_UPSTREAM_MATERIAL_INVALID'):
        machine,publisher_grant=materials()
    grant_path='/run/r7-grant/grant';sonar_path='/run/r7-sonar-token/token'
    grant=_private_ascii(grant_path,max_size=257);sonar=_private_ascii(sonar_path,max_size=4097)
    sc.need(len(grant)>=32 and len(sonar)>=12 and grant!=sonar
            and publisher_grant not in (grant,sonar),ERROR)
    github=GitHubHTTPTransport.from_file()
    owner_path=Path(owner_path)
    def owner_file():
        row=owner_path.lstat()
        sc.need(owner_path.resolve()==owner_path and stat.S_ISREG(row.st_mode)
                and row.st_uid==os.geteuid() and stat.S_IMODE(row.st_mode)==0o600
                and row.st_nlink==1 and 0<row.st_size<=67108864,ERROR)
        return row.st_dev,row.st_ino
    before=owner_file()
    @contextmanager
    def db():
        with closing(sqlite3.connect(owner_path.as_uri()+'?mode=ro',uri=True)) as conn:
            conn.row_factory=sqlite3.Row
            conn.execute('PRAGMA query_only=ON');conn.execute('BEGIN')
            sc.need([r['value'] for r in conn.execute(
                "SELECT value FROM config WHERE setting='owner'")]==[owner_name],ERROR)
            yield conn
    def generation(machine,publisher_grant):
        return _runtime_policy_generation(owner=SimpleNamespace(_db=db),runtime=runtime,
            grant=grant,sonar_token=sonar,publisher_grant=publisher_grant,
            github_transport=github,machine_shell=machine,grant_path=grant_path,
            sonar_token_path=sonar_path,release_handoff=True)
    first=generation(machine,publisher_grant)
    between_reads()
    machine,publisher_grant=materials()
    sc.need(before==owner_file() and generation(machine,publisher_grant)==first,
            'RELEASE_HANDOFF_CREDENTIAL_EPOCH_CHANGED')
    return first


def validate_inventory(material):
    sc.fields(material,('schemaVersion','actions','current'))
    sc.need(type(material['schemaVersion']) is int and material['schemaVersion']==1
            and type(material['actions']) is list and len(material['actions'])<=32
            and type(material['current']) is dict,ERROR)
    actions={}
    for entry in material['actions']:
        sc.fields(entry,('job','manifest','intent')+tuple(k for k in ('retired','acceptedRetirement','driftPredecessor') if k in entry))
        job=job_checked(entry['job']);resolve_launch_context(job,entry['manifest'],entry['intent'])
        sc.need(job['actionId'] not in actions and not ('retired' in entry and 'acceptedRetirement' in entry),ERROR)
        from .ordinary_material_publication import drift_predecessor
        expected=drift_predecessor({'actions':list(actions.values())},
            entry['manifest']['normalDigest'],entry['manifest']['sourceRecordDigest'])
        if expected is not None:
            # Gateway inventory intentionally omits the Executor's same-
            # checkpoint replacement proof. Only that exact material
            # identity may follow an already linked fresh preparation.
            previous=list(actions.values())[-1]
            same=(previous['job']['releaseId']==job['releaseId']
                  and previous['manifest']['checkpoint']==entry['manifest']['checkpoint']
                  and previous['manifest']['targetNonce']==entry['manifest']['targetNonce']
                  and 'acceptedRetirement' not in previous
                  and previous['intent']['compatibility']['roots']==entry['intent']['compatibility']['roots'])
            sc.need(entry.get('driftPredecessor')==(None if same else expected),ERROR)
            if not same:
                prior=actions[expected['priorActionId']]
                roots=lambda v:{(r['device'],r['inode']) for r in v['intent']['compatibility']['roots'].values()}
                sc.need(entry['manifest']['targetNonce']!=prior['manifest']['targetNonce']
                        and entry['intent']['normal']==prior['intent']['normal']
                        and not roots(entry)&roots(prior),ERROR)
        else:sc.need('driftPredecessor' not in entry,ERROR)
        marker=entry.get('acceptedRetirement',{})
        if 'contextPredecessor' in marker:
            retained=marker['contextPredecessor']
            prior=actions.get(retained['link']['priorActionId'])
            context=retained['proof']['archive']['context']
            sc.need(prior is not None and context is not None
                    and prior['job']==context['checkAuthorization']['job']
                    and prior['manifest']==context['checkAuthorization']['manifest']
                    and prior['intent']==context['intent']
                    and prior['job']['releaseId']==job['releaseId'],ERROR)
        actions[job['actionId']]=entry
    for release,action in material['current'].items():
        sc.uuid_id(release);sc.uuid_id(action)
        sc.need(action in actions and actions[action]['job']['releaseId']==release
                and 'retired' not in actions[action] and 'acceptedRetirement' not in actions[action],ERROR)
    # A missing pointer alone is not retirement. Earlier unmarked entries
    # are retained same-checkpoint ancestors, never independent selections.
    grouped={}
    for entry in actions.values():
        release=entry['job']['releaseId']
        prior=grouped.get(release)
        if prior is not None and not ({'retired','acceptedRetirement'}&prior.keys()):
            old=prior['manifest'];fresh=entry['manifest']
            sc.need({k:v for k,v in old.items() if k!='launchPinsDigest'}==
                    {k:v for k,v in fresh.items() if k!='launchPinsDigest'}
                    and 'driftPredecessor' not in entry
                    and prior['intent']['authorization']['attemptId']!=entry['intent']['authorization']['attemptId'],ERROR)
        grouped[release]=entry
    sc.need(material['current']=={r:e['job']['actionId'] for r,e in grouped.items()
             if not ({'retired','acceptedRetirement'}&e.keys())},ERROR)
    return actions,material['current']


class ProtectedReleaseMount:
    def __init__(self,root):
        self.root=root
        profile,material,keys=self._load()
        self.profile=profile;self._static=keys
        self.client,_=self._static_client(profile,keys,writer=True)
        self.proof_key=keys['proof-key']

    def _static_client(self,profile,keys,*,writer):
        root=self.root
        with _preflight_stage('RELEASE_HANDOFF_TLS_MATERIAL_INVALID'):
            client=OwnerReleaseClient(port=profile['port'],server_ca=str(root/'server-ca.pem'),
                client_cert=str(root/'client-cert.pem'),client_key=str(root/'client-key.pem'),
                secret_file=str(root/'bearer'))
        sc.need(client.secret.encode('ascii')!=keys['proof-key'],
                'RELEASE_HANDOFF_PROOF_KEY_SEPARATION_INVALID')
        with _preflight_stage('RELEASE_HANDOFF_PEER_MATERIAL_CHANGED'):
            validate_peer_material(_key(),profile['peerKeyDigest'],keys['proof-key'])
        with _preflight_stage('RELEASE_HANDOFF_SOCKET_ROOT_INVALID'):
            identity=_directory(SOCKET_MOUNT,writer=writer)
        return client,identity

    def _load(self):
        root=self.root
        _check_owner_readonly_mount(root)
        row=root.lstat()
        sc.need(root.resolve()==root and stat.S_ISDIR(row.st_mode) and row.st_uid==os.geteuid()
                and stat.S_IMODE(row.st_mode)==0o700 and {p.name for p in root.iterdir()}==FILES,ERROR)
        keys={name:_private_file(root,name,8192) for name in FILES-{'materials.json'}}
        profile=validate_profile(sc.loads_strict(keys['profile.json']))
        material=sc.loads_strict(_private_file(root,'materials.json',524288))
        actions,_=validate_inventory(material)
        for entry in actions.values():
            if 'retired' in entry:mc.preparation_retirement(entry['retired'],entry['job'],key=keys['proof-key'])
            if 'acceptedRetirement' in entry:
                from .ordinary_material_publication import accepted_retirement_checked
                accepted_retirement_checked(entry,entry['acceptedRetirement'],keys['proof-key'])
        again=root.lstat()
        sc.need((row.st_dev,row.st_ino)==(again.st_dev,again.st_ino),ERROR)
        return profile,(actions,material['current']),keys

    def inventory(self):
        profile,material,keys=self._load()
        sc.need(profile==self.profile and keys==self._static,ERROR)
        return material

    def material(self,job):
        job=job_checked(job)
        entry=self.inventory()[0].get(job['actionId'])
        sc.need(entry is not None and entry['job']==job,ERROR)
        return {k:entry[k] for k in ('manifest','intent')}

    def context_recovery(self,record,projection):
        context=read_context_anchor(record=record,projection=projection)['context']
        auth=context['checkAuthorization']
        actions,current=self.inventory()
        entry=actions.get(auth['job']['actionId'])
        sc.need(entry is not None and current.get(auth['job']['releaseId'])==auth['job']['actionId']
                and entry.get('driftPredecessor')==context.get('driftPredecessor'),ERROR)
        sc.need(auth['owner']==self.profile['owner'] and auth['actor']==self.profile['actor']
                and context['intent']['compatibility']['registry']['binding']['authorityDigest']==self.profile['authorityDigest']
                and self.material(auth['job'])=={'manifest':auth['manifest'],'intent':context['intent']},ERROR)
        return True

    def bind(self,core,base,successor,credential_generation):
        from .owner_release_handoff import require_release_handoff_authority
        from .ordinary_handoff_readiness import OrdinaryReadiness
        profile=validate_profile(self.profile)
        sc.need(callable(credential_generation),'RELEASE_HANDOFF_CREDENTIAL_EPOCH_REQUIRED')
        _validate_reviewed_identity(profile,successor.owner_principal,successor.successor_digest)
        sc.need(successor.target=='fortis-approvals' and successor.repository=='AlexPastukhh/fortis-approvals'
                and base.auth.owner==profile['owner'] and core.authority.sha==successor.successor_digest,ERROR)
        require_release_handoff_authority(core,profile['actor'],successor.target)
        from .merge_register import MergeRegisterAdapter,TransportMergeRegisterBinding
        merge=core.adapters.get('release')
        sc.need(type(merge) is MergeRegisterAdapter
                and type(merge.binding) is TransportMergeRegisterBinding
                and merge.core is core and merge.binding.registry is successor.transport,ERROR)
        gate=successor.gate;transport=successor.transport
        def parent(owner,actor,release):
            return merge.binding.completed_parent(owner,actor,release,successor.repository,successor.target)
        def credentials():
            self.inventory()
            return credential_generation()==profile['credentialGeneration']
        def scope(owner,actor):
            return (owner==profile['owner'] and actor==profile['actor']
                    and core.auth.owner_actor(owner)==actor and credentials())
        def status_allowed(owner,actor,selector,ident):
            if not scope(owner,actor):return False
            if selector=='releaseId':
                parent(owner,actor,ident)
                return True
            rows=[row for row in self.inventory()[0].values() if row['job'][selector]==ident]
            if len(rows)!=1:return False
            parent(owner,actor,rows[0]['job']['releaseId'])
            return True
        def registered_pair(owner,actor,release):
            sc.need(scope(owner,actor),ERROR)
            ctx,_=parent(owner,actor,release)
            proposal=ctx.params['proposal']
            from ..integrations.registry_contracts.maintenance_contract import paired_subjects
            subjects=tuple(paired_subjects(successor.repository).values())
            paired=proposal['classification']=='deployment' and all(
                any(item['subject']==subject for item in proposal['targets']) for subject in subjects)
            sc.need(paired,'RELEASE_HANDOFF_PAIRED_DESIRED_REQUIRED')
            return merge.binding.completed_registration(owner,actor,release,successor.repository,successor.target)
        def live(owner,actor,release):
            receipt=registered_pair(owner,actor,release)
            actions,current=self.inventory();entry=actions[current[release]]
            job=entry['job'];intent=entry['intent'];m=entry['manifest']
            record,holds=gate._snapshot()
            view=transport.profile(source_checkpoint=True)
            cp=view['sourceCheckpoint'];checkpoint={**{k:cp[k] for k in ('sourceCursor','snapshotRevision','eventDigest')},
                'sourceRevision':view['sourceRevision'],'profileDigest':view['profileDigest']}
            # source receipt pins the source journal, while the checkpoint
            # eventDigest also folds in the release journal. They are not equal.
            ready=record==intent['normal'] and not gate._context_fenced()
            return {**{k:entry[k] for k in ('job','manifest','intent')},'registered':checkpoint==m['checkpoint']
                        and receipt['sourceCursor']==job['sourceSha']
                        and current_registration(owner,actor,release,receipt,view)
                        and receipt['instanceId']==gate.instance_id,
                    'authority':core._policy(actor,{'service':'release','operation':'check_ordinary','target':'fortis-approvals','params':job})=='ASK',
                    'phase':record['phase'] if ready else 'UNKNOWN',
                    'holds':holds['holds'],'checkpoint':checkpoint}
        def admission_ready(owner,actor,job):
            # No cached readiness and no exclusive host probe while the
            # Portal holds its shared reservation. The worker must repeat
            # the full stock preflight under host exclusion before effects.
            value=live(owner,actor,job['releaseId'])
            return (value['job']==job and value['registered'] is True and value['authority'] is True
                    and value['phase']=='NORMAL' and value['holds']==[])
        def shell_diagnostic(value):
            # Private owner-scoped transport only. Bound output; never
            # disclose command text, stdout, credentials or arbitrary host data.
            sc.need(type(value) is dict and value.get('reason') in ('SHELL_EFFECT_UNKNOWN','SHELL_OUTCOME_UNKNOWN',
                    'SHELL_LAUNCH_UNKNOWN','SHELL_DESCENDANTS_ACTIVE'),ERROR)
            allowed={'reason','requestId','commandSha256','receiptState','actor','target',
                     'startedAt','observedAt','process','active'}
            sc.need(set(value)<=allowed,ERROR)
            if 'requestId' in value:sc.uuid_id(value['requestId'])
            if 'commandSha256' in value:sc.hex_id(value['commandSha256'],64)
            for k in ('actor','target','receiptState'):
                if k in value:sc.need(type(value[k]) is str and len(value[k])<=64,ERROR)
            for k in ('startedAt','observedAt'):
                if k in value:sc.need(type(value[k]) is int and value[k]>=0,ERROR)
            def process(row):
                sc.fields(row,('pid','creationFileTime'))
                sc.need(type(row['pid']) is int and row['pid']>0 and
                    (row['creationFileTime'] is None or type(row['creationFileTime']) is int and row['creationFileTime']>0),ERROR)
            if value.get('process') is not None:process(value['process'])
            if 'active' in value:
                sc.need(type(value['active']) is list and len(value['active'])<=1024,ERROR)
                for row in value['active']:process(row)
            return value
        def observe(owner,actor,release,before):
            host=self.client.readiness(before['job']['actionId'])
            if 'releasedWait' in host:
                sc.fields(host,('job','releasedWait'))
                sc.need(host['releasedWait'] is True and host['job']==before['job']
                        and live(owner,actor,release)==before,ERROR)
                return {'releasedWait':True}
            if 'shellConflict' in host:
                sc.fields(host,('job','shellConflict'))
                sc.need(host['job']==before['job'] and live(owner,actor,release)==before,ERROR)
                return {'shellConflict':shell_diagnostic(host['shellConflict'])}
            sc.fields(host,('job','artifacts','rootsReady','upstreamsReady','quiescence','prepared','ownerGateAvailable')+
                      (('ownerGateMode',) if 'ownerGateMode' in host else ()))
            sc.need(host.get('ownerGateMode','fixture-console')==('portal' if portal_phases else 'fixture-console'),ERROR)
            sc.need(host['job']==before['job'] and live(owner,actor,release)==before,ERROR)
            return {k:host[k] for k in ('artifacts','rootsReady','upstreamsReady','quiescence','prepared','ownerGateAvailable')}
        assess=OrdinaryReadiness(live,observe)
        def readiness(owner,actor,release):
            sc.need(scope(owner,actor),ERROR)
            ctx,_=parent(owner,actor,release)
            if ctx.params['proposal']['classification']=='no-deployment':
                return {'releaseId':release,'state':'STOP','reason':'NO_DEPLOYMENT_REGISTERED','job':None}
            if release not in self.inventory()[1]:
                try:
                    status=self.client.preparation_status(release)
                    sc.fields(status,('releaseId','state','reason')+tuple(k for k in ('shellConflict','sourceWait') if k in status))
                    sc.need(status['releaseId']==release and status['state'] in
                            ('NOT_STARTED','RESOURCING','READY','PREPARING','PREPARED','PUBLISHED','SUPERSEDED'),ERROR)
                    reason=status['reason']
                    sc.need(reason in ('CHECK_MATERIAL_NOT_PRODUCED','PREPARATION_ORIGINAL_READBACK_REQUIRED',
                                      'PREPARATION_WAIT_HOST_BUSY','PREPARATION_WAIT_MAINTENANCE',
                                      'PREPARATION_WAIT_SHELL','PREPARATION_WAIT_RELEASE','PREPARATION_WAIT_EXACT_SOURCE','PREPARATION_SUPERSEDED',None),ERROR)
                    if reason=='PREPARATION_WAIT_EXACT_SOURCE':
                        wait=status['sourceWait'];sc.fields(wait,('requiredSha','observedSha','condition'))
                        receipt=registered_pair(owner,actor,release)
                        view=transport.profile(source_checkpoint=True)
                        sc.need(current_registration(owner,actor,release,receipt,view)
                                and wait['requiredSha']==view['sourceCheckpoint']['sourceCursor']
                                and wait['condition'] in ('MISSING','UNKNOWN','DIRTY','OFF_MAIN','STALE','ORIGIN_CHANGED','PIN_CHANGED')
                                and 'shellConflict' not in status,ERROR)
                        sc.hex_id(wait['requiredSha'],40)
                        if wait['observedSha'] is not None:sc.hex_id(wait['observedSha'],40)
                        return {'releaseId':release,'state':'STOP','reason':reason,'job':None,'sourceWait':wait}
                    sc.need('sourceWait' not in status,ERROR)
                    if reason is None:reason='PREPARATION_PUBLICATION_READBACK_REQUIRED'
                    if 'shellConflict' in status:
                        return {'releaseId':release,'state':'STOP','reason':reason,'job':None,'shellConflict':shell_diagnostic(status['shellConflict'])}
                except Exception:
                    reason='PREPARATION_STATUS_UNKNOWN'
                return {'releaseId':release,'state':'STOP','reason':reason,'job':None}
            return assess(owner,actor,release)
        from .release_check_approval import PHASES,POLICY_OPERATIONS
        phase_coords=[(profile['actor'],'release',POLICY_OPERATIONS[phase],successor.target) for phase in PHASES]
        portal_phases=all(coord in core.authority.choices for coord in phase_coords)
        sc.need(portal_phases or not any(coord in core.authority.choices for coord in phase_coords),ERROR)
        history=CheckHistory(core,self.material,portal_phases=portal_phases)
        def readback(owner,actor,row):
            sc.need(status_allowed(owner,actor,'actionId',row['actionId']),ERROR)
            entry=self.inventory()[0][row['actionId']]
            evidence=self.client.evidence(row['actionId'])
            sc.need(evidence['job']==entry['job'] and evidence['manifest']==entry['manifest'],ERROR)
            return evidence
        def retired_preparation(owner,actor,ident):
            sc.need(scope(owner,actor),ERROR)
            entry=self.inventory()[0].get(ident)
            if entry is None or 'retired' not in entry:return None
            parent(owner,actor,entry['job']['releaseId'])
            return {'job':entry['job'],'reason':entry['retired']['reason']}
        def current_selection(owner,actor,job):
            sc.need(scope(owner,actor),ERROR)
            parent(owner,actor,job['releaseId'])
            actions,current=self.inventory()
            entry=actions.get(job['actionId'])
            sc.need(entry is not None and entry['job']==job,ERROR)
            selected=current.get(job['releaseId'])
            if selected==job['actionId']:return True
            if selected is None or 'acceptedRetirement' in entry or 'retired' in entry:return False
            latest=actions[selected]
            if 'driftPredecessor' in latest:return False
            # Preserve the accepted same-checkpoint replacement handshake:
            # the immediate predecessor STOP remains visible until fresh
            # accept, but earlier replaced approvals are no longer active.
            same=[e for e in actions.values() if e['job']['releaseId']==job['releaseId']]
            return (len(same)>=2 and same[-1]==latest and same[-2]==entry
                    and entry['manifest']['checkpoint']==latest['manifest']['checkpoint']
                    and entry['manifest']['targetNonce']==latest['manifest']['targetNonce'])
        binding=ReleaseHandoffBinding(self.client,self.proof_key,history.admission,status_allowed,
                     clock=core.clock,readback=readback,readiness=readiness,history=history,
                     admission_ready=admission_ready,retired_preparation=retired_preparation,
                     current_selection=current_selection)
        def prepare_admission(owner,actor,pins):
            sc.need(scope(owner,actor) and successor.semantic.allows(actor,'release','prepare_ordinary',
                    successor.target,{'repository':successor.repository}),ERROR)
            receipt=registered_pair(owner,actor,pins['releaseId'])
            record,holds=gate._snapshot()
            view=transport.profile(source_checkpoint=True)
            cp=view['sourceCheckpoint']
            sc.need(not gate._local_uncertain and record['phase']=='NORMAL'
                    and holds['holds']==[] and not gate._context_fenced()
                    and sc.digest(record)==pins['normalDigest']
                    and receipt['sourceCursor']==pins['sourceSha']
                    and current_registration(owner,actor,pins['releaseId'],receipt,view)
                    and receipt['instanceId']==gate.instance_id,ERROR)
            sc.need(gate._snapshot()==(record,holds) and not gate._local_uncertain
                    and not gate._context_fenced()
                    and transport.profile(source_checkpoint=True)==view
                    and scope(owner,actor),ERROR)
            return sc.digest(receipt)
        def read_pair(view,actor):
            from ..integrations.registry_contracts.maintenance_contract import paired_subjects
            from .composite_authority import _explicit_decision
            subjects=sorted(paired_subjects(successor.repository).values(),key=sc.subject_key)
            cp=view['sourceCheckpoint'];revision=view['sourceRevision']
            def read(op,params):
                with core._db() as db:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                    rev,overlay,legacy=core._snapshot(db)
                    sc.need(_explicit_decision(core,(actor,'registry',op,successor.target),overlay,legacy)=='ALLOW',ERROR)
                result=transport.read(actor,op,params)
                sc.need(result['sourceRevision']==revision and result['sourceCursor']==cp['sourceCursor']
                        and result['eventDigest']==cp['eventDigest'] and result['snapshotRevision']==cp['snapshotRevision']
                        and not result['sourceTransitionPending'],ERROR)
                return result['data']
            rows=[read('get_component',{'subject':subject}) for subject in subjects]
            return subjects,rows,read
        def exact_desired(rows,subjects,receipt,proposal):
            sc.need(all(row['subject']==subject and row['deployable'] is True and row['activeAttempt'] is None
                        and row['desired'] is not None and row['desired']['evidenceVerified'] is True
                        and row['desired']['sourceRevision']==receipt['sourceRevision']
                        and row['desired']['sourceEventDigest']==receipt['eventDigest']
                        and row['desired']['source']['sourceSha']==receipt['sourceCursor']
                        and row['desired']['source']['catalogSha256']==proposal['catalogSha256']
                        for row,subject in zip(rows,subjects)),ERROR)
        def current_registration(owner,actor,release,receipt,view):
            if receipt['sourceRevision']==view['sourceRevision']:
                return receipt['sourceCursor']==view['sourceCheckpoint']['sourceCursor']
            if receipt['sourceRevision']>=view['sourceRevision']:return False
            ctx,_=parent(owner,actor,release)
            proposal=ctx.params['proposal']
            sc.need(proposal['profileDigest']==view['profileDigest'],ERROR)
            subjects,rows,_=read_pair(view,actor)
            exact_desired(rows,subjects,receipt,proposal)
            return transport.profile(source_checkpoint=True)==view and scope(owner,actor)
        def resource_candidate(owner,actor):
            # Current paired Desired selects the ORIGINAL registered parent,
            # not necessarily the latest source cursor (NO_DEPLOYMENT).
            # Never manufacture a deployment for a source-only merge.
            sc.need(scope(owner,actor),ERROR)
            for op in ('prepare_ordinary','prepare_ordinary_resources'):
                sc.need(successor.semantic.allows(actor,'release',op,successor.target,
                    {'repository':successor.repository}),ERROR)
            record,holds=gate._snapshot()
            sc.need(not gate._local_uncertain and record['phase']=='NORMAL'
                    and not holds['holds'] and not gate._context_fenced(),ERROR)
            view=transport.profile(source_checkpoint=True)
            cp=view['sourceCheckpoint'];revision=view['sourceRevision']
            if revision<=0:return None
            subjects,components,read=read_pair(view,actor)
            desired=[row['desired'] for row in components]
            if any(d is None or d['evidenceVerified'] is not True for d in desired):return None
            if all(row['planningState']=='DEPLOYED' for row in components):return None
            desired_revision=desired[0]['sourceRevision']
            sc.need(type(desired_revision) is int and 0<desired_revision<=revision
                    and all(d['sourceRevision']==desired_revision
                            and d['sourceEventDigest']==desired[0]['sourceEventDigest']
                            and d['source']['sourceSha']==desired[0]['source']['sourceSha'] for d in desired),ERROR)
            with core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                rows=db.execute("""SELECT id FROM requests WHERE state='EXECUTED' AND decision='approve'
                    AND owner=? AND actor=? AND json_extract(payload,'$.service')='release'
                    AND json_extract(payload,'$.operation')='merge_and_register'
                    AND json_extract(payload,'$.target')=?
                    AND json_extract(payload,'$.params.repository')=?
                    AND json_extract(payload,'$.params.expectedSourceRevision')=? LIMIT 2""",
                    (owner,actor,successor.target,successor.repository,desired_revision-1)).fetchall()
            if not rows:return None
            sc.need(len(rows)==1,ERROR)
            release=rows[0][0];ctx,_=parent(owner,actor,release)
            proposal=ctx.params['proposal']
            if release in self.inventory()[1]:return None
            receipt=registered_pair(owner,actor,release)
            sc.need(receipt['sourceRevision']==desired_revision
                    and receipt['instanceId']==gate.instance_id and proposal['profileDigest']==view['profileDigest'],ERROR)
            exact_desired(components,subjects,receipt,proposal)
            items=[{'subject':subject,'source':row['desired']['source']}
                   for subject,row in zip(subjects,components)]
            plan=read('plan_batch',{'items':items})
            sc.need(plan['status']=='PLAN_READY' and plan['deploymentAuthorized'] is False
                    and all(c['status'] in ('PASS','NOT_APPLICABLE') or
                            c['status']=='REQUIRED' and c['code'] in ('BUILD_REQUIRED','DEPENDENCY_RELEASE_FIRST')
                            and c['subject'] in subjects for c in plan['checks']),ERROR)
            from .successor_impact import validate_registered_build_binding
            from .maintenance_interlock_reader import ordinary_resource_candidate
            sc.need('ordinaryBuildBinding' in plan
                    and plan['planFingerprint']==sc.digest({k:v for k,v in plan.items() if k!='planFingerprint'})
                    and plan['snapshotRevision']==cp['snapshotRevision'] and plan['eventDigest']==cp['eventDigest'],ERROR)
            build=validate_registered_build_binding(plan['ordinaryBuildBinding'])
            inputs=build['inputs']
            sc.need(build['instanceId']==gate.instance_id and build['releaseId']==release
                    and build['sourceRevision']==receipt['sourceRevision']
                    and build['sourceEventDigest']==receipt['eventDigest']
                    and build['registrationDigest']==sc.digest(receipt)
                    and build['proposalDigest']==sc.digest(proposal)
                    and inputs['sourceSha']==receipt['sourceCursor']
                    and all(inputs[k]==proposal[k] for k in ('repository','treeSha','catalogSha256','profileDigest'))
                    and [r['subject'] for r in inputs['roles']]==subjects
                    and proposal['targets']==[{'subject':s,'actions':['image-rebuild']} for s in subjects],ERROR)
            # The build groups must actually consume these pins, not carry
            # an unused decorative descriptor next to a different plan.
            by_subject={sc.subject_key(r['subject']):r['source'] for r in items}
            expected_groups=[]
            for role in inputs['roles']:
                subject=role['subject'];source=by_subject[sc.subject_key(subject)]
                expected_groups.append({'identity':{'repository':successor.repository,
                    **{k:role[k] for k in ('buildUnitId','recipeDigest','configDigest')},**source},
                    'subjects':[subject],'artifactState':'BUILD_REQUIRED' if source['artifactSha256'] is None else 'PINNED',
                    'affectedUnselected':[]})
                sc.need(sum(c['code']=='BUILD_INPUT_BINDING' and c['status']=='PASS' and c['subject']==subject
                            for c in plan['checks'])==1,ERROR)
            sc.need(sorted(plan['buildGroups'],key=sc.canonical)==sorted(expected_groups,key=sc.canonical)
                    and sorted([{'subject':r['subject'],'source':r['source']} for r in plan['targets']],key=sc.canonical)
                        ==sorted(items,key=sc.canonical),ERROR)
            sc.need(gate._snapshot()==(record,holds) and not gate._context_fenced()
                    and not gate._local_uncertain and transport.profile(source_checkpoint=True)==view and scope(owner,actor),ERROR)
            return ordinary_resource_candidate({'releaseId':release,'sourceSha':receipt['sourceCursor'],'sourceRevision':revision,'sourceCursor':cp['sourceCursor'],
                'treeSha':proposal['treeSha'],'catalogSha256':proposal['catalogSha256'],'normalDigest':sc.digest(record),
                'registrationDigest':sc.digest(receipt),'proposalDigest':sc.digest(proposal),'planDigest':plan['planFingerprint'],
                'buildBinding':build})
        def historical_terminal(db,entry,proof):
            from .release_check_approval import sealed_check_history
            job=entry['job'];status=proof['status']
            row=core._view(db.execute('SELECT * FROM requests WHERE id=?',(status['approvalId'],)).fetchone())
            adm=row['request']['params']['admissionDigest']
            _,audit=core._release_check_approval._audit(db,status['approvalId'],profile['owner'],profile['actor'],job,adm)
            auth={'job':job,'manifest':entry['manifest'],'owner':profile['owner'],'actor':profile['actor'],
                  'approvalId':status['approvalId'],'admissionDigest':adm,'decisionDigest':audit}
            return sealed_check_history(db,entry['intent'],auth,historical_merge=True)

        def accepted_anchor(owner,actor,job,marker_digest,db,*,replacement_marker=None):
            from .ordinary_material_publication import accepted_retirement_checked
            sc.need(scope(owner,actor),ERROR)
            actions,current=self.inventory();entry=actions[job['actionId']]
            sc.need(entry['job']==job,ERROR)
            if replacement_marker is not None:
                # The existing current terminal action, not a new selection.
                # This marker cannot be used by retirement publication.
                sc.need(current.get(job['releaseId'])==job['actionId'],ERROR)
                prior=entry;settlement=True
                marker=accepted_retirement_checked(prior,replacement_marker,self.proof_key,same_checkpoint=True)
                retained=marker['contextPredecessor'];old=actions[retained['link']['priorActionId']]
                context=retained['proof']['archive']['context']
                chain=[e for e in actions.values() if e['job']['releaseId']==job['releaseId']]
                sc.need(len(chain)>=2 and chain[-1]==entry and chain[-2]==old
                        and old['job']==context['checkAuthorization']['job']
                        and old['manifest']==context['checkAuthorization']['manifest']
                        and old['intent']==context['intent'],ERROR)
            elif 'acceptedRetirement' in entry:
                sc.need(current.get(job['releaseId'])!=job['actionId'],ERROR)
                prior=entry;settlement=True
            else:
                sc.need(current.get(job['releaseId'])==job['actionId'] and 'driftPredecessor' in entry,ERROR)
                link=entry['driftPredecessor']
                prior=actions[link['priorActionId']];settlement=False
                sc.need(link['retirementDigest']==marker_digest,ERROR)
            if replacement_marker is None:marker=accepted_retirement_checked(prior,prior['acceptedRetirement'],self.proof_key)
            sc.need(sc.digest(marker)==marker_digest,ERROR)
            record,pin=gate._interlock();observed,projection=gate._latest()
            sc.need(record==entry['intent']['normal']==prior['intent']['normal']==observed and pin==sc.digest(record)
                    and 'contextFence' not in projection and not gate._local_uncertain,ERROR)
            if settlement:historical_terminal(db,prior,marker['proof'])
            else:
                # The historical marker already accounts the old suffix.
                # A fresh CHECK appends a different audit, which must not
                # be reclassified as part of the old approval.
                approval_id=marker['proof']['status']['approvalId']
                row=core._view(db.execute('SELECT * FROM requests WHERE id=?',(approval_id,)).fetchone())
                core._release_check_approval._audit(db,approval_id,owner,actor,prior['job'],
                    row['request']['params']['admissionDigest'])
            sc.need(self.inventory()==(actions,current) and gate._latest()==(observed,projection),ERROR)
            return marker_digest

        def retirement_candidate(owner,actor,job,*,proof=None,readback=None,context_predecessor=None):
            # A fresh invalidation observation only. The stock publisher
            # independently requires the original host's signed no-dispatch
            # witness under its existing exclusion. No Core/audit mutation.
            sc.need(scope(owner,actor),ERROR)
            job=job_checked(job);actions,current=self.inventory()
            sc.need(current.get(job['releaseId'])==job['actionId'] and actions[job['actionId']]['job']==job,ERROR)
            entry=actions[job['actionId']]
            original_receipt=registered_pair(owner,actor,job['releaseId'])
            record,holds=gate._snapshot()
            sc.need(record['phase']=='NORMAL' and not holds['holds'] and not gate._local_uncertain
                    and not gate._context_fenced(),ERROR)
            view=transport.profile(source_checkpoint=True);cp=view['sourceCheckpoint']
            checkpoint={**{k:cp[k] for k in ('sourceCursor','snapshotRevision','eventDigest')},
                        'sourceRevision':view['sourceRevision'],'profileDigest':view['profileDigest']}
            # Prove the live policy/Core storage by the existing snapshot
            # and companion inspectors, not an arbitrary Denied/UNKNOWN.
            from .transition_authority import stored_authority_witness
            from .composite_preservation import inspect_companion
            with core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                core._snapshot(db);witness=stored_authority_witness(db);inspect_companion(db)
            if proof is not None:
                from .ordinary_material_publication import replacement_previous,accepted_retirement_marker,retained_context_predecessor
                from .merge_register import completed_parent_readback
                previous=replacement_previous({'actions':[entry]},proof,self.proof_key,allow_drift=True)
                if context_predecessor is not None:
                    context=retained_context_predecessor(entry,proof,context_predecessor,self.proof_key)
                    oldjob=context['checkAuthorization']['job']
                    prior=actions[oldjob['actionId']]
                    sc.need(prior['job']==oldjob and prior['intent']==context['intent']
                            and prior['manifest']==context['checkAuthorization']['manifest']
                            and current.get(job['releaseId'])!=oldjob['actionId'],ERROR)
                original_checkpoint=entry['manifest']['checkpoint']
                if readback['exactPredecessor'] is True:
                    chain=[e for e in actions.values() if e['job']['releaseId']==job['releaseId']]
                    sc.need(context_predecessor is not None and len(chain)>=2
                            and chain[-1]==entry and chain[-2]==prior and checkpoint==original_checkpoint
                            and record==entry['intent']['normal']
                            and readback==previous['archive']['absence'] and readback['holdSnapshot']==holds
                            and original_receipt['sourceCursor']==job['sourceSha']
                            and original_receipt['instanceId']==gate.instance_id,ERROR)
                    with core._db() as db:
                        db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                        historical_terminal(db,entry,proof)
                        sc.need(stored_authority_witness(db)==witness,ERROR)
                    sc.need(self.inventory()==(actions,current) and gate._snapshot()==(record,holds)
                            and not gate._context_fenced() and not gate._local_uncertain
                            and transport.profile(source_checkpoint=True)==view and scope(owner,actor),ERROR)
                    # Stable original identity on replay; the fresh witness
                    # is checked above, not used as a new archive identity.
                    return accepted_retirement_marker(entry,proof,readback,sc.digest({
                        'job':job,'original':proof,'readback':readback}),self.proof_key,
                        context_predecessor=context_predecessor,same_checkpoint=True)
                sc.need(previous['job']==job and record==entry['intent']['normal']
                        and original_receipt['sourceCursor']==job['sourceSha']
                        and original_receipt['sourceRevision']<=original_checkpoint['sourceRevision']
                        and original_receipt['instanceId']==gate.instance_id
                        and checkpoint['sourceRevision']>original_checkpoint['sourceRevision']
                        and checkpoint['snapshotRevision']-checkpoint['sourceRevision']==
                            original_checkpoint['snapshotRevision']-original_checkpoint['sourceRevision']
                        and readback['checkpoint']==checkpoint and readback['holdSnapshot']==holds,ERROR)
                # Account exact Core parent/child history locally first.
                # Actual source receipts are read OUTSIDE the Core snapshot
                # and outside any owning exclusive Registry reservation.
                prefix=entry['intent']['authorization'].get('historyPrefix')
                sc.need(prefix is not None,ERROR)
                with core._db() as db:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                    historical_terminal(db,entry,proof)
                    suffix=[]
                    for row in db.execute('''SELECT id FROM requests WHERE rowid>?
                            AND json_extract(payload,'$.service')='release'
                            AND json_extract(payload,'$.operation')='merge_and_register'
                            ORDER BY rowid LIMIT 10001''',(prefix['requestRowid'],)):
                        ctx,expected=completed_parent_readback(db,owner,actor,row[0],successor.repository,successor.target)
                        suffix.append((row[0],ctx.params['proposal'],expected))
                    sc.need(len(suffix)<=10000 and stored_authority_witness(db)==witness,ERROR)
                # Every source edge after the material is the exact original
                # composite registration, not a generic terminal Core row.
                revision=original_checkpoint['sourceRevision'];cursor=original_checkpoint['sourceCursor']
                receipts=[]
                for release,proposal,expected in suffix:
                    actual=merge.binding.completed_registration(owner,actor,release,successor.repository,successor.target)
                    sc.need(sc.digest(actual)==expected and actual['instanceId']==gate.instance_id,ERROR)
                    if actual['sourceRevision']<=revision:raise Denied(ERROR)
                    sc.need(actual['sourceRevision']==revision+1 and proposal['expectedSourceRevision']==revision
                            and proposal['baseSha']==cursor and proposal['profileDigest']==checkpoint['profileDigest'],ERROR)
                    revision=actual['sourceRevision'];cursor=actual['sourceCursor'];receipts.append(actual)
                sc.need(bool(receipts) and revision==checkpoint['sourceRevision'] and cursor==checkpoint['sourceCursor'],ERROR)
                with core._db() as db:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                    sc.need(stored_authority_witness(db)==witness,ERROR)
                sc.need(self.inventory()==(actions,current) and gate._snapshot()==(record,holds)
                        and not gate._context_fenced() and not gate._local_uncertain
                        and transport.profile(source_checkpoint=True)==view and scope(owner,actor),ERROR)
                return accepted_retirement_marker(entry,proof,readback,sc.digest({
                    'job':job,'checkpoint':checkpoint,'normal':record,'authority':witness,
                    'registrations':receipts}),self.proof_key,context_predecessor=context_predecessor)
            reason=None
            if checkpoint!=entry['manifest']['checkpoint'] or record!=entry['intent']['normal']:
                reason='SOURCE_CHECKPOINT_CHANGED'
            else:
                try:
                    if portal_phases:history.phase_status(owner,actor,job)
                    else:history.admission(owner,actor,job)
                except Denied as exc:
                    if entry['intent']['schemaVersion']==2:
                        # Unrelated pending history, refusal, or unknown
                        # prefix is STOP, not automatic resource churn.
                        return None
                    reason={'RELEASE_CHECK_HISTORY_CHANGED':'CORE_HISTORY_CHANGED',
                            'RELEASE_PHASE_APPROVAL_EXPIRED':'PHASE_APPROVAL_EXPIRED',
                            'RELEASE_PHASE_APPROVAL_UNAVAILABLE':'PHASE_APPROVAL_UNAVAILABLE'}.get(str(exc))
                    if reason is None:raise
            with core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                sc.need(stored_authority_witness(db)==witness,ERROR)
                if reason=='PHASE_APPROVAL_UNAVAILABLE' and not db.execute(
                        "SELECT 1 FROM requests WHERE json_extract(payload,'$.params.job.actionId')=? LIMIT 1",
                        (job['actionId'],)).fetchone():reason=None
            sc.need(self.inventory()==(actions,current) and gate._snapshot()==(record,holds)
                    and not gate._context_fenced() and not gate._local_uncertain
                    and transport.profile(source_checkpoint=True)==view and scope(owner,actor),ERROR)
            if reason is None:return None
            return {'reason':reason,'witnessDigest':sc.digest({'job':job,'checkpoint':checkpoint,
                    'normal':record,'authority':witness,'reason':reason})}
        def selection(job):
            actions,current=self.inventory();entry=actions.get(job['actionId'])
            sc.need(entry is not None and entry['job']==job
                    and current.get(job['releaseId'])==job['actionId'],ERROR)
            return entry
        peer=AuthorityPeer(core=core,material=self.material,gate=gate,credentials=credentials,
            owner=profile['owner'],actor=profile['actor'],key_digest=profile['peerKeyDigest'],proof_key=self.proof_key,
            prepare_admission=prepare_admission,resource_candidate=resource_candidate,
            retirement_candidate=retirement_candidate,accepted_anchor=accepted_anchor,selection=selection)
        return binding,peer

def load_release_handoff_mount(root=MOUNT):
    root=Path(root)
    if not root.exists() and not root.is_symlink():return None
    return ProtectedReleaseMount(root)
