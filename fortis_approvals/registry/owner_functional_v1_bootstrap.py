"""Owner-invoked E1.3b Registry schema-3 bootstrap core, not host admission.

This is designed to be invoked in a separately owner-reviewed, non-root,
networkless one-shot container with exact pre-provisioned private mounts.
Preview is read-only. Provision is a DISTINCT, owner-approved one-time effect;
Verify performs an inactive read-only replay, not a restore test. Nothing here
creates Docker volumes, changes ownership, starts Registry, seals Gateway,
or grants READ/WRITE. A failed partial provision is STOP, never auto-retry.
"""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import sys

from ..core import Denied, canonical, loads_strict
from ..integrations.registry_contracts.maintenance_contract import (
    bootstrap_compatibility_digest, bootstrap_pair_authorization, bootstrap_phase_plan)
from .functional_v1_journal import FunctionalV1CandidateJournal
from .state_journal import _scope, _uuid, _need

SPEC_PATH = Path('/run/fortis-registry-bootstrap/spec.json')
STATE_PATH = Path('/run/fortis-registry-state/registry.sqlite')
CONFIG_PATH = Path('/run/fortis-registry-runtime/profile.json')
SOCKET_PATH = Path('/run/fortis-registry-read/reader.sock')
# The accepted #289 Registry profile/volume pair, not a configurable source.
_BOOTSTRAP_INCUMBENT_PROFILE='8f299ab091d1e16e32cc5c905922b3d4e7ee95ca7ac21e17a9654b7aa0757b86'
_BOOTSTRAP_INCUMBENT_CONFIG=Path('/run/fortis-registry-incumbent-runtime/profile.json')
_BOOTSTRAP_INCUMBENT_STATE=Path('/run/fortis-registry-incumbent-state/registry.sqlite')
_BOOTSTRAP_INSTALLED_STATE=STATE_PATH
_SPEC_FIELDS = frozenset({
    'schemaVersion', 'instanceId', 'scope', 'registryUid', 'registryGid',
    'readerUid', 'readerGid',
})
_MAX_SPEC = 4096


def _disabled(_):
    raise Denied('REGISTRY_BOOTSTRAP_WRITE_DISABLED')


def _runtime_confinement():
    """Refuse privileged execution even when an owner supplied valid paths."""
    try:
        fields = {}
        with open('/proc/self/status', encoding='ascii') as handle:
            for line in handle:
                key, sep, value = line.partition(':')
                if sep and key in {'CapInh', 'CapPrm', 'CapEff', 'CapBnd',
                                   'CapAmb', 'NoNewPrivs', 'Seccomp', 'TracerPid'}:
                    _need(key not in fields, 'REGISTRY_BOOTSTRAP_PROCESS_INVALID')
                    fields[key] = value.strip()
        _need(set(fields) == {'CapInh', 'CapPrm', 'CapEff', 'CapBnd',
                               'CapAmb', 'NoNewPrivs', 'Seccomp', 'TracerPid'}
              and all(int(fields[k], 16) == 0 for k in
                      ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'))
              and fields['NoNewPrivs'] == '1'
              and fields['Seccomp'] == '2'
              and fields['TracerPid'] == '0',
              'REGISTRY_BOOTSTRAP_PROCESS_UNSAFE')
    except Denied:
        raise
    except (OSError, ValueError):
        raise Denied('REGISTRY_BOOTSTRAP_PROCESS_UNAVAILABLE') from None


def _private_directory(path, uid, gid, mode):
    _need(path.is_absolute() and path.parent.resolve() == path.parent
          and path.resolve() == path,
          'REGISTRY_BOOTSTRAP_DIRECTORY_ALIAS')
    try:
        row = path.lstat()
    except OSError:
        raise Denied('REGISTRY_BOOTSTRAP_DIRECTORY_MISSING') from None
    _need(stat.S_ISDIR(row.st_mode) and not stat.S_ISLNK(row.st_mode)
          and (row.st_uid, row.st_gid) == (uid, gid)
          and stat.S_IMODE(row.st_mode) == mode,
          'REGISTRY_BOOTSTRAP_DIRECTORY_INVALID')


def _file(path, *, limit, owner_uid, owner_gid, parent_mode):
    _private_directory(path.parent, owner_uid, owner_gid, parent_mode)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            row = os.fstat(fd)
            _need(stat.S_ISREG(row.st_mode) and row.st_nlink == 1
                  and (row.st_uid, row.st_gid) == (owner_uid, owner_gid)
                  and stat.S_IMODE(row.st_mode) == 0o600,
                  'REGISTRY_BOOTSTRAP_FILE_INVALID')
            data = os.read(fd, limit + 1)
            _need(0 < len(data) <= limit and len(data) == row.st_size,
                  'REGISTRY_BOOTSTRAP_FILE_INVALID')
        finally:
            os.close(fd)
    except OSError:
        raise Denied('REGISTRY_BOOTSTRAP_FILE_MISSING') from None
    return data


def _load_spec(path):
    uid, gid = os.geteuid(), os.getegid()
    _need(uid > 1 and gid > 1, 'REGISTRY_BOOTSTRAP_ROOT_DENIED')
    raw = _file(path, limit=_MAX_SPEC, owner_uid=uid, owner_gid=gid,
                parent_mode=0o700)
    try:
        value = loads_strict(raw)
        _need(canonical(value).encode('utf-8') == raw
              and type(value) is dict and set(value) == _SPEC_FIELDS
              and type(value['schemaVersion']) is int
              and value['schemaVersion'] == 1
              and _uuid(value['instanceId']),
              'REGISTRY_BOOTSTRAP_SPEC_INVALID')
        scope = _scope(value['scope'])
        _need(type(value['registryUid']) is int
              and type(value['registryGid']) is int
              and type(value['readerUid']) is int
              and type(value['readerGid']) is int
              and all(1 < value[k] < 2**31 for k in
                      ('registryUid', 'registryGid', 'readerUid', 'readerGid'))
              and value['registryUid'] != value['readerUid']
              and value['registryGid'] != value['readerGid']
              and os.getresuid() == (value['registryUid'],) * 3
              and os.getresgid() == (value['registryGid'],) * 3
              and os.getgroups() in ([], [value['registryGid']]),
              'REGISTRY_BOOTSTRAP_IDENTITY_DENIED')
        return {**value, 'scope': scope}, hashlib.sha256(raw).hexdigest()
    except Denied:
        raise
    except (TypeError, ValueError, UnicodeError, RecursionError, OverflowError):
        raise Denied('REGISTRY_BOOTSTRAP_SPEC_INVALID') from None


def _absent(path):
    _need(not path.exists() and not path.is_symlink(),
          'REGISTRY_BOOTSTRAP_EXISTING_STATE_STOP')


def _directories(spec):
    _private_directory(STATE_PATH.parent, spec['registryUid'],
                       spec['registryGid'], 0o700)
    _private_directory(CONFIG_PATH.parent, spec['registryUid'],
                       spec['registryGid'], 0o700)
    _private_directory(SOCKET_PATH.parent, spec['registryUid'],
                       spec['readerGid'], 0o2710)
    _need(STATE_PATH.parent != CONFIG_PATH.parent
          and STATE_PATH.parent != SOCKET_PATH.parent
          and CONFIG_PATH.parent != SOCKET_PATH.parent,
          'REGISTRY_BOOTSTRAP_PATH_COLLISION')


def _config(spec):
    return {
        'schemaVersion': 1,
        'instanceId': spec['instanceId'],
        'scope': spec['scope'],
        'registryStatePath': str(STATE_PATH),
        'socketPath': str(SOCKET_PATH),
        'readerUid': spec['readerUid'],
        'readerGid': spec['readerGid'],
    }


def run(action, *, spec_path=SPEC_PATH, expected_spec_sha256=None):
    """Source-only lifecycle; Provision must have its OWN owner GO."""
    _need(action in ('Preview', 'Provision', 'Verify'),
          'REGISTRY_BOOTSTRAP_ACTION_DENIED')
    _runtime_confinement()
    spec, digest = _load_spec(Path(spec_path))
    if expected_spec_sha256 is not None:
        _need(type(expected_spec_sha256) is str
              and len(expected_spec_sha256) == 64
              and all(c in '0123456789abcdef' for c in expected_spec_sha256)
              and expected_spec_sha256 == digest,
              'REGISTRY_BOOTSTRAP_SPEC_PIN_CHANGED')
    else:
        _need(action == 'Preview', 'REGISTRY_BOOTSTRAP_SPEC_PIN_REQUIRED')

    if action == 'Preview':
        # No mkdir, chmod, chown, SQLite connection or socket bind here.
        _absent(STATE_PATH)
        _absent(CONFIG_PATH)
        _absent(SOCKET_PATH)
        return {
            'result': 'SOURCE_ONLY_REGISTRY_BOOTSTRAP_PREVIEW',
            'specSha256': digest,
            'instanceId': spec['instanceId'],
            'registryUid': spec['registryUid'],
            'registryGid': spec['registryGid'],
            'readerUid': spec['readerUid'],
            'readerGid': spec['readerGid'],
            'statePath': str(STATE_PATH),
            'runtimeConfigPath': str(CONFIG_PATH),
            'socketPath': str(SOCKET_PATH),
            'requiresIndependentOwnerProvisionGO': True,
            'hostAccepted': False,
            'admissionAllowed': False,
        }

    _directories(spec)
    _absent(SOCKET_PATH)  # This tool never starts the listener.
    if action == 'Provision':
        _absent(STATE_PATH)
        _absent(CONFIG_PATH)
        _need(not any(CONFIG_PATH.parent.iterdir()),
              'REGISTRY_BOOTSTRAP_CONFIG_NOT_EMPTY')
        # Existing immutable base scope/instance are owner-selected inputs.
        # No automatic cleanup on partial success or unknown commit outcome.
        FunctionalV1CandidateJournal.initialize(
            STATE_PATH, instance_id=spec['instanceId'], scope=spec['scope'],
            plan_reader=_disabled)
        data = canonical(_config(spec)).encode('utf-8')
        fd = os.open(CONFIG_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, 'wb') as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            parent_fd = os.open(CONFIG_PATH.parent, os.O_RDONLY |
                                os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        except Exception:
            # Keep potentially partial state for owner investigation.
            raise
        # Verify independently in a subsequent owner-reviewed invocation.
        result = 'SOURCE_ONLY_REGISTRY_BOOTSTRAP_PROVISIONED'
    else:
        _need(set(CONFIG_PATH.parent.iterdir()) == {CONFIG_PATH},
              'REGISTRY_BOOTSTRAP_CONFIG_NOT_EXACT')
        raw = _file(CONFIG_PATH, limit=2048,
                    owner_uid=spec['registryUid'], owner_gid=spec['registryGid'],
                    parent_mode=0o700)
        _need(raw == canonical(_config(spec)).encode('utf-8'),
              'REGISTRY_BOOTSTRAP_CONFIG_CHANGED')
        store = FunctionalV1CandidateJournal(
            STATE_PATH, instance_id=spec['instanceId'], scope=spec['scope'],
            plan_reader=_disabled)
        with store._read_only_db() as db:
            head, cursor, seen, active, previous_collector = store._state(db)
            _need(head['revision'] == 0 and not seen and not active
                  and previous_collector is None
                  and cursor == spec['scope']['baselineSha'],
                  'REGISTRY_BOOTSTRAP_GENESIS_MISMATCH')
        result = 'SOURCE_ONLY_REGISTRY_BOOTSTRAP_VERIFIED'
    return {'result': result, 'specSha256': digest,
            'instanceId': spec['instanceId'], 'hostAccepted': False,
            'admissionAllowed': False, 'registryServiceStarted': False}


def _successor_inputs(expected_profile_sha256):
    from .local_candidate_read_service import (
        _check_successor_profile, _load_owner_config, _readonly_owner_runtime)

    _runtime_confinement()
    uid, gid = os.geteuid(), os.getegid()
    _need(uid > 1 and gid > 1 and os.getresuid() == (uid,) * 3
          and os.getresgid() == (gid,) * 3 and os.getgroups() in ([], [gid]),
          'REGISTRY_BOOTSTRAP_IDENTITY_DENIED')
    config = _load_owner_config(str(CONFIG_PATH), allow_semantic=True)
    root = _readonly_owner_runtime(str(CONFIG_PATH))
    _check_successor_profile(config, expected_profile_sha256)
    _need(config['registryStatePath'] == str(STATE_PATH)
          and config['socketPath'] == str(SOCKET_PATH),
          'REGISTRY_BOOTSTRAP_SUCCESSOR_PATH_CHANGED')
    _private_directory(STATE_PATH.parent, uid, gid, 0o700)
    pins = config['semantic']
    _need(type(pins) is dict and 'legacyWitness' in pins and 'transitionDigest' in pins,
          'REGISTRY_BOOTSTRAP_SUCCESSOR_PINS_REQUIRED')
    return config, root, pins


def prepare_successor(expected_profile_sha256, *, transition_evidence_sha256=None, source_sha=None):
    """Migrate the dedicated inactive clone mounted by the owner wrapper."""
    from .release_event_journal import ReleaseEventJournal

    config, root, pins = _successor_inputs(expected_profile_sha256)
    stage = None
    pending = transition_evidence_sha256 is None
    if not pending:
        from .protected_transition import reviewed_transition, account_on_clone, staged_domain

        request = reviewed_transition(root, config, expected_evidence_sha256=transition_evidence_sha256,
                                      expected_source_sha=source_sha)

        def stage(journal, db):
            nonlocal accepted
            accepted = account_on_clone(staged_domain(journal,root,pins),db,request)

    accepted = None
    transitional = ReleaseEventJournal.migrate_clone(
        FunctionalV1CandidateJournal(STATE_PATH, instance_id=config['instanceId'],
                                     scope=config['scope'], plan_reader=_disabled),
        expected_legacy=pins['legacyWitness'], transition_digest=pins['transitionDigest'],
        stage=stage)
    checkpoint = transitional.release_checkpoint()
    _need(checkpoint['snapshotRevision'] == 0 and checkpoint['sourceTransitionPending'] is pending,
          'REGISTRY_BOOTSTRAP_SUCCESSOR_READBACK_CHANGED')
    receipt = {'result': 'SOURCE_ONLY_REGISTRY_SUCCESSOR_PREPARED',
               'profileSha256': expected_profile_sha256,
               'transitionDigest': transitional.transition_digest,
               'legacyPrefixDigest': checkpoint['legacy']['prefixDigest'],
               'sourceTransitionPending': pending, 'hostAccepted': False, 'admissionAllowed': False}
    if not pending:
        observed = staged_domain(transitional,root,pins).source_operation(request['operationId'])
        _need(observed is not None and observed == accepted,
              'REGISTRY_BOOTSTRAP_SUCCESSOR_READBACK_CHANGED')
        receipt['sourceTransitionReceipt'] = observed
        receipt['transitionEvidenceSha256'] = transition_evidence_sha256
    return receipt


def account_delivery_repair(expected_profile_sha256, *, repair_evidence_sha256, source_sha,
                            predecessor_revision=1):
    """Append one exact owner-reviewed delivery edge to the inactive Registry."""
    from . import source_event_journal as sources
    from .protected_transition import reviewed_delivery_repair, staged_domain
    from .release_event_journal import ReleaseEventJournal
    from ..integrations.registry_contracts import semantic_contract as sc

    config, root, pins = _successor_inputs(expected_profile_sha256)
    journal = ReleaseEventJournal(
        STATE_PATH, instance_id=config['instanceId'], scope=config['scope'],
        expected_legacy=pins['legacyWitness'], transition_digest=pins['transitionDigest'])
    domain = staged_domain(journal, root, pins)
    sc.need(type(predecessor_revision) is int and predecessor_revision in (1, 2),
            'SOURCE_DELIVERY_REPAIR_SCOPE')
    operations = domain.snapshot()['sourceOperations']
    transition = sources.delivery_repair_predecessor(operations)
    retained = sources.delivery_repair_predecessor(operations, predecessor_revision)
    request = sources.request(reviewed_delivery_repair(
        root, config, expected_evidence_sha256=repair_evidence_sha256,
        expected_source_sha=source_sha, retained_transition=transition,
        retained_predecessor=retained), journal)
    with journal._db() as db:
        view = domain._project(db)
        prior = sources.delivery_repair_predecessor(view['sourceOperations'], predecessor_revision)
        exact_retry = request['operationId'] in view['sourceOperations']
        sc.need(prior == retained
                and sources.delivery_repair_predecessor(view['sourceOperations']) == transition
                and not view['operations']
                and view['sourceRevision'] == predecessor_revision + int(exact_retry),
                'SOURCE_DELIVERY_REPAIR_STAGED_STATE_CHANGED')
        receipt = sources.append(journal, db, request, view['operations'])
        domain._project(db)
    if predecessor_revision == 2:
        # The candidate is offline and exclusively mounted. Read back the
        # committed receipt through one final normal connection so SQLite
        # itself checkpoints/closes its WAL before the immutable preview.
        # Never unlink SQLite sidecars or ignore a pending WAL.
        with journal._db() as db:
            row = domain._project(db)['sourceOperations'].get(request['operationId'])
            sc.need(row is not None and row[1] == receipt,'SOURCE_DELIVERY_REPAIR_READBACK_CHANGED')
        sc.need(not any(p.exists() or p.is_symlink() for p in
                    (Path(str(STATE_PATH)+suffix) for suffix in ('-wal','-shm','-journal'))),
                'REGISTRY_CORRECTIVE_PREVIEW_UNCHECKPOINTED')
    else:
        sc.need(domain.source_operation(request['operationId']) == receipt,
                'SOURCE_DELIVERY_REPAIR_READBACK_CHANGED')
    return {'result': 'SOURCE_ONLY_REGISTRY_DELIVERY_REPAIR_ACCOUNTED',
            'profileSha256': expected_profile_sha256, 'repairEvidenceSha256': repair_evidence_sha256,
            'transitionDigest': journal.transition_digest,
            'legacyPrefixDigest': journal.expected_legacy['prefixDigest'],
            'predecessorReceipt': retained[1], 'sourceRepairReceipt': receipt,
            'hostAccepted': False, 'admissionAllowed': False}


def _bootstrap_clone(config,root,pins,review):
    """Prepare or verify the exact inactive clone against the retained source.

    A read-only scratch replay before/after copy is staging evidence only.
    The host must separately prove stopped-source equality before handover.
    """
    from .local_candidate_read_service import _load_owner_config,_check_successor_profile
    from .protected_transition import (
        bootstrap_prefix,stage_bootstrap_registry,staged_domain,_corrective_snapshot_copy,
        _check_owner_readonly_mount)
    from .release_event_journal import ReleaseEventJournal
    from ..integrations.registry_contracts import semantic_contract as sc

    source_root=_BOOTSTRAP_INCUMBENT_CONFIG.parent
    _check_owner_readonly_mount(source_root)
    _check_owner_readonly_mount(_BOOTSTRAP_INCUMBENT_STATE.parent)
    for old,new in ((source_root,root),(_BOOTSTRAP_INCUMBENT_STATE.parent,STATE_PATH.parent)):
        a,b=old.stat(),new.stat()
        sc.need((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino),'SOURCE_BOOTSTRAP_CLONE_ALIAS')
    incumbent=_load_owner_config(str(_BOOTSTRAP_INCUMBENT_CONFIG),allow_semantic=True)
    _check_successor_profile(incumbent,_BOOTSTRAP_INCUMBENT_PROFILE)
    sc.need(incumbent['registryStatePath']==str(_BOOTSTRAP_INSTALLED_STATE)
            and all(incumbent[k]==config[k] for k in
                    ('schemaVersion','instanceId','scope','socketPath','readerUid','readerGid')),
            'SOURCE_BOOTSTRAP_INCUMBENT_CHANGED')
    old_pins=incumbent['semantic']
    sc.need(all(old_pins[k]==pins[k] for k in
                ('legacyWitness','transitionDigest','legacyProfileDigest','successorProfileDigest',
                 'internalActor','readGrants'))
            and all(incumbent['sourceWrite'][k]==config['sourceWrite'][k] for k in
                ('ownerActor','ownerName','target','policyAuthorityDigest','validatorRevision',
                 'impactBinding','buildPins')),
            'SOURCE_BOOTSTRAP_RUNTIME_PINS_CHANGED')
    journal=ReleaseEventJournal(_BOOTSTRAP_INCUMBENT_STATE,instance_id=incumbent['instanceId'],
        scope=incumbent['scope'],expected_legacy=old_pins['legacyWitness'],
        transition_digest=old_pins['transitionDigest'])
    if not list(STATE_PATH.parent.iterdir()):
        stage_bootstrap_registry(journal,source_root,old_pins,target=STATE_PATH,
                                 expected_prefix=review['prefix'])
    else:
        # A previous invocation may already have copied/accounted the clone.
        # Never overwrite it; prove the incumbent still matches the review.
        with _corrective_snapshot_copy(journal, live_readers=True) as copy:
            view=staged_domain(copy,source_root,old_pins).snapshot()
            sc.need(view['sourceRevision']==3 and bootstrap_prefix(view,copy)==review['prefix'],
                    'SOURCE_BOOTSTRAP_REVIEW_CHANGED')


def account_bootstrap_migration(expected_profile_sha256, *, review_sha256, evidence_sha256,
                                source_sha, owner_review_raw):
    """One #289 delivery migration on an independently prepared inactive clone.

    Host admission, fresh clone identity, independent review/evidence pins and
    writer exclusion remain obligations of the owner controller. Not a live
    semantic operation or a replacement for protected Check/Apply.
    """
    from . import source_event_journal as sources
    from .protected_transition import (bootstrap_prefix, reviewed_bootstrap_migration, reviewed_bootstrap_recovery,
        reviewed_bootstrap_continuation, reviewed_bootstrap_rebind, reviewed_bootstrap_postmerge,
        read_bootstrap_review, verify_bootstrap_owner_review, verify_bootstrap_postmerge_prepare,
        _pinned_bootstrap_material, staged_domain)
    from .release_event_journal import ReleaseEventJournal
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..r7_registry_reader_mount import _exact_mountinfo

    config, root, pins = _successor_inputs(expected_profile_sha256)
    sc.need(_exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),STATE_PATH.parent,b'rw')
            and not os.statvfs(STATE_PATH.parent).f_flag & os.ST_RDONLY,
            'SOURCE_BOOTSTRAP_CLONE_MOUNT_REQUIRED')
    review=read_bootstrap_review(root,review_sha256)
    evidence=_pinned_bootstrap_material(root,'bootstrap-evidence.json',evidence_sha256)
    version=review['schemaVersion']
    postmerge=version==5
    if postmerge:
        sc.need(review['evidenceDigest']==evidence_sha256 and review['sourceSha']==source_sha,
                'SOURCE_BOOTSTRAP_POSTMERGE_CHANGED')
        verify_bootstrap_postmerge_prepare(review,evidence,owner_review_raw)
    else:
        sc.need(evidence.get('reviewDigest')==review_sha256,'SOURCE_BOOTSTRAP_REVIEW_CHANGED')
        proof=verify_bootstrap_owner_review(review,owner_review_raw,merged_at=evidence.get('mergedAt'))
    if version in (3,4):
        from .protected_transition import continuation_material,rebind_material
        (continuation_material if version==3 else rebind_material)(review,evidence)
        sc.need(proof['reviewedAt']==evidence['delivery']['reviewedAt'],'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')
    _bootstrap_clone(config,root,pins,review)
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    domain=staged_domain(journal,root,pins)
    before=domain.snapshot()
    prefix=bootstrap_prefix(before,journal)
    continuation=version in (3,4)
    recovery=version==2
    revision=_bootstrap_terminal_revision(review)
    if postmerge:
        edges=reviewed_bootstrap_postmerge(root,config,review=review,evidence=evidence,
            expected_review_sha256=review_sha256,expected_evidence_sha256=evidence_sha256,
            expected_source_sha=source_sha,view=before,store=journal)
    elif continuation:
        verifier=reviewed_bootstrap_continuation if version==3 else reviewed_bootstrap_rebind
        edges=verifier(root,config,review=review,evidence=evidence,
            expected_review_sha256=review_sha256,expected_evidence_sha256=evidence_sha256,
            expected_source_sha=source_sha,view=before,store=journal)
    elif recovery:
        edges=reviewed_bootstrap_recovery(root,config,review=review,evidence=evidence,
            expected_review_sha256=review_sha256,expected_evidence_sha256=evidence_sha256,
            expected_source_sha=source_sha,view=before,store=journal)
    else:
        req=reviewed_bootstrap_migration(root,config,expected_review_sha256=review_sha256,
            expected_evidence_sha256=evidence_sha256,expected_source_sha=source_sha,
            view=before,store=journal)
    with journal._db() as db:
        view=domain._project(db)
        sc.need(bootstrap_prefix(view,journal)==prefix and view['sourceRevision'] in (3,revision),
                'SOURCE_BOOTSTRAP_STATE_CHANGED')
        if postmerge:
            receipts=sources.append_bootstrap_postmerge(journal,db,edges,view['operations'],
                prepare_digest=review_sha256,evidence_digest=evidence_sha256)
            receipt=receipts[-1]
        elif continuation:
            receipts=sources.append_bootstrap_continuation(journal,db,edges,view['operations'],
                review_digest=review_sha256,evidence_digest=evidence_sha256,version=version)
            receipt=receipts[-1]
        elif recovery:
            receipts=sources.append_bootstrap_recovery(journal,db,edges,view['operations'],
                review_digest=review_sha256,evidence_digest=evidence_sha256)
            receipt=receipts[-1]
        else:
            receipt=sources.append(journal,db,req,view['operations'])
            receipts=[receipt]
        domain._project(db)
    # Full replay on a final normal connection also checkpoints any WAL before
    # the owner takes the staged readback. Never discard an existing WAL.
    with journal._db() as db:
        view=domain._project(db)
        sc.need(bootstrap_prefix(view,journal)==prefix and view['sourceRevision']==revision
                and view['sourceCursor']==source_sha
                and all(view['sourceOperations'].get(r['operationId'],(None,None))[1]==r for r in receipts),
                'SOURCE_BOOTSTRAP_READBACK_CHANGED')
        checkpoint={'sourceRevision':view['sourceRevision'],'sourceCursor':view['sourceCursor'],
                    'snapshotRevision':view['snapshotRevision'],'eventDigest':view['eventDigest']}
    sc.need(not any(p.exists() or p.is_symlink() for p in
                (Path(str(STATE_PATH)+suffix) for suffix in ('-wal','-shm','-journal'))),
            'SOURCE_BOOTSTRAP_CLONE_UNCHECKPOINTED')
    return {'result':'SOURCE_ONLY_REGISTRY_BOOTSTRAP_MIGRATION_ACCOUNTED',
            'profileSha256':expected_profile_sha256,'reviewSha256':review_sha256,
            'evidenceSha256':evidence_sha256,'prefix':prefix,'sourceMigrationReceipt':receipt,
            'checkpoint':checkpoint,'hostAccepted':False,'admissionAllowed':False,
            **({'sourceRecoveryReceipts':receipts} if recovery or continuation or postmerge else {})}


def _bootstrap_terminal_revision(review):
    # Version 5 identifies the material format, never the number of events.
    if review['schemaVersion']==5:
        from ..integrations.registry_contracts import source_lineage_contract as bc
        return bc.postmerge_prepare_contract(review)['terminalRevision']
    return 3+review['schemaVersion']


def _bootstrap_pair_inputs(expected_profile_sha256, *, review_sha256, evidence_sha256, source_sha, writable, recovery=False):
    from . import source_event_journal as sources
    from .protected_transition import (read_bootstrap_review,staged_domain,
                                       bootstrap_source_prefix,_pinned_bootstrap_material,_corrective_snapshot_copy)
    from .release_event_journal import ReleaseEventJournal
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry.read_contract import private_planner_key
    from ..r7_registry_reader_mount import _exact_mountinfo

    config,root,pins=_successor_inputs(expected_profile_sha256)
    mode=b'rw' if writable else b'ro'
    sc.need(_exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),STATE_PATH.parent,mode)
            and bool(os.statvfs(STATE_PATH.parent).f_flag & os.ST_RDONLY)==(not writable),
            'SOURCE_BOOTSTRAP_PAIR_MOUNT_REQUIRED')
    # No socket, no writer credentials and no generic protected operation.
    review=read_bootstrap_review(root,review_sha256)
    evidence=_pinned_bootstrap_material(root,'bootstrap-evidence.json',evidence_sha256)
    sc.hex_id(source_sha,40)
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'],
        immutable_snapshot=not writable)
    # A killed writer can leave committed WAL frames. Never delete or ignore
    # them. The existing stable RO main/WAL copy is needed only for recovery
    # with sidecars; an ordinary checkpointed clone uses the immutable read.
    sc.need(not recovery or not writable,'SOURCE_BOOTSTRAP_PAIR_MOUNT_REQUIRED')
    sidecars=any(p.exists() or p.is_symlink() for p in
                 (Path(str(STATE_PATH)+suffix) for suffix in ('-wal','-shm','-journal')))
    if recovery and sidecars:
        with _corrective_snapshot_copy(journal) as copy:
            domain=staged_domain(copy,root,pins)
            view=domain.snapshot()
    else:
        domain=staged_domain(journal,root,pins)
        view=domain.snapshot()
    history=sorted(view['sourceOperations'].values(),key=lambda row:row[1]['sourceRevision'])
    revision=_bootstrap_terminal_revision(review)
    evidence_matches=(review['evidenceDigest']==evidence_sha256 and review['sourceSha']==source_sha
                      if review['schemaVersion']==5 else evidence['reviewDigest']==review_sha256)
    sc.need(view['sourceRevision']==revision and view['sourceCursor']==source_sha
            and len(history)==revision and evidence_matches
            and review['authorityDigest']==config['sourceWrite']['policyAuthorityDigest']
            and view['profileDigest']==pins['successorProfileDigest'],
            'SOURCE_BOOTSTRAP_PAIR_SOURCE_CHANGED')
    _match_bootstrap_history(history,review,evidence)
    row=history[-1]
    sc.need(bootstrap_source_prefix(view,journal)==review['prefix'],'SOURCE_BOOTSTRAP_PAIR_SOURCE_CHANGED')
    private_planner_key(root/'semantic-peer.key',pins['peerKeyDigest'])
    private_planner_key(root/'semantic-frame.key',pins['frameKeyDigest'])
    binding={'instanceId':config['instanceId'],'scopeDigest':sc.digest(config['scope']),
        'profileDigest':pins['successorProfileDigest'],'generation':pins['generation'],
        'internalActor':pins['internalActor'],'peerKeyDigest':pins['peerKeyDigest'],
        'frameKeyDigest':pins['frameKeyDigest'],'socketPath':config['socketPath'],
        'readerUid':config['readerUid'],'readerGid':config['readerGid'],
        'authorityDigest':config['sourceWrite']['policyAuthorityDigest'],
        'interlockDigest':config['sourceWrite']['interlockDigest']}
    sc.need('latestPin' not in config['sourceWrite'] and binding['peerKeyDigest']!=binding['frameKeyDigest'],
            'SOURCE_BOOTSTRAP_PAIR_PROFILE_CHANGED')
    return domain,view,review,row[1],binding,evidence


def _match_bootstrap_history(history,review,evidence):
    from . import source_event_journal as sources
    from .protected_transition import continuation_material,rebind_material
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts import source_lineage_contract as bc
    review_pin,evidence_pin=sc.digest(review),sc.digest(evidence)
    version=review['schemaVersion']
    if version==5:
        from .protected_transition import postmerge_journal_edges
        edges=postmerge_journal_edges(review,evidence)
        terminal=_bootstrap_terminal_revision(review)
        kinds=sources.postmerge_kinds(terminal)
        sc.need(len(history)>=terminal and len(edges)==len(kinds),'SOURCE_BOOTSTRAP_PAIR_SOURCE_CHANGED')
        previous=history[2][1]
        for index,(row,kind,edge) in enumerate(zip(history[3:terminal],kinds,edges)):
            review_digest=sources.continuation_prior_pins(4)[index][0] if index<3 else None
            expected={'schemaVersion':5,'predecessorOperationId':previous['operationId'],
                'predecessorEventDigest':previous['eventDigest'],'reviewDigest':review_digest,
                'prepareDigest':review_pin,'batchEvidenceDigest':evidence_pin,'terminalRevision':terminal}
            req,receipt,anchor=row
            sc.need(req['kind']==kind and all(req[k]==edge[k] for k in ('proposal','observation','evidenceDigest'))
                    and req['transition']==expected and anchor==0
                    and receipt['sourceRevision']==index+4 and receipt['deploymentAuthorized'] is False,
                    'SOURCE_BOOTSTRAP_PAIR_SOURCE_CHANGED')
            previous=receipt
        return
    if version==4:
        old,prior,review293,evidence293=rebind_material(review,evidence)
    elif version==3:
        old,prior=continuation_material(review,evidence)
    elif version==2:
        old,prior=review,evidence
    else:
        old=prior=None
    expected=[]
    if old is not None:
        ext=old['external']
        sc.need(sc.digest(prior['external'])==ext['materialDigest']
                and prior['external']['observation']==ext['observation'],
                'SOURCE_BOOTSTRAP_PAIR_SOURCE_CHANGED')
        pins=(bc.REVIEW_292,bc.EVIDENCE_292) if version in (3,4) else (review_pin,evidence_pin)
        expected.extend(zip(sources.RECOVERY_KINDS,(ext['proposal'],old['proposal']),
                            (ext['observation'],prior['observation']),(pins,pins)))
    if version==4:
        expected.append((sources.BOOTSTRAP_DELIVERY_CORRECTION,review293['proposal'],
                         evidence293['observation'],(bc.REVIEW_293,bc.EVIDENCE_293)))
    if version!=2:
        expected.append((sources.BOOTSTRAP_AUTHORITY_REBIND if version==4 else sources.BOOTSTRAP_DELIVERY_CORRECTION if version==3 else sources.BOOTSTRAP_MIGRATION,
                         review['proposal'],evidence['observation'],(review_pin,evidence_pin)))
    sc.need(len(history)>=3+len(expected),'SOURCE_BOOTSTRAP_PAIR_SOURCE_CHANGED')
    for row,(kind,proposal,observation,pins) in zip(history[3:],expected):
        req=row[0]
        sc.need(req['kind']==kind and req['proposal']==proposal and req['observation']==observation
                and (req['transition']['reviewDigest'],req['evidenceDigest'])==pins
                and req['transition']['schemaVersion']==version,
                'SOURCE_BOOTSTRAP_PAIR_SOURCE_CHANGED')
        if version in (3,4):
            sc.need((req['transition']['continuationReviewDigest'],req['transition']['continuationEvidenceDigest'])==
                    (review_pin,evidence_pin),'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')


def _bootstrap_review_witness(review,evidence=None):
    from ..integrations.registry_contracts import semantic_contract as sc
    # The independent pre-merge proof can bind the complete review
    # without a circular dependency on the proof file's own digest.
    from ..integrations.registry_contracts import source_lineage_contract as bc
    projection={}
    if review['schemaVersion']==5:
        # Legacy transport field name 'review' is retained, but this is the
        # exact postmerge Prepare decision, not a premerge attestation.
        return {**bc.postmerge_delivery_projection(review,evidence['delivery']),
            **{k:review[k] for k in ('authorityWitnessDigest','primaryRecordDigest','gatewayBackupDigest',
                    'registryBackupDigest','ownerPrepareProofDigest','terminalRevision')},
            'prepareContentDigest':sc.digest({k:v for k,v in review.items() if k!='ownerPrepareProofDigest'}),
            'reviewSchemaVersion':5,'lastMergedAt':evidence['delivery']['edges'][-1]['mergedAt']}
    if review['schemaVersion'] in (3,4):
        version=review['schemaVersion']
        verifier=bc.delivery_projection if version==3 else bc.rebind_delivery_projection
        projection={**verifier(review,evidence['delivery']),
                    'reviewSchemaVersion':version,'previousMergedAt':bc.ORIGINAL_MERGED_AT if version==3 else bc.MERGED_293_AT,
                    'reviewedAt':evidence['delivery']['reviewedAt']}
    return {**projection,**{k:review[k] for k in ('authorityWitnessDigest','primaryRecordDigest','gatewayBackupDigest',
                    'registryBackupDigest','ownerReviewProofDigest')},
            'reviewContentDigest':sc.digest({k:v for k,v in review.items() if k!='ownerReviewProofDigest'}),
            **({'reviewSchemaVersion':2,'externalMergedAt':review['external']['mergedAt']}
               if review['schemaVersion']==2 else {})}


def _bootstrap_candidate(domain,view,review,receipt,binding,evidence,profile):
    from .protected_transition import bootstrap_prefix
    from .release_domain import key
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects

    revision=_bootstrap_terminal_revision(review)
    sc.need(bootstrap_prefix(view,domain.store)==review['prefix'] and view['sourceRevision']==revision,
            'SOURCE_BOOTSTRAP_PAIR_SOURCE_CHANGED')
    items={}
    for role,subject in paired_subjects(domain.store.scope['repository']).items():
        state=view['states'].get(key(subject))
        sc.need(state is not None and state['desired'] is not None
                and state['desired']['evidenceVerified'] is True
                and state['desired']['sourceRevision']==revision
                and state['desired']['sourceEventDigest']==receipt['eventDigest']
                and state['desired']['source']['sourceSha']==view['sourceCursor'],
                'SOURCE_BOOTSTRAP_PAIR_DESIRED_CHANGED')
        desired=state['desired']
        items[role]={'subject':subject,'source':desired['source'],
            'expected':{'targetRevision':state['targetRevision'],'desiredRecordId':desired['recordId'],
                        'catalogSha256':view['catalogSha256']}}
    return {'result':'BOOTSTRAP_REGISTRY_MATERIAL_ONLY','profileDigest':profile,'binding':binding,
            'checkpoint':{k:view[k] for k in ('sourceRevision','sourceCursor','snapshotRevision','eventDigest','profileDigest')},
            'items':items,'sourceMigrationReceipt':receipt,
            'review':_bootstrap_review_witness(review,evidence)}


def verify_bootstrap_backup(expected_digest, *, root=Path('/run/fortis-registry-backup')):
    from .local_candidate_read_service import _owner_runtime_bytes
    from .protected_transition import _pinned_bootstrap_material
    from ..r7_registry_reader_mount import _check_owner_readonly_mount
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..workflow.common import MAX_BUNDLE
    import re
    _check_owner_readonly_mount(root)
    manifest=_pinned_bootstrap_material(root,'manifest.json',expected_digest)
    sc.fields(manifest,('schema','checkpoint','databaseSha256','databaseBytes','configHashes'))
    sc.need(manifest['schema']=='fortis-registry-v4-local-backup-v1'
            and manifest['checkpoint']['sourceRevision']==3
            and manifest['checkpoint']['sourceCursor']=='073d6f8701595e499eac5a1fa0cbe90accb05819'
            and {p.name for p in root.iterdir()}=={'state','config','manifest.json'}
            and {p.name for p in (root/'state').iterdir()}=={'registry.sqlite'},
            'SOURCE_BOOTSTRAP_BACKUP_CHANGED')
    raw=_owner_runtime_bytes(root/'state'/'registry.sqlite',64*1024*1024)
    sc.need(len(raw)==manifest['databaseBytes'] and hashlib.sha256(raw).hexdigest()==manifest['databaseSha256'],
            'SOURCE_BOOTSTRAP_BACKUP_CHANGED')
    hashes=manifest['configHashes']
    sc.need(type(hashes) is dict and 0<len(hashes)<=32
            and set(hashes)=={p.name for p in (root/'config').iterdir()}
            and all(re.fullmatch(r'[a-z0-9._-]{1,128}',name) for name in hashes),
            'SOURCE_BOOTSTRAP_BACKUP_CHANGED')
    for name,pin in hashes.items():
        sc.need(hashlib.sha256(_owner_runtime_bytes(root/'config'/name,MAX_BUNDLE)).hexdigest()==pin,
                'SOURCE_BOOTSTRAP_BACKUP_CHANGED')
    sc.need(_pinned_bootstrap_material(root,'manifest.json',expected_digest)==manifest,
            'SOURCE_BOOTSTRAP_BACKUP_CHANGED')
    return expected_digest


def inspect_bootstrap_pair(expected_profile_sha256, *, review_sha256, evidence_sha256, source_sha):
    """Pre-effect Check: independently replay the inactive accounted clone."""
    data=_bootstrap_pair_inputs(expected_profile_sha256,review_sha256=review_sha256,
        evidence_sha256=evidence_sha256,source_sha=source_sha,writable=False)
    return _bootstrap_candidate(*data,expected_profile_sha256)


def inspect_ordinary_pair(expected_profile_sha256, *, incumbent_profile_sha256, source_sha, normal):
    """Check retained target package against a stable RO copy of live state.

    The new package must replay all existing source and release events.
    No snapshot is installed and no accounting/hold is created by this read.
    The live writer independently CAS-checks this exact replay at begin.
    """
    from .local_candidate_read_service import _load_owner_config, _check_successor_profile
    from .protected_transition import staged_domain, _corrective_snapshot_copy
    from .release_event_journal import ReleaseEventJournal
    from .release_domain import key
    from ..r7_registry_reader_mount import _check_owner_readonly_mount
    from ..integrations.registry.read_contract import private_planner_key
    from ..extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects, validate_record
    config,root,pins=_successor_inputs(expected_profile_sha256)
    old_root=_BOOTSTRAP_INCUMBENT_CONFIG.parent
    _check_owner_readonly_mount(old_root)
    _check_owner_readonly_mount(STATE_PATH.parent)
    old=_load_owner_config(str(_BOOTSTRAP_INCUMBENT_CONFIG),allow_semantic=True)
    _check_successor_profile(old,incumbent_profile_sha256)
    old_pins=old['semantic']
    sc.need(old['sourceWrite'].get('latestPin') is True and config=={**old,'semantic':{
        **old_pins,'peerKeyDigest':pins['peerKeyDigest'],'frameKeyDigest':pins['frameKeyDigest']}}
        and len({pins['peerKeyDigest'],pins['frameKeyDigest'],old_pins['peerKeyDigest'],old_pins['frameKeyDigest']})==4,
        'SOURCE_ORDINARY_PAIR_PROFILE_CHANGED')
    for path,semantic in ((root,pins),(old_root,old_pins)):
        private_planner_key(path/'semantic-peer.key',semantic['peerKeyDigest'])
        private_planner_key(path/'semantic-frame.key',semantic['frameKeyDigest'])
    normal=validate_record(normal);sc.hex_id(source_sha,40)
    scope=dict(instance_id=config['instanceId'],scope_digest=sc.digest(config['scope']),generation=pins['generation'])
    def phase():
        actual,projection=read_latest_interlock(**scope)
        sc.need(actual==normal and actual['phase']=='NORMAL' and projection['registryDigest'] is None,
                'SOURCE_ORDINARY_PAIR_PHASE_CHANGED')
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_ORDINARY_PAIR_BUSY')
        phase()
        with _corrective_snapshot_copy(journal, live_readers=True) as copy:
            domain=staged_domain(copy,root,pins);view=domain.snapshot()
            holds=domain._maintenance_snapshot(view)
            sc.need(not view['sourceTransitionPending'] and not holds['holds'],
                    'SOURCE_ORDINARY_PAIR_HOLD_REMAINS')
            items={}
            for role,subject in paired_subjects(config['scope']['repository']).items():
                state=view['states'].get(key(subject));desired=state['desired'] if state else None
                sc.need(desired is not None and desired['evidenceVerified'] is True
                        and desired['source']['sourceSha']==source_sha,
                        'SOURCE_ORDINARY_PAIR_DESIRED_CHANGED')
                items[role]={'subject':subject,'source':desired['source'],
                    'expected':{'targetRevision':state['targetRevision'],'desiredRecordId':desired['recordId'],
                                'catalogSha256':view['catalogSha256']}}
            checkpoint={k:view[k] for k in ('sourceRevision','sourceCursor','snapshotRevision','eventDigest','profileDigest')}
        phase()
    binding={'instanceId':config['instanceId'],'scopeDigest':scope['scope_digest'],
        'profileDigest':pins['successorProfileDigest'],'generation':pins['generation'],
        'internalActor':pins['internalActor'],'peerKeyDigest':pins['peerKeyDigest'],
        'frameKeyDigest':pins['frameKeyDigest'],'socketPath':config['socketPath'],
        'readerUid':config['readerUid'],'readerGid':config['readerGid'],
        'authorityDigest':config['sourceWrite']['policyAuthorityDigest'],
        'interlockDigest':config['sourceWrite']['interlockDigest']}
    return {'result':'ORDINARY_REGISTRY_MATERIAL_ONLY','profileDigest':expected_profile_sha256,
            'incumbentProfileDigest':incumbent_profile_sha256,'binding':binding,
            'checkpoint':checkpoint,'items':items,'holdSnapshot':holds}


def _bootstrap_pair_intent(expected_profile_sha256, *, review_sha256, evidence_sha256,
                           source_sha, checked, authorization, writable, recovery=False):
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import paired_begin,paired_operation_id

    sc.fields(checked,('gateway','registry','artifacts'))
    sc.fields(authorization,('schemaVersion','attemptId','checkDigest','compatibilityDigest',
        'sourceRecordDigest','frozenSourceReceiptDigest','seedDigest','recordedAt','ownerGoDigest','targetGeneration'))
    sc.need(type(authorization['schemaVersion']) is int and authorization['schemaVersion']==1)
    sc.uuid_id(authorization['attemptId']);sc.revision(authorization['recordedAt'])
    for k in ('checkDigest','compatibilityDigest','sourceRecordDigest','frozenSourceReceiptDigest','seedDigest','ownerGoDigest','targetGeneration'):
        sc.hex_id(authorization[k],64)
    sc.need(authorization['compatibilityDigest']==bootstrap_compatibility_digest(checked),
            'SOURCE_BOOTSTRAP_PAIR_CHECK_CHANGED')
    registry=checked['registry']
    domain,view,review,receipt,binding,evidence=_bootstrap_pair_inputs(expected_profile_sha256,
        review_sha256=review_sha256,evidence_sha256=evidence_sha256,source_sha=source_sha,writable=writable,recovery=recovery)
    sc.need(binding==registry['binding'] and registry['profileDigest']==expected_profile_sha256
            and receipt==registry['sourceMigrationReceipt']
            and registry['review']==_bootstrap_review_witness(review,evidence),
            'SOURCE_BOOTSTRAP_PAIR_CHECK_CHANGED')
    pair=paired_begin({'schemaVersion':1,'attemptId':authorization['attemptId'],
        'checkpoint':registry['checkpoint'],'items':registry['items'],'artifacts':checked['artifacts'],
        'controllerReceiptDigest':sc.digest(authorization),
        'compatibilityReadbackDigest':authorization['compatibilityDigest']},domain.store.scope['repository'])
    # The controller identity is fixed, not a semantic actor selected by a
    # request. Readback only accepts the exact original begin at the tip.
    actor='owner-release-controller'
    ids=[paired_operation_id(pair['attemptId'],role) for role in ('registry','gateway')]
    return domain,view,registry,review,receipt,binding,pair,actor,ids,evidence


def _bootstrap_pair_result(domain,view,pair,actor,ids,authorization,seed):
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import validate_record

    seed=validate_record(seed)
    sc.need(sc.digest(seed)==authorization['seedDigest']
            and seed['generation']!=authorization['targetGeneration'],
            'SOURCE_BOOTSTRAP_PAIR_SEED_CHANGED')
    sc.need(list(view['operations'])==ids and all(
        view['operations'][i][0]['pair']==pair
        and view['operations'][i][0]['actor']==actor
        and view['operations'][i][0]['kind']=='PROTECTED_PAIRED_BEGIN'
        for i in ids),'SOURCE_BOOTSTRAP_PAIR_CHECK_CHANGED')
    receipts=[view['operations'][i][1] for i in ids]
    holds=domain._maintenance_snapshot(view)
    sc.need(len(holds['holds'])==2 and all(h['pairDigest']==sc.digest(pair) for h in holds['holds']),
            'SOURCE_BOOTSTRAP_PAIR_CHECK_CHANGED')
    phases=bootstrap_phase_plan(seed,authorization,pair,receipts,holds)
    return {'result':'BOOTSTRAP_PAIR_BEGIN_ACCOUNTED_ONLY','pair':pair,'receipts':receipts,
            'holdSnapshot':holds,'registryDigest':sc.digest(holds),'phasePlan':phases,
            'hostAccepted':False,'admissionAllowed':False}


def read_bootstrap_pair(expected_profile_sha256, *, review_sha256, evidence_sha256,
                        source_sha, checked, authorization, seed):
    """Exact offline readback before receiver provisioning, including lost ACK.

    Original seed is independently retained by the controller; current phase
    publication is a separate proof. No writable mounts or journal effect.
    """
    domain,view,_,_,_,_,pair,actor,ids,_=_bootstrap_pair_intent(
        expected_profile_sha256,review_sha256=review_sha256,evidence_sha256=evidence_sha256,
        source_sha=source_sha,checked=checked,authorization=authorization,writable=False,recovery=True)
    return _bootstrap_pair_result(domain,view,pair,actor,ids,authorization,seed)



def read_returned_bootstrap_branch(expected_profile_sha256, *, review_sha256,
                                   evidence_sha256, source_sha, checked,
                                   authorization, seed, begin, publication):
    """Offline proof of the retained pre-activation branch; no hold close.

    The host independently verifies Returned, stopped non-restarting
    holders and the absent activation marker. Reconstruct the old journal
    and its exact mounted committed phase, not a new seed or a writer.
    """
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..extensions.maintenance_interlock_reader import read_latest_interlock
    actual=read_bootstrap_pair(expected_profile_sha256,
        review_sha256=review_sha256,evidence_sha256=evidence_sha256,
        source_sha=source_sha,checked=checked,authorization=authorization,seed=seed)
    sc.need(actual==begin,'SOURCE_RETURNED_BOOTSTRAP_BRANCH_CHANGED')
    plan=actual['phasePlan']
    staged=plan['records'][-1]
    sc.need(publication['schema']=='fortis-successor-maintenance-publication-v2'
            and publication['state']=='Committed'
            and publication['sourceRecordHash'].lower()==authorization['sourceRecordDigest']
            and publication['record']==staged
            and publication['previous']==plan['records'][-2]
            and publication['previousRegistryDigest']==actual['registryDigest']
            and publication['digest']==sc.digest(staged)
            and publication['registryDigest']==actual['registryDigest'],
            'SOURCE_RETURNED_BOOTSTRAP_BRANCH_CHANGED')
    record,pin=read_latest_interlock(instance_id=staged['registryInstanceId'],
        scope_digest=staged['scopeDigest'],generation=staged['generation'])
    sc.need(record==staged and pin['interlockDigest']==publication['digest']
            and pin['registryDigest']==actual['registryDigest'],
            'SOURCE_RETURNED_BOOTSTRAP_BRANCH_CHANGED')
    return {'result':'RETURNED_BOOTSTRAP_BRANCH_RETAINED_ONLY',
            'attemptId':authorization['attemptId'],'phaseDigest':publication['digest'],
            'holdDigest':actual['registryDigest'],'beginDigest':sc.digest(actual)}


def _retained_bootstrap_pins(view):
    from . import source_event_journal as sources
    from ..integrations.registry_contracts import semantic_contract as sc
    history=sorted(view['sourceOperations'].values(),key=lambda row:row[1]['sourceRevision'])
    sc.need(len(history)>=4 and (history[3][0]['kind']==sources.BOOTSTRAP_MIGRATION
            or (len(history)>=5 and tuple(row[0]['kind'] for row in history[3:5])==sources.RECOVERY_KINDS)),
            'SOURCE_ORDINARY_FINAL_PROOF_CHANGED')
    migration=history[3][0]
    version=migration['transition']['schemaVersion']
    if version==5:
        end=migration['transition']['terminalRevision']
        kinds=sources.postmerge_kinds(end)
        sc.need(len(history)>=end and tuple(row[0]['kind'] for row in history[3:end])==kinds,
                'SOURCE_ORDINARY_FINAL_PROOF_CHANGED')
        migration=history[end-1][0]
    elif version in (3,4):
        kinds=sources.continuation_kinds(version)
        end=3+len(kinds)
        sc.need(len(history)>=end and tuple(row[0]['kind'] for row in history[3:end])==kinds,
                'SOURCE_ORDINARY_FINAL_PROOF_CHANGED')
        migration=history[end-1][0]
    review_sha256=migration['transition']['prepareDigest'] if version==5 else migration['transition']['reviewDigest']
    evidence_sha256=migration['transition']['batchEvidenceDigest'] if version==5 else migration['evidenceDigest']
    return review_sha256,evidence_sha256


def _retained_registry_material(root, pins, view, expected_profile_sha256, review_sha256, evidence_sha256):
    from .protected_transition import (_retained_source_evidence, _pinned_bootstrap_material,
        enrollment_material_limit)
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..workflow.common import MAX_BUNDLE
    source_pins={'profile.json':expected_profile_sha256,
        'legacy-release-profile.json':pins['legacyProfileDigest'],
        'successor-release-profile.json':pins['successorProfileDigest'],
        'semantic-peer.key':pins['peerKeyDigest'],'semantic-frame.key':pins['frameKeyDigest'],
        'bootstrap-review.json':review_sha256,'bootstrap-evidence.json':evidence_sha256}
    rows=sorted(view['sourceOperations'].values(),key=lambda row:row[1]['sourceRevision'])
    for prefix,row in zip(('transition','delivery-repair','delivery-repair-2'),rows[:3]):
        name=prefix+'-evidence.json'
        evidence=_retained_source_evidence(root,name,row[0])
        source_pins[name]=row[0]['evidenceDigest']
        source_pins[prefix+'-main.bundle']=evidence['bundleSha256']
    evidence=_pinned_bootstrap_material(root,'bootstrap-evidence.json',evidence_sha256)
    from .protected_transition import read_bootstrap_review
    retained_review=read_bootstrap_review(root,review_sha256)
    sc.need(retained_review['evidenceDigest']==evidence_sha256 if retained_review['schemaVersion']==5
            else evidence['reviewDigest']==review_sha256,'SOURCE_BOOTSTRAP_FINAL_PROOF_CHANGED')
    if retained_review['schemaVersion'] in (2,3,4,5):
        _match_bootstrap_history(rows,retained_review,evidence)
    source_pins['bootstrap-main.bundle']=evidence['bundleSha256']
    if 'enrollment' in pins:
        from .protected_transition import verify_registry_enrollment_edge
        source_pins.update(verify_registry_enrollment_edge(pins['enrollment'],view,root=root))
    else:
        sc.need(not any(row[0]['kind']=='OWNER_REVIEWED_ENROLLMENT_EDGE' for row in rows),
                'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
    limits={n:MAX_BUNDLE if n.endswith('.bundle') else 32 if n.endswith('.key')
            else 65536 if n=='profile.json' else enrollment_material_limit(n) for n in source_pins}
    return source_pins,limits


def verify_ordinary_registration(view,registration,source_sha):
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects
    sc.fields(registration,('releaseId','operationId','proposal','receiptDigest'))
    sc.uuid_id(registration['releaseId']);sc.uuid_id(registration['operationId'])
    sc.hex_id(registration['receiptDigest'],64)
    row=view['sourceOperations'].get(registration['operationId'])
    sc.need(row is not None,'SOURCE_ORDINARY_REGISTRATION_UNKNOWN')
    req,receipt=row[:2]
    proposal=registration['proposal']
    sc.need(req['kind']=='MERGE' and req['parentRequestId']==registration['releaseId']
            and req['proposal']==proposal and proposal['classification']=='deployment'
            and all(any(t['subject']==subject for t in proposal['targets'])
                    for subject in paired_subjects(proposal['repository']).values())
            and receipt['kind']=='MERGE' and receipt['deploymentAuthorized'] is False
            and receipt['sourceRevision']<=view['sourceRevision']
            and receipt['sourceCursor']==source_sha
            and sc.digest(receipt)==registration['receiptDigest'],
            'SOURCE_ORDINARY_REGISTRATION_CHANGED')
    from .release_domain import key
    for subject in paired_subjects(proposal['repository']).values():
        desired=view['states'][key(subject)]['desired']
        sc.need(desired is not None and desired['evidenceVerified'] is True
                and desired['sourceRevision']==receipt['sourceRevision']
                and desired['sourceEventDigest']==receipt['eventDigest']
                and desired['source']['sourceSha']==source_sha
                and desired['source']['catalogSha256']==proposal['catalogSha256'],
                'SOURCE_ORDINARY_REGISTRATION_CHANGED')


def prepare_ordinary_registry_material(expected_profile_sha256, *, source_sha, normal,
        peer_key_digest, frame_key_digest, verify_only, expected_target,
        target=Path('/target'), key_root=Path('/run/fortis-registry-next-keys'), registration=None):
    """Produce the preliminary ordinary profile, from a stable RO replay.

    No domain migration, no approval, no owner-policy change. Both exact
    paired Desired records must already exist in the source checkpoint.
    """
    from .protected_transition import staged_domain, _corrective_snapshot_copy
    from .release_event_journal import ReleaseEventJournal
    from .release_domain import key
    from ..r7_registry_reader_mount import _check_owner_readonly_mount, _seal_bootstrap_material
    from ..integrations.registry.read_contract import private_planner_key
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects, validate_record
    from ..extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations
    config,root,pins=_successor_inputs(expected_profile_sha256)
    sc.need(config['sourceWrite'].get('latestPin') is True
            and len({peer_key_digest,frame_key_digest,pins['peerKeyDigest'],pins['frameKeyDigest']})==4,
            'SOURCE_ORDINARY_PREPARE_PROFILE_CHANGED')
    _check_owner_readonly_mount(key_root)
    _check_owner_readonly_mount(STATE_PATH.parent)
    peer=private_planner_key(key_root/'semantic-peer.key',peer_key_digest)
    frame=private_planner_key(key_root/'semantic-frame.key',frame_key_digest)
    sc.hex_id(source_sha,40);normal=validate_record(normal)
    def phase():
        actual,projection=read_latest_interlock(instance_id=config['instanceId'],
            scope_digest=sc.digest(config['scope']),generation=pins['generation'])
        sc.need(actual==normal and actual['phase']=='NORMAL' and projection['registryDigest'] is None,
                'SOURCE_ORDINARY_PREPARE_PHASE_CHANGED')
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_ORDINARY_PREPARE_BUSY')
        phase()
        with _corrective_snapshot_copy(journal,live_readers=True) as copy:
            domain=staged_domain(copy,root,pins);view=domain.snapshot()
            sc.need(not view['sourceTransitionPending'] and not domain._maintenance_snapshot(view)['holds']
                    and (registration is not None or view['sourceCursor']==source_sha),'SOURCE_ORDINARY_PREPARE_SOURCE_CHANGED')
            for subject in paired_subjects(config['scope']['repository']).values():
                desired=view['states'][key(subject)]['desired']
                sc.need(desired is not None and desired['evidenceVerified'] is True
                        and desired['source']['sourceSha']==source_sha,'SOURCE_ORDINARY_PAIR_DESIRED_CHANGED')
            if registration is not None:
                verify_ordinary_registration(view,registration,source_sha)
            review_sha,evidence_sha=_retained_bootstrap_pins(view)
            source_pins,limits=_retained_registry_material(root,pins,view,expected_profile_sha256,
                                                           review_sha,evidence_sha)
            projected={**config,'semantic':{**pins,'peerKeyDigest':peer_key_digest,'frameKeyDigest':frame_key_digest}}
            hashes=_seal_bootstrap_material(root,target,limits,source_pins,
                {'profile.json':sc.canonical(projected).encode(),'semantic-peer.key':peer,'semantic-frame.key':frame},
                verify_only=verify_only,expected_target=expected_target)
            checkpoint={k:view[k] for k in ('sourceCursor','sourceRevision','snapshotRevision','eventDigest','profileDigest')}
        phase()
    return {'result':'ORDINARY_REGISTRY_PREPARED_ONLY','profileDigest':hashes['profile.json'],
            'checkpoint':checkpoint,'fileHashes':hashes,'deploymentAuthorized':False}




def inspect_expanding_receiver_roots(config, *, validator=Path('/run/fortis-registry-source'),
        socket=Path('/run/fortis-registry-read'),
        evidence=Path('/run/fortis-registry-source-evidence')):
    """Read-only check of every additional future receiver root.

    No root provisioning, cleanup or authority. The validator is the actual
    reviewed bare repository, not a fixture success or a tag.
    """
    from tempfile import TemporaryDirectory
    from ..r7_registry_reader_mount import _check_owner_readonly_mount
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.merge_evidence import mount_binding
    from ..workflow.common import Git
    uid,gid=os.geteuid(),os.getegid()
    reader_uid,reader_gid=config['readerUid'],config['readerGid']
    def inspect(root,owner,group,mode,entries):
        _check_owner_readonly_mount(root)
        _private_directory(root,owner,group,mode)
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            row=os.fstat(fd)
            sc.need(set(os.listdir(fd))==set(entries)
                    and (row.st_dev,row.st_ino)==(root.stat().st_dev,root.stat().st_ino),
                    'SOURCE_EXPANDING_RECEIVER_ROOT_CHANGED')
            return {'device':row.st_dev,'inode':row.st_ino}
        finally:os.close(fd)
    roots={'validator':inspect(validator,uid,gid,0o700,('validator.git',)),
           'socket':inspect(socket,uid,reader_gid,0o2710,()),
           'evidence':inspect(evidence,reader_uid,gid,0o2750,())}
    sc.need(mount_binding(evidence,uid=reader_uid,gid=gid,readonly=True)==roots['evidence'],
            'SOURCE_EXPANDING_RECEIVER_ROOT_CHANGED')
    repo=validator/'validator.git'
    sc.need(repo.is_dir() and not repo.is_symlink() and repo.resolve()==repo,
            'SOURCE_EXPANDING_VALIDATOR_CHANGED')
    pin=config['sourceWrite']['validatorRevision']
    with TemporaryDirectory(prefix='expanding-validator-') as tmp:
        git=Git(Path(tmp)/'git',protocols='file')
        sc.need(git.text(['--no-replace-objects','rev-parse','--is-bare-repository'],cwd=repo)=='true'
                and git.text(['--no-replace-objects','rev-parse','--verify',pin+'^{commit}'],cwd=repo)==pin,
                'SOURCE_EXPANDING_VALIDATOR_CHANGED')
    return roots


def preview_expanding_registry(expected_profile_sha256, *, normal, spec, gateway,
        machine_material_adoption_digest=None, evidence_root=Path('/run/fortis-registry-enrollment'), key_root=Path('/run/fortis-registry-next-keys')):
    """Existing owner image's RO premerge review and live prefix readback."""
    from .protected_transition import staged_domain,_corrective_snapshot_copy,preview_enrollment_review
    from .local_candidate_read_service import _owner_runtime_bytes
    from .release_event_journal import ReleaseEventJournal
    from ..r7_registry_reader_mount import _check_owner_readonly_mount
    from ..integrations.registry.read_contract import private_planner_key
    from ..integrations.registry_contracts import semantic_contract as sc,maintenance_contract as mc
    from ..extensions.maintenance_interlock_reader import read_latest_interlock,InterlockReservations
    from ..workflow.common import MAX_BUNDLE
    manual=spec.get('schema')=='fortis-first-enrollment-preview-v2'
    sc.fields(spec,('schema','proposal','ci','body','actionRevision','headBundleDigest',
                    'incumbentAdmission','enrollment','peerKeyDigest','frameKeyDigest')+
              (('delivery',) if manual else ()))
    sc.need(spec['schema'] in ('fortis-first-enrollment-preview-v1','fortis-first-enrollment-preview-v2'),
            'SOURCE_EXPANDING_CHECK_PROFILE_CHANGED')
    sc.fields(gateway,('root','result','authorityWitness','companionDigest','enrollment',
                       'predecessorAuthorityDigest','successorAuthorityDigest','deploymentAuthorized'))
    config,root,pins=_successor_inputs(expected_profile_sha256)
    target=config['sourceWrite']['target'];repo=config['scope']['repository'];internal=pins['internalActor']
    sc.need(all(r['actor']!=internal and r['subject']['repository']==repo
                and (r['service']!='registry' or r['target']==target)
                for r in spec['enrollment']['semantic'])
            and all(r['parent'][0]!=internal and r['parent'][3]==target
                and r.get('repository',r.get('subject',{}).get('repository'))==repo
                for r in spec['enrollment']['context']),
            'SEMANTIC_ENROLLMENT_SCOPE_CHANGED')
    from ..integrations.registry_contracts.semantic_wire import (
        ContextEnrollment, SemanticEnrollment, enrollment_addition_coordinates)
    proposed=spec['enrollment']
    semantic=SemanticEnrollment(proposed['semantic'],source_digest=proposed['sourceDigest'],
                                expected_digest=proposed['semanticDigest'])
    context=ContextEnrollment.from_reviewed_rows(proposed['context'],source_digest=proposed['sourceDigest'],
                                                  expected_digest=proposed['contextDigest'])
    if 'enrollment' in pins:
        from ..integrations.registry_contracts.semantic_wire import registry_enrollment
        old_sem,old_ctx=registry_enrollment(pins['enrollment'],
            authority=config['sourceWrite']['policyAuthorityDigest'],repository=repo,target=target,
            internal_actor=internal,owner_actor=config['sourceWrite']['ownerActor'])
        enrollment_addition_coordinates(old_ctx,old_sem,context,semantic,
            review={'schemaVersion':3,'ownerPrincipal':config['sourceWrite']['ownerActor']})
    else:
        from ..integrations.registry_contracts.semantic_wire import HANDOFF_CHOICES
        sc.need(not any(k[1:3] in HANDOFF_CHOICES for k in semantic.coordinates()),
                'SOURCE_EXPANDING_HANDOFF_REVIEW_REQUIRED')
    sc.need(config['sourceWrite'].get('latestPin') is True
            and ('enrollment' not in pins or manual)
            and len({spec['peerKeyDigest'],spec['frameKeyDigest'],pins['peerKeyDigest'],pins['frameKeyDigest']})==4
            and gateway['result']=='EXPANDING_GATEWAY_REVIEW_ONLY'
            and gateway['deploymentAuthorized'] is False
            and {k:v for k,v in gateway['enrollment'].items() if k!='authorityDigest'}==spec['enrollment'],
            'SOURCE_EXPANDING_CHECK_PROFILE_CHANGED')
    _check_owner_readonly_mount(key_root)
    private_planner_key(key_root/'semantic-peer.key',spec['peerKeyDigest'])
    private_planner_key(key_root/'semantic-frame.key',spec['frameKeyDigest'])
    _check_owner_readonly_mount(evidence_root)
    raw=_owner_runtime_bytes(evidence_root/'enrollment-head.bundle',MAX_BUNDLE)
    sc.need(hashlib.sha256(raw).hexdigest()==spec['headBundleDigest'],
            'SOURCE_ENROLLMENT_EDGE_BUNDLE_CHANGED')
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    def phase():
        rec,projection=read_latest_interlock(instance_id=config['instanceId'],
            scope_digest=sc.digest(config['scope']),generation=pins['generation'])
        sc.need(rec==normal and normal['phase']=='NORMAL' and
                projection==mc.latest_projection(normal,committed=True,registry_digest=None),
                'SOURCE_EXPANDING_CHECK_PHASE_CHANGED')
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_EXPANDING_CHECK_BUSY')
        phase()
        with _corrective_snapshot_copy(journal,live_readers=True) as copy:
            domain=staged_domain(copy,root,pins)
            from .release_domain import key
            # Reuse the receiver's exact subject checks
            # before the owner can agree to the source edge.
            states=domain.snapshot()['states']
            enrollment=spec['enrollment']
            sc.need(all('targetId' not in row['subject'] or key(row['subject']) in states
                        for row in enrollment['semantic'] if row['service']=='registry')
                    and all('subject' not in row or key(row['subject']) in states
                            for row in enrollment['context']),
                    'SEMANTIC_ENROLLMENT_DOMAIN_SCOPE_CHANGED')
            result=preview_enrollment_review(config,domain,proposal=spec['proposal'],ci=spec['ci'],
                body=spec['body'],head_bundle=raw,action_revision=spec['actionRevision'],
                predecessor_authority=gateway['predecessorAuthorityDigest'],
                successor_authority=gateway['successorAuthorityDigest'],
                context_digest=spec['enrollment']['contextDigest'],semantic_digest=spec['enrollment']['semanticDigest'],
                authority_witness_digest=sc.digest(gateway['authorityWitness']),delivery=spec.get('delivery'),
                machine_material_adoption_digest=machine_material_adoption_digest)
        phase()
    return {**result,'profile':config,'profileDigest':expected_profile_sha256}


def inspect_expanding_registry(expected_profile_sha256, *, normal, review_digest,
        evidence_digest, source_sha, gateway_receipt, evidence_root=Path('/run/fortis-registry-enrollment'),
        key_root=Path('/run/fortis-registry-next-keys'), peer_key_digest, frame_key_digest):
    """Read-only Check of the live incumbent prefix and actual reviewed edge."""
    from .protected_transition import (staged_domain, _corrective_snapshot_copy,
        reviewed_enrollment_edge, enrollment_checkpoint, _pinned_bootstrap_material)
    from .release_event_journal import ReleaseEventJournal
    from ..r7_registry_reader_mount import _check_owner_readonly_mount
    from ..integrations.registry.read_contract import private_planner_key
    from ..integrations.registry_contracts import semantic_contract as sc, maintenance_contract as mc
    from ..extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations
    config,root,pins=_successor_inputs(expected_profile_sha256)
    sc.need(config['sourceWrite'].get('latestPin') is True
            and len({peer_key_digest,frame_key_digest,pins['peerKeyDigest'],pins['frameKeyDigest']})==4,
            'SOURCE_EXPANDING_CHECK_PROFILE_CHANGED')
    _check_owner_readonly_mount(key_root)
    private_planner_key(key_root/'semantic-peer.key',peer_key_digest)
    private_planner_key(key_root/'semantic-frame.key',frame_key_digest)
    normal=mc.validate_record(normal)
    def phase():
        rec,projection=read_latest_interlock(instance_id=config['instanceId'],
            scope_digest=sc.digest(config['scope']),generation=pins['generation'])
        sc.need(rec==normal and projection==mc.latest_projection(normal,committed=True,registry_digest=None)
                and normal['phase']=='NORMAL','SOURCE_EXPANDING_CHECK_PHASE_CHANGED')
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_EXPANDING_CHECK_BUSY')
        phase()
        with _corrective_snapshot_copy(journal,live_readers=True) as copy:
            domain=staged_domain(copy,root,pins)
            request=reviewed_enrollment_edge(evidence_root,config,domain,
                review_digest=review_digest,evidence_digest=evidence_digest)
            cp=enrollment_checkpoint(domain,domain.snapshot())
            review=_pinned_bootstrap_material(evidence_root,'enrollment-review.json',review_digest)
            evidence=_pinned_bootstrap_material(evidence_root,'enrollment-evidence.json',evidence_digest)
            manual=review['schemaVersion'] in (2,3)
            requests=request if manual else [request]
            final=requests[-1]
            sync_binding={**{k:review['proposal'][k] for k in ('number','baseSha','headSha')},
                          'mergeSha':final['observation']['mergeSha'],
                          'mergedAt':evidence['delivery']['edges'][-1]['mergedAt'] if manual else evidence['mergedAt']}
            if manual:sync_binding['reviewedAfterSync']=True
            sc.need(final['observation']['mergeSha']==source_sha,'SOURCE_EXPANDING_CHECK_SOURCE_CHANGED')
        phase()
    return {'profile':config,'profileDigest':expected_profile_sha256,
            'checkpoint':cp,'review':review,'syncBinding':sync_binding,'requestDigest':sc.digest(final),
            'gatewayReceiptDigest':sc.digest(gateway_receipt),'deploymentAuthorized':False}


def expanding_pair_material(expected_profile_sha256, *, authorization, normal, artifacts,
        expected_target, verify_only, target=Path('/state-target'),
        evidence_root=Path('/run/fortis-registry-enrollment')):
    """Fixed-path controller entrypoint for the separate inactive Registry."""
    from .protected_transition import prepare_expanding_pair
    from .release_event_journal import ReleaseEventJournal
    config,root,pins=_successor_inputs(expected_profile_sha256)
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    return prepare_expanding_pair(journal,root,config,target=target/STATE_PATH.name,
        evidence_root=evidence_root,authorization=authorization,normal=normal,artifacts=artifacts,
        expected_target=expected_target,verify_only=verify_only)

def prepare_expanding_registry_material(expected_profile_sha256, *, first, enrollment,
        peer_key_digest, frame_key_digest, expected_state, expected_target, verify_only,
        state_target=Path('/state-target'), target=Path('/target'),
        evidence_root=Path('/run/fortis-registry-enrollment'), key_root=Path('/run/fortis-registry-next-keys')):
    """First expansion final seal, while the original NORMAL remains current.

    State target is the separately stopped/accounted clone, mounted RO.
    Revalidate both journals and the actual owner review before copying
    the four additional evidence files through the existing seal helper.
    """
    from .protected_transition import (prepare_expanding_pair, staged_domain,
        _corrective_snapshot_copy, verify_registry_enrollment_edge, enrollment_checkpoint, enrollment_material_names,
        enrollment_material_limit)
    from .release_event_journal import ReleaseEventJournal
    from ..r7_registry_reader_mount import _check_owner_readonly_mount, _seal_bootstrap_material
    from ..integrations.registry.read_contract import private_planner_key
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts import maintenance_contract as mc
    from ..integrations.registry_contracts.semantic_wire import registry_enrollment
    from ..extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations
    from ..workflow.common import MAX_BUNDLE

    config,root,pins=_successor_inputs(expected_profile_sha256)
    auth=first['authorization'];normal=first['normal'];pair=first['pair']
    sc.need(('enrollment' in pins)==(auth['schemaVersion']==3)
            and (auth['schemaVersion']!=3 or auth['predecessorEdge']==pins['enrollment']['edge']),
            'SOURCE_EXPANDING_MATERIAL_PROFILE_CHANGED')
    sc.need(config['sourceWrite'].get('latestPin') is True
            and len({peer_key_digest,frame_key_digest,pins['peerKeyDigest'],pins['frameKeyDigest']})==4,
            'SOURCE_EXPANDING_MATERIAL_PROFILE_CHANGED')
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    replay=prepare_expanding_pair(journal,root,config,target=state_target/STATE_PATH.name,
        evidence_root=evidence_root,authorization={k:v for k,v in auth.items() if k!='edgeReceipt'},
        normal=normal,artifacts=pair['artifacts'],expected_target=expected_state,verify_only=True)
    sc.need(replay==first,'SOURCE_EXPANDING_MATERIAL_STATE_CHANGED')
    sc.need(enrollment['edge']=={'reviewDigest':auth['reviewDigest'],'evidenceDigest':auth['evidenceDigest'],
        'sourceReceipt':auth['edgeReceipt'],'predecessorAuthorityDigest':auth['predecessorAuthorityDigest']},
        'SOURCE_EXPANDING_MATERIAL_EVIDENCE_CHANGED')
    registry_enrollment(enrollment,authority=auth['successorAuthorityDigest'],
        repository=config['scope']['repository'],target=config['sourceWrite']['target'],
        internal_actor=pins['internalActor'],owner_actor=config['sourceWrite']['ownerActor'])
    from ..integrations.registry_contracts.semantic_wire import enrollment_addition_coordinates
    if auth['schemaVersion']==3:
        previous_sem,previous_ctx=registry_enrollment(pins['enrollment'],
            authority=auth['predecessorAuthorityDigest'],repository=config['scope']['repository'],
            target=config['sourceWrite']['target'],internal_actor=pins['internalActor'],
            owner_actor=config['sourceWrite']['ownerActor'])
        next_sem,next_ctx=registry_enrollment(enrollment,authority=auth['successorAuthorityDigest'],
            repository=config['scope']['repository'],target=config['sourceWrite']['target'],
            internal_actor=pins['internalActor'],owner_actor=config['sourceWrite']['ownerActor'])
        enrollment_addition_coordinates(previous_ctx,previous_sem,next_ctx,next_sem,
            review={'schemaVersion':3,'ownerPrincipal':config['sourceWrite']['ownerActor']})
    _check_owner_readonly_mount(key_root)
    peer=private_planner_key(key_root/'semantic-peer.key',peer_key_digest)
    frame=private_planner_key(key_root/'semantic-frame.key',frame_key_digest)
    def phase():
        actual,projection=read_latest_interlock(instance_id=config['instanceId'],
            scope_digest=sc.digest(config['scope']),generation=pins['generation'])
        allowed=(actual==normal and projection==mc.latest_projection(normal,committed=True,registry_digest=None))
        if verify_only and actual in first['phasePlan']['records'][:-1]:
            allowed=projection==mc.latest_projection(actual,committed=True,
                registry_digest=first['phasePlan']['registryDigest'])
        sc.need(allowed,'SOURCE_EXPANDING_MATERIAL_PHASE_CHANGED')
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_EXPANDING_MATERIAL_BUSY')
        phase()
        with _corrective_snapshot_copy(journal) as copy:
            domain=staged_domain(copy,root,pins);view=domain.snapshot()
            sc.need(enrollment_checkpoint(domain,view)==auth['originalCheckpoint'],
                    'SOURCE_EXPANDING_MATERIAL_STATE_CHANGED')
            review_sha,evidence_sha=_retained_bootstrap_pins(view)
            source_pins,limits=_retained_registry_material(root,pins,view,expected_profile_sha256,
                                                           review_sha,evidence_sha)
        clone=ReleaseEventJournal(state_target/STATE_PATH.name,instance_id=config['instanceId'],
            scope=config['scope'],expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
        with _corrective_snapshot_copy(clone) as copy:
            domain=staged_domain(copy,root,pins);view=domain.snapshot()
            sc.need(domain.protected_pair_begin_readback(pair,actor='owner-release-controller')==first['begin'],
                    'SOURCE_EXPANDING_MATERIAL_STATE_CHANGED')
            additions=verify_registry_enrollment_edge(enrollment,view,root=evidence_root,incoming=True)
        sc.need(not set(additions)&set(source_pins),'SOURCE_EXPANDING_MATERIAL_HISTORY_CHANGED')
        source_pins.update(additions)
        limits.update({n:MAX_BUNDLE if n.endswith('.bundle') else enrollment_material_limit(n) for n in additions})
        projected=mc.staged_registry_profile({**config,'semantic':{**pins,'enrollment':enrollment,
            'peerKeyDigest':peer_key_digest,'frameKeyDigest':frame_key_digest},
            'sourceWrite':{**config['sourceWrite'],'policyAuthorityDigest':auth['successorAuthorityDigest']}},
            handoff=first['phasePlan']['handoff'],staged_record=first['phasePlan']['records'][-1])
        hashes=_seal_bootstrap_material(root,target,limits,source_pins,
            {'profile.json':sc.canonical(projected).encode(),'semantic-peer.key':peer,'semantic-frame.key':frame},
            verify_only=verify_only,expected_target=expected_target,enrollment_evidence=evidence_root,
            enrollment_additions=enrollment_material_names(enrollment['edge']))
        phase()
    return {'result':'EXPANDING_REGISTRY_FINAL_MATERIAL_ONLY','profile':projected,
            'profileDigest':hashes['profile.json'],'fileHashes':hashes,'deploymentAuthorized':False}

def seal_bootstrap_registry_material(expected_profile_sha256, *, review_sha256, evidence_sha256,
                                     source_sha, checked, authorization, seed, begin, publication,
                                     verify_only, expected_target, target=Path('/target'),ordinary=None):
    """Final Registry configuration only; the journal remains RO.

    This is the same exact begin replay and phase proof, not another writer
    or a listener startup. Original prepared files remain intact for retry.
    """
    from . import source_event_journal as sources
    from .protected_transition import _retained_source_evidence, _pinned_bootstrap_material
    from .local_candidate_read_service import _load_owner_config, _check_successor_profile
    from ..r7_registry_reader_mount import _seal_bootstrap_material
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import bootstrap_final_handoff, staged_registry_profile
    from ..extensions.maintenance_interlock_reader import read_latest_interlock
    from ..workflow.common import MAX_BUNDLE
    config,root,pins=_successor_inputs(expected_profile_sha256)
    if ordinary is None:
        domain,view,_,_,_,binding,pair,actor,ids,_=_bootstrap_pair_intent(
            expected_profile_sha256,review_sha256=review_sha256,evidence_sha256=evidence_sha256,
            source_sha=source_sha,checked=checked,authorization=authorization,writable=False,recovery=True)
        actual=_bootstrap_pair_result(domain,view,pair,actor,ids,authorization,seed)
        sc.need(actual==begin,'SOURCE_BOOTSTRAP_FINAL_PROOF_CHANGED')
        final=bootstrap_final_handoff(checked,authorization,seed,actual,publication)
    else:
        from .protected_transition import staged_domain, _corrective_snapshot_copy
        from .release_event_journal import ReleaseEventJournal
        from ..integrations.registry_contracts.maintenance_seal import ordinary_handover
        from ..extensions.maintenance_interlock_reader import read_controller_begin
        sc.fields(ordinary,('intent','check','sourceReceipt','stop'))
        intent=ordinary['intent']
        sc.need(checked==intent['compatibility'] and authorization==intent['authorization']
                and seed==intent['normal'] and expected_profile_sha256==checked['registry']['profileDigest']
                and expected_target==checked['roots']['registry'],
                'SOURCE_ORDINARY_FINAL_PROOF_CHANGED')
        final=ordinary_handover(intent,begin,ordinary['check'],ordinary['sourceReceipt'],ordinary['stop'],publication)
        binding=checked['registry']['binding']
        journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
            expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
        with _corrective_snapshot_copy(journal) as copy:
            domain=staged_domain(copy,root,pins)
            view=domain.snapshot()
            actual=domain.protected_pair_begin_readback(begin['pair'],actor='owner-release-controller')
            sc.need(all(actual[k]==begin[k] for k in ('receipts','checkpoint','holdSnapshot')),
                    'SOURCE_ORDINARY_FINAL_PROOF_CHANGED')
        # Historical evidence is retained exactly, not re-issued for the
        # new ordinary source. Its hashes come from the original journal.
        review_sha256,evidence_sha256=_retained_bootstrap_pins(view)
        sc.need(read_controller_begin(expected_digest=sc.digest(intent))['intent']==intent,
                'SOURCE_ORDINARY_FINAL_PROOF_CHANGED')
    def phase():
        record,projection=read_latest_interlock(instance_id=binding['instanceId'],
            scope_digest=binding['scopeDigest'],generation=binding['generation'])
        sc.need(record==publication['record'] and projection['interlockDigest']==publication['digest']
                and projection['registryDigest']==publication['registryDigest'],
                'SOURCE_BOOTSTRAP_FINAL_PUBLICATION_CHANGED')
        if ordinary is not None:
            sc.need(read_controller_begin(expected_digest=sc.digest(intent))['intent']==intent,
                    'SOURCE_ORDINARY_FINAL_PROOF_CHANGED')
    phase()
    projected=staged_registry_profile(config,handoff=final['handoff'],staged_record=final['record'])
    source_pins,limits=_retained_registry_material(root,pins,view,expected_profile_sha256,
                                                    review_sha256,evidence_sha256)
    hashes=_seal_bootstrap_material(root,target,limits,source_pins,
        {'profile.json':sc.canonical(projected).encode()},verify_only=verify_only,expected_target=expected_target)
    phase()
    if verify_only:
        received=_load_owner_config(str(target/'profile.json'),allow_semantic=True)
        _check_successor_profile(received,hashes['profile.json'])
        sc.need(received==projected,'SOURCE_BOOTSTRAP_FINAL_PROOF_CHANGED')
    return {'profileDigest':hashes['profile.json'],'profile':config,
            'generation':projected['semantic']['generation'],'fileHashes':hashes,
            'handoff':final['handoff']}

def begin_bootstrap_pair(expected_profile_sha256, *, review_sha256, evidence_sha256,
                         source_sha, checked, authorization):
    """Private one-shot controller writer; never an RPC or owner approval.

    Only the existing owner controller may supply the independently durable
    Check/stop authorization after actual frozen-source proof and seed.
    Recompute Registry replay and the mounted independent anchor, not merely
    the hashes in the supplied pair. The host owns authentication of its
    protected attempt and physical Docker exclusion.
    """
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..extensions.maintenance_interlock_reader import read_latest_interlock,InterlockReservations

    domain,view,registry,review,receipt,binding,pair,actor,ids,evidence=_bootstrap_pair_intent(
        expected_profile_sha256,review_sha256=review_sha256,evidence_sha256=evidence_sha256,
        source_sha=source_sha,checked=checked,authorization=authorization,writable=True)
    pins={'instance_id':binding['instanceId'],'scope_digest':binding['scopeDigest'],'generation':binding['generation']}
    def verify_seed():
        from ..integrations.registry_contracts.maintenance_contract import validate_record
        rec,projection=read_latest_interlock(**pins)
        rec=validate_record(rec)
        sc.need(rec['phase']=='NORMAL' and rec['sequence']==0
                and rec['generation']==binding['generation']
                and rec['generation']!=authorization['targetGeneration']
                and sc.digest(rec)==projection['interlockDigest']==authorization['seedDigest']==binding['interlockDigest'],
                'SOURCE_BOOTSTRAP_PAIR_SEED_CHANGED')
        return rec
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_BOOTSTRAP_PAIR_WRITER_BUSY')
        verify_seed()
        view=domain.snapshot()
        if not view['operations']:
            sc.need(_bootstrap_candidate(domain,view,review,receipt,binding,evidence,expected_profile_sha256)==registry,
                    'SOURCE_BOOTSTRAP_PAIR_CHECK_CHANGED')
            def verify(req):
                verify_seed()
                return req['kind']=='PROTECTED_PAIRED_BEGIN' and req['actor']==actor and req['pair']==pair
            domain._protected_verify=verify
        else:
            sc.need(list(view['operations'])==ids and all(view['operations'][i][0]['pair']==pair for i in ids),
                    'SOURCE_BOOTSTRAP_PAIR_CHECK_CHANGED')
        result=domain.protected_begin_pair(pair,actor=actor,recorded_at=authorization['recordedAt'])
        sc.need(type(result) is list and [r['operationId'] for r in result]==ids,
                'SOURCE_BOOTSTRAP_PAIR_OUTCOME_UNKNOWN')
        # Open/close a real SQLite transaction to checkpoint the inactive
        # journal; never delete sidecars. Independently replay the result.
        with domain.store._db() as db:
            view=domain._project(db)
            recovered=_bootstrap_pair_result(domain,view,pair,actor,ids,authorization,verify_seed())
            sc.need(recovered['receipts']==result,'SOURCE_BOOTSTRAP_PAIR_CHECK_CHANGED')
        verify_seed()
    return recovered


def read_ordinary_return(expected_profile_sha256, *, intent, begin, check, source_receipt, stop, publication):
    from .protected_transition import staged_domain, _corrective_snapshot_copy
    from .release_event_journal import ReleaseEventJournal
    from ..extensions.maintenance_interlock_reader import read_latest_interlock, read_controller_begin, InterlockReservations
    from ..integrations.registry_contracts import maintenance_seal, semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import ordinary_pair_intent
    config,root,pins=_successor_inputs(expected_profile_sha256)
    pair=ordinary_pair_intent(intent)
    sc.need(expected_profile_sha256==intent['compatibility']['registry']['incumbentProfileDigest']
            and config['sourceWrite'].get('latestPin') is True
            and pins['generation']==intent['normal']['generation'],
            'SOURCE_ORDINARY_RETURN_CHANGED')
    def phase():
        record,projection=read_latest_interlock(instance_id=config['instanceId'],
            scope_digest=sc.digest(config['scope']),generation=publication['record']['generation'])
        sc.need(record==publication['record'] and projection['interlockDigest']==publication['digest']
                and projection['registryDigest']==begin['registryDigest']
                and read_controller_begin(expected_digest=sc.digest(intent))['intent']==intent,
                'SOURCE_ORDINARY_RETURN_CHANGED')
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_ORDINARY_RETURN_BUSY')
        phase()
        with _corrective_snapshot_copy(journal) as copy:
            domain=staged_domain(copy,root,pins)
            actual=domain.protected_pair_begin_readback(pair,actor='owner-release-controller')
        recovery=maintenance_seal.ordinary_return_record(intent,begin,check,source_receipt,stop,publication,actual)
        phase()
    return {'record':recovery,'registryDigest':begin['registryDigest'],'checkpoint':actual['checkpoint']}

def frozen_pair_backup(expected_profile_sha256, *, pair, holds, phase_record,
                       verify_only, expected_target, target=Path('/target'),ordinary=None):
    """Bounded frozen SQLite copy for staging or pre-close reserve.

    Reuse the confined copy/replay primitive. This is not a new general
    backup/restore service, and does not claim independent host DR.
    """
    from .protected_transition import staged_domain, _corrective_snapshot_copy, _stage_registry_snapshot
    from .release_event_journal import ReleaseEventJournal
    from ..r7_registry_reader_mount import _check_owner_readonly_mount, _exact_mountinfo
    from ..extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import paired_begin, hold_snapshot, matching_holds, validate_record
    from .release_domain import key
    from .state_journal import _private
    sc.need(type(verify_only) is bool)
    config,root,pins=_successor_inputs(expected_profile_sha256)
    pair=paired_begin(pair,config['scope']['repository'])
    holds=hold_snapshot(holds);record=validate_record(phase_record)
    if ordinary is not None:
        from ..integrations.registry_contracts.maintenance_seal import ordinary_handover
        from ..extensions.maintenance_interlock_reader import read_controller_begin
        sc.fields(ordinary,('intent','begin','check','sourceReceipt','stop','publication'))
        intent=ordinary['intent'];begin=ordinary['begin']
        final=ordinary_handover(intent,begin,ordinary['check'],ordinary['sourceReceipt'],ordinary['stop'],ordinary['publication'])
        sc.need(pair==begin['pair'] and holds==begin['holdSnapshot']
                and expected_profile_sha256==intent['compatibility']['registry']['profileDigest']
                and record==ordinary['stop']['next']
                and expected_target==intent['compatibility']['roots']['state']
                and record['phase']=='APPLY_STOP',
                'SOURCE_ORDINARY_HANDOVER_CHANGED')
    sc.need(config['schemaVersion']==3 and config['sourceWrite'].get('latestPin') is True
            and (ordinary is not None or record['phase'] in ('BACKUP_FROZEN','PROMOTE_FROZEN') or
                 (verify_only and record['phase']=='RECOVERY_HOLD' and
                  record['generation']==record['attempt']['targetGeneration']))
            and pins['generation']==record['generation']
            and matching_holds(holds['holds'],record['attempt'])
            and record['attempt']['attemptId']==pair['attemptId']
            and all(h.get('pairDigest')==sc.digest(pair) for h in holds['holds']),
            'SOURCE_PAIRED_BACKUP_CHANGED')
    _check_owner_readonly_mount(STATE_PATH.parent)
    sc.need(_exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),STATE_PATH.parent,b'ro'),
            'SOURCE_PAIRED_BACKUP_MOUNT_REQUIRED')
    _private(target,True)
    sc.fields(expected_target,('device','inode'))
    def target_pin():
        row=target.stat(follow_symlinks=False)
        sc.need(all(type(expected_target[k]) is int and 0<=expected_target[k]<2**64 for k in ('device','inode'))
                and (row.st_dev,row.st_ino)==(expected_target['device'],expected_target['inode'])
                and (row.st_uid,row.st_gid)==(os.geteuid(),os.getegid())
                and stat.S_IMODE(row.st_mode)==0o700,
                'SOURCE_PAIRED_BACKUP_TARGET_CHANGED')
    target_pin()
    sc.need(target.is_absolute() and target.resolve()==target
            and (target.stat().st_dev,target.stat().st_ino)!=(STATE_PATH.parent.stat().st_dev,STATE_PATH.parent.stat().st_ino)
            and _exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),target,b'ro' if verify_only else b'rw')
            and bool(os.statvfs(target).f_flag & os.ST_RDONLY)==verify_only,
            'SOURCE_PAIRED_BACKUP_MOUNT_REQUIRED')
    scope={'instance_id':config['instanceId'],'scope_digest':sc.digest(config['scope']),'generation':pins['generation']}
    def phase():
        actual,projection=read_latest_interlock(**scope)
        sc.need(actual==record and projection['interlockDigest']==sc.digest(record)
                and projection['registryDigest']==sc.digest(holds),'SOURCE_PAIRED_BACKUP_PHASE_CHANGED')
        if ordinary is not None:
            sc.need(read_controller_begin(expected_digest=sc.digest(intent))['intent']==intent,
                    'SOURCE_ORDINARY_HANDOVER_CHANGED')
    def checkpoint(domain,view):
        if ordinary is not None:
            actual=domain.protected_pair_begin_readback(pair,actor='owner-release-controller')
            sc.need(all(actual[k]==begin[k] for k in ('receipts','checkpoint','holdSnapshot')),
                    'SOURCE_ORDINARY_HANDOVER_CHANGED')
        sc.need(domain._maintenance_snapshot(view)==holds and
                all(view[k]==pair['checkpoint'][k] for k in ('sourceCursor','sourceRevision','profileDigest')),
                'SOURCE_PAIRED_BACKUP_CHANGED')
        coverage={}
        for role,item in pair['items'].items():
            active=view['states'][key(item['subject'])]['activeAttempt']
            sc.need(active is not None and active.get('pairDigest')==sc.digest(pair),'SOURCE_PAIRED_BACKUP_CHANGED')
            coverage[role]=active['coveredRecordIds']
        return {'checkpoint':{k:view[k] for k in pair['checkpoint']},'holdSnapshot':holds,'coverage':coverage}
    def journal(path):
        return ReleaseEventJournal(path,instance_id=config['instanceId'],scope=config['scope'],
            expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    source=journal(STATE_PATH);dest=target/STATE_PATH.name
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_PAIRED_COMPLETION_WRITER_BUSY')
        phase()
        with _corrective_snapshot_copy(source) as copy:
            domain=staged_domain(copy,root,pins);expected=checkpoint(domain,domain.snapshot())
        if not verify_only and not list(target.iterdir()):
            _stage_registry_snapshot(source,root,pins,target=dest,expected_checkpoint=expected,checkpoint=checkpoint)
        sc.need(set(p.name for p in target.iterdir())=={dest.name},'SOURCE_PAIRED_BACKUP_CHANGED')
        _private(dest)
        with _corrective_snapshot_copy(journal(dest)) as copy:
            domain=staged_domain(copy,root,pins)
            sc.need(checkpoint(domain,domain.snapshot())==expected,'SOURCE_PAIRED_BACKUP_CHANGED')
        fd=os.open(dest,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as stream:
            before=os.fstat(stream.fileno())
            sha=hashlib.sha256()
            while True:
                block=stream.read(1048576)
                if not block:break
                sha.update(block)
            after=os.fstat(stream.fileno())
            sc.need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                    (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
                    'SOURCE_PAIRED_BACKUP_CHANGED')
        phase()
        target_pin()
        result={**expected,'result':'PAIRED_FROZEN_LOCAL_STATE_RESERVE_ONLY' if ordinary is None else 'PAIRED_STAGED_STATE_COPY_ONLY',
                'profileDigest':expected_profile_sha256,'databaseSha256':sha.hexdigest(),
                'databaseBytes':before.st_size}
        if ordinary is not None:result['final']=final
        return result


def complete_frozen_pair(expected_profile_sha256, *, pair, holds, pending, evidence,
                         recorded_at, readback):
    """Owner-controller-only offline close and independently replayed NORMAL.

    The host owns the durable proof, full actual receiver observations and
    physical exclusion. This entrypoint accepts no public request or socket.
    On an uncertain write the host invokes only the RO path first.
    """
    import time
    from .protected_transition import staged_domain, _corrective_snapshot_copy
    from .release_event_journal import ReleaseEventJournal
    from ..r7_registry_reader_mount import _exact_mountinfo
    from ..extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_evidence import paired_completion_params, paired_normal_record

    sc.need(type(readback) is bool)
    config,root,pins=_successor_inputs(expected_profile_sha256)
    sc.need(config['schemaVersion']==3 and config['sourceWrite'].get('latestPin') is True
            and pins['generation']==pending['generation']
            and pins['successorProfileDigest']==pair['checkpoint']['profileDigest'],
            'SOURCE_PAIRED_COMPLETION_PROFILE_CHANGED')
    mode=b'ro' if readback else b'rw'
    sc.need(_exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),STATE_PATH.parent,mode)
            and bool(os.statvfs(STATE_PATH.parent).f_flag & os.ST_RDONLY)==readback,
            'SOURCE_PAIRED_COMPLETION_MOUNT_REQUIRED')
    sc.revision(recorded_at)
    params=paired_completion_params(pending,pair,holds,evidence,now=recorded_at)
    # Time freshness is required for a NEW write. An exact durable original
    # readback can recover after a long interruption without new observations.
    actor='owner-release-controller'
    scope={'instance_id':config['instanceId'],'scope_digest':sc.digest(config['scope']),
           'generation':pins['generation']}
    def phase():
        record,projection=read_latest_interlock(**scope)
        sc.need(record==pending and projection['interlockDigest']==sc.digest(pending)
                and projection['registryDigest']==sc.digest(holds),
                'SOURCE_PAIRED_COMPLETION_PHASE_CHANGED')
    journal=ReleaseEventJournal(STATE_PATH,instance_id=config['instanceId'],scope=config['scope'],
        expected_legacy=pins['legacyWitness'],transition_digest=pins['transitionDigest'])
    def recover(domain):
        actual=domain.protected_complete_pair_readback(pair,params,actor=actor)
        return {'readback':actual,'normal':paired_normal_record(pending,pair,evidence,actual)}
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_PAIRED_COMPLETION_WRITER_BUSY')
        phase()
        if readback:
            with _corrective_snapshot_copy(journal) as copy:
                domain=staged_domain(copy,root,pins)
                view=domain.snapshot()
                _,obs,items=domain._paired_completion_requests(pair,params,actor=actor)
                reqs=obs+domain._paired_close_requests(pair,items,actor=actor)
                # Absence is an explicit, independently replayed outcome,
                # not an exception classifier. Any partial/conflicting
                # receipt or changed hold goes through exact close replay.
                if not any(req['operationId'] in view['operations'] for req in reqs):
                    actual=domain._maintenance_snapshot(view)
                    sc.need(actual==holds and all(view[k]==pair['checkpoint'][k]
                            for k in ('sourceCursor','sourceRevision','profileDigest')),
                            'SOURCE_PAIRED_COMPLETION_CHECKPOINT_CHANGED')
                    witness={'result':'PROTECTED_PAIR_COMPLETION_NOT_APPLIED',
                             'pairDigest':sc.digest(pair),'pendingDigest':sc.digest(pending),
                             'holdSnapshot':actual,'checkpoint':{k:view[k] for k in pair['checkpoint']}}
                    from ..integrations.registry_contracts.maintenance_evidence import paired_recovery_record
                    now=int(time.time())
                    expired=any(now-row['observedAt']>300 for row in evidence['observations'].values())
                    result={'notApplied':witness,'recovery':paired_recovery_record(pending,pair,holds,evidence,witness,now=now)
                            if expired else None}
                else:
                    result=recover(domain)
        else:
            domain=staged_domain(journal,root,pins)
            # Do not retry an already applied operation: exact replay can
            # recover it with original receipts. New writes require full
            # unchanged hold snapshot and fresh independently observed proof.
            view=domain.snapshot()
            if domain._maintenance_snapshot(view)!=holds:
                result=recover(domain)
            else:
                sc.need(recorded_at<=int(time.time()),'SOURCE_PAIRED_COMPLETION_OBSERVATION_TIME')
                paired_completion_params(pending,pair,holds,evidence,now=int(time.time()))
                _,obs,items=domain._paired_completion_requests(pair,params,actor=actor)
                reqs=obs+domain._paired_close_requests(pair,items,actor=actor)
                def verify(req):
                    phase()
                    return req in reqs
                domain._protected_verify=verify
                actual=domain.protected_complete_pair(pair,params,actor=actor,recorded_at=recorded_at)
                sc.need(actual.get('result')=='PROTECTED_PAIR_COMPLETION_READBACK_ONLY',
                        'SOURCE_PAIRED_COMPLETION_OUTCOME_UNKNOWN')
                with journal._db() as db:
                    domain._project(db)
                result=recover(domain)
                sc.need(result['readback']==actual,'SOURCE_PAIRED_COMPLETION_CHANGED')
        phase()
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--action', required=True,
                        choices=('Preview', 'Provision', 'Verify'))
    parser.add_argument('--expected-spec-sha256')
    args = parser.parse_args(argv)
    import json
    output = run(args.action, expected_spec_sha256=args.expected_spec_sha256)
    print(json.dumps(output, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (Denied, OSError, ValueError) as exc:
        print('REGISTRY_BOOTSTRAP_STOP: ' + str(exc), file=sys.stderr)
        sys.exit(1)
