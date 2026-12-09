"""Owner-sealed read-only configuration for the private Registry reader.

The trusted mount selects the release, instance and scope. A legacy profile
uses exact boot/process/socket pins; a managed functional profile binds the
same materials and authenticates each current listener under the owner key.
The successor profile also pins the authenticated semantic Registry service.
"""
import hashlib
import os
import re
from pathlib import Path
import socket
import stat
import uuid

from .core import Denied, canonical, loads_strict
from .integrations.registry.candidate_gateway import GatewayRegistryUnixCandidateRead
from .integrations.registry.owner_pinned_pidfd import _boot_id

MOUNT = Path('/run/r7-registry-reader')
_FILE = 'profile.json'
_MAX_BYTES = 2048
_SEMANTIC_FIELDS = frozenset((
    'semanticFrameKeySha256','semanticGeneration','semanticProfileDigest','semanticInternalActor',
    'policyHistorySha256', 'successorSha256',
))
_FUNCTIONAL_FILES = {_FILE,'functional.json','planner.key'}
_SEMANTIC_FILES = _FUNCTIONAL_FILES | {'semantic-frame.key', 'policy-history.json', 'successor.json'}
_LIVE_PEER_FIELDS = frozenset({
    'registryPidfdInode', 'registryKernelBootId', 'socketDevice', 'socketInode',
})
_FIELDS = frozenset({
    'schemaVersion', 'enabled', 'purpose', 'releaseNonce',
    'gatewaySourceDigest', 'instanceId', 'scopeDigest', 'socketPath',
    'registryUid', 'registryGid', 'registryPidfdInode', 'registryKernelBootId',
    'readerUid', 'readerGid', 'socketDevice', 'socketInode',
})


def _stop(code):
    raise Denied('R7_REGISTRY_MOUNT_' + code)


def _uuid(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value
    except (TypeError, ValueError, AttributeError):
        return False


def _hex(value):
    return (type(value) is str and len(value) == 64 and
            all(c in '0123456789abcdef' for c in value))


def _exact_mountinfo(raw, root, mode):
    """Closed mountinfo parser; no prefix or duplicate mountpoint accepted."""
    if type(raw) is not bytes or not 1 <= len(raw) <= 524288:
        return False
    path = os.fsencode(root)
    matches = []
    for line in raw.splitlines():
        fields = line.split(b' - ', 1)[0].split()
        if len(fields) >= 6 and fields[4] == path:
            matches.append(fields)
    return len(matches) == 1 and mode in matches[0][5].split(b',')


def _exact_readonly_mountinfo(raw, root):
    return _exact_mountinfo(raw,root,b'ro')


def _check_owner_readonly_mount(root):
    """Exactly one owner-installed, read-only mount at the reviewed path.

    `statvfs` alone is not sufficient: a read-only root filesystem does not
    prove the owner installed a *dedicated* Registry activation mount.
    Source-only test fixtures replace this proc view with exact test rows.
    """
    try:
        raw = Path('/proc/self/mountinfo').read_bytes()
        if (not _exact_readonly_mountinfo(raw, root)
                or not os.statvfs(root).f_flag & getattr(os, 'ST_RDONLY', 1)):
            _stop('READONLY_REQUIRED')
    except Denied:
        raise
    except (OSError, OverflowError, ValueError):
        _stop('MOUNTINFO_UNAVAILABLE')



def inspect_bootstrap_empty_profile_target(root=Path('/target'), *, resume_identity=None):
    """RO root identity; nonempty only for a retained preparation plan.

    The caller must pass the original durable prepared-root pin. The actual
    material writer still verifies every existing byte/pending prefix before
    modifying the target. Final/state/reserve roots keep the empty contract.
    """
    from .integrations.registry_contracts import semantic_contract as sc
    _check_owner_readonly_mount(root)
    sc.need(root.is_absolute() and root.resolve()==root,
            'R7_REGISTRY_BOOTSTRAP_MATERIAL_MOUNT')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        row=os.fstat(fd)
        identity={'device':row.st_dev,'inode':row.st_ino}
        sc.need((row.st_uid,row.st_gid)==(os.geteuid(),os.getegid())
                and stat.S_IMODE(row.st_mode)==0o700
                and (not os.listdir(fd) if resume_identity is None else (
                    type(resume_identity) is dict and set(resume_identity)==set(identity)
                    and all(type(v) is int for v in resume_identity.values())
                    and identity==resume_identity)),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_TARGET_NOT_FRESH')
        after=root.stat(follow_symlinks=False)
        sc.need((row.st_dev,row.st_ino)==(after.st_dev,after.st_ino),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_MOUNT')
        return {'device':row.st_dev,'inode':row.st_ino}
    finally:os.close(fd)


def _bootstrap_material_bytes(dirfd, name, maximum, *, empty=False):
    """Read one bounded, private regular file without following aliases."""
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=dirfd)
    with os.fdopen(fd,'rb') as stream:
        row=os.fstat(stream.fileno())
        if (not stat.S_ISREG(row.st_mode) or row.st_uid!=os.geteuid()
                or row.st_gid!=os.getegid() or row.st_nlink!=1
                or stat.S_IMODE(row.st_mode)!=0o600
                or not int(not empty)<=row.st_size<=maximum):
            _stop('BOOTSTRAP_MATERIAL_FILE')
        raw=stream.read(maximum+1)
        after=os.fstat(stream.fileno())
        if (len(raw)!=row.st_size or
            (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=
            (row.st_dev,row.st_ino,row.st_size,row.st_mtime_ns,row.st_ctime_ns)):
            _stop('BOOTSTRAP_MATERIAL_FILE_CHANGED')
        return raw


def _seal_bootstrap_material(source, target, limits, source_pins, replacements, *, verify_only, expected_target, enrollment_evidence=None, enrollment_additions=None):
    """Copy exact inactive profile material; return only file digests.

    Fixed role callers supply the allowlist and final projected files.
    The host independently fences holders and owns the same durable intent.
    Prepared material remains RO; only a separate pre-owned target may be
    written. An interrupted prefix of our exact pending file can resume;
    unrelated files, changed bytes and aliases never get overwritten.
    """
    from .integrations.registry_contracts import semantic_contract as sc
    sc.need(type(verify_only) is bool and type(limits) is dict and type(replacements) is dict
            and 0<len(limits)<=32 and set(replacements)<=set(limits) and set(source_pins)==set(limits)
            and all(re.fullmatch(r'[a-z0-9._-]{1,128}',n) and not n.startswith('.')
                    for n in limits),'R7_REGISTRY_BOOTSTRAP_MATERIAL_SCOPE')
    _check_owner_readonly_mount(source)
    additions=set()
    roots=(source,target)
    if enrollment_evidence is not None:
        fixed={'enrollment-review.json','enrollment-evidence.json','enrollment-owner-review.json',
               'enrollment-main.bundle'}
        mapping={n:n for n in fixed} if enrollment_additions is None else enrollment_additions
        sc.need(type(mapping) is dict and len(mapping)==len(fixed) and set(mapping.values())==fixed,
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_SCOPE')
        additions=set(mapping)
        sc.need(additions<=set(limits) and not additions&set(replacements),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_SCOPE')
        _check_owner_readonly_mount(enrollment_evidence)
        roots+=(enrollment_evidence,)
    mode=b'ro' if verify_only else b'rw'
    sc.need(_exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),target,mode)
            and bool(os.statvfs(target).f_flag & os.ST_RDONLY)==verify_only,
            'R7_REGISTRY_BOOTSTRAP_MATERIAL_MOUNT')
    fds=[]
    try:
        for root in roots:
            sc.need(root.is_absolute() and root.resolve()==root,
                    'R7_REGISTRY_BOOTSTRAP_MATERIAL_MOUNT')
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            fds.append(fd)
            row=os.fstat(fd)
            sc.need((row.st_uid,row.st_gid)==(os.geteuid(),os.getegid())
                    and stat.S_IMODE(row.st_mode)==0o700,
                    'R7_REGISTRY_BOOTSTRAP_MATERIAL_DIRECTORY')
        src,dst=fds[:2]
        def ident(row):return row.st_dev,row.st_ino
        sc.need(len({ident(os.fstat(fd)) for fd in fds})==len(fds),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_ALIAS')
        sc.fields(expected_target,('device','inode'))
        sc.need(all(type(expected_target[k]) is int and 0<=expected_target[k]<2**64
                    for k in ('device','inode'))
                and ident(os.fstat(dst))==(expected_target['device'],expected_target['inode']),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_TARGET_CHANGED')
        def source_files():
            return (set(os.listdir(src))==set(limits)-additions
                    and (not additions or set(os.listdir(fds[2]))==set(mapping.values())))
        def source_file(n):
            return _bootstrap_material_bytes(fds[2] if n in additions else src,
                                             mapping[n] if n in additions else n,limits[n])
        sc.need(source_files(),'R7_REGISTRY_BOOTSTRAP_MATERIAL_FILES')
        original={n:source_file(n) for n in limits}
        sc.need(all(hashlib.sha256(raw).hexdigest()==source_pins[n] for n,raw in original.items()),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_SOURCE_CHANGED')
        expected={**original,**replacements}
        sc.need(all(type(raw) is bytes and 0<len(raw)<=limits[n] for n,raw in expected.items()),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_FILES')
        pending={n:'.'+n+'.pending' for n in limits}
        existing=set(os.listdir(dst))
        sc.need(existing<=set(limits)|set(pending.values()),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_FILES')
        # Validate the ENTIRE target before writing any missing file.
        partial={}
        for name,raw in expected.items():
            temp=pending[name]
            if name in existing:
                sc.need(temp not in existing and _bootstrap_material_bytes(dst,name,limits[name])==raw,
                        'R7_REGISTRY_BOOTSTRAP_MATERIAL_CHANGED')
            elif temp in existing:
                part=_bootstrap_material_bytes(dst,temp,limits[name],empty=True)
                sc.need(raw.startswith(part),'R7_REGISTRY_BOOTSTRAP_MATERIAL_CHANGED')
                partial[name]=len(part)
        if verify_only:
            sc.need(existing==set(limits),'R7_REGISTRY_BOOTSTRAP_MATERIAL_INCOMPLETE')
        else:
            for name,raw in expected.items():
                if name in existing:continue
                temp=pending[name]
                flags=os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC
                flags|=os.O_APPEND if name in partial else os.O_CREAT|os.O_EXCL
                fd=os.open(temp,flags,0o600,dir_fd=dst)
                with os.fdopen(fd,'ab' if name in partial else 'wb') as stream:
                    sc.need(os.fstat(stream.fileno()).st_size==partial.get(name,0),
                            'R7_REGISTRY_BOOTSTRAP_MATERIAL_CHANGED')
                    stream.write(raw[partial.get(name,0):])
                    stream.flush();os.fsync(stream.fileno())
                sc.need(_bootstrap_material_bytes(dst,temp,limits[name])==raw
                        and name not in os.listdir(dst),'R7_REGISTRY_BOOTSTRAP_MATERIAL_CHANGED')
                os.replace(temp,name,src_dir_fd=dst,dst_dir_fd=dst)
            os.fsync(dst)
        sc.need(set(os.listdir(dst))==set(limits) and source_files()
                and all(_bootstrap_material_bytes(dst,n,limits[n])==raw for n,raw in expected.items())
                and all(source_file(n)==raw for n,raw in original.items())
                and all(ident(os.fstat(fd))==ident(root.stat(follow_symlinks=False))
                        for root,fd in zip(roots,fds)),
                'R7_REGISTRY_BOOTSTRAP_MATERIAL_CHANGED')
        return {n:hashlib.sha256(raw).hexdigest() for n,raw in expected.items()}
    finally:
        for fd in fds:os.close(fd)



def load_owner_registry_reader(*, expected_release_nonce,
                               expected_source_digest, root=MOUNT):
    """Only a reviewed, mount-sealed Registry READ profile may bind R7.

    Absence means disabled. Root override is for offline test source ONLY;
    server.main() must call this with the fixed default root. All guards run
    before returning a transport; no automatic grant or WRITE is created.
    """
    result = _load_sealed_registry_reader(
        root, expected_release_nonce, expected_source_digest)
    if result is None:
        return None
    reader, _, _ = result
    if reader._peer_key is None:
        reader._check_socket()
    else:
        _check_live_peer(reader)
    return reader


def _load_sealed_registry_reader(root, expected_release_nonce, expected_source_digest, *, historical_boot_id=None):
    """Validate a sealed profile and material without using its socket."""
    if not isinstance(root, Path) or not root.is_absolute():
        _stop('PATH_DENIED')
    if not root.exists() and not root.is_symlink():
        return None
    if (root.is_symlink() or not root.is_dir()
            or os.geteuid() == 0 or os.getegid() == 0):
        _stop('DIRECTORY_DENIED')
    meta = root.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid()
            or stat.S_IMODE(meta.st_mode) != 0o700):
        _stop('DIRECTORY_DENIED')
    try:
        files={p.name for p in root.iterdir()}
        if files not in ({_FILE},_FUNCTIONAL_FILES,_SEMANTIC_FILES):
            _stop('FILES_DENIED')
        # Neither a process running as Gateway UID nor an untrusted Repo actor
        # can rewrite the owner-pinned mount while it is active.
        _check_owner_readonly_mount(root)
        fd = os.open(root / _FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or not 1 <= info.st_size <= _MAX_BYTES):
                _stop('FILE_DENIED')
            raw = stream.read(_MAX_BYTES + 1)
        if len(raw) != info.st_size:
            _stop('FILE_CHANGED')
        value = loads_strict(raw)
        version = value.get('schemaVersion') if type(value) is dict else None
        functional = version in (3,4,5)
        managed = version in (4,5)
        semantic = version == 5
        fields = _FIELDS | {'functionalConfigSha256', 'plannerKeySha256'} if functional else _FIELDS
        if managed:
            fields = fields - _LIVE_PEER_FIELDS
        if semantic:
            fields = fields | _SEMANTIC_FIELDS
        expected_files = _FUNCTIONAL_FILES if functional else {_FILE}
        if semantic:
            expected_files = _SEMANTIC_FILES
        purpose=('registry-functional-successor-v1' if semantic else
                 'registry-functional-local-candidate-v1' if functional else 'registry-candidate-read-v1')
        if (type(value) is not dict or set(value) != fields
                or canonical(value).encode('utf-8') != raw
                or type(value['schemaVersion']) is not int
                or version not in (2,3,4,5)
                or files!=expected_files
                or value['enabled'] is not True
                or value['purpose'] != purpose
                or not _uuid(value['releaseNonce'])
                or value['releaseNonce'] != expected_release_nonce
                or not _hex(value['gatewaySourceDigest'])
                or value['gatewaySourceDigest'] != expected_source_digest
                or not _uuid(value['instanceId'])
                or not _hex(value['scopeDigest'])):
            _stop('PROFILE_DENIED')
        if not managed and (type(value['registryPidfdInode']) is not int
                or not (0 < value['registryPidfdInode'] < 2**64)
                or not _uuid(value['registryKernelBootId'])
                or value['registryKernelBootId'] != (historical_boot_id if historical_boot_id is not None else _boot_id())):
            _stop('PROFILE_DENIED')
        if functional:
            from .integrations.github.gateway.functional_review_runtime import FunctionalRegistryConfiguration
            from .integrations.registry.read_contract import private_planner_key
            if not _hex(value['functionalConfigSha256']) or not _hex(value['plannerKeySha256']):
                _stop('FUNCTIONAL_PIN_DENIED')
            parsed = _read_pinned_json(root/'functional.json', value['functionalConfigSha256'],
                                       max_bytes=65536, label='FUNCTIONAL')
            key=private_planner_key(root/'planner.key',value['plannerKeySha256'])
        if managed:
            peer = {'peer_key': key}
        else:
            peer = {
                'registry_pidfd_inode': value['registryPidfdInode'],
                'registry_boot_id': value['registryKernelBootId'],
                'socket_device': value['socketDevice'],
                'socket_inode': value['socketInode'],
            }
        reader = GatewayRegistryUnixCandidateRead(
            socket_path=value['socketPath'],
            instance_id=value['instanceId'], scope_digest=value['scopeDigest'],
            registry_uid=value['registryUid'], registry_gid=value['registryGid'],
            reader_uid=value['readerUid'], reader_gid=value['readerGid'], **peer)
        if functional:
            reader._functional_config = FunctionalRegistryConfiguration(
                parsed, key, scope_digest=value['scopeDigest'], preserve_incumbent=semantic)
            reader._release_nonce=value['releaseNonce']
            reader._gateway_source_digest=value['gatewaySourceDigest']
        if semantic:
            from .extensions.composite_successor import ReviewedHistoryEvidence
            from .extensions.semantic_gateway import GatewayRegistrySemanticTransport
            actor = value['semanticInternalActor']
            if (not all(_hex(value[field]) for field in (
                    'semanticFrameKeySha256', 'semanticGeneration', 'semanticProfileDigest',
                    'policyHistorySha256', 'successorSha256'))
                    or type(actor) is not str
                    or not re.fullmatch(r'[A-Za-z0-9._:-]{1,128}', actor)):
                _stop('SEMANTIC_PIN_DENIED')
            frame_key = private_planner_key(root/'semantic-frame.key', value['semanticFrameKeySha256'])
            reader._semantic_transport = GatewayRegistrySemanticTransport(
                reader, frame_key=frame_key, generation=value['semanticGeneration'], internal_actor=actor)
            reader._semantic_profile_digest = value['semanticProfileDigest']
            history_pin = value['policyHistorySha256']
            history = _read_pinned_json(root/'policy-history.json', history_pin,
                                        max_bytes=65536, label='POLICY_HISTORY')
            reader._policy_history = ReviewedHistoryEvidence(history, expected_digest=history_pin)
            from .extensions.successor_runtime import ProtectedRegistrySuccessor
            composition = _read_pinned_json(root/'successor.json', value['successorSha256'],
                                            max_bytes=262144, label='SUCCESSOR')
            reader._successor_config = ProtectedRegistrySuccessor(
                composition, source_digest=reader._gateway_source_digest)
            reader._successor_config.verify_enrollment_history(reader._policy_history)
        # Verify our mounted identity and current source still match. This is
        # NOT a substitute for the independent owner-host mount/UID audit.
        if (root.lstat().st_ino != meta.st_ino
                or root.lstat().st_dev != meta.st_dev
                ):
            _stop('DIRECTORY_CHANGED')
        _check_owner_readonly_mount(root)
        return reader, value, hashlib.sha256(raw).hexdigest()
    except Denied:
        raise
    except (OSError, ValueError, TypeError, UnicodeError,
            OverflowError, RecursionError):
        _stop('PROFILE_UNAVAILABLE')


def _read_pinned_json(path, expected_digest, *, max_bytes, label):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or not 0 < info.st_size <= max_bytes):
            _stop(label + '_FILE_DENIED')
        raw = stream.read(max_bytes + 1)
    if len(raw) != info.st_size or hashlib.sha256(raw).hexdigest() != expected_digest:
        _stop(label + '_PIN_DENIED')
    value = loads_strict(raw)
    if canonical(value).encode() != raw:
        _stop(label + '_PIN_DENIED')
    return value


def reviewed_registry_reader_mount_digest(*, expected_release_nonce,
                                          expected_source_digest, root=MOUNT, legacy_only=False):
    """Check owner-sealed profile and live pinned socket WITHOUT Registry READ.

    For the existing protected owner Check/Apply controller to call only after
    it has been independently extended to accept TWO exact readonly volumes,
    an owner-chosen reviewed nonce and a source/image binding. This function
    does not create, seal, install or authorize any mount/process/grant.
    """
    result = _load_sealed_registry_reader(
        root, expected_release_nonce, expected_source_digest)
    if result is None:
        _stop('NOT_ENABLED')
    reader, profile, digest = result
    if legacy_only and profile['schemaVersion'] == 5:
        _stop('SUCCESSOR_DELIVERY_REQUIRED')
    _check_live_peer(reader)
    checked = _load_sealed_registry_reader(root, expected_release_nonce, expected_source_digest)
    if checked is None or checked[2] != digest:
        _stop('PROFILE_CHANGED')
    return digest


def reviewed_successor_delivery(*, expected_release_nonce, expected_source_digest,
                                expected_interlock_digest, incumbent_core=None, scratch_root=None,
                                root=MOUNT, running_source=False):
    """Read both packages' exact delivery pins and optionally preview the clone."""
    result = _load_sealed_registry_reader(root, expected_release_nonce, expected_source_digest)
    if result is None or result[1]['schemaVersion'] != 5:
        _stop('SUCCESSOR_PROFILE_REQUIRED')
    reader, _, digest = result
    _check_live_peer(reader)
    receipt = reader._successor_config.checked_delivery(
        reader, expected_interlock_digest=expected_interlock_digest,
        incumbent_core=incumbent_core, scratch_root=scratch_root, running_source=running_source)
    if reviewed_registry_reader_mount_digest(
            expected_release_nonce=expected_release_nonce, expected_source_digest=expected_source_digest,
            root=root) != digest:
        _stop('PROFILE_CHANGED')
    return {**receipt, 'profileDigest':digest}


def reviewed_bootstrap_gateway(*, expected_release_nonce, expected_source_digest,
                               incumbent_nonce, incumbent_source_digest, incumbent_profile_digest,
                               incumbent_core, root=MOUNT,
                               incumbent_root=Path('/run/r7-registry-incumbent-reader'),ordinary=False,delivery_proof=None,check_handoff=None,history_capture=None):
    """Inspect two sealed profiles and the existing companion, without a listener.

    Both bootstrap and ordinary successor controllers use this pre-effect
    comparison. The target is preliminary material, not a phase-bound
    receiver or permission to start. The host pins both package identities.
    """
    from .integrations.registry_contracts import semantic_contract as sc
    from .extensions.composite_preservation import inspect_staged_successor

    current = _load_sealed_registry_reader(incumbent_root, incumbent_nonce, incumbent_source_digest)
    target = _load_sealed_registry_reader(root, expected_release_nonce, expected_source_digest)
    sc.need(current is not None and target is not None and current[2]==incumbent_profile_digest
            and current[1]['schemaVersion']==target[1]['schemaVersion']==5,
            'R7_REGISTRY_BOOTSTRAP_PROFILE_CHANGED')
    old, candidate = current[1],target[1]
    old_composition=sc.loads_strict(current[0]._successor_config._raw)
    composition=sc.loads_strict(target[0]._successor_config._raw)
    sc.need(type(ordinary) is bool
            and old_composition['schemaVersion']==composition['schemaVersion']==(3 if ordinary else 2)
            and (ordinary or (old_composition['frozenHandoff'] is None and composition['frozenHandoff'] is None))
            and (old_composition['transition'] is False or (ordinary and 'enrollmentEdge' in old_composition))
            and composition=={**old_composition,'companionDigest':composition['companionDigest'],
                              'transition':False}
            and candidate=={**old,'releaseNonce':expected_release_nonce,
                'gatewaySourceDigest':expected_source_digest,'plannerKeySha256':candidate['plannerKeySha256'],
                'semanticFrameKeySha256':candidate['semanticFrameKeySha256'],
                'successorSha256':sc.digest(composition)}
            and expected_release_nonce!=incumbent_nonce and expected_source_digest!=incumbent_source_digest
            and len({candidate['plannerKeySha256'],candidate['semanticFrameKeySha256'],
                     old['plannerKeySha256'],old['semanticFrameKeySha256']})==4,
            'R7_REGISTRY_BOOTSTRAP_PROFILE_CHANGED')
    _check_owner_readonly_mount(Path(incumbent_core).parent.parent)
    projection={};check_history={}
    sc.need(check_handoff is None or ordinary and delivery_proof is None,'SOURCE_CHECK_HANDOFF_INVALID')
    sc.need(not ordinary or delivery_proof is None,'SOURCE_BOOTSTRAP_HISTORY_CONTINUITY_CHANGED')
    def verify_history(db):
        existing=target[0]._policy_history.verify_successor_storage(db,composition['successorDigest'])
        if delivery_proof is not None:
            from .extensions.bootstrap_delivery_history import (verify_delivery_history,
                verify_rebind_delivery_history,verify_postmerge_delivery_history)
            sc.fields(delivery_proof,('review','delivery'))
            version=delivery_proof['review']['schemaVersion']
            verifier=(verify_postmerge_delivery_history if version==5 else
                      verify_rebind_delivery_history if version==4 else verify_delivery_history)
            projection.update(verifier(db,**delivery_proof))
        if history_capture is not None:
            from .extensions.bootstrap_delivery_history import _tip
            sc.need(ordinary and check_handoff is None and type(history_capture) is dict,'SOURCE_CHECK_HANDOFF_INVALID')
            rowid,seq=(x or 0 for x in _tip(db))
            history_capture.update(requestRowid=rowid,eventSeq=seq)
        if check_handoff is not None:
            from .extensions.release_check_approval import verify_check_history,sealed_check_history,CHECK_STATES
            from .extensions.ordinary_handoff_readback import resolve_launch_context
            sc.fields(check_handoff,('job','manifest','intent','owner','actor','authorization'))
            job,m,intent=(check_handoff[k] for k in ('job','manifest','intent'))
            resolve_launch_context(job,m,intent)
            auth=check_handoff['authorization']
            if auth is None:
                rows=db.execute("SELECT DISTINCT policy_version FROM requests WHERE json_extract(payload,'$.params.job.actionId')=?",(job['actionId'],)).fetchall()
                sc.need(len(rows)<=1,'SOURCE_CHECK_HANDOFF_INVALID')
                version=rows[0][0] if rows else 'PRE-ASK'
                if not rows and intent['schemaVersion']==2:
                    # No own rows yet; the exact unchanged policy witness
                    # anchors every independent suffix row to the version
                    # observed by the live Core. Derive only from suffix.
                    versions=db.execute('SELECT DISTINCT policy_version FROM requests WHERE rowid>?',
                        (intent['authorization']['historyPrefix']['requestRowid'],)).fetchall()
                    sc.need(len(versions)<=1,'SOURCE_CHECK_HANDOFF_INVALID')
                    if versions:version=versions[0][0]
                checked=verify_check_history(db,job=job,owner=check_handoff['owner'],actor=check_handoff['actor'],
                    policy_version=version,
                    pre_witness_digest=intent['compatibility']['gateway']['companion']['authorityWitnessDigest'],
                    states=('ABSENT',*CHECK_STATES),attempt_id=intent['authorization']['attemptId'],allow_partial=True,
                    history_prefix=intent['authorization'].get('historyPrefix'))
            else:
                sc.need(auth['job']==job and auth['manifest']==m and auth['owner']==check_handoff['owner']
                        and auth['actor']==check_handoff['actor'],'SOURCE_CHECK_HANDOFF_INVALID')
                checked=sealed_check_history(db,intent,auth)
            check_history.update(checked)
        return existing
    witness=inspect_staged_successor(incumbent_core,expected_digest=composition['companionDigest'],
        verify_history=verify_history,require_empty=False,require_quiescent=True)
    if check_handoff is not None:
        # Only the checked compatibility projection is normalized to the
        # exact proven immutable prefix; the real storage witness remains
        # the full suffix-inclusive witness and is sealed at freeze.
        sc.need(witness['authorityWitnessDigest']==check_history['postWitnessDigest'],
                'SOURCE_CHECK_HANDOFF_HISTORY_CHANGED')
        witness={**witness,'authorityWitnessDigest':check_history['preWitnessDigest']}
    if delivery_proof is not None:
        sc.need(witness['authorityWitnessDigest']==projection['deliveryWitnessDigest'],
                'SOURCE_BOOTSTRAP_HISTORY_CONTINUITY_CHANGED')
    sc.need(_load_sealed_registry_reader(root,expected_release_nonce,expected_source_digest)[2]==target[2]
            and _load_sealed_registry_reader(incumbent_root,incumbent_nonce,incumbent_source_digest)[2]==current[2],
            'R7_REGISTRY_BOOTSTRAP_PROFILE_CHANGED')
    return {**projection,'result':'ORDINARY_GATEWAY_MATERIAL_ONLY' if ordinary else 'BOOTSTRAP_GATEWAY_MATERIAL_ONLY','profileDigest':target[2],
            'sourceDigest':expected_source_digest,'releaseNonce':expected_release_nonce,
            'incumbentProfileDigest':current[2],'companion':witness,
            'binding':{'instanceId':candidate['instanceId'],'scopeDigest':candidate['scopeDigest'],
                'profileDigest':candidate['semanticProfileDigest'],'generation':candidate['semanticGeneration'],
                'internalActor':candidate['semanticInternalActor'],'peerKeyDigest':candidate['plannerKeySha256'],
                'frameKeyDigest':candidate['semanticFrameKeySha256'],'socketPath':candidate['socketPath'],
                'readerUid':candidate['readerUid'],'readerGid':candidate['readerGid'],
                'authorityDigest':composition['successorDigest'],'interlockDigest':composition['interlockDigest']}}



def prepare_ordinary_gateway_material(*, incumbent_nonce, incumbent_source_digest,
        incumbent_profile_digest, registry_profile, registry_profile_digest, new_source_digest,
        nonce, peer_key_digest, frame_key_digest, companion_digest, incumbent_core,
        normal, verify_only, expected_target, root=MOUNT, target=Path('/target'),
        key_root=Path('/run/fortis-registry-next-keys')):
    """Produce the ordinary preliminary seal consumed by reviewed_bootstrap_gateway.

    The current peer/profile and independently reviewed companion must match.
    Only private new keys and profile files are written to the exact inactive
    target; the original profiles, Core and NORMAL publication remain RO.
    Host holder fencing and owner approval remain the controller's boundary.
    """
    from .extensions.successor_runtime import _project_retained_profiles
    from .extensions.composite_preservation import inspect_staged_successor
    from .extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations
    from .integrations.registry_contracts import semantic_contract as sc
    from .integrations.registry_contracts.maintenance_contract import validate_record
    from .integrations.registry.read_contract import private_planner_key
    loaded=_load_sealed_registry_reader(root,incumbent_nonce,incumbent_source_digest)
    sc.need(loaded is not None and loaded[2]==incumbent_profile_digest,
            'R7_REGISTRY_ORDINARY_PREPARE_SOURCE_CHANGED')
    reader,profile,_=loaded
    composition=sc.loads_strict(reader._successor_config._raw)
    normal=validate_record(normal)
    _check_owner_readonly_mount(Path(incumbent_core).parent.parent)
    _check_owner_readonly_mount(key_root)
    peer=private_planner_key(key_root/'planner.key',peer_key_digest)
    frame=private_planner_key(key_root/'semantic-frame.key',frame_key_digest)
    def phase():
        actual,projection=read_latest_interlock(instance_id=profile['instanceId'],
            scope_digest=profile['scopeDigest'],generation=profile['semanticGeneration'])
        sc.need(actual==normal and actual['phase']=='NORMAL' and projection['registryDigest'] is None,
                'R7_REGISTRY_ORDINARY_PREPARE_PHASE_CHANGED')
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'R7_REGISTRY_ORDINARY_PREPARE_BUSY')
        phase()
        witness=inspect_staged_successor(incumbent_core,expected_digest=companion_digest,
            verify_history=lambda db:reader._policy_history.verify_successor_storage(db,composition['successorDigest']),
            require_empty=False,require_quiescent=True)
        projected=_project_retained_profiles(profile,registry_profile,composition,
            expected_gateway_digest=incumbent_profile_digest,expected_registry_digest=registry_profile_digest,
            expected_gateway_source_digest=incumbent_source_digest,new_source_digest=new_source_digest,
            nonce=nonce,peer_key_digest=peer_key_digest,frame_key_digest=frame_key_digest,staged=True)
        # Re-pin the current companion, not its historical bootstrap count.
        projected['successor']['companionDigest']=witness['companionDigest']
        projected['gateway']['successorSha256']=sc.digest(projected['successor'])
        limits={'profile.json':_MAX_BYTES,'functional.json':65536,'planner.key':32,
                'semantic-frame.key':32,'policy-history.json':65536,'successor.json':262144}
        pins={'profile.json':incumbent_profile_digest,'functional.json':profile['functionalConfigSha256'],
              'planner.key':profile['plannerKeySha256'],'semantic-frame.key':profile['semanticFrameKeySha256'],
              'policy-history.json':profile['policyHistorySha256'],'successor.json':profile['successorSha256']}
        hashes=_seal_bootstrap_material(root,target,limits,pins,
            {'profile.json':sc.canonical(projected['gateway']).encode(),
             'successor.json':sc.canonical(projected['successor']).encode(),
             'planner.key':peer,'semantic-frame.key':frame},
            verify_only=verify_only,expected_target=expected_target)
        sc.need(inspect_staged_successor(incumbent_core,expected_digest=companion_digest,
            verify_history=lambda db:reader._policy_history.verify_successor_storage(db,composition['successorDigest']),
            require_empty=False,require_quiescent=True)==witness,'R7_REGISTRY_ORDINARY_PREPARE_SOURCE_CHANGED')
        phase()
    return {'result':'ORDINARY_GATEWAY_PREPARED_ONLY','profileDigest':hashes['profile.json'],
            'registryProfileDigest':sc.digest(projected['registry']),'companion':witness,
            'fileHashes':hashes,'deploymentAuthorized':False}



def preview_expanding_gateway_authority(*, incumbent_nonce, incumbent_source_digest,
        incumbent_profile_digest, incumbent_admission, enrollment, new_source_digest,
        incumbent_core, normal, root=MOUNT, machine_adoption=None):
    """Protected, passive premerge readback of the exact installed authority.

    The supplied admission is a complete preimage of the actual authority
    digest, not a proposed baseline. No scratch install or policy update.
    """
    import sqlite3
    from contextlib import closing
    from .extensions.composite_authority import ContextEnrollment,project_enrollment_review_authority
    from .extensions.semantic_enrollment import SemanticEnrollment
    from .extensions.composite_preservation import inspect_companion
    from .extensions.maintenance_interlock_reader import read_latest_interlock,InterlockReservations
    from .integrations.registry_contracts import semantic_contract as sc,maintenance_contract as mc
    from .integrations.registry_contracts.maintenance_seal import require_quiescent_companion
    loaded=_load_sealed_registry_reader(root,incumbent_nonce,incumbent_source_digest)
    sc.need(loaded is not None and loaded[2]==incumbent_profile_digest,
            'R7_REGISTRY_EXPANDING_MATERIAL_CHANGED')
    reader,profile,_=loaded
    old=sc.loads_strict(reader._successor_config._raw)
    expanded='enrollmentEdge' in old
    sc.need(old['schemaVersion']==3 and (expanded or old['transition'] is False),
            'R7_REGISTRY_EXPANDING_MATERIAL_CHANGED')
    adoption=None
    if machine_adoption is not None:
        from .powershell_owner_mount import ReviewedMachineMaterialAdoption
        sc.need(expanded,'MACHINE_POWERSHELL_AUTHORITY_ADOPTION_CHANGED')
        sc.fields(machine_adoption,('record','digest'))
        adoption=ReviewedMachineMaterialAdoption(machine_adoption['record'],
                                                expected_digest=machine_adoption['digest'])
    sc.fields(enrollment,('sourceDigest','semantic','semanticDigest','context','contextDigest'))
    sc.need(enrollment['sourceDigest']==new_source_digest,'R7_REGISTRY_EXPANDING_IMAGE_CHANGED')
    context=ContextEnrollment.from_reviewed_rows(enrollment['context'],source_digest=new_source_digest,
                                                  expected_digest=enrollment['contextDigest'])
    semantic=SemanticEnrollment(enrollment['semantic'],source_digest=new_source_digest,
                                 expected_digest=enrollment['semanticDigest'])
    _check_owner_readonly_mount(Path(incumbent_core).parent.parent)
    def phase():
        record,projection=read_latest_interlock(instance_id=profile['instanceId'],
            scope_digest=profile['scopeDigest'],generation=profile['semanticGeneration'])
        sc.need(record==normal and normal['phase']=='NORMAL' and
                projection==mc.latest_projection(normal,committed=True,registry_digest=None),
                'R7_REGISTRY_EXPANDING_MATERIAL_PHASE_CHANGED')
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'R7_REGISTRY_EXPANDING_MATERIAL_BUSY')
        phase()
        with closing(sqlite3.connect(Path(incumbent_core).absolute().as_uri()+'?mode=ro',uri=True)) as db:
            db.row_factory=sqlite3.Row
            db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            stored=reader._policy_history.verify_successor_storage(db,old['successorDigest'])
            successor=project_enrollment_review_authority(incumbent_admission,
                expected_predecessor_digest=stored['policy']['authorityDigest'],
                previous_context=reader._successor_config.context,previous_semantic=reader._successor_config.semantic,
                enrollment=context,semantic=semantic,
                review={'schemaVersion':3,'ownerPrincipal':old['ownerPrincipal']} if expanded else None,
                machine_adoption=adoption)
            witness={**stored,'choicesDigest':sc.digest(incumbent_admission['choices'])}
            companion=inspect_companion(db);require_quiescent_companion(companion)
        phase()
    return {'result':'EXPANDING_GATEWAY_REVIEW_ONLY','authorityWitness':witness,
        'companionDigest':sc.digest(companion),'enrollment':{**enrollment,'authorityDigest':sc.digest(successor)},
        'predecessorAuthorityDigest':stored['policy']['authorityDigest'],
        'successorAuthorityDigest':sc.digest(successor),'deploymentAuthorized':False}


def prepare_expanding_gateway_material(*, incumbent_nonce, incumbent_source_digest,
        incumbent_profile_digest, incumbent_registry, incumbent_registry_digest,
        registry_profile, registry_profile_digest, first, review, authority_witness,
        companion_digest, incumbent_core, new_source_digest, verify_only, expected_target,
        root=MOUNT, target=Path('/target'), key_root=Path('/run/fortis-registry-next-keys'), delivery_sync=None,
        machine_adoption=None):
    """Final paired material from the independently fenced original Core.

    No epoch install, start, publication or policy effect. The sealed
    witness carries the reviewed compiled choices digest, while a real RO
    Core read independently verifies every stored component of that witness.
    """
    import sqlite3
    from contextlib import closing
    from .extensions.successor_runtime import ProtectedRegistrySuccessor, _assert_retained_profile_pair
    from .extensions.composite_successor import ReviewedHistoryEvidence, ReviewedHistory
    from .extensions.composite_preservation import inspect_staged_successor
    from .extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations
    from .integrations.registry_contracts import semantic_contract as sc, maintenance_contract as mc
    from .integrations.registry.read_contract import private_planner_key

    auth=first['authorization'];normal=first['normal'];begin=first['begin']
    plan=mc.expanding_phase_plan(normal,auth,first['pair'],begin['receipts'],begin['holdSnapshot'])
    sc.need(plan==first['phasePlan'] and sc.digest(review)==auth['reviewDigest']
            and sc.digest(authority_witness)==auth['authorityWitnessDigest']
            and sc.digest(incumbent_registry)==incumbent_registry_digest
            and sc.digest(registry_profile)==registry_profile_digest,
            'R7_REGISTRY_EXPANDING_MATERIAL_CHANGED')
    sync_mode=auth['schemaVersion'] in (2,3)
    sc.need(sync_mode==(delivery_sync is not None),'R7_REGISTRY_EXPANDING_AUTHORITY_CHANGED')
    if sync_mode:
        from .extensions.bootstrap_delivery_history import verify_enrollment_delivery,enrollment_sync_binding
        binding=delivery_sync['binding']
        sc.need(enrollment_sync_binding(binding)==(review['schemaVersion']>=2),'R7_REGISTRY_EXPANDING_AUTHORITY_CHANGED')
        sc.need(all(binding[k]==review['proposal'][k] for k in ('number','baseSha','headSha'))
                and binding['mergeSha']==auth['edgeReceipt']['sourceCursor']
                and sc.digest(delivery_sync['witness'])==auth['deliveryWitnessDigest'],
                'R7_REGISTRY_EXPANDING_AUTHORITY_CHANGED')
    loaded=_load_sealed_registry_reader(root,incumbent_nonce,incumbent_source_digest)
    sc.need(loaded is not None and loaded[2]==incumbent_profile_digest,
            'R7_REGISTRY_EXPANDING_MATERIAL_CHANGED')
    reader,profile,_=loaded
    old=sc.loads_strict(reader._successor_config._raw)
    previous=sc.loads_strict(reader._policy_history._raw)
    expanded='enrollmentEdge' in old
    sc.need(old['schemaVersion']==3 and (expanded or old['transition'] is False)
            and previous['schemaVersion'] in ((2,3) if expanded else (1,))
            and expanded==(review['schemaVersion']==3)==(auth['schemaVersion']==3)
            and old['successorDigest']==auth['predecessorAuthorityDigest']
            and profile['releaseNonce']!=auth['targetNonce'],
            'R7_REGISTRY_EXPANDING_MATERIAL_CHANGED')
    if expanded:
        sc.need(review['predecessorEdge']==auth['predecessorEdge']==old['enrollmentEdge']
                and review['ownerPrincipal']==old['ownerPrincipal'],
                'R7_REGISTRY_EXPANDING_MATERIAL_CHANGED')
    _assert_retained_profile_pair(profile,incumbent_registry,old)
    pins=registry_profile['semantic'];enrollment=pins['enrollment']
    sc.need(enrollment['sourceDigest']==new_source_digest
            and enrollment['edge']=={'reviewDigest':auth['reviewDigest'],'evidenceDigest':auth['evidenceDigest'],
                'sourceReceipt':auth['edgeReceipt'],'predecessorAuthorityDigest':auth['predecessorAuthorityDigest']}
            and registry_profile==mc.staged_registry_profile({**incumbent_registry,
                'semantic':{**incumbent_registry['semantic'],'enrollment':enrollment,
                    'peerKeyDigest':pins['peerKeyDigest'],'frameKeyDigest':pins['frameKeyDigest']},
                'sourceWrite':{**incumbent_registry['sourceWrite'],'policyAuthorityDigest':auth['successorAuthorityDigest']}},
                handoff=plan['handoff'],staged_record=plan['records'][-1]),
            'R7_REGISTRY_EXPANDING_MATERIAL_CHANGED')
    old_context=reader._successor_config.context.metadata()
    old_semantic=reader._successor_config.semantic.metadata()
    if expanded:
        from .extensions.composite_authority import ContextEnrollment, enrollment_addition_coordinates
        from .extensions.semantic_enrollment import SemanticEnrollment
        context=ContextEnrollment.from_reviewed_rows(enrollment['context'],source_digest=new_source_digest,
                         expected_digest=enrollment['contextDigest'])
        semantic=SemanticEnrollment(enrollment['semantic'],source_digest=new_source_digest,
                         expected_digest=enrollment['semanticDigest'])
        enrollment_addition_coordinates(reader._successor_config.context,reader._successor_config.semantic,
                                        context,semantic,review=review)
    def rows(value):return {sc.canonical(row) for row in value}
    sc.need(rows(old_context['grants'])<=rows(enrollment['context'])
            and rows(old_semantic['grants'])<=rows(enrollment['semantic'])
            and (rows(old_context['grants'])!=rows(enrollment['context'])
                 or rows(old_semantic['grants'])!=rows(enrollment['semantic'])),
            'R7_REGISTRY_EXPANDING_NOT_ADDITIVE')
    identities={row['actor'] for row in old_semantic['grants']}
    sc.need(all(row['actor'] in identities for row in enrollment['semantic'])
            and all(row['parent'][0] in identities and row['child'][0] in identities for row in enrollment['context']),
            'R7_REGISTRY_EXPANDING_IDENTITY_CHANGED')
    _check_owner_readonly_mount(Path(incumbent_core).parent.parent)
    _check_owner_readonly_mount(key_root)
    peer=private_planner_key(key_root/'planner.key',pins['peerKeyDigest'])
    frame=private_planner_key(key_root/'semantic-frame.key',pins['frameKeyDigest'])
    sc.need(len({pins['peerKeyDigest'],pins['frameKeyDigest'],profile['plannerKeySha256'],
                profile['semanticFrameKeySha256']})==4,'R7_REGISTRY_EXPANDING_MATERIAL_CHANGED')
    def phase():
        actual,projection=read_latest_interlock(instance_id=profile['instanceId'],
            scope_digest=profile['scopeDigest'],generation=profile['semanticGeneration'])
        allowed=(actual==normal and projection==mc.latest_projection(normal,committed=True,registry_digest=None))
        if verify_only and actual in plan['records'][:-1]:
            allowed=projection==mc.latest_projection(actual,committed=True,registry_digest=plan['registryDigest'])
        sc.need(allowed,'R7_REGISTRY_EXPANDING_MATERIAL_PHASE_CHANGED')
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'R7_REGISTRY_EXPANDING_MATERIAL_BUSY')
        phase()
        with closing(sqlite3.connect(Path(incumbent_core).absolute().as_uri()+'?mode=ro',uri=True)) as db:
            db.row_factory=sqlite3.Row
            db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            stored=reader._policy_history.verify_successor_storage(db,old['successorDigest'])
            delivery_witness=authority_witness
            if sync_mode:
                delivery_witness=verify_enrollment_delivery(db,reviewed=authority_witness,
                    binding=binding,expected=delivery_sync)['witness']
            sc.need(stored=={k:v for k,v in delivery_witness.items() if k!='choicesDigest'},
                    'R7_REGISTRY_EXPANDING_AUTHORITY_CHANGED')
            history={'schemaVersion':3 if expanded else 2,'witness':delivery_witness,
                'policyEvents':ReviewedHistory._policy_prefix(db,stored['policy']['revision']),
                'legacyDigest':db.execute('SELECT legacy_digest FROM owner_local_policy_v2_meta').fetchone()[0],
                'enrollmentAddition':{'previousHistory':previous,'previousHistoryDigest':sc.digest(previous),
                    'previousContext':old_context,'previousContextDigest':old['contextDigest'],
                    'previousSemantic':old_semantic,'previousSemanticDigest':old['semanticDigest'],
                    'review':review,'reviewDigest':auth['reviewDigest'],
                    **({'reviewedWitness':authority_witness,'deliverySync':delivery_sync} if sync_mode else {}),
                    **({'machineMaterialAdoption':machine_adoption} if machine_adoption is not None else {})}}
        evidence=ReviewedHistoryEvidence(history,expected_digest=sc.digest(history))
        witness=inspect_staged_successor(incumbent_core,expected_digest=companion_digest,
            verify_history=evidence.verify_incumbent_storage,require_empty=False,require_quiescent=True)
        successor={**old,'schemaVersion':3,'transition':True,'latestPin':True,
            'retainedEnrollmentSourceDigest':new_source_digest,'enrollmentEdge':enrollment['edge'],
            'context':enrollment['context'],'contextDigest':enrollment['contextDigest'],
            'semantic':enrollment['semantic'],'semanticDigest':enrollment['semanticDigest'],
            'successorDigest':auth['successorAuthorityDigest'],'companionDigest':companion_digest,
            'frozenHandoff':plan['handoff'],'interlockDigest':plan['handoff']['interlockDigest']}
        candidate=ProtectedRegistrySuccessor(successor,source_digest=new_source_digest)
        candidate.verify_enrollment_history(evidence)
        gateway={**profile,'releaseNonce':auth['targetNonce'],'gatewaySourceDigest':new_source_digest,
            'plannerKeySha256':pins['peerKeyDigest'],'semanticFrameKeySha256':pins['frameKeyDigest'],
            'semanticGeneration':auth['targetGeneration'],'policyHistorySha256':sc.digest(history),
            'successorSha256':sc.digest(successor)}
        _assert_retained_profile_pair(gateway,registry_profile,successor)
        limits={'profile.json':_MAX_BYTES,'functional.json':65536,'planner.key':32,
                'semantic-frame.key':32,'policy-history.json':65536,'successor.json':262144}
        source_pins={'profile.json':incumbent_profile_digest,'functional.json':profile['functionalConfigSha256'],
              'planner.key':profile['plannerKeySha256'],'semantic-frame.key':profile['semanticFrameKeySha256'],
              'policy-history.json':profile['policyHistorySha256'],'successor.json':profile['successorSha256']}
        hashes=_seal_bootstrap_material(root,target,limits,source_pins,
            {'profile.json':sc.canonical(gateway).encode(),'successor.json':sc.canonical(successor).encode(),
             'policy-history.json':sc.canonical(history).encode(),'planner.key':peer,'semantic-frame.key':frame},
             verify_only=verify_only,expected_target=expected_target)
        sc.need(inspect_staged_successor(incumbent_core,expected_digest=companion_digest,
            verify_history=evidence.verify_incumbent_storage,require_empty=False,require_quiescent=True)==witness,
            'R7_REGISTRY_EXPANDING_AUTHORITY_CHANGED')
        phase()
    return {'result':'EXPANDING_GATEWAY_FINAL_MATERIAL_ONLY','profileDigest':hashes['profile.json'],
            'registryProfileDigest':registry_profile_digest,'fileHashes':hashes,'companion':witness,
            'deploymentAuthorized':False}

def seal_bootstrap_gateway_material(*, checked, authorization, seed, begin, publication,
                                     registry_profile, verify_only, expected_target, incumbent_core,
                                     root=MOUNT, target=Path('/target'),ordinary=None):
    """Prepare or independently verify only the final Gateway profile volume.

    The preliminary seal and frozen companion are separately checked again;
    keys never leave their private UID's mounts. The phase record is checked
    against both operational RO mounts before any target write and afterwards.
    """
    from .extensions.successor_runtime import project_bootstrap_final_profiles
    from .extensions.composite_preservation import inspect_staged_successor
    from .extensions.maintenance_interlock_reader import read_latest_interlock
    from .integrations.registry_contracts import semantic_contract as sc
    g=checked['gateway']
    loaded=_load_sealed_registry_reader(root,g['releaseNonce'],g['sourceDigest'])
    sc.need(loaded is not None and loaded[2]==g['profileDigest'],
            'R7_REGISTRY_BOOTSTRAP_FINAL_PROFILE_CHANGED')
    reader,profile,_=loaded
    composition=sc.loads_strict(reader._successor_config._raw)
    _check_owner_readonly_mount(Path(incumbent_core).parent.parent)
    expected_companion=g['companion']
    handoff_history=ordinary['check'].get('handoffHistory') if ordinary is not None else None
    def verify_history(db):
        stored=reader._policy_history.verify_successor_storage(db,composition['successorDigest'])
        if handoff_history is not None:
            from .extensions.release_check_approval import sealed_check_history
            sc.need(sealed_check_history(db,ordinary['intent'],handoff_history['authorization'])==handoff_history
                    and handoff_history['preWitnessDigest']==g['companion']['authorityWitnessDigest'],
                    'R7_REGISTRY_ORDINARY_CHECK_HISTORY_CHANGED')
        return stored
    if handoff_history is not None:
        expected_companion={**expected_companion,'authorityWitnessDigest':handoff_history['postWitnessDigest']}
    witness=inspect_staged_successor(incumbent_core,expected_digest=composition['companionDigest'],
        verify_history=verify_history,require_empty=False,require_quiescent=True)
    sc.need(witness==expected_companion,'R7_REGISTRY_BOOTSTRAP_FINAL_PROFILE_CHANGED')
    def phase():
        actual,projection=read_latest_interlock(instance_id=profile['instanceId'],
            scope_digest=profile['scopeDigest'],generation=profile['semanticGeneration'])
        sc.need(actual==publication['record'] and projection['interlockDigest']==publication['digest']
                and projection['registryDigest']==publication['registryDigest'],
                'SOURCE_BOOTSTRAP_FINAL_PUBLICATION_CHANGED')
    phase()
    if ordinary is None:
        final=project_bootstrap_final_profiles(profile,registry_profile,composition,checked=checked,
            authorization=authorization,seed=seed,begin=begin,publication=publication)
    else:
        from .integrations.registry_contracts.maintenance_seal import ordinary_handover
        from .extensions.successor_runtime import _project_prepared_profiles
        from .extensions.maintenance_interlock_reader import read_controller_begin
        sc.fields(ordinary,('intent','check','sourceReceipt','stop'))
        intent=ordinary['intent']
        sc.need(checked==intent['compatibility'] and authorization==intent['authorization']
                and seed==intent['normal'] and expected_target==checked['roots']['gateway']
                and read_controller_begin(expected_digest=sc.digest(intent))['intent']==intent,
                'R7_REGISTRY_ORDINARY_FINAL_PROOF_CHANGED')
        proof=ordinary_handover(intent,begin,ordinary['check'],ordinary['sourceReceipt'],ordinary['stop'],publication)
        final=_project_prepared_profiles(profile,registry_profile,composition,checked=checked,final=proof,ordinary=True)
    limits={'profile.json':_MAX_BYTES,'functional.json':65536,'planner.key':32,
            'semantic-frame.key':32,'policy-history.json':65536,'successor.json':262144}
    pins={'profile.json':g['profileDigest'],'functional.json':profile['functionalConfigSha256'],
          'planner.key':profile['plannerKeySha256'],'semantic-frame.key':profile['semanticFrameKeySha256'],
          'policy-history.json':profile['policyHistorySha256'],'successor.json':profile['successorSha256']}
    hashes=_seal_bootstrap_material(root,target,limits,pins,
        {'profile.json':sc.canonical(final['gateway']).encode(),
         'successor.json':sc.canonical(final['successor']).encode()},verify_only=verify_only,expected_target=expected_target)
    phase()
    if verify_only:
        received=_load_sealed_registry_reader(target,g['releaseNonce'],g['sourceDigest'])
        sc.need(received is not None and received[1]==final['gateway'] and
                received[2]==hashes['profile.json'],'R7_REGISTRY_BOOTSTRAP_FINAL_PROFILE_CHANGED')
    return {'profileDigest':hashes['profile.json'],'registryProfileDigest':sc.digest(final['registry']),
            'generation':final['gateway']['semanticGeneration'],'fileHashes':hashes,
            'handoff':final['successor']['frozenHandoff']}

def _check_live_peer(reader):
    semantic = getattr(reader, '_semantic_transport', None)
    if semantic is not None:
        from .extensions.maintenance_gate import hold_snapshot
        if semantic.profile_digest() != reader._semantic_profile_digest:
            _stop('SEMANTIC_PROFILE_CHANGED')
        hold=hold_snapshot(semantic.maintenance_snapshot())
        if hold['instanceId'] != reader._instance or hold['scopeDigest'] != reader._scope:
            _stop('SEMANTIC_SCOPE_CHANGED')
        return
    initial = reader._check_socket()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect(str(reader._path))
            peer = reader._authenticate_peer(sock)
            if reader._peer(sock) != peer:
                _stop('PEER_CHANGED')
    except Denied:
        raise
    except (OSError, TimeoutError):
        _stop('PEER_UNAVAILABLE')
    reader._check_identity()
    if reader._check_socket() != initial:
        _stop('SOCKET_CHANGED')


# This path is mounted only by the owner recovery preflight. Server startup
# still uses MOUNT and validates the live peer normally.
RETAINED_MOUNT = Path('/run/r7-registry-reader-retained')


def reviewed_registry_return_profile(*, source_nonce, source_profile_digest,
                                     return_nonce, source_digest,
                                     retained_root=RETAINED_MOUNT, return_root=MOUNT, crash_boot_ids=None):
    """Review a new seal against exactly one retained functional release."""
    if retained_root == return_root or source_nonce == return_nonce:
        _stop('RETURN_PROFILE_DENIED')
    old_boot_id = None
    if crash_boot_ids is not None:
        if (type(crash_boot_ids) is not dict or set(crash_boot_ids) != {'previous', 'current'}
                or not all(_uuid(v) for v in crash_boot_ids.values())
                or crash_boot_ids['previous'] == crash_boot_ids['current']
                or crash_boot_ids['current'] != _boot_id()):
            _stop('RETURN_CRASH_BOOT_DENIED')
        old_boot_id = crash_boot_ids['previous']
    retained = _load_sealed_registry_reader(
        retained_root, source_nonce, source_digest, historical_boot_id=old_boot_id)
    replacement = _load_sealed_registry_reader(return_root, return_nonce, source_digest)
    if retained is None or replacement is None:
        _stop('RETURN_PROFILE_DENIED')
    _, old, old_digest = retained
    reader, new, new_digest = replacement
    # Stable identity, source, scope, config bytes and planner key must be
    # unchanged. Only nonce and live process/socket identity may differ.
    peer = {'releaseNonce', 'registryPidfdInode', 'socketDevice', 'socketInode'}
    if old_boot_id is not None:
        peer.add('registryKernelBootId')
    if (old_digest != source_profile_digest or old['schemaVersion'] not in (3, 4)
            or old['schemaVersion'] != new['schemaVersion']
            or {k: v for k, v in old.items() if k not in peer}
            != {k: v for k, v in new.items() if k not in peer}):
        _stop('RETURN_PROFILE_DENIED')
    _check_live_peer(reader)
    # Re-read both sealed projections after exercising the actual peer.
    checked_old = _load_sealed_registry_reader(
        retained_root, source_nonce, source_digest, historical_boot_id=old_boot_id)
    checked_new = _load_sealed_registry_reader(return_root, return_nonce, source_digest)
    if checked_old is None or checked_new is None or checked_old[2] != old_digest or checked_new[2] != new_digest:
        _stop('RETURN_PROFILE_CHANGED')
    return new_digest
