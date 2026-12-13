"""Read-only controller record reader; no host command, writer, or fallback.

Actual owner mount and independently durable latest-pin provider are not
yet provisioned. The caller must bind the reviewed fixed mount in the
protected release composition. Missing or invalid record is a STOP.
"""
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from threading import RLock
import uuid
import hashlib
import hmac
import socket
import struct
import fcntl
import os
from pathlib import Path
import stat

from ..core import Denied, loads_strict
from ..r7_registry_reader_mount import _check_owner_readonly_mount, _exact_mountinfo
from ..integrations.registry_contracts import semantic_contract as sc
from ..integrations.registry_contracts.maintenance_contract import (
    bind_record, bind_startup_handoff, validate_transition, paired_subjects, paired_operation_id, matching_holds,
    latest_startup, hold_snapshot, maintenance_coordinate,
)

MOUNT=Path('/run/r7-maintenance')
LATEST_MOUNT=Path('/run/r7-maintenance-anchor')
_MAX_BYTES=8192


def _read_record(dirfd, *, name='record.json', maximum=_MAX_BYTES):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dirfd)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o444 or not 0<info.st_size<=maximum):
            raise Denied('MAINTENANCE_INTERLOCK_FILE')
        raw=source.read(maximum+1)
        if len(raw)!=info.st_size:
            raise Denied('MAINTENANCE_INTERLOCK_FILE')
    return loads_strict(raw)


def read_owner_interlock(*, instance_id, scope_digest, generation,
                         expected_digest, root=MOUNT):
    try:
        # Root override is for isolated source tests only; actual runtime
        # must use the fixed dedicated read-only mount above.
        if not isinstance(root,Path) or not root.is_absolute() or root.is_symlink():
            raise Denied('MAINTENANCE_INTERLOCK_DIRECTORY')
        _check_owner_readonly_mount(root)
        dirfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            info=os.fstat(dirfd)
            if info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o555:
                raise Denied('MAINTENANCE_INTERLOCK_DIRECTORY')
            record=_read_record(dirfd)
        finally:
            os.close(dirfd)
        return bind_record(record,instance_id=instance_id,scope_digest=scope_digest,
                           generation=generation,expected_digest=expected_digest)
    except Exception:
        raise Denied('MAINTENANCE_STATE_UNKNOWN') from None



def _read_owner_latest(root):
    """Root-owned projection on its own exact read-only mount."""
    if not isinstance(root,Path) or not root.is_absolute() or root.is_symlink():
        raise Denied('MAINTENANCE_LATEST_PIN_DIRECTORY')
    _check_owner_readonly_mount(root)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o555:
            raise Denied('MAINTENANCE_LATEST_PIN_DIRECTORY')
        pin=_read_record(fd)
        current=root.stat(follow_symlinks=False)
        if (info.st_dev,info.st_ino)!=(current.st_dev,current.st_ino):
            raise Denied('MAINTENANCE_LATEST_PIN_DIRECTORY')
        return pin,(info.st_dev,info.st_ino)
    finally:os.close(fd)


def read_latest_interlock(*, instance_id, scope_digest, generation,
                          root=MOUNT, latest_root=LATEST_MOUNT, allow_context_fence=False):
    """Never take an expected digest from the interlock itself.

    A missing, pending, stale, mixed or aliased projection is restrictive.
    The protected controller independently verifies its host anchor and both
    exact mounts before starting/returning a generation.
    """
    from ..integrations.registry_contracts.maintenance_contract import bind_latest_projection
    try:
        latest,identity=_read_owner_latest(latest_root)
        info=root.stat(follow_symlinks=False)
        original=(info.st_dev,info.st_ino)
        fenced='contextFence' in latest
        if original==identity or (fenced and allow_context_fence is not True) or (
                not fenced and latest['state']!='Committed'):
            raise Denied('MAINTENANCE_LATEST_PIN_CHANGED')
        record=read_owner_interlock(instance_id=instance_id,scope_digest=scope_digest,
            generation=generation,expected_digest=latest['interlockDigest'],root=root)
        if fenced:
            from ..integrations.registry_contracts.maintenance_contract import context_fence_projection
            sc.need(latest==context_fence_projection(record,latest['contextFence']),
                    'MAINTENANCE_CONTEXT_FENCE_INVALID')
        else:
            bind_latest_projection(latest,record)
        after=root.stat(follow_symlinks=False)
        if (after.st_dev,after.st_ino)!=original or _read_owner_latest(latest_root)!=(latest,identity):
            raise Denied('MAINTENANCE_LATEST_PIN_CHANGED')
        return record,latest
    except Exception:
        raise Denied('MAINTENANCE_STATE_UNKNOWN') from None


def context_anchor(value,*,record=None,projection=None):
    """Validate the exact original pre-context anchor; never grant an effect."""
    from ..integrations.registry_contracts.maintenance_contract import context_fence_projection,ordinary_pair_intent
    from ..integrations.registry_contracts.maintenance_contract import resolve_launch_context
    sc.fields(value,('context','fence'))
    context,fence=value['context'],value['fence']
    sc.fields(context,('schema','sourceRecordHash','targetSourceSha','targetImageId','targetRegistryImage',
                      'targetNonce','intent','intentDigest','pairDigest','begin','registryDigest','draining',
                      'payload','replacement','nativeRead','preflightBinding','handoffIntentDigest','checkAuthorization')+
              (('driftPredecessor',) if 'driftPredecessor' in context else ()))
    if 'driftPredecessor' in context:
        link=context['driftPredecessor'];sc.fields(link,('priorActionId','priorAttemptId','retirementDigest'))
        sc.uuid_id(link['priorActionId']);sc.uuid_id(link['priorAttemptId']);sc.hex_id(link['retirementDigest'],64)
        sc.need(context['replacement'] is None,'MAINTENANCE_CONTEXT_FENCE_INVALID')
    intent=context['intent'];normal=intent['normal'];auth=context['checkAuthorization']
    sc.fields(auth,('job','manifest','owner','actor','approvalId','admissionDigest','decisionDigest','handoffProof')+
              (('effectProof',) if 'effectProof' in auth else ()))
    resolved=resolve_launch_context(auth['job'],auth['manifest'],intent)
    pending=context_fence_projection(normal,fence)
    sc.need(context['schema']=='fortis-successor-maintenance-check-v2'
            and context['sourceRecordHash'].lower()==resolved['sourceRecordDigest']
            and context['targetNonce']==resolved['targetNonce']
            and context['targetSourceSha']==auth['job']['sourceSha']
            and context['targetImageId']=='sha256:'+intent['compatibility']['artifacts']['gateway']
            and context['targetRegistryImage']=='sha256:'+intent['compatibility']['artifacts']['registry']
            and sc.digest(context)==fence['contextDigest']
            and context['handoffIntentDigest']==context['intentDigest']==resolved['intentDigest']==fence['intentDigest']
            and context['pairDigest']==resolved['pairDigest']==fence['pairDigest']
            and all(context[k] is None for k in ('begin','registryDigest','draining','payload'))
            and all(auth[k]==fence[k] for k in ('approvalId','admissionDigest','decisionDigest','owner','actor'))
            and all(auth['job'][k]==fence[k] for k in ('releaseId','actionId'))
            and sc.digest(auth['job'])==fence['jobDigest']
            and fence['schemaVersion']==(2 if 'effectProof' in auth else 1)
            and all(auth.get('effectProof',auth['handoffProof'])['claims'][k]==fence[k] for k in ('issuedAt','expiresAt'))
            and (record is None or record==normal)
            and (projection is None or projection==pending),'MAINTENANCE_CONTEXT_FENCE_INVALID')
    return value


def retired_anchor_begin(fd,link,normal):
    # Local, exact root-owned evidence. The active begin remains revoked
    # until the fresh authorized projection replaces it. No Registry call.
    from ..integrations.registry_contracts import maintenance_contract as mc
    sc.fields(link,('priorActionId','priorAttemptId','retirementDigest'))
    sc.uuid_id(link['priorActionId']);ident=link['priorAttemptId'];sc.uuid_id(ident)
    sc.hex_id(link['retirementDigest'],64)
    retired=_read_record(fd,name='retired-anchor-'+ident+'.json',maximum=262144)
    sc.fields(retired,('markerDigest','beginDigest','contextDigest')+
              (('contextAttemptId',) if 'contextAttemptId' in retired else ()))
    sc.need(retired['markerDigest']==link['retirementDigest'],'MAINTENANCE_CONTEXT_FENCE_INVALID')
    begin=_read_record(fd,name='begin-retired-'+ident+'.json',maximum=65536)
    previous=mc.controller_begin_projection(begin)
    sc.need(sc.digest(begin)==retired['beginDigest'] and previous['revoked'] is True
            and previous['intent']['authorization']['attemptId']==ident
            and previous['intent']['normal']==normal
            and previous['checkAuthorization']['job']['actionId']==link['priorActionId'],
            'MAINTENANCE_CONTEXT_FENCE_INVALID')
    if 'contextAttemptId' in retired:
        sc.need(retired['contextAttemptId']!=ident and retired['contextDigest'] is not None,
                'MAINTENANCE_CONTEXT_FENCE_INVALID')
    if retired['contextDigest'] is not None:
        context_ident=retired.get('contextAttemptId',ident);sc.uuid_id(context_ident)
        original=_read_record(fd,name='context-retired-'+context_ident+'.json',maximum=262144)
        context=context_anchor(original)['context']
        sc.need(sc.digest(original)==retired['contextDigest']
                and context['intent']['authorization']['attemptId']==context_ident
                and context['intent']['normal']==normal
                and (context_ident!=ident or context['intent']==previous['intent']),
                'MAINTENANCE_CONTEXT_FENCE_INVALID')
    return previous


def read_context_anchor(*,root=LATEST_MOUNT,record=None,projection=None):
    _check_owner_readonly_mount(root)
    sc.need(root.resolve()==root,'MAINTENANCE_CONTEXT_FENCE_INVALID')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        sc.need(info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o555,'MAINTENANCE_CONTEXT_FENCE_INVALID')
        value=context_anchor(_read_record(fd,name='context.json',maximum=262144),record=record,projection=projection)
        context=value['context']
        if 'driftPredecessor' in context:
            previous=retired_anchor_begin(fd,context['driftPredecessor'],context['intent']['normal'])
            sc.need(_read_record(fd,name='begin.json',maximum=65536)==previous,
                    'MAINTENANCE_CONTEXT_FENCE_INVALID')
        current=root.stat(follow_symlinks=False)
        sc.need((current.st_dev,current.st_ino)==(info.st_dev,info.st_ino),'MAINTENANCE_CONTEXT_FENCE_INVALID')
        return context_anchor(value,record=record,projection=projection)
    finally:os.close(fd)


def read_controller_begin(*, expected_digest=None, root=LATEST_MOUNT):
    """Read the fixed root-owned intent, never a path or proof from a frame."""
    from ..integrations.registry_contracts import semantic_contract as sc
    from ..integrations.registry_contracts.maintenance_contract import controller_begin_projection
    if expected_digest is not None:sc.hex_id(expected_digest,64)
    _check_owner_readonly_mount(root)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        sc.need(info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o555,
                'MAINTENANCE_CONTROLLER_BEGIN_MOUNT_REQUIRED')
        projection=controller_begin_projection(_read_record(fd,name='begin.json',maximum=65536))
        sc.need((expected_digest is None or sc.digest(projection['intent'])==expected_digest)
                and (info.st_dev,info.st_ino)==(root.stat().st_dev,root.stat().st_ino),
                'MAINTENANCE_CONTROLLER_BEGIN_CHANGED')
        return projection
    finally:os.close(fd)


class InterlockReservations:
    """Shared process reservations on the controller's stable mount inode.

    The directory is never exchanged while any participant uses it. The
    controller atomically replaces record.json under the existing host
    controller lock, then checks this inode from its isolated inspector.
    """

    def __init__(self, root=MOUNT):
        if not isinstance(root,Path) or not root.is_absolute():
            raise Denied('MAINTENANCE_INTERLOCK_DIRECTORY')
        self.root=root

    @contextmanager
    def _lock(self, mode, *, busy=False):
        descriptor=None
        try:
            _check_owner_readonly_mount(self.root)
            descriptor=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            directory=os.fstat(descriptor)
            if directory.st_uid!=0 or stat.S_IMODE(directory.st_mode)!=0o555:
                raise Denied('MAINTENANCE_INTERLOCK_DIRECTORY')
            try:
                fcntl.flock(descriptor,mode|fcntl.LOCK_NB)
            except BlockingIOError:
                if not busy:
                    raise Denied('RELEASE_MAINTENANCE') from None
                acquired=False
            else:
                acquired=True
            current=self.root.stat(follow_symlinks=False)
            if (current.st_dev,current.st_ino)!=(directory.st_dev,directory.st_ino):
                raise Denied('MAINTENANCE_INTERLOCK_DIRECTORY')
        except OSError:
            if descriptor is not None:
                os.close(descriptor)
            raise Denied('MAINTENANCE_STATE_UNKNOWN') from None
        except BaseException:
            if descriptor is not None:
                os.close(descriptor)
            raise
        try:
            yield acquired
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def reserve(self):
        return self._lock(fcntl.LOCK_SH)

    @contextmanager
    def exclusive(self):
        """Hold a quiescent inode for the complete controller inspection."""
        with self._lock(fcntl.LOCK_EX,busy=True) as acquired:
            yield acquired

    def drained(self):
        with self.exclusive() as acquired:
            return acquired


@dataclass(frozen=True)
class Coordinate:
    service: str
    operation: str

    def __post_init__(self):
        maintenance_coordinate(self.service,self.operation)


@dataclass(frozen=True)
class Reservation:
    ident: str
    coordinate: Coordinate | None


class MaintenanceGate:
    def __init__(self, *, instance_id, scope_digest, generation, read_interlock,
                 read_holds, shared_reservations=None, read_latest=None):
        sc.uuid_id(instance_id)
        sc.hex_id(scope_digest,64)
        sc.hex_id(generation,64)
        sc.need(callable(read_interlock) and callable(read_holds)
                and (read_latest is None or callable(read_latest)))
        self.instance_id,self.scope_digest,self.generation=instance_id,scope_digest,generation
        self._interlock,self._holds=read_interlock,read_holds
        sc.need(shared_reservations is None or type(shared_reservations) is InterlockReservations,
                'MAINTENANCE_RESERVATION_REQUIRED')
        self._shared=shared_reservations
        self._latest=read_latest
        self._lock=RLock()
        self._active={}
        self._last_interlock=None
        self._last_holds=None
        self._local_uncertain=False
        self._context_recovery=None

    def _snapshot(self):
        try:
            record,pin=self._interlock()
            record=bind_record(record,instance_id=self.instance_id,scope_digest=self.scope_digest,
                               generation=self.generation,expected_digest=pin)
            holds=hold_snapshot(self._holds())
            sc.need(holds['instanceId']==self.instance_id and holds['scopeDigest']==self.scope_digest)
            again, again_pin=self._interlock()
            sc.need(again_pin==pin and bind_record(again,instance_id=self.instance_id,
                scope_digest=self.scope_digest,generation=self.generation,
                expected_digest=again_pin)==record)

            if self._last_interlock is not None:
                previous=self._last_interlock
                seq=previous['sequence']
                sc.need(record['sequence']>=seq and
                        (record['sequence']!=seq or record==previous))
                if record['sequence']==seq+1:
                    validate_transition(previous,record)
            if self._last_holds is not None:
                rev,old=self._last_holds
                sc.need(holds['snapshotRevision']>=rev and
                        (holds['snapshotRevision']!=rev or sc.digest(holds)==old))
            self._last_interlock=record
            self._last_holds=(holds['snapshotRevision'],sc.digest(holds))
            # NORMAL may coexist with ordinary scoped holds, never a global
            # freeze that has no controller interlock yet. Both block.
            return record,holds
        except Exception:
            raise Denied('MAINTENANCE_STATE_UNKNOWN') from None

    def verify_startup(self,handoff=None,*,release_active=None):
        """Read-only admission before serving a reviewed runtime."""
        frozen=handoff is not None or self._latest is not None
        if frozen:
            sc.need(self._shared is not None,'MAINTENANCE_RESERVATION_REQUIRED')
        shared=self._shared.reserve() if frozen else nullcontext()
        with shared,self._lock:
            sc.need(not self._local_uncertain,'MAINTENANCE_STATE_UNKNOWN')
            record,holds=self._snapshot()
            if self._latest is not None:
                current,projection=self._latest()
                sc.need(current==record,'MAINTENANCE_STATE_UNKNOWN')
                if 'contextFence' in projection:
                    # Only the actual protected CHECK startup may reopen
                    # this exact original exclusion. It never admits a new
                    # mutable request or an unrelated Pending publication.
                    sc.need(release_active is not False and callable(self._context_recovery)
                            and not any(h['stateFreeze'] for h in holds['holds'])
                            and self._context_recovery(record,projection) is True,
                            'MAINTENANCE_STARTUP_HANDOFF_REQUIRED')
                    return record,holds,projection
                latest_startup(record,projection,holds)
                phase=record['phase']
                if phase=='STAGED_TARGET_FROZEN':
                    sc.need(handoff is not None,'MAINTENANCE_STARTUP_HANDOFF_REQUIRED')
                    bind_startup_handoff(handoff,record)
                    sc.need(handoff['registryDigest']==projection['registryDigest'],
                            'MAINTENANCE_STARTUP_HOLD_CHANGED')
                else:
                    # The pre-construction read can validate phase first;
                    # install rechecks the actual root-owned activation marker.
                    sc.need(release_active is not False,'MAINTENANCE_STARTUP_HANDOFF_REQUIRED')
                    if phase in ('BACKUP_FROZEN','PROMOTE_FROZEN','COMPLETION_PENDING') or (
                            phase=='RECOVERY_HOLD' and record['generation']==record['attempt']['targetGeneration']):
                        sc.need(handoff is not None and record['attempt']['attemptId']==handoff['attemptId']
                                and record['attempt']['restrictionDigest']==handoff['restrictionDigest'],
                                'MAINTENANCE_STARTUP_HANDOFF_CHANGED')
                # The controller's read-only delivery preflight must bind
                # its PROFILE replay to this exact verified phase/hold view.
                return record,holds,projection
            if handoff is None:
                sc.need(record['phase']=='NORMAL' and not any(h['stateFreeze'] for h in holds['holds']),
                        'MAINTENANCE_STARTUP_HANDOFF_REQUIRED')
                return
            current=bind_startup_handoff(handoff,record)
            attempt=current['attempt']
            sc.need(sc.digest(holds)==handoff['registryDigest'] and matching_holds(holds['holds'],attempt),
                    'MAINTENANCE_STARTUP_HOLD_CHANGED')

    def verify_running_source_delivery(self):
        """Read-only inspection of an already running, draining source.

        Not startup admission: a process restart in these phases must still
        fail verify_startup. The owner controller checks the live identity.
        """
        from ..integrations.registry_contracts.maintenance_contract import bind_latest_projection
        sc.need(self._latest is not None and self._shared is not None,
                'MAINTENANCE_RESERVATION_REQUIRED')
        with self._shared.reserve(),self._lock:
            sc.need(not self._local_uncertain,'MAINTENANCE_STATE_UNKNOWN')
            record,holds=self._snapshot()
            current,projection=self._latest()
            sc.need(current==record,'MAINTENANCE_STATE_UNKNOWN')
            bind_latest_projection(projection,record)
            sc.need(record['phase'] in ('DRAINING','FROZEN_BEFORE_CHECK','CHECK_SEALED','APPLY_STOP')
                    and sc.digest(holds)==projection['registryDigest']
                    and matching_holds(holds['holds'],record['attempt']),
                    'MAINTENANCE_STARTUP_HOLD_CHANGED')
            return record,holds,projection

    def _context_fenced(self):
        return self._latest is not None and 'contextFence' in self._latest()[1]

    def _decision(self,coordinate):
        if self._local_uncertain:
            raise Denied('MAINTENANCE_STATE_UNKNOWN')
        record,holds=self._snapshot()
        if self._context_fenced() or record['phase']!='NORMAL':
            raise Denied('RELEASE_MAINTENANCE')
        if record['attempt'] is not None and any(
                h['attemptId']==record['attempt']['attemptId'] for h in holds['holds']):
            raise Denied('MAINTENANCE_STATE_UNKNOWN')
        for h in holds['holds']:
            if h['stateFreeze'] or (coordinate is None and h['blockedOperations']) or (
                    coordinate is not None and
                    any(coordinate==Coordinate(**op) for op in h['blockedOperations'])):
                raise Denied('RELEASE_MAINTENANCE')

    def passive_read(self,coordinate):
        """Only reviewed passive operations; not a new policy grant."""
        from ..integrations.registry_contracts.semantic_contract import READ_METHODS
        sc.need(type(coordinate) is Coordinate and (
            (coordinate.service=='registry' and coordinate.operation in READ_METHODS)
            or (coordinate.service,coordinate.operation)==('github','list_branches')))
        with self._lock:
            if self._local_uncertain:
                raise Denied('MAINTENANCE_STATE_UNKNOWN')
            _,holds=self._snapshot()
            if any(coordinate==Coordinate(**op) for h in holds['holds'] for op in h['blockedOperations']):
                raise Denied('RELEASE_MAINTENANCE')

    @contextmanager
    def reserve(self,coordinate=None):
        """Reserve a mutable ingress or internal operation; unknown scope is broad."""
        sc.need(coordinate is None or type(coordinate) is Coordinate)
        shared=self._shared.reserve() if self._shared is not None else nullcontext()
        with shared:
            with self._lock:
                self._decision(coordinate)
                token=Reservation(str(uuid.uuid4()),coordinate)
                self._active[token.ident]=[token,False,False]
            try:
                yield token
            finally:
                with self._lock:
                    self._active.pop(token.ident,None)

    @contextmanager
    def effect(self,token):
        """New effect must pass current gate; already started work can settle."""
        with self._lock:
            active=self._active.get(token.ident)
            sc.need(active is not None and active[0] is token and not active[1] and not active[2],
                    'MAINTENANCE_RESERVATION_REQUIRED')
            self._decision(token.coordinate)
            active[1]=True
        try:
            yield
        finally:
            with self._lock:
                active[1]=False

    def check_effect(self,token):
        with self._lock:
            active=self._active.get(token.ident)
            sc.need(active is not None and active[0] is token and active[1] and not active[2],
                    'MAINTENANCE_RESERVATION_REQUIRED')
            self._decision(token.coordinate)

    def register_hold(self,token,write,*,operation_ids):
        """Exact trusted admitted begin, synchronized with new effect admission.

        The begin receipt and parent settlement stay within the existing
        reservation. No subsequent unrelated effect under this reservation.
        Ambiguous local write latches unknown until reviewed recovery/restart;
        there is deliberately no in-process force-clear method.
        """
        sc.need(type(operation_ids) is tuple and 1<=len(operation_ids)<=20)
        for ident in operation_ids:
            sc.uuid_id(ident)
        sc.need(len(set(operation_ids))==len(operation_ids))
        op='begin_release' if len(operation_ids)==1 else 'begin_release_group'
        with self._lock:
            active=self._active.get(token.ident)
            sc.need(active is not None and active[0] is token and
                    token.coordinate==Coordinate('registry',op) and not active[1] and not active[2],
                    'MAINTENANCE_BEGIN_RESERVATION_REQUIRED')
            self._decision(token.coordinate)
            active[2]=True
            try:
                result=write()
                rows=[result] if op=='begin_release' else result
                sc.need(type(rows) is list and len(rows)==len(operation_ids) and
                        all(type(r) is dict and r.get('result')!='UNKNOWN_OUTCOME' and
                            r.get('operationId')==ident for r,ident in zip(rows,operation_ids)),
                        'MAINTENANCE_BEGIN_UNKNOWN')
                _,holds=self._snapshot()
                sc.need(set(operation_ids)<={h['attemptId'] for h in holds['holds']},
                        'MAINTENANCE_BEGIN_HOLD_MISSING')
                return result
            except Exception:
                self._local_uncertain=True
                raise Denied('MAINTENANCE_STATE_UNKNOWN') from None

    def effective_status(self):
        with self._lock:
            sc.need(not self._local_uncertain,'MAINTENANCE_STATE_UNKNOWN')
            record,holds=self._snapshot()
            blocks={sc.canonical(op):op for hold in holds['holds']
                    for op in hold['blockedOperations']}
            return {'phase':record['phase'],
                    'stateFreeze':self._context_fenced() or record['phase']!='NORMAL' or
                                  any(h['stateFreeze'] for h in holds['holds']),
                    'blockedOperations':[blocks[k] for k in sorted(blocks)],
                    'snapshotRevision':holds['snapshotRevision'],
                    'eventDigest':holds['eventDigest']}

    def drain_status(self):
        """No mutation; not an independent quiescence proof or GO."""
        with self._lock:
            try:
                record,holds=self._snapshot()
                drained=(not self._context_fenced() and not self._active and
                         (self._shared is None or self._shared.drained()))
                if drained and self._shared is not None:
                    sc.need(self._snapshot()==(record,holds),'MAINTENANCE_STATE_UNKNOWN')
            except (Denied,OSError):
                return {'status':'UNKNOWN','reservations':len(self._active),'ready':False}
            phase=record['phase']
            attempt=record['attempt']
            matching=matching_holds(holds['holds'],attempt)
            return {'status':phase,'reservations':len(self._active),
                    'interlockDigest':sc.digest(record),'registryDigest':sc.digest(holds),
                    'attemptId':attempt['attemptId'] if attempt else None,
                    'generation':record['generation'],
                    'ready':drained and matching and not self._local_uncertain
                    and phase=='DRAINING'}

    def completion(self, *, expected_attempt, expected_operation, verify, write):
        """Apply only the verified protected completion for this attempt."""
        sc.uuid_id(expected_attempt)
        sc.uuid_id(expected_operation)
        with self._lock:
            record,holds=self._snapshot()
            sc.need(record['phase']=='COMPLETION_PENDING' and not self._active
                    and (self._shared is None or self._shared.drained())
                    and record['attempt']['attemptId']==expected_attempt
                    and not self._local_uncertain and verify(record,holds) is True,
                    'MAINTENANCE_COMPLETION_DENIED')
            try:
                result=write()
                sc.need(type(result) is dict and result.get('result')!='UNKNOWN_OUTCOME'
                        and result.get('operationId')==expected_operation,'MAINTENANCE_COMPLETION_UNKNOWN')
                _,current=self._snapshot()
                sc.need(not any(h['attemptId']==expected_attempt or h.get('pairId')==expected_attempt
                                for h in current['holds']),
                        'MAINTENANCE_COMPLETION_HOLD_REMAINS')
                return result
            except Exception:
                self._local_uncertain=True
                raise Denied('MAINTENANCE_STATE_UNKNOWN') from None


# Fixed read-only CHECK authority transport shared by the two packaged images.
from ..integrations.registry_contracts.semantic_wire import canonical_frame as _canonical_frame
from ..integrations.registry_contracts.maintenance_contract import resolve_launch_context

KEY_MOUNT=Path('/run/fortis-check-authority')
SOCKET_MOUNT=Path('/run/fortis-check-peer')
MAX_FRAME=262144
DOMAIN=b'fortis:check-authority:v1\0'
ERROR='RELEASE_AUTHORITY_PEER_DENIED'
GATEWAY_UID=10001
GATEWAY_GID=10001
AUTH_FIELDS=('job','manifest','owner','actor','approvalId','admissionDigest','decisionDigest')


def _key(root=KEY_MOUNT):
    _check_owner_readonly_mount(root)
    sc.need(root.resolve()==root,ERROR)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        d=os.fstat(fd)
        sc.need(d.st_uid==0 and stat.S_IMODE(d.st_mode)==0o555,ERROR)
        kfd=os.open('peer.key',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
        with os.fdopen(kfd,'rb') as f:
            info=os.fstat(f.fileno());key=f.read(33)
            sc.need(info.st_uid==0 and stat.S_ISREG(info.st_mode) and info.st_nlink==1
                    and stat.S_IMODE(info.st_mode)==0o444 and info.st_size==len(key)==32,ERROR)
        again=root.stat(follow_symlinks=False)
        sc.need((d.st_dev,d.st_ino)==(again.st_dev,again.st_ino),ERROR)
        return key
    finally:os.close(fd)


def _mac(key,direction,value):
    return hmac.digest(key,DOMAIN+direction+b'\0'+sc.canonical(value).encode(),'sha256').hex()


def _frame(key,direction,value):
    return {'value':value,'mac':_mac(key,direction,value)}


def _open(key,direction,frame):
    sc.fields(frame,('value','mac'));sc.hex_id(frame['mac'],64)
    sc.need(hmac.compare_digest(frame['mac'],_mac(key,direction,frame['value'])),ERROR)
    return frame['value']


def _peer(sock):
    # AF_UNIX credentials are kernel supplied on the connected socket; pid
    # may be zero across container namespaces. UID and GID are exact.
    return struct.unpack('=3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1:]


def _directory(root,*,writer):
    sc.need(root.resolve()==root and _exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),root,
            b'rw' if writer else b'ro'),ERROR)
    row=root.stat(follow_symlinks=False)
    sc.need(stat.S_ISDIR(row.st_mode) and (row.st_uid,row.st_gid)==(GATEWAY_UID,GATEWAY_GID)
            and stat.S_IMODE(row.st_mode)==0o711,ERROR)
    return row.st_dev,row.st_ino


def _send(sock,value):
    raw=sc.canonical(value).encode()+b'\n'
    sc.need(len(raw)<=MAX_FRAME+1,ERROR)
    sock.sendall(raw);sock.shutdown(socket.SHUT_WR)


def preparation_pins(pins):
    sc.fields(pins,('releaseId','sourceRecordDigest','normalDigest','sourceSha',
                    'gatewayImage','registryImage','targetNonce','peerKeyDigest','frameKeyDigest','controllerSha256'))
    for k in ('releaseId','targetNonce'):sc.uuid_id(pins[k])
    sc.hex_id(pins['sourceSha'],40)
    for k in ('sourceRecordDigest','normalDigest','peerKeyDigest','frameKeyDigest','controllerSha256'):
        sc.hex_id(pins[k],64)
    for k in ('gatewayImage','registryImage'):
        sc.need(type(pins[k]) is str and pins[k].startswith('sha256:'),ERROR)
        sc.hex_id(pins[k][7:],64)
    sc.need(pins['gatewayImage']!=pins['registryImage'] and pins['peerKeyDigest']!=pins['frameKeyDigest'],ERROR)
    return pins


# Finite resource producer, distinct from material preparation and CHECK.
ORDINARY_RESOURCE_ROLES=('gateway-image','registry-image','registry-prepared','registry-config',
    'registry-state','registry-backup','validator','socket','evidence','gateway-prepared',
    'gateway-reader','registry-keys','gateway-keys','initialize-roots')

def ordinary_resource_candidate(candidate):
    sc.fields(candidate,('releaseId','sourceSha','sourceRevision','sourceCursor','treeSha','catalogSha256',
        'normalDigest','registrationDigest','proposalDigest','planDigest','buildBinding'))
    sc.uuid_id(candidate['releaseId']);sc.revision(candidate['sourceRevision'])
    for k in ('sourceSha','sourceCursor','treeSha'):sc.hex_id(candidate[k],40)
    for k in ('catalogSha256','normalDigest','registrationDigest','proposalDigest','planDigest'):sc.hex_id(candidate[k],64)
    from .successor_impact import validate_registered_build_binding
    binding=validate_registered_build_binding(candidate['buildBinding'])
    sc.need(all(binding[k]==candidate[k] for k in ('releaseId','registrationDigest','proposalDigest'))
            and binding['sourceRevision']<=candidate['sourceRevision']
            and all(binding['inputs'][k]==candidate[k] for k in ('sourceSha','treeSha','catalogSha256')),ERROR)
    return candidate

def _request(value):
    if type(value) is dict and value.get('operation')=='ordinary_retirement':
        extra=('proof','readback') if 'proof' in value else ()
        if 'contextPredecessor' in value:extra+=('contextPredecessor',)
        sc.fields(value,('schemaVersion','nonce','operation','job',*extra))
        sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==1,ERROR)
        sc.uuid_id(value['nonce'])
        from ..integrations.registry_contracts.maintenance_contract import job_checked
        job_checked(value['job'])
        return value
    if type(value) is dict and value.get('operation')=='accepted_anchor':
        sc.fields(value,('schemaVersion','nonce','operation','job','markerDigest')+
                  (('replacementMarker',) if 'replacementMarker' in value else ()))
        sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==1,ERROR)
        sc.uuid_id(value['nonce']);sc.hex_id(value['markerDigest'],64)
        from ..integrations.registry_contracts.maintenance_contract import job_checked
        job_checked(value['job'])
        return value
    if type(value) is dict and value.get('operation') in ('ordinary_candidate','ordinary_resource'):
        op=value['operation']
        fields=('schemaVersion','nonce','operation','controllerSha256')
        sc.fields(value,fields if op=='ordinary_candidate' else fields+('candidate','targetNonce','effect'))
        # Old controller clients must not silently ignore the new proof.
        # Only new resource admission changes version; historical phases,
        # retirement and readback retain their own original contracts.
        sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==2,ERROR)
        sc.uuid_id(value['nonce']);sc.hex_id(value['controllerSha256'],64)
        if op=='ordinary_resource':
            candidate=ordinary_resource_candidate(value['candidate']);sc.uuid_id(value['targetNonce'])
            sc.need(value['effect'] in ORDINARY_RESOURCE_ROLES
                    and candidate['buildBinding']['inputs']['controllerSha256']==value['controllerSha256'],ERROR)
        return value
    if type(value) is dict and value.get('operation')=='prepare_ordinary':
        sc.fields(value,('schemaVersion','nonce','operation','pins'))
        sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==1,ERROR)
        sc.uuid_id(value['nonce']);preparation_pins(value['pins'])
        return value
    sc.fields(value,('schemaVersion','nonce','operation','authorization','intent')+
              (('contextLink',) if 'contextLink' in value else ()))
    if 'contextLink' in value:
        link=value['contextLink']
        if link is not None:
            sc.fields(link,('priorActionId','priorAttemptId','retirementDigest'))
            sc.uuid_id(link['priorActionId']);sc.uuid_id(link['priorAttemptId']);sc.hex_id(link['retirementDigest'],64)
    sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==1
            and value['operation'] in ('current','retire','settle'),ERROR)
    sc.uuid_id(value['nonce']);auth=value['authorization'];sc.fields(auth,AUTH_FIELDS+('handoffProof',)+(('effectProof',) if 'effectProof' in auth else ()))
    resolve_launch_context(auth['job'],auth['manifest'],value['intent'])
    for k in ('admissionDigest','decisionDigest'):sc.hex_id(auth[k],64)
    sc.uuid_id(auth['approvalId'])
    return value


_NO_CONTEXT_LINK=object()

def authorize(intent,authorization,*,operation='current',root=SOCKET_MOUNT,key_root=KEY_MOUNT,local=False,context_link=_NO_CONTEXT_LINK):
    """Called *inside* the owning effect exclusion; no fallback or cache."""
    value={'schemaVersion':1,'nonce':str(uuid.uuid4()),'operation':operation,
                    'authorization':authorization,'intent':intent}
    if context_link is not _NO_CONTEXT_LINK:value['contextLink']=context_link
    return _authority_exchange(_request(value),root,key_root,local)


def authorize_preparation(pins,*,root=SOCKET_MOUNT,key_root=KEY_MOUNT):
    # A separate, fresh owner ALLOW; never a CHECK receipt or a new ASK.
    value=_request({'schemaVersion':1,'nonce':str(uuid.uuid4()),'operation':'prepare_ordinary','pins':pins})
    return _authority_exchange(value,root,key_root,False)


def ordinary_retirement(job,*,proof=None,readback=None,context_predecessor=None,root=SOCKET_MOUNT,key_root=KEY_MOUNT):
    value={'schemaVersion':1,'nonce':str(uuid.uuid4()),'operation':'ordinary_retirement','job':job}
    if proof is not None:value.update(proof=proof,readback=readback)
    if context_predecessor is not None:value['contextPredecessor']=context_predecessor
    return _authority_exchange(_request(value),root,key_root,False)


def authorize_accepted_anchor(job,marker_digest,*,replacement_marker=None,root=SOCKET_MOUNT,key_root=KEY_MOUNT):
    # Local-only acknowledgement of the already published terminal marker.
    # No Registry read from this call under the anchor's exclusive inode.
    value={'schemaVersion':1,'nonce':str(uuid.uuid4()),
        'operation':'accepted_anchor','job':job,'markerDigest':marker_digest}
    if replacement_marker is not None:value['replacementMarker']=replacement_marker
    return _authority_exchange(_request(value),root,key_root,False)


def ordinary_candidate(*,controller_sha256,root=SOCKET_MOUNT,key_root=KEY_MOUNT):
    return _authority_exchange(_request({'schemaVersion':2,'nonce':str(uuid.uuid4()),
        'operation':'ordinary_candidate','controllerSha256':controller_sha256}),root,key_root,False)


def authorize_ordinary_resource(candidate,target_nonce,effect,*,controller_sha256,root=SOCKET_MOUNT,key_root=KEY_MOUNT):
    return _authority_exchange(_request({'schemaVersion':2,'nonce':str(uuid.uuid4()),
        'operation':'ordinary_resource','controllerSha256':controller_sha256,'candidate':candidate,
        'targetNonce':target_nonce,'effect':effect}),root,key_root,False)


def _authority_exchange(value,root,key_root,local):
    key=_key(key_root);identity=_directory(root,writer=local)
    path=root/'authority.sock';before=path.lstat()
    sc.need(stat.S_ISSOCK(before.st_mode) and (before.st_uid,before.st_gid)==(GATEWAY_UID,GATEWAY_GID)
            and stat.S_IMODE(before.st_mode)==0o666,ERROR)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(3);conn.connect(str(path));sc.need(_peer(conn)==(GATEWAY_UID,GATEWAY_GID),ERROR)
        _send(conn,_frame(key,b'request',value))
        reply=_open(key,b'reply',_canonical_frame(conn,MAX_FRAME))
        sc.need(_peer(conn)==(GATEWAY_UID,GATEWAY_GID),ERROR)
    after=path.lstat()
    sc.need(identity==_directory(root,writer=local) and key==_key(key_root)
            and (before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),ERROR)
    sc.fields(reply,('requestDigest','allowed','postWitnessDigest'))
    sc.need(reply['requestDigest']==sc.digest(value) and reply['allowed'] is True,ERROR)
    if value['operation']=='ordinary_retirement':
        result=reply['postWitnessDigest']
        if result is not None and 'proof' in value:
            sc.fields(result,('proof','readback','witnessDigest','mac')+
                      (('contextPredecessor',) if 'contextPredecessor' in value else ()))
            sc.need(result.get('contextPredecessor')==value.get('contextPredecessor'),ERROR)
            sc.need(result['proof']==value['proof'] and result['readback']==value['readback'],ERROR)
            sc.hex_id(result['witnessDigest'],64);sc.hex_id(result['mac'],64)
            return result
        if result is not None:
            from ..integrations.registry_contracts.maintenance_contract import PREPARATION_RETIRE_REASONS
            sc.fields(result,('reason','witnessDigest'))
            sc.need(result['reason'] in PREPARATION_RETIRE_REASONS,ERROR)
            sc.hex_id(result['witnessDigest'],64)
        return result
    if value['operation']=='ordinary_candidate':
        result=reply['postWitnessDigest']
        if result is not None:
            ordinary_resource_candidate(result)
            sc.need(result['buildBinding']['inputs']['controllerSha256']==value['controllerSha256'],ERROR)
        return result
    sc.hex_id(reply['postWitnessDigest'],64)
    return reply['postWitnessDigest']
