"""Private, read-only CHECK authority over an owner-mounted Unix endpoint.

No provider calls, reservations, policy writes, or generic RPC. The caller
owns the effect lock. Authentication is independent of the Executor bearer
and of Registry planner keys. Both endpoints verify the current mount and
kernel peer identity, and each reply is bound to the exact fresh challenge.
"""
from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import socket
import stat
import struct
import threading
import uuid

from ..core import Denied
from ..integrations.registry_contracts import semantic_contract as sc
from ..r7_registry_reader_mount import _check_owner_readonly_mount, _exact_mountinfo
from .release_check_approval import sealed_check_history

from .maintenance_interlock_reader import (
    KEY_MOUNT,SOCKET_MOUNT,MAX_FRAME,DOMAIN,ERROR,GATEWAY_UID,GATEWAY_GID,AUTH_FIELDS,
    _key,_mac,_frame,_open,_peer,_directory,_send,_request,authorize)
from ..integrations.registry_contracts.semantic_wire import canonical_frame as _canonical_frame

def validate_peer_material(key, key_digest, proof_key):
    # Shared by the offline candidate preflight and the live authority peer.
    sc.need(type(key) is bytes and len(key)==32 and hashlib.sha256(key).hexdigest()==key_digest
            and type(proof_key) is bytes and 32<=len(proof_key)<=4096 and proof_key!=key,
            'RELEASE_HANDOFF_PEER_MATERIAL_CHANGED')


class AuthorityPeer:
    def __init__(self,*,core,material,gate,credentials,owner,actor,key_digest,proof_key,root=SOCKET_MOUNT,key_root=KEY_MOUNT,prepare_admission=None,resource_candidate=None,retirement_candidate=None,accepted_anchor=None,selection=None):
        self.core,self.material,self.gate,self.credentials=core,material,gate,credentials
        self.owner,self.actor,self.root,self.key_root=owner,actor,root,key_root
        self.key=_key(key_root);self.proof_key=proof_key
        self.prepare_admission=prepare_admission
        self.resource_candidate=resource_candidate
        self.retirement_candidate=retirement_candidate
        self.accepted_anchor=accepted_anchor
        self.selection=selection
        validate_peer_material(self.key,key_digest,proof_key)
        self._stop=threading.Event();self._thread=None;self._listener=None;self._dir=None

    def check(self,value):
        from .composite_authority import _explicit_decision
        value=_request(value)
        if value['operation']=='accepted_anchor':
            # Owning helper holds the interlock EXCLUSIVE. Only local
            # published material, policy and original audit are read here.
            sc.need(self.accepted_anchor is not None and self.credentials() is True
                    and self.core.auth.owner_actor(self.owner)==self.actor,ERROR)
            with self.core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                rev,overlay,legacy=self.core._snapshot(db)
                sc.need(_explicit_decision(self.core,(self.actor,'release','read_handoff','fortis-approvals'),overlay,legacy)=='ALLOW',ERROR)
                extra={}
                if 'replacementMarker' in value:
                    for op in ('prepare_ordinary','prepare_ordinary_resources'):
                        sc.need(_explicit_decision(self.core,(self.actor,'release',op,'fortis-approvals'),overlay,legacy)=='ALLOW',ERROR)
                    extra['replacement_marker']=value['replacementMarker']
                result=self.accepted_anchor(self.owner,self.actor,value['job'],value['markerDigest'],db,**extra)
            sc.need(result==value['markerDigest'] and self.credentials() is True,ERROR)
            return result
        if value['operation'] in ('ordinary_candidate','ordinary_resource','ordinary_retirement'):
            sc.need(self.resource_candidate is not None and self.core.auth.owner_actor(self.owner)==self.actor
                    and self.credentials() is True,ERROR)
            def allowed():
                with self.core._db() as db:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                    rev,overlay,legacy=self.core._snapshot(db)
                    for op in ('prepare_ordinary','prepare_ordinary_resources')+(
                            ('read_handoff',) if value['operation']=='ordinary_retirement' else ()):
                        sc.need(_explicit_decision(self.core,(self.actor,'release',op,'fortis-approvals'),overlay,legacy)=='ALLOW',ERROR)
                    return self.core._version(rev)
            before=allowed()
            if value['operation']=='ordinary_retirement':
                sc.need(self.retirement_candidate is not None,ERROR)
                extra={k:value[k] for k in ('proof','readback') if k in value}
                if 'contextPredecessor' in value:extra['context_predecessor']=value['contextPredecessor']
                result=self.retirement_candidate(self.owner,self.actor,value['job'],**extra)
                sc.need(self.credentials() is True and self.core.auth.owner_actor(self.owner)==self.actor and allowed()==before,ERROR)
                return result
            candidate=self.resource_candidate(self.owner,self.actor)
            sc.need(self.credentials() is True and self.core.auth.owner_actor(self.owner)==self.actor and allowed()==before,ERROR)
            if candidate is not None:
                from .maintenance_interlock_reader import ordinary_resource_candidate
                ordinary_resource_candidate(candidate)
                sc.need(candidate['buildBinding']['inputs']['controllerSha256']==value['controllerSha256'],ERROR)
            if value['operation']=='ordinary_candidate':return candidate
            sc.need(candidate is not None and candidate==value['candidate'],ERROR)
            return sc.digest({'policyVersion':before,'request':value})
        if value['operation']=='prepare_ordinary':
            sc.need(self.prepare_admission is not None and self.core.auth.owner_actor(self.owner)==self.actor
                    and self.credentials() is True,ERROR)
            coord=(self.actor,'release','prepare_ordinary','fortis-approvals')
            def allowed():
                with self.core._db() as db:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                    rev,overlay,legacy=self.core._snapshot(db)
                    sc.need(_explicit_decision(self.core,coord,overlay,legacy)=='ALLOW',ERROR)
                    return self.core._version(rev)
            before=allowed()
            witness=self.prepare_admission(self.owner,self.actor,value['pins'])
            sc.hex_id(witness,64)
            sc.need(self.credentials() is True and self.core.auth.owner_actor(self.owner)==self.actor
                    and allowed()==before,ERROR)
            return sc.digest({'policyVersion':before,'pins':value['pins'],'registration':witness})
        auth=value['authorization'];intent=value['intent'];job=auth['job']
        sc.need(auth['owner']==self.owner and auth['actor']==self.actor
                and self.core.auth.owner_actor(self.owner)==self.actor
                and self.credentials() is True
                and self.material(job)=={'manifest':auth['manifest'],'intent':intent},ERROR)
        if self.selection is not None:
            entry=self.selection(job)
            sc.need(entry is not None,ERROR)
            if 'contextLink' in value:sc.need(value['contextLink']==entry.get('driftPredecessor'),ERROR)
        from .owner_release_handoff import signed,AUDIENCE
        proof=auth['handoffProof'];sc.fields(proof,('claims','mac'))
        claims=proof['claims']
        sc.fields(claims,('schemaVersion','audience','stage','jobDigest','owner','actor',
                          'approvalId','admissionDigest','decisionDigest','issuedAt','expiresAt'))
        sc.need(type(claims['schemaVersion']) is int and claims['schemaVersion']==1
                and claims['audience']==AUDIENCE and claims['jobDigest']==sc.digest(job)
                and all(claims[k]==auth[k] for k in ('owner','actor','approvalId','admissionDigest','decisionDigest'))
                and claims['stage'] in ('accept','recover')
                and type(claims['issuedAt']) is int and type(claims['expiresAt']) is int
                and 0<claims['expiresAt']-claims['issuedAt']<=60
                and hmac.compare_digest(signed(claims,self.proof_key,claims['stage'])['mac'],proof['mac']),ERROR)
        from ..integrations.registry_contracts.maintenance_contract import ordinary_effect_window
        if intent['schemaVersion']==2:
            window=ordinary_effect_window(intent,auth)
            if 'effectProof' in auth:
                effect=auth['effectProof']
                sc.need(hmac.compare_digest(signed(effect['claims'],self.proof_key,'effect')['mac'],effect['mac']),ERROR)
        else:
            sc.need('effectProof' not in auth,ERROR)
            window=(claims['issuedAt'],claims['expiresAt'])
        if value['operation']=='current':
            sc.need(claims['stage']=='accept' and window is not None
                    and window[0]<=self.core.clock()<window[1],ERROR)
        elif value['operation']=='retire':
            sc.need(claims['stage']=='recover' and claims['issuedAt']<=self.core.clock()<claims['expiresAt'],ERROR)
        else:
            sc.need(claims['stage']=='accept',ERROR)
        # Do not call effective_status(): it reads Registry under the very
        # Registry exclusion held by the paired begin caller.
        record,pin=self.gate._interlock()
        sc.need(record==intent['normal'] and pin==sc.digest(record),ERROR)
        current,projection=self.gate._latest()
        sc.need(current==record,ERROR)
        fence=projection.get('contextFence')
        if fence is not None:
            sc.need(all(fence[k]==auth[k] for k in ('approvalId','admissionDigest','decisionDigest','owner','actor'))
                    and fence['releaseId']==job['releaseId'] and fence['actionId']==job['actionId']
                    and fence['jobDigest']==sc.digest(job) and fence['intentDigest']==sc.digest(intent),ERROR)
        if value['operation']=='current':
            sc.need(self.core._release_check_approval.current(auth['approvalId'],self.owner,self.actor,
                job,auth['admissionDigest'])==auth['decisionDigest'],ERROR)
        else:
            # Settlement/retirement are only exact original reconciliation;
            # never grant current launch permission. Retire requires expiry.
            if value['operation']=='retire':
                if intent['schemaVersion']==1:
                    sc.need(self.core.clock()>intent['authorization']['recordedAt']+300,ERROR)
                # V2: owning stock helper verifies the retained original
                # accept window is closed before revocation. This fresh
                # recovery signature is historical only, never begin GO.
            else:sc.need(fence is not None,ERROR)
        with self.core._db() as db:
            db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            rev,overlay,legacy=self.core._snapshot(db)
            sc.need(_explicit_decision(self.core,(self.actor,'release','read_handoff','fortis-approvals'),overlay,legacy)=='ALLOW',ERROR)
            if value['operation']=='current':
                row=db.execute('SELECT policy_version,expires_at FROM requests WHERE id=?',(auth['approvalId'],)).fetchone()
                sc.need(row is not None and row['policy_version']==self.core._version(rev) and self.core.clock()<row['expires_at'],ERROR)
                sc.need(_explicit_decision(self.core,(self.actor,'release','check_ordinary','fortis-approvals'),overlay,legacy)=='ASK',ERROR)
            proof=sealed_check_history(db,intent,auth,historical_merge=value['operation']=='retire')
        sc.need(self.credentials() is True and self.gate._latest()==(current,projection)
                and (value['operation']=='settle' or self.core.clock()<(window[1] if value['operation']=='current' else claims['expiresAt']))
                and (self.selection is None or self.selection(job)==entry),ERROR)
        return proof['postWitnessDigest']

    def start(self):
        import fcntl
        sc.need(self._listener is None,ERROR)
        identity=_directory(self.root,writer=True)
        fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        listener=None
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            sc.need(identity==(os.fstat(fd).st_dev,os.fstat(fd).st_ino),ERROR)
            path=self.root/'authority.sock'
            if path.exists() or path.is_symlink():
                old=path.lstat()
                sc.need(stat.S_ISSOCK(old.st_mode) and (old.st_uid,old.st_gid)==(GATEWAY_UID,GATEWAY_GID)
                        and stat.S_IMODE(old.st_mode)==0o666,ERROR)
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
                    import errno
                    probe.settimeout(2)
                    try:probe.connect(str(path))
                    except OSError as exc:sc.need(exc.errno==errno.ECONNREFUSED,ERROR)
                    else:raise Denied(ERROR)
                sc.need(path.lstat()==old,ERROR);os.unlink('authority.sock',dir_fd=fd)
            listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            old_mask=os.umask(0o111)
            try:listener.bind(str(path))
            finally:os.umask(old_mask)
            os.chmod(path,0o666);listener.listen(8);listener.settimeout(.25)
            self._dir,self._listener=fd,listener
            self._identity=identity;row=path.lstat();self._endpoint=(row.st_dev,row.st_ino)
            self._thread=threading.Thread(target=self._serve,daemon=True,name='check-authority-peer')
            self._thread.start()
        except BaseException:
            if listener is not None:listener.close()
            os.close(fd);raise

    def _serve(self):
        while not self._stop.is_set():
            try:conn,_=self._listener.accept()
            except TimeoutError:continue
            except OSError:return
            with conn:
                conn.settimeout(3)
                try:
                    peer=_peer(conn)
                    sc.need(peer in ((0,0),(GATEWAY_UID,GATEWAY_GID),(20002,20002)) and self.key==_key(self.key_root)
                            and self._identity==_directory(self.root,writer=True),ERROR)
                    value=_open(self.key,b'request',_canonical_frame(conn,MAX_FRAME))
                    try:post=self.check(value);allowed=True
                    except Exception:post=None;allowed=False
                    sc.need(peer==_peer(conn),ERROR)
                    _send(conn,_frame(self.key,b'reply',{'requestDigest':sc.digest(value),
                            'allowed':allowed,'postWitnessDigest':post}))
                except Exception:pass # fail closed; never log private material

    def close(self):
        if self._listener is None:return
        self._stop.set();self._listener.close();self._thread.join(timeout=5)
        # No unlink if identity changed; fail closed on next startup.
        path=self.root/'authority.sock'
        try:
            row=path.lstat()
            if (row.st_dev,row.st_ino)==self._endpoint:os.unlink('authority.sock',dir_fd=self._dir)
        finally:os.close(self._dir);self._listener=None


def main():
    """Fixed local stock-helper CLI, stdin only; no effect or generic command."""
    import sys
    raw=sys.stdin.buffer.read(MAX_FRAME+1);sc.need(len(raw)<=MAX_FRAME,ERROR)
    value=sc.loads_strict(raw);sc.fields(value,('intent','authorization','operation'))
    post=authorize(value['intent'],value['authorization'],operation=value['operation'],local=os.geteuid()==10001 and
                   _exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),SOCKET_MOUNT,b'rw'))
    print(sc.canonical({'allowed':True,'postWitnessDigest':post}))

if __name__=='__main__':main()
