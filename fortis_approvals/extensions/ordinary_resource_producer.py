"""Finite inactive ordinary-pair resource initialization/readback.

Only the owning stock controller supplies its eleven fixed Docker mounts.
No deployment, holds, credentials, provider actions, or deletion of old
resources. The controller records a durable dispatch before initialization.
"""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
from ..integrations.registry_contracts import semantic_contract as sc

ROOTS={
    'registry-prepared':(20002,20002,0o700),
    'registry-config':(20002,20002,0o700),
    'registry-state':(20002,20002,0o700),
    'registry-backup':(20002,20002,0o700),
    'validator':(20002,20002,0o700),
    'socket':(20002,10001,0o2710),
    'evidence':(10001,20002,0o2750),
    'gateway-prepared':(10001,10001,0o700),
    'gateway-reader':(10001,10001,0o700),
    'registry-keys':(20002,20002,0o700),
    'gateway-keys':(10001,10001,0o700),
}
ERROR='RELEASE_ORDINARY_RESOURCE_CHANGED'


def _dir(path):
    row=path.lstat()
    sc.need(stat.S_ISDIR(row.st_mode) and not path.is_symlink() and path.resolve()==path,ERROR)
    return row


def _key(path,uid,gid):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        row=os.fstat(f.fileno())
        sc.need(stat.S_ISREG(row.st_mode) and row.st_nlink==1 and row.st_uid==uid
                and row.st_gid==gid and stat.S_IMODE(row.st_mode)==0o600 and row.st_size==32,ERROR)
        raw=f.read(33)
    sc.need(len(raw)==32,ERROR)
    return raw


def _write_key(path,raw,uid,gid):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        os.fchown(f.fileno(),uid,gid);f.write(raw);f.flush();os.fsync(f.fileno())


def _git(repo,args):
    # Local file transport only, no ambient git config or external fetch.
    env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','GIT_CONFIG_NOSYSTEM':'1',
         'GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_ALLOW_PROTOCOL':'file'}
    cmd=['git','--no-replace-objects','-c','safe.directory='+str(repo)]
    return subprocess.run(cmd+args,env=env,capture_output=True,timeout=60,check=True).stdout.decode().strip()


def _validator(repo,pin):
    _dir(repo)
    sc.need(_git(repo,['-C',str(repo),'rev-parse','--is-bare-repository'])=='true'
            and _git(repo,['-C',str(repo),'rev-parse','--verify',pin+'^{commit}'])==pin,ERROR)


def resources(mode,*,profile_digest,root=Path('/ordinary'),old_profile=Path('/old-config/profile.json'),
              old_validator=Path('/old-validator/validator.git'),mount_check=None):
    sc.need(mode in ('initialize','inspect','probe'),ERROR);sc.hex_id(profile_digest,64)
    if mount_check is None:
        from ..r7_registry_reader_mount import _exact_mountinfo
        def mount_check(path,access):
            sc.need(_exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),path,access),ERROR)
    mount_check(old_profile.parent,b'ro');mount_check(old_validator.parent,b'ro')
    fd=os.open(old_profile,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        row=os.fstat(f.fileno());sc.need(stat.S_ISREG(row.st_mode) and row.st_nlink==1 and 0<row.st_size<=1048576,ERROR)
        raw=f.read(1048577)
    config=sc.loads_strict(raw)
    sc.need(sc.digest(config)==profile_digest and config['schemaVersion']==3
            and row.st_uid==20002 and row.st_gid==20002 and stat.S_IMODE(row.st_mode)==0o600
            and _dir(old_profile.parent).st_uid==20002 and stat.S_IMODE(_dir(old_profile.parent).st_mode)==0o700,ERROR)
    pin=config['sourceWrite']['validatorRevision'];sc.hex_id(pin,40)
    sc.need((config['readerUid'],config['readerGid'])==(10001,10001),ERROR)
    _validator(old_validator,pin)
    paths={k:root/k for k in ROOTS}
    for path in paths.values():mount_check(path,b'rw' if mode=='initialize' else b'ro')
    ids=[(_dir(path).st_dev,_dir(path).st_ino) for path in paths.values()]
    sc.need(len(set(ids))==len(ids),ERROR)
    empty=all(_dir(path).st_uid==0 and _dir(path).st_gid==0 and not list(path.iterdir()) for path in paths.values())
    if mode=='probe' and empty:return {'state':'EMPTY'}
    if mode=='initialize':
        # All roots must be new and empty BEFORE the first write. A partial
        # initialization is never blindly repeated. The inspect route alone
        # can settle a lost ACK.
        for path in paths.values():
            row=_dir(path)
            sc.need(row.st_uid==0 and row.st_gid==0 and not list(path.iterdir()),ERROR)
        for name,(uid,gid,mode_bits) in ROOTS.items():
            os.chown(paths[name],uid,gid);os.chmod(paths[name],mode_bits)
        repo=paths['validator']/'validator.git'
        _git(old_validator,['clone','--bare','--no-local','--no-hardlinks',str(old_validator),str(repo)])
        _validator(repo,pin)
        for base,dirs,files in os.walk(repo,followlinks=False):
            for name in [*dirs,*files]:
                p=Path(base)/name
                sc.need(not p.is_symlink() and (p.is_dir() or p.is_file()),ERROR)
                os.chown(p,20002,20002);os.chmod(p,0o700 if p.is_dir() else 0o600)
        os.chown(repo,20002,20002);os.chmod(repo,0o700)
        peer,frame=os.urandom(32),os.urandom(32)
        sc.need(peer!=frame,ERROR)
        for role,uid,first in (('registry-keys',20002,'semantic-peer.key'),('gateway-keys',10001,'planner.key')):
            _write_key(paths[role]/first,peer,uid,uid)
            _write_key(paths[role]/'semantic-frame.key',frame,uid,uid)
        for path in paths.values():
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
    result={}
    entries={'validator':{'validator.git'},'registry-keys':{'semantic-peer.key','semantic-frame.key'},
             'gateway-keys':{'planner.key','semantic-frame.key'}}
    for name,(uid,gid,mode_bits) in ROOTS.items():
        path=paths[name];row=_dir(path)
        sc.need((row.st_uid,row.st_gid,stat.S_IMODE(row.st_mode))==(uid,gid,mode_bits)
                and {p.name for p in path.iterdir()}==entries.get(name,set()),ERROR)
        result[name]={'device':row.st_dev,'inode':row.st_ino}
    _validator(paths['validator']/'validator.git',pin)
    peer=_key(paths['registry-keys']/'semantic-peer.key',20002,20002)
    frame=_key(paths['registry-keys']/'semantic-frame.key',20002,20002)
    sc.need(peer==_key(paths['gateway-keys']/'planner.key',10001,10001)
            and frame==_key(paths['gateway-keys']/'semantic-frame.key',10001,10001)
            and peer!=frame,ERROR)
    return {'roots':result,'validatorRevision':pin,'peerKeyDigest':hashlib.sha256(peer).hexdigest(),
            'frameKeyDigest':hashlib.sha256(frame).hexdigest(),'deploymentAuthorized':False}
