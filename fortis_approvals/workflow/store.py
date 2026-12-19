"""Gateway-owned durable artifact, task and worker job records."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import time
from .error_diagnostics import evidence
import uuid
from ..core import Conflict, Denied, canonical
from .common import MAX_BUNDLE, secure_dir, require

BOOTSTRAP_ARTIFACT_COUNT_LIMIT = 16
BOOTSTRAP_ARTIFACT_BYTES_LIMIT = 128 * 1024 * 1024
BOOTSTRAP_ARTIFACT_TTL_SECONDS = 24 * 60 * 60
_ARTIFACT_FILE = re.compile(r"^[0-9a-f]{64}\.bundle$")


def _bootstrap_binding(metadata):
    # stagedAtUtc is bookkeeping, not part of the immutable artifact binding.
    return {key: value for key, value in metadata.items() if key != "stagedAtUtc"}


class Store:
    def __init__(self, root):
        self.root=secure_dir(root);self.artifacts=secure_dir(self.root/'artifacts');self.visual_media=secure_dir(self.root/'visual-media')
        self.artifact_lock=threading.RLock()
        self.path=self.root/'workflow.sqlite'
        if not self.path.exists():
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        require(not self.path.is_symlink() and self.path.stat().st_uid==os.geteuid() and
                self.path.stat().st_mode & 0o777==0o600,'WORKFLOW_STORE_PERMISSIONS')
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS artifacts(actor TEXT,digest TEXT,metadata TEXT,PRIMARY KEY(actor,digest));
                CREATE TABLE IF NOT EXISTS visual_media(request_id TEXT,actor TEXT,repo TEXT,run_id TEXT,idx INTEGER,sha TEXT,size INTEGER,name TEXT,PRIMARY KEY(request_id,idx));
                CREATE TABLE IF NOT EXISTS tasks(actor TEXT,repo TEXT,task TEXT,data TEXT,PRIMARY KEY(actor,repo,task));
                CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,actor TEXT,payload TEXT,state TEXT,claim TEXT,result TEXT,error TEXT);
            """)
            columns={r[1] for r in db.execute('PRAGMA table_info(jobs)')}
            for name,kind in (('claimed_at','INTEGER'),('heartbeat_at','INTEGER'),
                              ('diagnostic','TEXT')):
                if name not in columns:
                    db.execute('ALTER TABLE jobs ADD COLUMN '+name+' '+kind)

    @contextmanager
    def db(self):
        db=sqlite3.connect(self.path,timeout=10);db.row_factory=sqlite3.Row;db.execute('PRAGMA synchronous=FULL')
        try:
            with db:yield db
        finally:db.close()

    def task(self,actor,repo,task):
        with self.db() as db:row=db.execute('SELECT data FROM tasks WHERE actor=? AND repo=? AND task=?',(actor,repo,task)).fetchone()
        require(row is not None,'WORKFLOW_TASK_NOT_REGISTERED');return json.loads(row[0])

    def register(self,actor,repo,task,value):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT data FROM tasks WHERE actor=? AND repo=? AND task=?',(actor,repo,task)).fetchone()
            if row:
                previous=json.loads(row[0]);previous.pop('closed',None)
                if canonical(previous)!=canonical(value):raise Conflict('WORKFLOW_TASK_CONFLICT')
            else:db.execute('INSERT INTO tasks VALUES(?,?,?,?)',(actor,repo,task,canonical(value)))

    def close_task(self,actor,repo,task):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT data FROM tasks WHERE actor=? AND repo=? AND task=?',(actor,repo,task)).fetchone()
            require(row is not None,'WORKFLOW_TASK_NOT_REGISTERED')
            value=json.loads(row[0]);value['closed']=True
            db.execute('UPDATE tasks SET data=? WHERE actor=? AND repo=? AND task=?',(canonical(value),actor,repo,task))

    def stage_visual_png(self,actor,request_id,repo,run_id,index,name,digest,data):
        import hashlib
        import re
        from ..core import Denied
        require(repo=='visual-workspace' and type(run_id) is str and
                re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}',run_id) and
                type(request_id) is str and str(uuid.UUID(request_id))==request_id and
                type(index) is int and 0<=index<5 and
                type(name) is str and 1<=len(name)<=120 and
                type(digest) is str and re.fullmatch(r'[0-9a-f]{64}',digest) and
                type(data) is bytes and 24<=len(data)<=10*1024*1024 and
                data.startswith(b'\x89PNG\r\n\x1a\n') and data[12:16]==b'IHDR' and
                hashlib.sha256(data).hexdigest()==digest,'VISUAL_MEDIA_INVALID')
        file=self.visual_media/(request_id+'-'+str(index)+'-'+digest+'.png')
        meta=(request_id,actor,repo,run_id,index,digest,len(data),name)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT request_id,actor,repo,run_id,idx,sha,size,name FROM visual_media WHERE request_id=? AND idx=?',(request_id,index)).fetchone()
            require(row is None or tuple(row)==meta,'VISUAL_MEDIA_CONFLICT')
            if file.exists():
                require(not file.is_symlink() and hashlib.sha256(file.read_bytes()).hexdigest()==digest,'VISUAL_MEDIA_CHANGED')
            else:
                fd=os.open(file,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'wb') as out:out.write(data);out.flush();os.fsync(out.fileno())
            db.execute('INSERT OR IGNORE INTO visual_media VALUES(?,?,?,?,?,?,?,?)',meta)
        return dict(index=index,sha256=digest,size=len(data),name=name)

    def visual_png(self,actor,request_id,repo,run_id,item):
        import hashlib
        with self.db() as db:
            row=db.execute('SELECT actor,repo,run_id,sha,size,name FROM visual_media WHERE request_id=? AND idx=?',
                           (request_id,item['index'])).fetchone()
        require(row is not None and tuple(row)==(actor,repo,run_id,item['sha256'],item['size'],item['name']),
                'VISUAL_MEDIA_BINDING_INVALID')
        file=self.visual_media/(request_id+'-'+str(item['index'])+'-'+item['sha256']+'.png')
        require(file.is_file() and not file.is_symlink() and file.stat().st_size==item['size'],
                'VISUAL_MEDIA_MISSING')
        data=file.read_bytes()
        require(hashlib.sha256(data).hexdigest()==item['sha256'],'VISUAL_MEDIA_CHANGED')
        return data

    def artifact(self,actor,ident):
        with self.db() as db:row=db.execute('SELECT metadata FROM artifacts WHERE actor=? AND digest=?',(actor,ident)).fetchone()
        require(row is not None,'WORKFLOW_ARTIFACT_UNAVAILABLE')
        return json.loads(row[0])

    def save_artifact(self,actor,ident,metadata):
        with self.artifact_lock:
            with self.db() as db:
                row=db.execute('SELECT metadata FROM artifacts WHERE actor=? AND digest=?',(actor,ident)).fetchone()
                if row and row[0]!=canonical(metadata):raise Conflict('WORKFLOW_ARTIFACT_CONFLICT')
                # A content digest may not be reused across task-push and
                # bootstrap_main artifact contracts even via another actor row.
                for (raw,) in db.execute('SELECT metadata FROM artifacts WHERE digest=?',(ident,)):
                    if json.loads(raw).get('kind')=='bootstrap_main':
                        raise Conflict('WORKFLOW_ARTIFACT_CONFLICT')
                db.execute('INSERT OR IGNORE INTO artifacts VALUES(?,?,?)',(actor,ident,canonical(metadata)))

    def _artifact_files(self):
        # Only content-addressed bundle names belong in this protected store.
        result={}
        for entry in os.scandir(self.artifacts):
            info=entry.stat(follow_symlinks=False)
            require(entry.name.endswith('.bundle') and
                    _ARTIFACT_FILE.fullmatch(entry.name) is not None and
                    stat.S_ISREG(info.st_mode),
                    'WORKFLOW_ARTIFACT_INVALID')
            result[entry.name[:-7]]=dict(size=info.st_size,mtime=int(info.st_mtime))
        return result

    def stage_bootstrap_artifact(self, actor, digest, data, metadata, *, protected,
                                 protected_orphans=None, now=None):
        """Stage one immutable bootstrap bundle with finite quota and safe reclaim.

        Serialized with artifact admission/reclaim by artifact_lock. The file is
        written before its SQLite metadata row; a crash in between leaves an
        orphan file that is counted by quota and reclaimable only after TTL if
        unprotected. Metadata/file inconsistencies fail closed without deleting
        evidence; protected metadata-less orphans are never reclaimed.
        """
        now=int(time.time()) if now is None else now
        require(type(now) is int and now>=0,'WORKFLOW_ARTIFACT_INVALID')
        require(type(digest) is str and re.fullmatch('[0-9a-f]{64}',digest) and
                type(data) is bytes and 0<len(data)<=MAX_BUNDLE and
                hashlib.sha256(data).hexdigest()==digest and
                type(metadata) is dict and metadata.get('kind')=='bootstrap_main' and
                metadata.get('artifactSha256')==digest and
                metadata.get('bundleBytes')==len(data) and
                type(protected) in (set,frozenset,tuple,list) and
                all(type(x) is str and re.fullmatch('[0-9a-f]{64}',x) for x in protected),
                'GITHUB_BOOTSTRAP_ARTIFACT_INVALID')
        if protected_orphans is None:
            protected_orphans=protected
        require(type(protected_orphans) in (set,frozenset,tuple,list) and
                all(type(x) is str and re.fullmatch('[0-9a-f]{64}',x)
                    for x in protected_orphans),
                'GITHUB_BOOTSTRAP_ARTIFACT_INVALID')
        protected=frozenset(protected)
        # Metadata-less orphans stay unaffected by active-row protection.
        protected_orphans=frozenset(protected_orphans)|protected
        stored={**metadata,'kind':'bootstrap_main','artifactSha256':digest,
                'bundleBytes':len(data),'stagedAtUtc':now}
        target=self.artifacts/(digest+'.bundle')
        def parse_metadata(raw):
            try: value=json.loads(raw)
            except (TypeError,ValueError):
                raise Denied('WORKFLOW_ARTIFACT_INVALID') from None
            require(type(value) is dict,'WORKFLOW_ARTIFACT_INVALID')
            return value
        def read_artifact_file(name, expected_size=None):
            path=self.artifacts/(name+'.bundle')
            try:
                require(not path.is_symlink() and path.is_file(),
                        'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
                info=path.stat()
                require(0<info.st_size<=MAX_BUNDLE and
                        (expected_size is None or info.st_size==expected_size),
                        'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
                raw=path.read_bytes()
            except Denied:
                raise
            except OSError:
                raise Denied('GITHUB_BOOTSTRAP_ARTIFACT_CHANGED') from None
            require(len(raw)==info.st_size and
                    hashlib.sha256(raw).hexdigest()==name,
                    'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
            return info,raw
        with self.artifact_lock:
            with self.db() as db:
                db.execute('BEGIN IMMEDIATE')
                row=db.execute('SELECT metadata FROM artifacts WHERE actor=? AND digest=?',
                               (actor,digest)).fetchone()
                if row is not None:
                    old=parse_metadata(row[0])
                    require(old.get('kind')=='bootstrap_main' and
                            canonical(_bootstrap_binding(old))==canonical(_bootstrap_binding(stored)),
                            'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
                    read_artifact_file(digest,expected_size=len(data))
                    require(target.stat().st_size==len(data) and
                            hashlib.sha256(target.read_bytes()).hexdigest()==digest,
                            'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
                    return old
                other=[parse_metadata(raw) for (raw,) in db.execute(
                    'SELECT metadata FROM artifacts WHERE digest=?',(digest,))]
                require(not other and all(item.get('kind')=='bootstrap_main'
                        for item in other), 'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
                files=self._artifact_files()
                if digest in files:
                    info=files[digest]
                    require(info['size']==len(data),'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
                    read_artifact_file(digest,expected_size=len(data))
                    require(hashlib.sha256(target.read_bytes()).hexdigest()==digest,
                            'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
                rows=[(r['actor'],r['digest'],parse_metadata(r['metadata']))
                      for r in db.execute('SELECT actor,digest,metadata FROM artifacts')]
                known={d for _,d,_ in rows}
                bootstrap=[]
                # Validate every metadata/file pair and orphan file BEFORE any
                # reclaim mutation. Inconsistency fails closed and preserves
                # the existing evidence bytes/rows for manual review.
                for a,d,m in rows:
                    require(type(d) is str and re.fullmatch('[0-9a-f]{64}',d) is not None and
                            type(m) is dict,'WORKFLOW_ARTIFACT_INVALID')
                    if d not in files:
                        raise Denied('WORKFLOW_ARTIFACT_INVALID')
                    if m.get('kind')=='bootstrap_main':
                        require(type(m.get('stagedAtUtc')) is int and m['stagedAtUtc']>=0 and
                                type(m.get('bundleBytes')) is int and 0<m['bundleBytes']<=MAX_BUNDLE and
                                type(m.get('artifactSha256')) is str and m['artifactSha256']==d and
                                files[d]['size']==m['bundleBytes'],
                                'WORKFLOW_ARTIFACT_INVALID')
                        read_artifact_file(d,expected_size=m['bundleBytes'])
                        bootstrap.append((a,d,m))
                    else:
                        # Task/other artifacts are never deleted by bootstrap
                        # reclaim. Validate cheap metadata/file invariants
                        # under lock; full content digest is rechecked whenever
                        # the task artifact is actually used, avoiding an
                        # unbounded read of all existing task bytes here.
                        require(files[d]['size']<=MAX_BUNDLE,'WORKFLOW_ARTIFACT_INVALID')
                        if 'bundleSha256' in m:
                            require(type(m['bundleSha256']) is str and
                                    m['bundleSha256']==d,
                                    'WORKFLOW_ARTIFACT_INVALID')
                orphans={}
                for d,info in files.items():
                    if d in known or d==digest:
                        continue
                    # Metadata-less file from an interrupted stage/reclaim or a
                    # corrupt store entry. Content must match its digest name;
                    # a mismatch is evidence and must not be deleted.
                    read_artifact_file(d,expected_size=info['size'])
                    orphans[d]=info
                reclaim_rows=[]
                reclaim_row_digests=set()
                reclaim_orphan_digests=set()
                kept=[]
                for a,d,m in bootstrap:
                    if d not in protected and m['stagedAtUtc']+BOOTSTRAP_ARTIFACT_TTL_SECONDS<=now:
                        reclaim_rows.append((a,d))
                        if d in files:reclaim_row_digests.add(d)
                    else:
                        kept.append((a,d,m))
                for d,info in list(orphans.items()):
                    # Protected metadata-less orphans are still counted and
                    # never reclaimed, even after TTL.
                    if (d not in protected and d not in protected_orphans and
                            info['mtime']+BOOTSTRAP_ARTIFACT_TTL_SECONDS<=now):
                        reclaim_orphan_digests.add(d);del orphans[d]
                for a,d in reclaim_rows:
                    db.execute('DELETE FROM artifacts WHERE actor=? AND digest=?',(a,d))
                # Recompute remaining rows in case a shared task row kept bytes.
                remaining_rows={r[0] for r in db.execute('SELECT digest FROM artifacts')}
                reclaim_paths=[]
                for d in reclaim_row_digests:
                    if d not in remaining_rows and d not in protected:
                        reclaim_paths.append(self.artifacts/(d+'.bundle'))
                for d in reclaim_orphan_digests:
                    if (d not in remaining_rows and d not in protected and
                            d not in protected_orphans):
                        reclaim_paths.append(self.artifacts/(d+'.bundle'))
                count=len(kept)+len(orphans)+(1 if digest in files else 0)
                total=sum(m['bundleBytes'] for _,_,m in kept)
                total+=sum(info['size'] for info in orphans.values())
                if digest in files:total+=files[digest]['size']
                additional_count=0 if digest in files else 1
                additional_bytes=0 if digest in files else len(data)
                exceeded=(count+additional_count>BOOTSTRAP_ARTIFACT_COUNT_LIMIT or
                          total+additional_bytes>BOOTSTRAP_ARTIFACT_BYTES_LIMIT)
                db.execute('COMMIT')
            for path in reclaim_paths:
                if path.exists():path.unlink()
            if exceeded:
                raise Denied('GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED')
            if digest not in files:
                try:
                    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                except FileExistsError:
                    require(not target.is_symlink() and target.is_file() and
                            target.stat().st_size==len(data) and
                            hashlib.sha256(target.read_bytes()).hexdigest()==digest,
                            'GITHUB_BOOTSTRAP_ARTIFACT_CHANGED')
                else:
                    with os.fdopen(fd,'wb') as stream:
                        stream.write(data);stream.flush();os.fsync(stream.fileno())
            with self.db() as db:
                db.execute('BEGIN IMMEDIATE')
                current=db.execute('SELECT metadata FROM artifacts WHERE actor=? AND digest=?',
                                   (actor,digest)).fetchone()
                if current is not None:
                    old=parse_metadata(current[0])
                    require(canonical(_bootstrap_binding(old))==canonical(_bootstrap_binding(stored)),
                            'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
                    return old
                require(db.execute('SELECT 1 FROM artifacts WHERE digest=?',(digest,)).fetchone() is None,
                        'GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH')
                db.execute('INSERT INTO artifacts VALUES(?,?,?)',
                           (actor,digest,canonical(stored)))
            return stored

    def enqueue(self,actor,payload):
        with self.db() as db:
            row=db.execute('SELECT actor,payload FROM jobs WHERE id=?',(payload['requestId'],)).fetchone()
            if row and tuple(row)!=(actor,canonical(payload)):raise Conflict('WORKFLOW_JOB_CONFLICT')
            db.execute("INSERT OR IGNORE INTO jobs(id,actor,payload,state,claim,result,error) "
                       "VALUES(?,?,?,'QUEUED',NULL,NULL,NULL)",
                       (payload['requestId'],actor,canonical(payload)))

    def claim(self,actor,ident):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM jobs WHERE id=? AND actor=?',(ident,actor)).fetchone()
            if row is None:return None
            # An existing claim is owned by its original executor. Re-delivery
            # of its token/payload could replay an unjournaled partial effect.
            if row['state']=='CLAIMED':return dict(state='CLAIMED')
            if row['state']!='QUEUED':return dict(state=row['state'])
            claim=str(uuid.uuid4())
            db.execute("UPDATE jobs SET state='CLAIMED',claim=?,claimed_at=? WHERE id=?",
                       (claim,int(time.time()),ident))
            return dict(state='CLAIMED',claim=claim,payload=json.loads(row['payload']))

    def heartbeat(self,actor,ident,claim):
        """Best-effort claim-token-bound observation, never a claim renewal.

        Does not authorize a replay, release, cancellation or new executor.
        """
        require(type(claim) is str and len(claim)==36,'WORKFLOW_CLAIM_INVALID')
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            updated=db.execute("UPDATE jobs SET heartbeat_at=? WHERE id=? AND actor=? "
                               "AND claim=? AND state='CLAIMED'",
                               (int(time.time()),ident,actor,claim)).rowcount
            require(updated==1,'WORKFLOW_HEARTBEAT_CLAIM_INVALID')

    def activity(self,actor,*,offset=0,limit=100):
        """Actor-only snapshot. Stale/missing heartbeat is not quiescence proof."""
        require(type(offset) is int and 0<=offset<=1000000 and
                type(limit) is int and 1<=limit<=100,'WORKFLOW_ACTIVITY_PAGINATION_INVALID')
        now=int(time.time())
        with self.db() as db:
            db.execute('BEGIN')
            counts=dict(db.execute("SELECT state,COUNT(*) FROM jobs WHERE actor=? "
                                   "AND state IN ('QUEUED','CLAIMED') GROUP BY state",(actor,)))
            rows=db.execute("SELECT id,state,claimed_at,heartbeat_at FROM jobs "
                            "WHERE actor=? AND state IN ('QUEUED','CLAIMED') "
                            "ORDER BY id DESC LIMIT ? OFFSET ?",(actor,limit,offset)).fetchall()
        items=[]
        for r in rows:
            at=r['heartbeat_at']
            if r['state']=='QUEUED':signal='NOT_CLAIMED'
            elif at is None:signal='NO_HEARTBEAT_UNCONFIRMED'
            elif 0<=now-at<=30:signal='RECENT_HEARTBEAT_UNCONFIRMED'
            else:signal='STALE_HEARTBEAT_UNCONFIRMED'
            items.append(dict(requestId=r['id'],jobState=r['state'],
                              claimedAt=r['claimed_at'],lastHeartbeatAt=at,
                              signal=signal))
        total=sum(counts.values())
        next_offset=offset+len(items) if offset+len(items)<total else None
        return dict(schemaVersion=1,observedAt=now,total=total,
                    queued=counts.get('QUEUED',0),claimed=counts.get('CLAIMED',0),
                    offset=offset,limit=limit,items=items,
                    truncated=next_offset is not None,nextOffset=next_offset,
                    quiescenceProven=False)

    def finish(self,actor,ident,claim,result,error,diagnostic=None):
        require(error in (None,'STALE','UNCERTAIN') and (error is not None or type(result) is dict),'WORKFLOW_COMPLETION_INVALID')
        require(diagnostic is None or (error=='UNCERTAIN' and type(diagnostic) is dict and
                set(diagnostic)=={'stage','code'} and evidence(diagnostic['stage'],diagnostic['code'])==diagnostic),
                'WORKFLOW_DIAGNOSTIC_INVALID')
        encoded_diagnostic=canonical(diagnostic) if diagnostic is not None else None
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM jobs WHERE id=? AND actor=?',(ident,actor)).fetchone()
            require(row and row['claim']==claim and row['state'] in ('CLAIMED','DONE','FAILED'),'WORKFLOW_CLAIM_INVALID')
            encoded=canonical(result)
            if row['state'] in ('DONE','FAILED'):
                if row['result']!=encoded or row['error']!=error or row['diagnostic']!=encoded_diagnostic:
                    raise Conflict('WORKFLOW_COMPLETION_CONFLICT')
                return
            db.execute('UPDATE jobs SET state=?,result=?,error=?,diagnostic=? WHERE id=?',
                       ('FAILED' if error else 'DONE',encoded,error,encoded_diagnostic,ident))

    def job(self,ident):
        with self.db() as db:row=db.execute('SELECT * FROM jobs WHERE id=?',(ident,)).fetchone()
        return dict(row) if row else None
