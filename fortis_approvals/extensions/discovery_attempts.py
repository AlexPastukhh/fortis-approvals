"""Owner-scoped durable discovery admission, not a merge or approval ledger.

Every scan has a reservation committed before the browser can dispatch it.
A RUNNING/UNKNOWN record cannot be reset by refresh, time, restart or ACK.
Only the exact completed outcome (or cancellation before dispatch) permits
acknowledgement. Core proposal IDs and their existing approval rules remain
authoritative. All mutable operations use the existing maintenance gate.
"""
from ..core import Conflict
from ..integrations.registry_contracts import semantic_contract as sc

_TABLE = 'owner_discovery_attempts_v1'
_SCHEMA = """CREATE TABLE owner_discovery_attempts_v1 (
    seq INTEGER PRIMARY KEY,
    attempt_id TEXT NOT NULL UNIQUE,
    actor TEXT NOT NULL,
    repository TEXT NOT NULL,
    target TEXT NOT NULL,
    previous_id TEXT,
    state TEXT NOT NULL CHECK(state IN ('RESERVED','RUNNING','COMPLETE','NO_EFFECT','CANCELLED','UNKNOWN')),
    result TEXT,
    mutations TEXT NOT NULL DEFAULT '[]',
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK(acknowledged IN (0,1))
)"""
_TERMINAL = frozenset(('COMPLETE', 'NO_EFFECT', 'CANCELLED'))
_STATES = _TERMINAL | {'RESERVED', 'RUNNING', 'UNKNOWN'}
_ERROR = 'DISCOVERY_ATTEMPT_INVALID'
_MAX_ATTEMPTS = 4096


class DiscoveryAttempts:
    def __init__(self, access, repository, target, reader):
        self.access, self.core, self.gate = access, access.core, access.gate
        self.repository, self.target, self.reader = repository, target, reader

    def _allowed(self, actor):
        sc.need(callable(self.reader), 'DISCOVERY_UNAVAILABLE')
        sc.need(self.access.discovery_authorizer(actor, self.repository)(),
                'POLICY_DENIED')

    @staticmethod
    def _schema(db, *, create=False):
        row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (_TABLE,)).fetchone()
        if row is None:
            if not create:
                return False
            db.execute(_SCHEMA)
        else:
            sc.need(row[0] == _SCHEMA, _ERROR)
        # A known optional companion table, not a wildcard schema exception.
        objects=[tuple(r) for r in db.execute(
            "SELECT type,name,sql FROM sqlite_master WHERE tbl_name=? ORDER BY type,name",(_TABLE,))]
        sc.need(objects==[('index','sqlite_autoindex_'+_TABLE+'_1',None),
                          ('table',_TABLE,_SCHEMA)],_ERROR)
        return True

    def _row(self, db, actor, ident=None):
        if not self._schema(db):
            return None
        sql = ("SELECT * FROM "+_TABLE+" WHERE repository=? AND target=?")
        args = [self.repository, self.target]
        if ident is not None:
            sql += " AND attempt_id=?"
            args.append(ident)
        row = db.execute(sql+" ORDER BY seq DESC LIMIT 1", args).fetchone()
        if row is not None:
            sc.need(row['actor'] == actor, 'POLICY_DENIED')
        return row

    @staticmethod
    def _view(row):
        if row is None:
            return None
        ident, previous, state = row['attempt_id'], row['previous_id'], row['state']
        sc.uuid_id(ident)
        if previous is not None:
            sc.uuid_id(previous)
        sc.need(state in _STATES and row['acknowledged'] in (0, 1)
                and (not row['acknowledged'] or state in _TERMINAL), _ERROR)
        raw = row['result']
        sc.need(raw is None or type(raw) is str and len(raw.encode()) <= 262144, _ERROR)
        result = None if raw is None else sc.loads_strict(raw)
        sc.need((state == 'COMPLETE' and type(result) is list and len(result) <= 220)
                or (state == 'NO_EFFECT' and type(result) is dict)
                or (state not in ('COMPLETE', 'NO_EFFECT') and result is None), _ERROR)
        sc.need(raw is None or raw==sc.canonical(result),_ERROR)
        if state=='COMPLETE':
            from ..incidents import IncidentCore
            from .native_merge_discovery import BLOCKED_CODES
            for item in result:
                sc.need(type(item) is dict and type(item.get('number')) is int
                        and 0<item['number']<=1000000,_ERROR)
                if item.get('state')=='BLOCKED':
                    sc.fields(item,('number','state','reason'))
                    sc.need(item['reason'] in BLOCKED_CODES|{
                        'EXTERNAL_MERGE','REVIEW_CHANGED','PROPOSAL_UNAVAILABLE'},_ERROR)
                else:
                    sc.fields(item,('number','state','requestId'))
                    sc.need(item['state'] in IncidentCore.STATES,_ERROR)
                    sc.uuid_id(item['requestId'])
        elif state=='NO_EFFECT':
            from ..workflow.error_diagnostics import ERROR_CODES
            from .native_merge_discovery import DISCOVERY_STAGES
            sc.need(set(result) in ({'code'},{'code','stage'},{'code','stage','number'})
                    and result['code'] in ERROR_CODES,_ERROR)
            if 'stage' in result:
                sc.need(result['stage'] in DISCOVERY_STAGES,_ERROR)
            if 'number' in result:
                sc.need(type(result['number']) is int and 0<result['number']<=1000000,_ERROR)
        mutations = sc.loads_strict(row['mutations'])
        sc.need(type(mutations) is list and len(mutations)<=240
                and row['mutations']==sc.canonical(mutations), _ERROR)
        for mutation in mutations:
            sc.fields(mutation, ('kind','requestId'))
            sc.need(mutation['kind'] in ('SUBMIT','SETTLE'), _ERROR)
            sc.uuid_id(mutation['requestId'])
        sc.need(len({(m['kind'],m['requestId']) for m in mutations})==len(mutations)
                and (state not in ('RESERVED','NO_EFFECT','CANCELLED') or not mutations), _ERROR)
        outcome = {'requestId': ident, 'previous': previous, 'state': state,
                   'result': result, 'mutations': mutations}
        return {**outcome, 'digest': sc.digest(outcome),
                'acknowledged': bool(row['acknowledged'])}

    def status(self, actor, ident=None):
        self._allowed(actor)
        if ident is not None:
            sc.uuid_id(ident)
        with self.core._db() as db:
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
            result = self._view(self._row(db, actor, ident))
        self._allowed(actor)
        return {'attempt': result}

    def prepare(self, actor, body):
        sc.fields(body, ('requestId', 'previous'))
        ident, previous = body['requestId'], body['previous']
        sc.uuid_id(ident)
        if previous is not None:
            sc.uuid_id(previous)
        self._allowed(actor)
        with self.gate.reserve():
            self._allowed(actor)
            with self.core._db() as db:
                db.execute('BEGIN IMMEDIATE')
                self._schema(db, create=True)
                current = self._view(self._row(db, actor))
                if ((current is None and previous is not None)
                        or (current is not None and
                            (current['requestId'] != previous or not current['acknowledged']))):
                    raise Conflict('DISCOVERY_ORIGINAL_REQUIRED')
                if db.execute("SELECT 1 FROM "+_TABLE+" WHERE attempt_id=?", (ident,)).fetchone():
                    raise Conflict('DISCOVERY_ORIGINAL_REQUIRED')
                sc.need(db.execute("SELECT COALESCE(MAX(seq),0) FROM "+_TABLE).fetchone()[0]
                        <_MAX_ATTEMPTS,'DISCOVERY_HISTORY_LIMIT')
                db.execute("INSERT INTO "+_TABLE+
                           "(attempt_id,actor,repository,target,previous_id,state) VALUES(?,?,?,?,?,'RESERVED')",
                           (ident,actor,self.repository,self.target,previous))
                result = self._view(self._row(db, actor))
            return {'attempt': result}

    def _change(self, actor, ident, before, after, result=None):
        raw = None if result is None else sc.canonical(result)
        sc.need(raw is None or len(raw.encode()) <= 262144, _ERROR)
        with self.core._db() as db:
            db.execute('BEGIN IMMEDIATE')
            current = self._view(self._row(db, actor))
            if (current is None or current['requestId'] != ident
                    or current['state'] != before or current['acknowledged']):
                raise Conflict('DISCOVERY_ORIGINAL_REQUIRED')
            updated = db.execute("UPDATE "+_TABLE+
                " SET state=?,result=? WHERE attempt_id=? AND state=? AND acknowledged=0",
                (after,raw,ident,before)).rowcount
            sc.need(updated == 1, _ERROR)
            return self._view(self._row(db, actor))

    def _record_mutation(self, actor, ident, kind, request_id):
        sc.need(kind in ('SUBMIT','SETTLE'), _ERROR)
        sc.uuid_id(request_id)
        with self.core._db() as db:
            db.execute('BEGIN IMMEDIATE')
            current = self._view(self._row(db, actor))
            sc.need(current is not None and current['requestId']==ident
                    and current['state']=='RUNNING' and not current['acknowledged'], _ERROR)
            entry = {'kind':kind,'requestId':request_id}
            mutations = current['mutations']
            # A scan never replays a mutation. Repeated observations of the
            # same original settlement may be recorded once, not dispatched
            # a second time by this ledger.
            if entry not in mutations:
                sc.need(len(mutations)<240, _ERROR)
                mutations.append(entry)
                sc.need(db.execute("UPDATE "+_TABLE+
                    " SET mutations=? WHERE attempt_id=? AND state='RUNNING'",
                    (sc.canonical(mutations),ident)).rowcount==1, _ERROR)

    def execute(self, actor, body):
        sc.fields(body, ('requestId',))
        ident = body['requestId']
        sc.uuid_id(ident)
        self._allowed(actor)
        with self.gate.reserve():
            self._allowed(actor)
            # No scan may run until this CAS is committed. A failed commit or
            # duplicate dispatch is not authority to invoke the reader.
            self._change(actor, ident, 'RESERVED', 'RUNNING')
            mutating = False

            def before_mutation(kind, request_id):
                nonlocal mutating
                mutating = True
                self._record_mutation(actor, ident, kind, request_id)

            try:
                rows = self.access.discover(actor, repository=self.repository,
                    target=self.target, reader=self.reader, before_mutation=before_mutation)
            except Exception as exc:
                if mutating:
                    self._change(actor, ident, 'RUNNING', 'UNKNOWN')
                    # A domain error after a possible mutation is not a
                    # proven rejection of the scan. No re-dispatch/unlock.
                    raise RuntimeError('DISCOVERY_OUTCOME_UNCONFIRMED') from None
                from ..workflow.error_diagnostics import category
                from .native_merge_discovery import DiscoveryObservationFailure
                detail = {'code': category(exc)}
                if isinstance(exc, DiscoveryObservationFailure):
                    detail = dict(exc.diagnostic)
                self._change(actor, ident, 'RUNNING', 'NO_EFFECT', detail)
                raise
            # Persist the full result before returning the HTTP ACK. If
            # settlement fails, RUNNING is deliberately left unresolved.
            self._change(actor, ident, 'RUNNING', 'COMPLETE', rows)
            return rows

    def cancel(self, actor, body):
        sc.fields(body, ('requestId',))
        ident = body['requestId']
        sc.uuid_id(ident)
        self._allowed(actor)
        with self.gate.reserve():
            self._allowed(actor)
            # The only cancellation is an undispatched reservation. This CAS
            # fences a delayed original POST; RUNNING is never cancelled.
            return {'attempt': self._change(actor, ident, 'RESERVED', 'CANCELLED')}

    def acknowledge(self, actor, body):
        sc.fields(body, ('requestId', 'digest'))
        ident, digest = body['requestId'], body['digest']
        sc.uuid_id(ident)
        sc.hex_id(digest, 64)
        self._allowed(actor)
        with self.gate.reserve():
            self._allowed(actor)
            with self.core._db() as db:
                db.execute('BEGIN IMMEDIATE')
                current = self._view(self._row(db, actor))
                if (current is None or current['requestId'] != ident
                        or current['state'] not in _TERMINAL or current['digest'] != digest):
                    raise Conflict('DISCOVERY_ORIGINAL_REQUIRED')
                if not current['acknowledged']:
                    sc.need(db.execute("UPDATE "+_TABLE+
                        " SET acknowledged=1 WHERE attempt_id=? AND acknowledged=0",
                        (ident,)).rowcount == 1, _ERROR)
                return {'attempt': self._view(self._row(db, actor))}

def inspect_history(db):
    """Validate the known optional table in the owning read-only snapshot.

    Full state byte seals still bind all rows; the legacy companion schema
    projection is allowed only at an already activated, empty-parent reopen.
    No writes, cleanup or unknown-outcome normalization.
    """
    sc.need(db.in_transaction and db.execute('PRAGMA query_only').fetchone()[0]==1,
            'DISCOVERY_HISTORY_READ_ONLY_REQUIRED')
    if not DiscoveryAttempts._schema(db):
        return False
    latest={}
    count=0
    for row in db.execute("SELECT * FROM "+_TABLE+" ORDER BY seq"):
        count+=1
        sc.need(count<=_MAX_ATTEMPTS and row['seq']==count,_ERROR)
        sc.repository(row['repository']);sc.name(row['target'])
        sc.need(type(row['actor']) is str and 0<len(row['actor'])<=256,_ERROR)
        view=DiscoveryAttempts._view(row)
        scope=(row['repository'],row['target'])
        prior=latest.get(scope)
        if prior is None:
            sc.need(view['previous'] is None,_ERROR)
        else:
            sc.need(prior['actor']==row['actor'] and prior['view']['acknowledged']
                    and view['previous']==prior['view']['requestId'],_ERROR)
        latest[scope]={'actor':row['actor'],'view':view}
    sc.need(count>0,_ERROR)
    return True
