"""Private versioned authenticated Registry frame; no public ingress.

Frame key is separately provisioned by trusted owner composition and
distinct from the peer challenge key. No legacy fallback, no caller key,
no arbitrary method/path/actor selection from public DTOs.
"""
import time
import hashlib
import hmac
import re
import uuid
from dataclasses import dataclass
from types import MappingProxyType
from ...core import canonical, loads_strict, Denied
from .semantic_contract import digest, need, uuid_id, validate_params, fields, hex_id, subject, subject_key
from . import semantic_contract as sc
from . import source_lineage_contract as lc

MAX_REQUEST=65536
MAX_REPLY=270000
ACTIONS=('READ','WRITE','BEGIN_GROUP','HOLD_SNAPSHOT','PROFILE','SOURCE_PREFLIGHT',
         'SOURCE_REGISTER','SOURCE_LOOKUP','SOURCE_REGISTER_EXTERNAL','SOURCE_LOOKUP_EXTERNAL','CONTROLLER_PAIRED_BEGIN')


def _tag(key,label,value):
    sc.need(type(key) is bytes and len(key)==32,'SEMANTIC_WIRE_KEY_REQUIRED')
    return hmac.new(key,label.encode()+b'\0'+sc.canonical(value).encode(),hashlib.sha256).hexdigest()


def request(value,*,instance,scope,generation):
    sc.fields(value,('schemaVersion','requestId','instanceId','scopeDigest','generation','actor','action','body'))
    sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==2
            and value['instanceId']==instance and value['scopeDigest']==scope
            and value['generation']==generation and value['action'] in ACTIONS,'SEMANTIC_WIRE_BINDING')
    sc.uuid_id(value['requestId']);sc.uuid_id(instance);sc.hex_id(scope,64);sc.hex_id(generation,64)
    sc.need(type(value['actor']) is str and re.fullmatch(r'[A-Za-z0-9._:-]{1,128}',value['actor']))
    body=value['body'];act=value['action']
    if act=='READ':
        sc.fields(body,('operation','params'))
        sc.need(type(body['operation']) is str and body['operation'] in sc.READ_METHODS)
        sc.validate_params(body['operation'],body['params'])
    elif act=='WRITE':
        sc.fields(body,('operation','params','operationId','assertionSource','parentRequestId')
                  + (('group',) if 'group' in body else ()))
        sc.need(body['operation'] in ('begin_release','report_release_result'))
        sc.validate_params(body['operation'],body['params'])
        sc.uuid_id(body['operationId'])
        if body['parentRequestId'] is not None:sc.uuid_id(body['parentRequestId'])
        sc.need(body['assertionSource'] in ('OWNER_DIRECT','OWNER_TRANSCRIBED'))
        if 'group' in body:
            sc.need(body['operation']=='report_release_result' and body['parentRequestId'] is not None)
            sc.fields(body['group'],('params','ordinal'))
            sc.validate_params('report_release_results',body['group']['params'])
            sc.need(type(body['group']['ordinal']) is int and
                    0<=body['group']['ordinal']<len(body['group']['params']['items']))
    elif act=='BEGIN_GROUP':
        sc.fields(body,('params','operationIds','parentRequestId','assertionSource'))
        sc.validate_params('begin_release_group',body['params'])
        ids=body['operationIds']
        sc.need(type(ids) is list and len(ids)==len(body['params']['items']))
        for ident in ids:sc.uuid_id(ident)
        sc.need(len(set(ids))==len(ids))
        sc.uuid_id(body['parentRequestId'])
        sc.need(body['assertionSource'] in ('OWNER_DIRECT','OWNER_TRANSCRIBED'))
    elif act=='CONTROLLER_PAIRED_BEGIN':
        sc.fields(body,('intentDigest','readback'))
        sc.hex_id(body['intentDigest'],64)
        sc.need(type(body['readback']) is bool)
    elif act=='SOURCE_PREFLIGHT':
        sc.fields(body,('proposal',))
        lc.proposal(body['proposal'])
    elif act=='SOURCE_REGISTER':
        lc.merge_registration(body)
    elif act=='SOURCE_REGISTER_EXTERNAL':
        lc.external_registration(body)
    elif act=='SOURCE_LOOKUP_EXTERNAL':
        sc.fields(body,('parentRequestId','proposal'))
        lc.external_operation(body['parentRequestId'])
        lc.proposal(body['proposal'])
    elif act=='SOURCE_LOOKUP':
        sc.fields(body,('context','proposal'))
        lc.source_context(body['context'],body['proposal'])
    elif act=='PROFILE' and body!={}:
        sc.fields(body,('sourceCheckpoint',))
        sc.need(body['sourceCheckpoint'] is True,'SEMANTIC_WIRE_BINDING')
    else:
        sc.need(body=={})
    sc.need(len(sc.canonical(value).encode())<=MAX_REQUEST-128,'SEMANTIC_WIRE_LIMIT')
    return sc.loads_strict(sc.canonical(value))


def seal(key,value):
    return {'request':value,'mac':_tag(key,'registry-semantic-request-v2',value)}


def open_request(key,frame,**pins):
    sc.fields(frame,('request','mac'))
    sc.hex_id(frame['mac'],64)
    value=request(frame['request'],**pins)
    sc.need(hmac.compare_digest(frame['mac'],_tag(key,'registry-semantic-request-v2',value)),
            'SEMANTIC_WIRE_AUTH_DENIED')
    return value


def reply(key,req,result):
    body={'schemaVersion':2,'requestId':req['requestId'],'requestDigest':sc.digest(req),
          'result':result}
    out={'response':body,'mac':_tag(key,'registry-semantic-response-v2',body)}
    sc.need(len(sc.canonical(out).encode())<=MAX_REPLY,'SEMANTIC_WIRE_LIMIT')
    return out


def open_reply(key,req,frame):
    sc.fields(frame,('response','mac'))
    sc.hex_id(frame['mac'],64)
    body=frame['response']
    sc.fields(body,('schemaVersion','requestId','requestDigest','result'))
    sc.need(type(body['schemaVersion']) is int and body['schemaVersion']==2
            and body['requestId']==req['requestId'] and body['requestDigest']==sc.digest(req)
            and hmac.compare_digest(frame['mac'],_tag(key,'registry-semantic-response-v2',body)),
            'SEMANTIC_WIRE_RESPONSE_DENIED')
    return body['result']


# Shared finite scope and deterministic contextual step metadata.
_COORDINATE_NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_READ=frozenset(("registry",op) for op in sc.READ_METHODS)
_WRITE=frozenset(("registry",op) for op in sc.WRITE_METHODS)|{("release","merge_and_register")}

def _coordinate(value):
    need(type(value) is tuple and len(value) in (3,4),"OWNER_POLICY_SCOPE_INVALID")
    need(all(type(part) is str and _COORDINATE_NAME.fullmatch(part) for part in value),"OWNER_POLICY_COORDINATE_INVALID")
    return value


@dataclass(frozen=True)
class Definition:
    service: str
    operation: str
    version: int
    children: tuple
    expansion: str
    protected_owner_gate: bool = False

    def metadata(self):
        return {
            'service': self.service, 'operation': self.operation,
            'version': self.version, 'operationKind': 'composite',
            'children': [{'service': service, 'operation': operation, 'version': version}
                         for service, operation, version in self.children],
            'expansion': self.expansion,
            'protectedOwnerGate': self.protected_owner_gate,
        }

    @property
    def definition_digest(self):
        return digest(self.metadata())


# Only trusted source defines children. Initial policies belong to the
# existing owner policy store; the protected merge gate is not autonomy.
_DEFINITIONS = (
    Definition('registry', 'begin_release_group', 1,
               (('registry', 'begin_release', 1),), 'ordered_subjects'),
    Definition('registry', 'report_release_results', 1,
               (('registry', 'report_release_result', 1),), 'ordered_subjects'),
    Definition('release', 'merge_and_register', 1,
               (('github', 'merge_pull_request', 1),
                ('registry', 'register_merge', 1)), 'bound_verified_outputs', True),
)


def definitions():
    return _DEFINITIONS


def definition(service, operation):
    match = next((row for row in _DEFINITIONS
                  if row.service == service and row.operation == operation), None)
    need(match is not None, 'COMPOSITE_DEFINITION_UNKNOWN')
    return match


def expand_group(service, operation, parent_id, params):
    """Deterministic planned step intents, never callable child permissions.

    Merge output bindings need a separate reviewed implementation. No
    fallback expansion for unsupported recipes or caller-supplied workflows.
    """
    uuid_id(parent_id)
    recipe = definition(service, operation)
    need(recipe.expansion == 'ordered_subjects', 'COMPOSITE_EXPANSION_UNSUPPORTED')
    parsed = validate_params(operation, params)
    child_service, child_operation, child_version = recipe.children[0]
    params_digest = digest(parsed)
    steps = []
    for ordinal, item in enumerate(parsed['items']):
        payload_digest = digest(item)
        binding = {
            'parentId': parent_id, 'definitionDigest': recipe.definition_digest,
            'ordinal': ordinal, 'paramsDigest': params_digest,
            'service': child_service,
            'operation': child_operation, 'version': child_version,
            'payloadDigest': payload_digest,
        }
        step_id = str(uuid.uuid5(uuid.UUID(parent_id), digest(binding)))
        steps.append({**binding, 'stepId': step_id, 'params': item})
    return {
        'parentId': parent_id, 'definitionDigest': recipe.definition_digest,
        'paramsDigest': params_digest, 'steps': steps,
    }


def expand_composite(service, operation, parent_id, params):
    if (service,operation)!=('release','merge_and_register'):
        return expand_group(service,operation,parent_id,params)
    from .source_lineage_contract import merge_expansion
    result=merge_expansion(parent_id,params)
    need(result['definitionDigest']==definition(service,operation).definition_digest,
         'COMPOSITE_DEFINITION_CHANGED')
    return result


_GROUP_CHILD = MappingProxyType({
    'begin_release_group': 'begin_release',
    'report_release_results': 'report_release_result',
})


@dataclass(frozen=True)
class ContextGrant:
    actor: str
    parent_operation: str
    parent_target: str
    child_target: str
    repository: str
    target_id: str
    environment: str
    definition_digest: str

    def record(self):
        parent = _coordinate((self.actor, 'registry', self.parent_operation, self.parent_target))
        need(self.parent_operation in _GROUP_CHILD, 'COMPOSITE_CONTEXT_RECIPE_DENIED')
        child = _coordinate((self.actor, 'registry',
                             _GROUP_CHILD[self.parent_operation], self.child_target))
        item = {'repository': self.repository, 'targetId': self.target_id,
                'environment': self.environment}
        subject(item)
        need(self.definition_digest == definition('registry', self.parent_operation).definition_digest,
             'COMPOSITE_CONTEXT_DEFINITION_CHANGED')
        return {'parent': list(parent), 'child': list(child), 'subject': item,
                'definitionDigest': self.definition_digest}


@dataclass(frozen=True)
class MergeContextGrant:
    actor: str
    parent_target: str
    child_service: str
    child_operation: str
    child_target: str
    repository: str
    definition_digest: str

    def record(self):
        from .semantic_contract import repository
        recipe=definition('release','merge_and_register')
        repository(self.repository)
        need((self.child_service,self.child_operation,1) in recipe.children and
             self.definition_digest==recipe.definition_digest,'MERGE_CONTEXT_RECIPE_DENIED')
        parent=_coordinate((self.actor,'release','merge_and_register',self.parent_target))
        child=_coordinate((self.actor,self.child_service,self.child_operation,self.child_target))
        return {'parent':list(parent),'child':list(child),'repository':self.repository,
                'definitionDigest':self.definition_digest}


def _grant_key(row):
    if 'subject' in row:
        return (tuple(row['parent']),subject_key(row['subject']))
    return (tuple(row['parent']),(row['repository'],row['child'][1],row['child'][2]))


class ContextEnrollment:
    """Immutable, exact finite relation; never an actor wildcard or policy."""

    def __init__(self, grants, *, source_digest, expected_digest):
        hex_id(source_digest, 64)
        hex_id(expected_digest, 64)
        need(type(grants) is tuple and 0 < len(grants) <= 1000
             and all(type(g) in (ContextGrant, MergeContextGrant) for g in grants), 'COMPOSITE_CONTEXT_GRANTS_INVALID')
        rows = [g.record() for g in grants]
        keys = [_grant_key(r) for r in rows]
        need(len(keys) == len(set(keys)), 'COMPOSITE_CONTEXT_DUPLICATE')
        value = {'schemaVersion': 1, 'sourceDigest': source_digest,
                 'grants': sorted(rows, key=canonical)}
        need(digest(value) == expected_digest, 'COMPOSITE_CONTEXT_PIN_MISMATCH')
        self._value = canonical(value)
        self._digest = expected_digest
        self._rows = MappingProxyType({key: canonical(row) for key, row in zip(keys, rows)})

    @classmethod
    def from_reviewed_rows(cls, rows, *, source_digest, expected_digest):
        need(type(rows) is list and 0 < len(rows) <= 1000, 'COMPOSITE_CONTEXT_GRANTS_INVALID')
        grants = []
        for row in rows:
            fields(row, ('parent', 'child', 'definitionDigest',
                         'subject' if type(row) is dict and 'subject' in row else 'repository'))
            parent, child = row['parent'], row['child']
            need(type(parent) is list and len(parent) == 4
                 and type(child) is list and len(child) == 4,
                 'COMPOSITE_CONTEXT_GRANTS_INVALID')
            if 'subject' in row:
                item = row['subject']
                subject(item)
                grant = ContextGrant(parent[0], parent[2], parent[3], child[3],
                                     item['repository'], item['targetId'], item['environment'],
                                     row['definitionDigest'])
            else:
                grant = MergeContextGrant(parent[0], parent[3], child[1], child[2], child[3],
                                          row['repository'], row['definitionDigest'])
            need(grant.record() == row, 'COMPOSITE_CONTEXT_GRANTS_INVALID')
            grants.append(grant)
        return cls(tuple(grants), source_digest=source_digest, expected_digest=expected_digest)

    @property
    def sha(self):
        return self._digest

    def metadata(self):
        return loads_strict(self._value)

    def match(self, actor, parent_target, step):
        # The trusted expansion defines the child, not a caller-controlled op.
        fields(step, ('parentId', 'definitionDigest', 'ordinal', 'paramsDigest',
                      'service', 'operation', 'version', 'payloadDigest', 'stepId', 'params'))
        if (step.get('service'),step.get('operation')) in (
                ('github','merge_pull_request'),('registry','register_merge')):
            from .source_lineage_contract import proposal
            p=proposal(step['params']['proposal'])
            expansion=expand_composite('release','merge_and_register',step['parentId'],p)
            ordinal=step['ordinal']
            need(type(ordinal) is int and 0<=ordinal<2 and expansion['steps'][ordinal]==step,
                 'MERGE_CONTEXT_PAYLOAD_CHANGED')
            coord=_coordinate((actor,'release','merge_and_register',parent_target))
            raw=self._rows.get((coord,(p['repository'],step['service'],step['operation'])))
            need(raw is not None,'MERGE_CONTEXT_SCOPE_DENIED')
            row=loads_strict(raw)
            need(row['repository']==p['repository'] and row['definitionDigest']==step['definitionDigest'],
                 'MERGE_CONTEXT_SCOPE_DENIED')
            return row
        need(step.get('service') == 'registry'
             and type(step.get('operation')) is str
             and type(step.get('version')) is int and step['version'] == 1,
             'COMPOSITE_CONTEXT_STEP_DENIED')
        op = next((p for p, c in _GROUP_CHILD.items() if c == step['operation']), None)
        need(op is not None, 'COMPOSITE_CONTEXT_RECIPE_DENIED')
        params = validate_params(step['operation'], step['params'])
        need(digest(params) == step['payloadDigest'], 'COMPOSITE_CONTEXT_PAYLOAD_CHANGED')
        coord = _coordinate((actor, 'registry', op, parent_target))
        raw = self._rows.get((coord, subject_key(params['subject'])))
        need(raw is not None, 'COMPOSITE_CONTEXT_SCOPE_DENIED')
        row = loads_strict(raw)
        # Exact enrolled subject spelling is retained (no aliases).
        need(row['subject'] == params['subject']
             and row['definitionDigest'] == step['definitionDigest'],
             'COMPOSITE_CONTEXT_SCOPE_DENIED')
        return row


HANDOFF_CHOICES={
    ('release','check_ordinary'):frozenset(('DENY','ASK')),
    ('release','read_handoff'):frozenset(('DENY','ALLOW')),
    ('release','prepare_ordinary'):frozenset(('DENY','ALLOW')),
    ('release','prepare_ordinary_resources'):frozenset(('DENY','ALLOW')),
    ('release','apply_ordinary'):frozenset(('DENY','ASK')),
    ('release','backup_ordinary'):frozenset(('DENY','ASK')),
    ('release','promote_ordinary'):frozenset(('DENY','ASK')),
}
CHECK_HANDOFF_ACTIONS=frozenset({('release','check_ordinary'),('release','read_handoff')})
PREPARE_HANDOFF_ACTIONS=CHECK_HANDOFF_ACTIONS|{('release','prepare_ordinary')}
PHASE_HANDOFF_ACTIONS=frozenset(HANDOFF_CHOICES)-{('release','prepare_ordinary_resources')}
HANDOFF_EPOCHS=(CHECK_HANDOFF_ACTIONS,PREPARE_HANDOFF_ACTIONS,PHASE_HANDOFF_ACTIONS,frozenset(HANDOFF_CHOICES))

def enrollment_choices(coordinate):
    # One rule for review, compiled install and historical replay.
    return HANDOFF_CHOICES.get(tuple(coordinate[1:3]),frozenset(('DENY','ASK','ALLOW')))


def enrollment_addition_coordinates(previous_context,previous_semantic,enrollment,semantic,*,review=None):
    """Common finite additive scope relation, also used before owner review."""
    old_context=previous_context.metadata()['grants']
    old_semantic=previous_semantic.metadata()['grants']
    new_context=enrollment.metadata()['grants']
    new_semantic=semantic.metadata()['grants']
    def rows(values):return {canonical(row) for row in values}
    need(rows(old_context)<=rows(new_context) and rows(old_semantic)<=rows(new_semantic)
         and (rows(old_context)!=rows(new_context) or rows(old_semantic)!=rows(new_semantic)),
         'COMPOSITE_ENROLLMENT_NOT_ADDITIVE')
    # No new identities or repositories in this finite upgrade.
    principals={row['actor'] for row in old_semantic}
    repositories={row['subject']['repository'] for row in old_semantic}
    need(all(row['actor'] in principals and row['subject']['repository'] in repositories
             for row in new_semantic)
         and all(row['parent'][0] in principals and row['child'][0] in principals
                 and row.get('repository',row.get('subject',{}).get('repository')) in repositories
                 for row in new_context),'COMPOSITE_ENROLLMENT_IDENTITY_CHANGED')
    additions=[r for r in new_semantic if canonical(r) not in rows(old_semantic)]
    handoff=[r for r in additions if (r['service'],r['operation']) in HANDOFF_CHOICES]
    if handoff or (review is not None and review['schemaVersion']==3):
        need(review is not None and review['schemaVersion']==3
             and rows(old_context)==rows(new_context) and len(additions)==len(handoff),
             'COMPOSITE_HANDOFF_ADDITION_CHANGED')
        owner=review['ownerPrincipal']
        def coordinates(rs):
            return {(r['actor'],r['service'],r['operation'],r['target']) for r in rs
                    if (r['service'],r['operation']) in HANDOFF_CHOICES}
        epochs=tuple({(owner,*action,'fortis-approvals') for action in e} for e in HANDOFF_EPOCHS)
        before=coordinates(old_semantic);after=coordinates(new_semantic)
        # Only exact owner additive epochs. New phase decisions are ASK
        # coordinates, never a consequence of CHECK or PREPARE.
        need((not before or before in epochs) and after in epochs and before<after
             and coordinates(handoff)==after-before
             and len(handoff)==len(after-before)
             and owner in principals and all(r['subject']=={'repository':'AlexPastukhh/fortis-approvals'}
                                               for r in handoff),
             'COMPOSITE_HANDOFF_ADDITION_CHANGED')
    return previous_semantic.coordinates()


class SemanticEnrollment:
    def __init__(self,rows,*,source_digest,expected_digest):
        sc.hex_id(source_digest,64);sc.hex_id(expected_digest,64)
        sc.need(type(rows) is list and 0<len(rows)<=2000)
        clean=[]
        for row in rows:
            sc.fields(row,('actor','service','operation','target','subject'))
            coord=_coordinate(tuple(row[k] for k in ('actor','service','operation','target')))
            action=coord[1:3]
            sc.need(action in _READ|_WRITE|set(HANDOFF_CHOICES)|{('github','list_pull_requests')})
            subject=row['subject']
            if set(subject)=={'repository'}:
                sc.repository(subject['repository'])
            else:
                sc.subject(subject)
            if action in HANDOFF_CHOICES:
                sc.need(subject=={'repository':'AlexPastukhh/fortis-approvals'}
                        and coord[3]=='fortis-approvals','SEMANTIC_HANDOFF_SCOPE_CHANGED')
            if action==('github','list_pull_requests'):
                sc.need(set(subject)=={'repository'} and coord[3]==subject['repository'].split('/')[1])
            clean.append(sc.loads_strict(sc.canonical(row)))
        clean.sort(key=sc.canonical)
        sc.need(len({sc.canonical(r) for r in clean})==len(clean))
        self._raw=sc.canonical({'schemaVersion':1,'sourceDigest':source_digest,'grants':clean})
        sc.need(sc.digest(sc.loads_strict(self._raw))==expected_digest,'SEMANTIC_SCOPE_PIN_CHANGED')
        self.sha=expected_digest
        self._keys=frozenset(sc.canonical(r) for r in clean)

    def metadata(self):
        return sc.loads_strict(self._raw)

    def coordinates(self):
        return {tuple(r[k] for k in ('actor','service','operation','target'))
                for r in self.metadata()['grants']}

    def allows(self,actor,service,operation,target,subject):
        value={'actor':actor,'service':service,'operation':operation,'target':target,'subject':subject}
        return sc.canonical(value) in self._keys


def registry_enrollment(value, *, authority, repository, target, internal_actor, owner_actor=None):
    """Exact protected projection of the SAME enrolled authority, not policy.
    The private peer authenticates the Gateway; the Gateway owns current
    Core approval/credential checks. Registry independently enforces scope.
    """
    sc.fields(value,('sourceDigest','semantic','semanticDigest','context','contextDigest',
                     'authorityDigest','edge'))
    sc.need(value['authorityDigest']==authority,'SEMANTIC_ENROLLMENT_AUTHORITY_CHANGED')
    sc.hex_id(authority,64)
    semantic=SemanticEnrollment(value['semantic'],source_digest=value['sourceDigest'],
                                expected_digest=value['semanticDigest'])
    context=ContextEnrollment.from_reviewed_rows(value['context'],source_digest=value['sourceDigest'],
                                                 expected_digest=value['contextDigest'])
    for row in semantic.metadata()['grants']:
        sc.need(row['actor']!=internal_actor and row['subject']['repository']==repository
                and (row['service']!='registry' or row['target']==target),
                'SEMANTIC_ENROLLMENT_SCOPE_CHANGED')
    for row in context.metadata()['grants']:
        sc.need(row['parent'][0]!=internal_actor and row['parent'][3]==target
                and row.get('repository',row.get('subject',{}).get('repository'))==repository,
                'SEMANTIC_ENROLLMENT_SCOPE_CHANGED')
    edge=value['edge']
    sc.fields(edge,('reviewDigest','evidenceDigest','sourceReceipt','predecessorAuthorityDigest'))
    for k in ('reviewDigest','evidenceDigest','predecessorAuthorityDigest'):
        sc.hex_id(edge[k],64)
    receipt=edge['sourceReceipt']
    sc.fields(receipt,('schemaVersion','instanceId','operationId','sourceRevision','sourceCursor',
                       'eventDigest','requestDigest','kind','deploymentAuthorized','integrityModel'))
    sc.uuid_id(receipt['instanceId']);sc.hex_id(receipt['sourceCursor'],40)
    for k in ('eventDigest','requestDigest'):sc.hex_id(receipt[k],64)
    from .transition_contract import enrollment_receipt_revision
    enrollment_receipt_revision(receipt)
    sc.need(receipt['integrityModel']=='LOCAL_EVENT_CHAIN_ONLY'
            and receipt.get('kind')=='OWNER_REVIEWED_ENROLLMENT_EDGE'
            and receipt.get('deploymentAuthorized') is False
            and edge['predecessorAuthorityDigest']!=authority,
            'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
    sc.uuid_id(receipt['operationId'])
    handoff={k for k in semantic.coordinates() if k[1:3] in HANDOFF_CHOICES}
    if handoff:
        sc.need(owner_actor is not None and receipt['schemaVersion']==6
                and handoff in tuple({(owner_actor,*a,target) for a in epoch} for epoch in HANDOFF_EPOCHS),
                'SEMANTIC_HANDOFF_SCOPE_CHANGED')
    return semantic,context


def canonical_frame(connection, limit=4096):
    previous = connection.gettimeout()
    try:
        deadline = time.monotonic() + 2.0
        connection.settimeout(2.0)
        collected = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            need(remaining > 0, 'REGISTRY_PRIVATE_READ_FRAME2.0')
            connection.settimeout(remaining)
            data = connection.recv(min(4096, limit + 2 - len(collected)))
            need(bool(data) and len(collected) + len(data) <= limit + 1,
                  'REGISTRY_PRIVATE_READ_FRAME_DENIED')
            collected.extend(data)
            if b'\n' in data:
                need(collected[-1:] == b'\n'
                      and collected.count(b'\n') == 1,
                      'REGISTRY_PRIVATE_READ_FRAME_DENIED')
                break
        # Client must half-close; no request pipelining or trailing junk.
        remaining = deadline - time.monotonic()
        need(remaining > 0, 'REGISTRY_PRIVATE_READ_FRAME2.0')
        connection.settimeout(remaining)
        need(connection.recv(1) == b'',
              'REGISTRY_PRIVATE_READ_TRAILING_REQUEST')
        raw = bytes(collected[:-1])
        need(0 < len(raw) <= limit,
              'REGISTRY_PRIVATE_READ_FRAME_DENIED')
        try:
            value = loads_strict(raw)
            need(canonical(value).encode('utf-8') == raw,
                  'REGISTRY_PRIVATE_READ_NONCANONICAL')
        except (TypeError, ValueError, UnicodeError, OverflowError,
                RecursionError):
            raise Denied('REGISTRY_PRIVATE_READ_FRAME_DENIED') from None
        return value
    except (OSError, TimeoutError):
        raise Denied('REGISTRY_PRIVATE_READ_TRANSPORT_UNAVAILABLE') from None
    finally:
        try:
            connection.settimeout(previous)
        except OSError:
            pass
