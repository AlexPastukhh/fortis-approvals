"""Exact contextual admission against existing UnifiedPolicyCore decisions.

Source-owned enrollment data must be part of a separately reviewed policy
authority. No public configuration, method grant, policy edit or runtime
activation is performed here. The actual provider still owns readiness,
credential, maintenance and effect-time guards.
"""
from dataclasses import dataclass

from ..core import canonical, loads_strict
from ..integrations.registry_contracts.semantic_contract import (
    digest, fields, hex_id, need,
)
from .composite_executor import Admission
from .owner_policy_engine_v2 import PolicyAdmission, UnifiedPolicyCore

from ..integrations.registry_contracts.semantic_wire import (
    ContextGrant, MergeContextGrant, ContextEnrollment, enrollment_choices, HANDOFF_CHOICES,
)


@dataclass(frozen=True)
class ProviderGuard:
    ready: bool
    granted: bool
    hard_floor: str
    generation_digest: str


def _explicit_decision(core, coord, overlay, legacy):
    # No actor/default/global fallback to an unenrolled target. V1 context
    # accepts only exact literal coordinates. Conditional providers need a
    # separately reviewed effect-time contract, not relaxed inheritance.
    need(core.auth.active(coord[0]) and coord in core.authority.choices
         and coord in core.authority.baseline
         and type(core.authority.baseline[coord]) is str,
         'COMPOSITE_CONTEXT_COORDINATE_DENIED')
    core.authority.admitted(coord)
    return core.authority.decision(coord, overlay, legacy)


class ContextAdmission:
    """Pure scoped decision from actual owner policy snapshot + provider guard.

    guard is trusted source, must independently check the registered child
    grant, readiness, exact subject, inner hard floor and credential
    generation. An admitted context cannot create any of these.
    """

    def __init__(self, core, enrollment, *, guard):
        need(isinstance(core, UnifiedPolicyCore) and type(enrollment) is ContextEnrollment
             and callable(guard), 'COMPOSITE_CONTEXT_BINDING_REQUIRED')
        self.core, self.enrollment, self.guard = core, enrollment, guard

    def admit(self, actor, parent_target, step):
        authority = self.core.authority
        need(authority is not None and type(authority.scope_binding) is dict
             and authority.scope_binding.get('compositeContext') == self.enrollment.sha,
             'COMPOSITE_CONTEXT_NOT_ENROLLED')
        # The scope object itself is trusted source, but must still match
        # the authority digest that was installed (not a later dict edit).
        need(PolicyAdmission(self.core, dict(authority.choices),
                             scope_binding=authority.scope_binding).sha == authority.sha,
             'COMPOSITE_CONTEXT_AUTHORITY_DRIFT')
        row = self.enrollment.match(actor, parent_target, step)
        with self.core._db() as db:
            db.execute('BEGIN')
            rev, overlay, legacy = self.core._snapshot(db)
            parent = _explicit_decision(self.core, tuple(row['parent']), overlay, legacy)
            child = _explicit_decision(self.core, tuple(row['child']), overlay, legacy)
            need(parent in ('ALLOW', 'ASK') and child in ('ALLOW', 'ASK'),
                 'COMPOSITE_CONTEXT_POLICY_DENIED')
            guard = self.guard(actor, loads_strict(canonical(row)), loads_strict(canonical(step)))
            need(type(guard) is ProviderGuard and guard.ready is True and guard.granted is True
                 and guard.hard_floor == ('ASK' if row['child'][1:3]==['github','merge_pull_request'] else 'ALLOW'),
                 'COMPOSITE_CONTEXT_PROVIDER_DENIED')
            hex_id(guard.generation_digest, 64)
            # Revision and source binding included; no credentials persisted.
            generation = digest({'authority': authority.sha, 'revision': rev,
                                 'enrollment': self.enrollment.sha,
                                 'grant': row, 'providerGeneration': guard.generation_digest,
                                 'parentPolicy': parent, 'childPolicy': child})
            return Admission(child, True, guard.hard_floor, generation)


class ReviewedEnrollmentAddition:
    """Finite exact old/new enrollment relation, independent of domain scope.

    Only the protected owner release builder may supply the independently
    pinned review; no request DTO, live policy editor or wildcard.
    """
    def __init__(self, *, previous_context, previous_semantic, review, expected_digest):
        from .semantic_enrollment import SemanticEnrollment
        need(type(previous_context) is ContextEnrollment
             and type(previous_semantic) is SemanticEnrollment,
             'COMPOSITE_ENROLLMENT_PREDECESSOR_REQUIRED')
        if review.get('schemaVersion') in (2,3):
            from ..integrations.registry_contracts.transition_contract import enrollment_review_fields
            enrollment_review_fields(review)
            hex_id(expected_digest,64)
            need(digest(review)==expected_digest,'COMPOSITE_ENROLLMENT_REVIEW_CHANGED')
        else:
            fields(review, ('schemaVersion','checkpoint','proposal','task','actionRevision',
                           'predecessorAuthorityDigest','successorAuthorityDigest',
                           'contextDigest','semanticDigest','authorityWitnessDigest','ownerReviewProofDigest'))
            hex_id(expected_digest,64)
            need(type(review['schemaVersion']) is int and review['schemaVersion']==1
                 and digest(review)==expected_digest
                 and review['task']=='registry-ordinary-release-ready-20261130',
                 'COMPOSITE_ENROLLMENT_REVIEW_CHANGED')
        for k in ('predecessorAuthorityDigest','successorAuthorityDigest',
                  'contextDigest','semanticDigest','authorityWitnessDigest','ownerReviewProofDigest'):
            hex_id(review[k],64)
        self._review=canonical(review)
        self.previous_context=previous_context
        self.previous_semantic=previous_semantic
        self.sha=expected_digest

    def validate(self, predecessor, enrollment, semantic, scope, successor_digest):
        from .semantic_enrollment import SemanticEnrollment
        review=loads_strict(self._review)
        old_scope=predecessor.scope_binding
        need(type(semantic) is SemanticEnrollment and type(old_scope) is dict
             and old_scope.get('compositeContext')==self.previous_context.sha
             and old_scope.get('semanticScope')==self.previous_semantic.sha
             and predecessor.sha==review['predecessorAuthorityDigest']
             and successor_digest==review['successorAuthorityDigest']
             and predecessor.sha!=successor_digest
             and enrollment.sha==review['contextDigest'] and semantic.sha==review['semanticDigest']
             and scope=={**old_scope,'compositeContext':enrollment.sha,'semanticScope':semantic.sha},
             'COMPOSITE_ENROLLMENT_REVIEW_CHANGED')
        return enrollment_addition_coordinates(self.previous_context,self.previous_semantic,enrollment,semantic,
                                               review=review)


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
        from ..integrations.registry_contracts.semantic_wire import HANDOFF_EPOCHS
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


def project_enrollment_review_authority(incumbent, *, expected_predecessor_digest,
        previous_context, previous_semantic, enrollment, semantic, review=None):
    """Exact preimage of the installed authority digest, never a grant.

    The protected owner caller independently verifies the sealed old
    composition and stored authority digest. Hash the same admission DTO
    as PolicyAdmission; existing baseline/choices remain byte-exact.
    """
    from .owner_policy_engine_v2 import _coordinate
    fields(incumbent,('baseline','choices','scope'))
    hex_id(expected_predecessor_digest,64)
    need(digest(incumbent)==expected_predecessor_digest
         and type(incumbent['scope']) is dict
         and incumbent['scope'].get('compositeContext')==previous_context.sha
         and incumbent['scope'].get('semanticScope')==previous_semantic.sha,
         'COMPOSITE_INCUMBENT_AUTHORITY_CHANGED')
    old_coords=enrollment_addition_coordinates(previous_context,previous_semantic,enrollment,semantic,review=review)
    baseline={_coordinate(tuple(k)):v for k,v in incumbent['baseline']}
    choices={_coordinate(tuple(k)):v for k,v in incumbent['choices']}
    need(incumbent['baseline']==[[list(k),v] for k,v in sorted(baseline.items(),key=lambda row:repr(row[0]))]
         and incumbent['choices']==[[list(k),v] for k,v in sorted(choices.items())]
         and all(type(v) is str and v in ('ALLOW','ASK','DENY','CONDITIONAL') for v in baseline.values())
         and all(type(v) is list and v==sorted(set(v)) and 'DENY' in v
                 and set(v)<={'DENY','ASK','ALLOW'} and k in baseline
                 and (baseline[k]=='CONDITIONAL' or baseline[k] in v) for k,v in choices.items()),
         'COMPOSITE_INCUMBENT_AUTHORITY_CHANGED')
    semantic_coords=semantic.coordinates()
    need(not any(k in baseline and k not in old_coords and k[1:3]!=('github','list_pull_requests')
                 for k in semantic_coords),'SEMANTIC_LEGACY_COORDINATE_REUSE_DENIED')
    enrolled=semantic_coords | {tuple(row[key]) for row in enrollment.metadata()['grants']
                               for key in ('parent','child')}
    for k in enrolled-set(baseline):
        baseline[k]='DENY';choices[k]=sorted(enrollment_choices(k))
    need(enrolled<=set(choices),'COMPOSITE_SUCCESSOR_ADDITION_DENIED')
    successor={'baseline':[[list(k),v] for k,v in sorted(baseline.items(),key=lambda row:repr(row[0]))],
               'choices':[[list(k),v] for k,v in sorted(choices.items())],
               'scope':{**incumbent['scope'],'compositeContext':enrollment.sha,'semanticScope':semantic.sha}}
    need(digest(successor)!=expected_predecessor_digest,'COMPOSITE_ENROLLMENT_NOT_ADDITIVE')
    return successor


def reviewed_additive_authority(core, *, predecessor, enrollment, choices,
                               scope_binding, expected_predecessor_digest,
                               expected_successor_digest, semantic_enrollment=None, expansion=None):
    """Validate a proposed additive epoch; does NOT install it.

    Real predecessor reconstruction, historical epoch replay and owner
    release approval remain mandatory. No database rows select a baseline.
    This only admits exact new group/child coordinates and preserves every
    old baseline/choice unchanged. New coordinates start DENY; owner editor
    changes them after actual independent grants are admitted.
    """
    need(isinstance(core, UnifiedPolicyCore) and type(predecessor) is PolicyAdmission
         and type(enrollment) is ContextEnrollment and type(choices) is dict
         and type(scope_binding) is dict, 'COMPOSITE_SUCCESSOR_BINDING_REQUIRED')
    hex_id(expected_predecessor_digest, 64)
    hex_id(expected_successor_digest, 64)
    need(predecessor.sha == expected_predecessor_digest
         and scope_binding.get('compositeContext') == enrollment.sha,
         'COMPOSITE_SUCCESSOR_PIN_MISMATCH')
    old_scope = predecessor.scope_binding
    added_scope={'compositeContext'}
    semantic_coords=set()
    if semantic_enrollment is not None:
        from .semantic_enrollment import SemanticEnrollment
        need(type(semantic_enrollment) is SemanticEnrollment and
             scope_binding.get('semanticScope')==semantic_enrollment.sha,
             'SEMANTIC_SCOPE_PIN_CHANGED')
        semantic_coords=semantic_enrollment.coordinates()
        added_scope.add('semanticScope')
    if expansion is None:
        need(type(old_scope) is dict and not (set(old_scope)&added_scope)
             and {k: v for k, v in scope_binding.items() if k not in added_scope} == old_scope,
             'COMPOSITE_SUCCESSOR_SCOPE_CHANGED')
        old_semantic_coords=set()
        need(not any(k[1:3] in HANDOFF_CHOICES for k in semantic_coords),
             'COMPOSITE_HANDOFF_REVIEW_REQUIRED')
    else:
        need(type(expansion) is ReviewedEnrollmentAddition,'COMPOSITE_ENROLLMENT_REVIEW_CHANGED')
        old_semantic_coords=expansion.validate(predecessor,enrollment,semantic_enrollment,
                                               scope_binding,expected_successor_digest)
    old = dict(predecessor.baseline)
    old_choices = dict(predecessor.choices)
    need(not any(k in old and k not in old_semantic_coords and k[1:3]!=('github','list_pull_requests')
                 for k in semantic_coords),'SEMANTIC_LEGACY_COORDINATE_REUSE_DENIED')

    need(all(k in core.policies and core.policies[k] == v for k, v in old.items())
         and all(k in choices and frozenset(choices[k]) == v for k, v in old_choices.items()),
         'COMPOSITE_SUCCESSOR_PREDECESSOR_CHANGED')
    enrolled = {tuple(row[key]) for row in enrollment.metadata()['grants']
                for key in ('parent', 'child')}
    enrolled |= semantic_coords
    added = set(core.policies) - set(old)
    need(added == set(choices) - set(old_choices)
         and added <= enrolled and enrolled <= set(choices)
         and all(core.policies[k] == 'DENY'
                 and frozenset(choices[k]) == enrollment_choices(k)
                 for k in added),
         'COMPOSITE_SUCCESSOR_ADDITION_DENIED')
    successor = PolicyAdmission(core, choices, scope_binding=scope_binding)
    need(successor.sha == expected_successor_digest, 'COMPOSITE_SUCCESSOR_PIN_MISMATCH')
    return successor
