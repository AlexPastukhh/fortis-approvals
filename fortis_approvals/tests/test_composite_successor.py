"""Successor composition against real UnifiedPolicyCore and test-only bindings."""
from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid

from fortis_approvals.core import Authenticator, Denied
from fortis_approvals.extensions.composite_authority import (
    ContextAdmission, ContextGrant, ProviderGuard,
)
from fortis_approvals.extensions.composite_contract import definition
from fortis_approvals.extensions.composite_executor import GroupAdapter
from fortis_approvals.extensions.composite_preservation import (
    inspect_companion, install_checked, legacy_schema_witness,
)
from fortis_approvals.extensions.composite_successor import (
    CompositeUnifiedCore, ReviewedHistory, ReviewedHistoryEvidence)
from fortis_approvals.extensions.owner_policy_editor_v2 import OwnerPolicyEditor, UnifiedPolicyPortal
from fortis_approvals.extensions.owner_policy_engine_v2 import PolicyAdmission, UnifiedPolicyCore
from fortis_approvals.extensions.transition_authority import authority_witness, compare_authority_epoch
from fortis_approvals.integrations.registry_contracts.semantic_contract import digest
from fortis_approvals.synthetic import SyntheticAdapter
from fortis_approvals.tests import test_owner_policy_engine_v2 as fixture
from fortis_approvals.tests.test_composite_authority import enrollment
from fortis_approvals.tests.test_composite_executor import Binding
from fortis_approvals.extensions.maintenance_gate import MaintenanceGate
from fortis_approvals.tests import test_maintenance_gate as maintenance_fixture
from fortis_approvals.tests.test_registry_semantic_contract import begin

ACTOR = fixture.ACTOR
OLD = fixture.FREE
PARENT = (ACTOR, 'registry', 'begin_release_group', 'scope')
CHILDREN = tuple((ACTOR, 'registry', 'begin_release', name) for name in ('a', 'b'))
ALL = {'DENY', 'ASK', 'ALLOW'}


def snapshot(core, fn):
    with core._db() as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        return fn(db)


class IntegratedBinding(Binding):
    def admit(self, actor, target, step):
        return self.admission.admit(actor, target, step)


class SuccessorTests(unittest.TestCase):
    candidate = fixture.UnifiedPolicyTests.candidate
    begin = fixture.UnifiedPolicyTests.begin
    finish = fixture.UnifiedPolicyTests.finish
    change = fixture.UnifiedPolicyTests.change

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/'core.sqlite'
        self.auth = Authenticator({'machine': ACTOR})
        self.owner = fixture.HTTPFixtureWebAuthn()
        self.owner.origin = 'http://localhost:18990'
        self.ordinary = SyntheticAdapter(self.root/'ordinary.sqlite')
        self.ordinary.seed('record', 'before')
        self.binding = IntegratedBinding()
        self.old_policies = {OLD: 'ALLOW'}
        self.old_choices = {OLD: {'DENY', 'ALLOW'}}
        from fortis_approvals.powershell_owner_mount import PREVIOUS_EXECUTOR_GIT_SHA
        self.old_scope = {'origin': 'synthetic-incumbent', 'machineShell': {
            'actor': ACTOR, 'target': 'windows-owner', 'executorIdentity': 'windows-owner-nonadmin-v1',
            'executorGitSha': PREVIOUS_EXECUTOR_GIT_SHA}}
        self.core = UnifiedPolicyCore(self.path, adapters={'synthetic': self.ordinary},
            policies=self.old_policies, authenticator=self.auth, owner_verifier=self.owner,
            policy_version='old')
        self.core.install_policy_authority(self.old_choices, scope_binding=self.old_scope)
        self.editor = self.make_editor(self.core)
        self.change(OLD, 'ALLOW', 'DENY')
        # Real existing epoch upgrade before the composite epoch.
        self.old_choices = {OLD: ALL}
        intermediate = UnifiedPolicyCore(self.path, adapters={'synthetic': self.ordinary},
            policies=self.old_policies, authenticator=self.auth, owner_verifier=self.owner,
            policy_version='old')
        intermediate.install_policy_authority(self.old_choices, scope_binding=self.old_scope,
                                             reviewed_upgrade_from={OLD: {'DENY', 'ALLOW'}})
        self.core = intermediate
        self.editor = self.make_editor(self.core)
        self.change(OLD, 'DENY', 'ASK')
        self.change(OLD, 'ASK', 'DENY')
        self.old = self.core
        self.before = snapshot(self.old, lambda db: authority_witness(self.old, db))
        self.history = snapshot(self.old, lambda db: ReviewedHistory(
            self.old, db, expected_witness_digest=digest(self.before)))
        self.enrollment = enrollment(tuple(ContextGrant(
            ACTOR, PARENT[2], PARENT[3], child[3], 'Owner/repo', child[3], 'test',
            definition('registry', PARENT[2]).definition_digest) for child in CHILDREN))
        self.scope = {**self.old_scope, 'compositeContext': self.enrollment.sha}
        self.policies = {**self.old_policies, **{key: 'DENY' for key in (PARENT, *CHILDREN)}}
        self.choices = {**self.old_choices, **{key: ALL for key in (PARENT, *CHILDREN)}}
        legacy = snapshot(self.old, legacy_schema_witness)
        with self.old._db() as db:
            db.execute('BEGIN IMMEDIATE')
            install_checked(db, expected=legacy)

    def make_editor(self, core):
        return OwnerPolicyEditor(core, self.owner, source_digest=fixture.SOURCE,
                                 credential_generation=lambda: fixture.CREDS)

    def test_bootstrap_transition_preserves_sealed_successor_history_and_reopens(self):
        from copy import deepcopy
        from fortis_approvals.core import canonical, loads_strict
        from fortis_approvals.extensions.composite_successor import ReviewedRegistrySuccessor
        from fortis_approvals.extensions.owner_policy_r7_v2 import (
            R7UnifiedPolicySourceOptIn, BootstrapMainAuthorityPredecessor)
        ordinary = SyntheticAdapter(self.root / 'bootstrap-successor-ordinary.sqlite')
        old_github = {
            'owner': 'PilotOwner', 'repository': 'sandbox',
            'branch_prefix': 'fortis-e2e/', 'file_pr_branch': '',
            'ci_reads': False, 'native_worktree': True, 'required_workflows': [],
            'bootstrap_task': '', 'dynamic_repositories': True,
            'ci_control_repositories': [], 'cd_read_repositories': []}
        old_scope = {
            'origin': 'bootstrap-successor',
            'github': old_github,
            'readGrants': {ACTOR: [['github', 'list_branches']]},
            'writeGrants': {ACTOR: [['github', 'push_commits']]}}
        old_path = self.root / 'bootstrap-successor-old.sqlite'
        old_core = UnifiedPolicyCore(old_path,
            adapters={'synthetic': ordinary},
            policies={OLD: 'ALLOW'}, authenticator=self.auth,
            owner_verifier=self.owner, policy_version='old-bs')
        old_core.install_policy_authority({OLD: {'DENY', 'ALLOW'}},
                                          scope_binding=old_scope)
        old_core = UnifiedPolicyCore(old_path,
            adapters={'synthetic': ordinary},
            policies={OLD: 'ALLOW'}, authenticator=self.auth,
            owner_verifier=self.owner, policy_version='old-bs')
        old_core.install_policy_authority({OLD: ALL}, scope_binding=old_scope,
            reviewed_upgrade_from={OLD: {'DENY', 'ALLOW'}})
        old_witness = snapshot(old_core, lambda db: authority_witness(old_core, db))
        history = snapshot(old_core, lambda db: ReviewedHistory(old_core, db,
            expected_witness_digest=digest(old_witness)))
        sealed = loads_strict(canonical(history.seal()))
        evidence = ReviewedHistoryEvidence(sealed, expected_digest=digest(sealed))
        legacy = snapshot(old_core, legacy_schema_witness)
        with old_core._db() as db:
            db.execute('BEGIN IMMEDIATE')
            install_checked(db, expected=legacy)
        bootstrap_coord = (ACTOR, 'github', 'bootstrap_main')
        enabled_choices = {OLD: ALL, bootstrap_coord: {'DENY', 'ASK'}}
        enabled_scope = deepcopy(old_scope)
        enabled_scope['github'] = {**old_github, 'bootstrap_main': True}
        enabled_scope['writeGrants'][ACTOR] = sorted(
            [*old_scope['writeGrants'][ACTOR],
             ['github', 'bootstrap_main']])
        opt_in = R7UnifiedPolicySourceOptIn(fixture.SOURCE, lambda: fixture.CREDS,
            allow_bootstrap_main_policy_upgrade=True)
        def make_core():
            binding = Binding()
            adapter = GroupAdapter(binding=binding, ordinary=ordinary)
            core = CompositeUnifiedCore(old_path,
                adapters={'registry': adapter, 'synthetic': ordinary,
                          'github': object()},
                policies={OLD: 'ALLOW', bootstrap_coord: 'ASK'},
                authenticator=self.auth, owner_verifier=self.owner,
                policy_version='successor-bs')
            adapter.core = binding.core = core
            instance = str(uuid.uuid4())
            ctrl = maintenance_fixture.Controller(instance, 'b' * 64)
            hold_view = {'instanceId': instance, 'scopeDigest': 'b' * 64,
                'snapshotRevision': 0, 'eventDigest': 'a' * 64, 'holds': []}
            core.bind_maintenance(MaintenanceGate(instance_id=instance,
                scope_digest='b' * 64, generation=maintenance_fixture.OLD,
                read_interlock=ctrl.read, read_holds=lambda: hold_view))
            return core, binding
        core, binding = make_core()
        bootstrap_predecessor = BootstrapMainAuthorityPredecessor(
            core, enabled_scope, enabled_choices, all_methods=False)
        successor = object.__new__(ReviewedRegistrySuccessor)
        successor.history = evidence
        successor.transition = True
        # Without the reviewed bootstrap predecessor, the sealed incumbent
        # authority cannot be reconstructed (isolated reproduction).
        with self.assertRaisesRegex(Denied,
                'R7_REGISTRY_INCUMBENT_AUTHORITY_CHANGED'):
            successor._restore_incumbent_history(core=core,
                incumbent_choices=enabled_choices,
                incumbent_scope=enabled_scope, opt_in=opt_in)
        restored, expansion, incumbent_choices, incumbent_scope, current = (
            successor._restore_incumbent_history(core=core,
                incumbent_choices=enabled_choices,
                incumbent_scope=enabled_scope, opt_in=opt_in,
                bootstrap_predecessor=bootstrap_predecessor))
        self.assertIsNone(expansion)
        self.assertEqual(restored.incumbent.sha, old_core.authority.sha)
        self.assertEqual(current.sha, old_core.authority.sha)
        self.assertEqual(incumbent_scope, old_scope)
        self.assertEqual(dict(incumbent_choices), dict(old_core.authority.choices))
        # Install the exact additive successor authority: new enrollment
        # coordinates + bootstrap_main in one epoch over the sealed incumbent.
        for coord in (PARENT, *CHILDREN):
            core.policies[coord] = 'DENY'
        choices = bootstrap_predecessor.apply_choices({
            **dict(incumbent_choices),
            **{coord: ALL for coord in (PARENT, *CHILDREN)}})
        scope = bootstrap_predecessor.apply_scope({
            **incumbent_scope, 'compositeContext': self.enrollment.sha})
        self.binding.admission = None
        successor_digest = PolicyAdmission(
            core, choices, scope_binding=scope).sha
        companion = digest(snapshot(core, inspect_companion))
        core.install_reviewed(history=restored, enrollment=self.enrollment,
            choices=choices, scope_binding=scope,
            expected_predecessor_digest=restored.incumbent.sha,
            expected_successor_digest=successor_digest,
            expected_companion_digest=companion, transition=True,
            bootstrap_predecessor=bootstrap_predecessor)
        self.assertEqual(core.authority.sha, successor_digest)
        self.assertEqual(core.authority.baseline[bootstrap_coord], 'ASK')
        self.assertEqual(core.authority.choices[bootstrap_coord],
                         {'DENY', 'ASK'})
        after = snapshot(core, lambda db: authority_witness(core, db))
        self.assertEqual(compare_authority_epoch(old_witness, after,
            expected_successor_digest=successor_digest),
            'AUTHORITY_HISTORY_MATCH_ONLY')
        self.assertEqual(after['epochCount'], old_witness['epochCount'] + 1)
        # Reopen on the migrated authority adds no epoch and preserves it.
        reopened, _ = make_core()
        reopened_successor = object.__new__(ReviewedRegistrySuccessor)
        reopened_successor.history = evidence
        reopened_successor.transition = True
        restored2, _, _, _, _ = reopened_successor._restore_incumbent_history(
            core=reopened, incumbent_choices=enabled_choices,
            incumbent_scope=enabled_scope, opt_in=opt_in,
            bootstrap_predecessor=bootstrap_predecessor)
        for coord in (PARENT, *CHILDREN):
            reopened.policies[coord] = 'DENY'
        reopened.install_reviewed(history=restored2,
            enrollment=self.enrollment, choices=choices,
            scope_binding=scope,
            expected_predecessor_digest=restored2.incumbent.sha,
            expected_successor_digest=successor_digest,
            expected_companion_digest=companion, transition=False,
            release_active=True, bootstrap_predecessor=bootstrap_predecessor)
        self.assertEqual(reopened.authority.sha, successor_digest)
        reopened_witness = snapshot(reopened,
            lambda db: authority_witness(reopened, db))
        self.assertEqual(reopened_witness, after)

    def test_bootstrap_migration_with_historical_enrollment_latest_pin_and_flag(self):
        from contextlib import closing
        from copy import deepcopy
        from fortis_approvals.core import canonical, loads_strict
        from fortis_approvals.extensions.composite_authority import (
            ContextEnrollment, ContextGrant, ReviewedEnrollmentAddition,
            enrollment_successor_scope)
        from fortis_approvals.extensions.composite_contract import definition
        from fortis_approvals.extensions.composite_successor import ReviewedRegistrySuccessor
        from fortis_approvals.extensions.owner_policy_r7_v2 import (
            BootstrapMainAuthorityPredecessor, R7UnifiedPolicySourceOptIn)
        from fortis_approvals.extensions.semantic_enrollment import SemanticEnrollment
        from fortis_approvals.extensions.successor_runtime import ProtectedRegistrySuccessor
        from fortis_approvals.integrations.registry.read_contract import REPOSITORY
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        ordinary = SyntheticAdapter(self.root / 'bootstrap-enroll-ordinary.sqlite')
        old_github = {
            'owner': 'PilotOwner', 'repository': 'sandbox',
            'branch_prefix': 'fortis-e2e/', 'file_pr_branch': '',
            'ci_reads': False, 'native_worktree': True, 'required_workflows': [],
            'bootstrap_task': '', 'dynamic_repositories': True,
            'ci_control_repositories': [], 'cd_read_repositories': []}
        old_scope = {
            'origin': 'bootstrap-enrollment',
            'github': old_github,
            'readGrants': {ACTOR: [['github', 'list_branches']]},
            'writeGrants': {ACTOR: [['github', 'push_commits']]}}
        old_path = self.root / 'bootstrap-enrollment-old.sqlite'
        old_core = UnifiedPolicyCore(old_path, adapters={'synthetic': ordinary},
            policies={OLD: 'ALLOW'}, authenticator=self.auth,
            owner_verifier=self.owner, policy_version='old-enrollment')
        old_core.install_policy_authority({OLD: ALL}, scope_binding=old_scope)
        # Preserve an owner decision/event made before both enrollment and
        # bootstrap migration.
        editor = self.make_editor(old_core)
        with old_core._db() as db:
            revision, _, _ = old_core._snapshot(db)
        candidate = dict(actor=OLD[0], provider=OLD[1], operation=OLD[2],
            scope='exact', target=OLD[3], expectedPolicy='ALLOW',
            desiredPolicy='DENY', expectedRevision=revision,
            expectedPolicyVersion=old_core.policy_version,
            reasonCode='OWNER_POLICY_CHANGE')
        begun = editor.begin(self.owner._session, self.owner._csrf, candidate)
        editor.finish(self.owner._session, self.owner._csrf,
            begun['ceremonyId'], {'syntheticTestOnlyUv': True}, begun['change'])
        old_witness = snapshot(old_core, lambda db: authority_witness(old_core, db))
        old_history = snapshot(old_core, lambda db: ReviewedHistory(old_core, db,
            expected_witness_digest=digest(old_witness)))
        grants = tuple(ContextGrant(ACTOR, PARENT[2], PARENT[3], child[3],
            REPOSITORY, child[3], 'test',
            definition('registry', PARENT[2]).definition_digest)
            for child in CHILDREN)
        context_rows = sorted([grant.record() for grant in grants], key=canonical)
        context = ContextEnrollment(grants, source_digest=fixture.SOURCE,
            expected_digest=digest({'schemaVersion': 1,
                'sourceDigest': fixture.SOURCE, 'grants': context_rows}))
        def semantic(rows):
            return SemanticEnrollment(rows, source_digest=fixture.SOURCE,
                expected_digest=sc.digest({'schemaVersion': 1,
                    'sourceDigest': fixture.SOURCE,
                    'grants': sorted(rows, key=sc.canonical)}))
        subject = {'repository': REPOSITORY, 'targetId': 'a',
                   'environment': 'test'}
        old_row = {'actor': ACTOR, 'service': 'registry',
            'operation': 'get_component', 'target': 'scope',
            'subject': subject}
        old_semantic = semantic([old_row])
        semantic_coord = (ACTOR, 'registry', 'get_component', 'scope')
        legacy = snapshot(old_core, legacy_schema_witness)
        with old_core._db() as db:
            db.execute('BEGIN IMMEDIATE')
            install_checked(db, expected=legacy)
        def make_core(path, policies):
            binding = Binding()
            adapter = GroupAdapter(binding=binding, ordinary=ordinary)
            core = CompositeUnifiedCore(path,
                adapters={'registry': adapter, 'synthetic': ordinary,
                          'github': object()},
                policies=dict(policies), authenticator=self.auth,
                owner_verifier=self.owner, policy_version='successor-enrollment')
            adapter.core = binding.core = core
            instance = str(uuid.uuid4())
            ctrl = maintenance_fixture.Controller(instance, 'b' * 64)
            hold_view = {'instanceId': instance, 'scopeDigest': 'b' * 64,
                'snapshotRevision': 0, 'eventDigest': 'a' * 64, 'holds': []}
            core.bind_maintenance(MaintenanceGate(instance_id=instance,
                scope_digest='b' * 64, generation=maintenance_fixture.OLD,
                read_interlock=ctrl.read, read_holds=lambda: hold_view))
            return core, binding
        first_policies = {OLD: 'ALLOW', PARENT: 'DENY',
            **{coord: 'DENY' for coord in CHILDREN},
            semantic_coord: 'DENY'}
        first_choices = {OLD: ALL, PARENT: ALL,
            **{coord: ALL for coord in CHILDREN}, semantic_coord: ALL}
        first_scope = {**deepcopy(old_scope),
            'compositeContext': context.sha, 'semanticScope': old_semantic.sha}
        first_core, _ = make_core(old_path, first_policies)
        first_digest = PolicyAdmission(first_core, first_choices,
            scope_binding=first_scope).sha
        first_core.install_reviewed(history=old_history,
            enrollment=context, semantic_enrollment=old_semantic,
            choices=first_choices, scope_binding=first_scope,
            expected_predecessor_digest=old_core.authority.sha,
            expected_successor_digest=first_digest,
            expected_companion_digest=digest(snapshot(first_core, inspect_companion)),
            transition=True)
        self.assertEqual(first_core._policy(ACTOR, dict(service=OLD[1],
            operation=OLD[2], target=OLD[3])), 'DENY')
        incumbent_witness = snapshot(first_core,
            lambda db: authority_witness(first_core, db))
        incumbent_history = snapshot(first_core,
            lambda db: ReviewedHistory(first_core, db,
                expected_witness_digest=digest(incumbent_witness)))
        next_path = self.root / 'bootstrap-enrollment-next.sqlite'
        with closing(sqlite3.connect(old_path)) as source, \
                closing(sqlite3.connect(next_path)) as target:
            source.backup(target)
        next_path.chmod(0o600)
        next_semantic = semantic([old_row, {**old_row,
            'operation': 'list_components'}])
        added = (ACTOR, 'registry', 'list_components', 'scope')
        bootstrap_coord = (ACTOR, 'github', 'bootstrap_main')
        target_base_scope = enrollment_successor_scope(first_scope,
            context, next_semantic, None)
        enabled_runtime_scope = deepcopy(old_scope)
        enabled_runtime_scope['github'] = {**old_github, 'bootstrap_main': True}
        enabled_runtime_scope['writeGrants'][ACTOR] = sorted(
            [*old_scope['writeGrants'][ACTOR],
             ['github', 'bootstrap_main']])
        candidate_policies = {OLD: 'ALLOW', bootstrap_coord: 'ASK'}
        migration_core, _ = make_core(next_path, candidate_policies)
        derived_choices = {OLD: ALL, bootstrap_coord: {'DENY', 'ASK'}}
        bootstrap_predecessor = BootstrapMainAuthorityPredecessor(
            migration_core, enabled_runtime_scope, derived_choices,
            all_methods=False)
        self.assertEqual(bootstrap_predecessor.predecessor_scope(), old_scope)
        self.assertEqual(dict(bootstrap_predecessor.choices),
                         {OLD: frozenset(ALL)})
        target_policies = {**first_policies, added: 'DENY',
            bootstrap_coord: 'ASK'}
        prospective, _ = make_core(self.root / 'bootstrap-enrollment-prospective.sqlite',
            target_policies)
        target_choices = {**first_choices, added: ALL,
            bootstrap_coord: {'DENY', 'ASK'}}
        target_scope = bootstrap_predecessor.apply_scope(target_base_scope)
        target_digest = PolicyAdmission(prospective, target_choices,
            scope_binding=target_scope).sha
        review = dict(schemaVersion=1, checkpoint={},
            proposal={'expectedSourceRevision': 11},
            task='registry-ordinary-release-ready-20261130',
            actionRevision='1' * 40,
            predecessorAuthorityDigest=first_digest,
            successorAuthorityDigest=target_digest,
            contextDigest=context.sha, semanticDigest=next_semantic.sha,
            authorityWitnessDigest=digest(incumbent_witness),
            ownerReviewProofDigest='2' * 64)
        expansion = ReviewedEnrollmentAddition(previous_context=context,
            previous_semantic=old_semantic, review=review,
            expected_digest=digest(review))
        sealed = {**incumbent_history.seal(), 'schemaVersion': 2,
            'enrollmentAddition': {
                'previousHistory': old_history.seal(),
                'previousHistoryDigest': digest(old_history.seal()),
                'previousContext': context.metadata(),
                'previousContextDigest': context.sha,
                'previousSemantic': old_semantic.metadata(),
                'previousSemanticDigest': old_semantic.sha,
                'review': review, 'reviewDigest': digest(review)}}
        evidence = ReviewedHistoryEvidence(loads_strict(canonical(sealed)),
            expected_digest=digest(sealed))
        edge = {'reviewDigest': expansion.sha, 'evidenceDigest': 'e' * 64,
            'predecessorAuthorityDigest': first_digest,
            'sourceReceipt': {
                'schemaVersion': 4, 'instanceId': str(uuid.uuid4()),
                'operationId': str(uuid.uuid4()), 'sourceRevision': 12,
                'sourceCursor': 'e' * 40, 'eventDigest': 'e' * 64,
                'requestDigest': 'f' * 64,
                'kind': 'OWNER_REVIEWED_ENROLLMENT_EDGE',
                'deploymentAuthorized': False,
                'integrityModel': 'LOCAL_EVENT_CHAIN_ONLY'}}
        profile = {
            'schemaVersion': 3, 'repository': REPOSITORY, 'target': 'scope',
            'ownerPrincipal': ACTOR, 'context': context_rows,
            'contextDigest': context.sha,
            'semantic': next_semantic.metadata()['grants'],
            'semanticDigest': next_semantic.sha,
            'successorDigest': target_digest,
            'companionDigest': digest(snapshot(migration_core, inspect_companion)),
            'interlockDigest': '2' * 64, 'transition': True, 'latestPin': True,
            'retainedEnrollmentSourceDigest': fixture.SOURCE,
            'enrollmentEdge': edge,
            'frozenHandoff': {'role': 'staged_target',
                'attemptId': str(uuid.uuid4()),
                'restrictionDigest': '3' * 64,
                'interlockDigest': '2' * 64,
                'registryDigest': '4' * 64},
            'validatorRevision': 'a' * 40, 'impactBinding': {},
            'buildPins': {}, 'ciPolicy': {}, 'ciPolicyDigest': sc.digest({})}
        ProtectedRegistrySuccessor(profile, source_digest=fixture.SOURCE
            ).verify_enrollment_history(evidence)
        successor = object.__new__(ReviewedRegistrySuccessor)
        successor.history = evidence
        successor.transition = True
        opt_denied = R7UnifiedPolicySourceOptIn(fixture.SOURCE,
            lambda: fixture.CREDS, allow_bootstrap_main_policy_upgrade=False)
        with self.assertRaisesRegex(Denied, 'R7_REGISTRY_BOOTSTRAP_PREDECESSOR_INVALID'):
            successor._restore_incumbent_history(core=migration_core,
                incumbent_choices=derived_choices,
                incumbent_scope=enabled_runtime_scope, opt_in=opt_denied,
                bootstrap_predecessor=bootstrap_predecessor)
        opt_in = R7UnifiedPolicySourceOptIn(fixture.SOURCE,
            lambda: fixture.CREDS, allow_bootstrap_main_policy_upgrade=True)
        with self.assertRaisesRegex(Denied, 'R7_REGISTRY_INCUMBENT_AUTHORITY_CHANGED'):
            successor._restore_incumbent_history(core=migration_core,
                incumbent_choices=derived_choices,
                incumbent_scope=enabled_runtime_scope, opt_in=opt_in)
        restored, restored_expansion, incumbent_choices, incumbent_scope, current = (
            successor._restore_incumbent_history(core=migration_core,
                incumbent_choices=derived_choices,
                incumbent_scope=enabled_runtime_scope, opt_in=opt_in,
                bootstrap_predecessor=bootstrap_predecessor))
        self.assertEqual(restored.witness, incumbent_witness)
        self.assertEqual(current.sha, first_digest)
        self.assertEqual(incumbent_scope, first_scope)
        self.assertEqual(dict(incumbent_choices),
            {key: frozenset(value) for key, value in first_choices.items()})
        self.assertEqual(restored_expansion.sha, expansion.sha)
        context_coords = {tuple(row[key])
            for row in context.metadata()['grants']
            for key in ('parent', 'child')}
        choices = dict(incumbent_choices)
        for coord in (next_semantic.coordinates() | context_coords) - set(
                migration_core.policies):
            migration_core.policies[coord] = 'DENY'
            choices[coord] = ALL
        choices = bootstrap_predecessor.apply_choices(choices)
        scope = bootstrap_predecessor.apply_scope(enrollment_successor_scope(
            incumbent_scope, context, next_semantic,
            restored_expansion.machine_adoption))
        self.assertEqual(scope, target_scope)
        self.assertEqual(PolicyAdmission(migration_core, choices,
            scope_binding=scope).sha, target_digest)
        migration_core.install_reviewed(history=restored,
            enrollment=context, semantic_enrollment=next_semantic,
            choices=choices, scope_binding=scope,
            expected_predecessor_digest=restored.incumbent.sha,
            expected_successor_digest=target_digest,
            expected_companion_digest=profile['companionDigest'],
            transition=True, expansion=restored_expansion,
            bootstrap_predecessor=bootstrap_predecessor)
        self.assertEqual(migration_core.authority.sha, target_digest)
        self.assertEqual(migration_core._policy(ACTOR, dict(
            service=OLD[1], operation=OLD[2], target=OLD[3])), 'DENY')
        after = snapshot(migration_core, lambda db: authority_witness(migration_core, db))
        self.assertEqual(compare_authority_epoch(incumbent_witness, after,
            expected_successor_digest=target_digest),
            'AUTHORITY_HISTORY_MATCH_ONLY')
        self.assertEqual(after['epochCount'], incumbent_witness['epochCount'] + 1)
        # Reopen with the original profile/evidence, latestPin and frozen
        # handoff metadata, adding no second epoch and preserving the decision.
        reopened, _ = make_core(next_path, candidate_policies)
        reopened_predecessor = BootstrapMainAuthorityPredecessor(
            reopened, enabled_runtime_scope, derived_choices, all_methods=False)
        reopened_successor = object.__new__(ReviewedRegistrySuccessor)
        reopened_successor.history = evidence
        reopened_successor.transition = True
        restored2, expansion2, incumbent_choices2, incumbent_scope2, _ = (
            reopened_successor._restore_incumbent_history(core=reopened,
                incumbent_choices=derived_choices,
                incumbent_scope=enabled_runtime_scope, opt_in=opt_in,
                bootstrap_predecessor=reopened_predecessor))
        choices2 = dict(incumbent_choices2)
        for coord in (next_semantic.coordinates() | context_coords) - set(
                reopened.policies):
            reopened.policies[coord] = 'DENY'
            choices2[coord] = ALL
        choices2 = reopened_predecessor.apply_choices(choices2)
        scope2 = reopened_predecessor.apply_scope(enrollment_successor_scope(
            incumbent_scope2, context, next_semantic,
            expansion2.machine_adoption))
        reopened.install_reviewed(history=restored2, enrollment=context,
            semantic_enrollment=next_semantic, choices=choices2,
            scope_binding=scope2,
            expected_predecessor_digest=restored2.incumbent.sha,
            expected_successor_digest=target_digest,
            expected_companion_digest=profile['companionDigest'],
            transition=True, release_active=True,
            expansion=expansion2, bootstrap_predecessor=reopened_predecessor)
        self.assertEqual(reopened.authority.sha, target_digest)
        self.assertEqual(snapshot(reopened,
            lambda db: authority_witness(reopened, db)), after)
        self.assertEqual(reopened._policy(ACTOR, dict(service=OLD[1],
            operation=OLD[2], target=OLD[3])), 'DENY')

    def candidate_core(self):
        adapter = GroupAdapter(binding=self.binding, ordinary=self.ordinary)
        core = CompositeUnifiedCore(self.path, adapters={'registry': adapter,
                    'synthetic': self.ordinary}, policies=self.policies,
                    authenticator=self.auth, owner_verifier=self.owner,
                    policy_version='successor')
        adapter.core = self.binding.core = core
        instance=str(uuid.uuid4())
        ctrl=maintenance_fixture.Controller(instance,'b'*64)
        hold_view={'instanceId':instance,'scopeDigest':'b'*64,'snapshotRevision':0,
                   'eventDigest':'a'*64,'holds':[]}
        core.bind_maintenance(MaintenanceGate(instance_id=instance,scope_digest='b'*64,
            generation=maintenance_fixture.OLD,read_interlock=ctrl.read,
            read_holds=lambda:hold_view))

        self.binding.admission = ContextAdmission(core, self.enrollment,
            guard=lambda *_: ProviderGuard(True, True, 'ALLOW', 'a'*64))
        return core

    def args(self, core, *, transition):
        return dict(history=self.history, enrollment=self.enrollment, choices=self.choices,
                    scope_binding=self.scope, expected_predecessor_digest=self.old.authority.sha,
                    expected_successor_digest=PolicyAdmission(core, self.choices,
                                                               scope_binding=self.scope).sha,
                    expected_companion_digest=digest(snapshot(core, inspect_companion)),
                    transition=transition)

    def install(self):
        self.core = self.candidate_core()
        self.core.install_reviewed(**self.args(self.core, transition=True))
        self.editor = self.make_editor(self.core)
        return self.core

    def request(self):
        return {'requestId': str(uuid.uuid4()), 'service': 'registry',
                'operation': PARENT[2], 'target': PARENT[3],
                'params': {'items': [begin(), begin('b')]},
                'expectedVersion': 0, 'reason': 'isolated successor'}

    def test_readonly_incumbent_admission_projection_matches_real_first_epoch(self):
        from fortis_approvals.extensions.semantic_enrollment import SemanticEnrollment
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        script=(Path(__file__).resolve().parents[1]/'deploy/Manage-Integrations.ps1').read_text()
        code=script.split('function Read-EnrollmentAdmission {',1)[1].split("$Code=@'\n",1)[1].split("\n'@",1)[0]
        helper={'__name__':'isolated_admission_projection'}
        exec(compile(code,'<owner-admission-projection>','exec'),helper)
        row={'actor':ACTOR,'service':'registry','operation':'get_component','target':'scope',
             'subject':{'repository':'Owner/repo','targetId':'a','environment':'test'}}
        semantic=SemanticEnrollment([row],source_digest=fixture.SOURCE,expected_digest=sc.digest(
            {'schemaVersion':1,'sourceDigest':fixture.SOURCE,'grants':[row]}))
        coord=(ACTOR,'registry','get_component','scope')
        self.policies[coord]='DENY';self.choices[coord]=ALL
        self.scope['semanticScope']=semantic.sha
        candidate=self.candidate_core()
        expected=PolicyAdmission(candidate,self.choices,scope_binding=self.scope).sha
        actual=helper['project'](self.old.authority,self.enrollment,semantic,self.before,expected)
        self.assertEqual(sc.digest(actual),expected)
        self.assertEqual(dict((tuple(k),v) for k,v in actual['baseline'])[coord],'DENY')
        candidate.install_reviewed(**self.args(candidate,transition=True),semantic_enrollment=semantic)
        self.assertEqual(candidate.authority.sha,expected)
        with self.assertRaisesRegex(Denied,'ADMISSION_REPLAY_SUCCESSOR_CHANGED'):
            helper['project'](self.old.authority,self.enrollment,semantic,self.before,'0'*64)
        with self.assertRaisesRegex(Denied,'ADMISSION_REPLAY_PREDECESSOR_CHANGED'):
            helper['project'](self.old.authority,self.enrollment,semantic,{**self.before,'choicesDigest':'0'*64},expected)

    def test_finite_second_enrollment_epoch_on_clone_and_reopen(self):
        self._exercise_enrollment_history()

    def test_reviewed_executor_change_replays_old_epoch_and_reopens_new_epoch(self):
        self._exercise_enrollment_history(adopt_machine=True)

    def _exercise_enrollment_history(self, *, adopt_machine=False):
        from fortis_approvals.extensions.composite_authority import ReviewedEnrollmentAddition
        from fortis_approvals.extensions.semantic_enrollment import SemanticEnrollment
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        from contextlib import closing
        subject={'repository':'Owner/repo','targetId':'a','environment':'test'}
        old_row={'actor':ACTOR,'service':'registry','operation':'get_component',
                 'target':'scope','subject':subject}
        def semantic(rows):
            return SemanticEnrollment(rows,source_digest=fixture.SOURCE,
                expected_digest=sc.digest({'schemaVersion':1,'sourceDigest':fixture.SOURCE,
                                           'grants':sorted(rows,key=sc.canonical)}))
        repository='AlexPastukhh/fortis-approvals'
        old_rows=[old_row, {**old_row,'subject':{**subject,'repository':repository}}]
        old_semantic=semantic(old_rows)
        coord=(ACTOR,'registry','get_component','scope')
        self.policies[coord]='DENY';self.choices[coord]=ALL
        self.scope['semanticScope']=old_semantic.sha
        incumbent=self.candidate_core()
        incumbent.install_reviewed(**self.args(incumbent,transition=True),semantic_enrollment=old_semantic)
        self.core=incumbent;self.editor=self.make_editor(incumbent)
        for child in CHILDREN:self.change(child,'DENY','ASK')
        self.change(PARENT,'DENY','ALLOW')
        result=incumbent.client('machine','submit',self.request())
        self.assertEqual(result['state'],'EXECUTED')
        before=snapshot(incumbent,lambda db:authority_witness(incumbent,db))
        old_history=self.history
        history=snapshot(incumbent,lambda db:ReviewedHistory(incumbent,db,
                                                             expected_witness_digest=digest(before)))
        # SQLite backup of an isolated incumbent, not an edit of its DB.
        old_path=self.path
        self.path=self.root/'next.sqlite'
        with closing(sqlite3.connect(old_path)) as source,closing(sqlite3.connect(self.path)) as dest:
            source.backup(dest)
        self.path.chmod(0o600)
        new_row={**old_row,'operation':'list_components'}
        next_semantic=semantic([*old_rows,new_row])
        self.scope={**self.scope,'semanticScope':next_semantic.sha}
        added=(ACTOR,'registry','list_components','scope')
        self.policies={**self.policies,added:'DENY'}
        self.choices={**self.choices,added:ALL}
        candidate=self.candidate_core()
        args=dict(history=history,enrollment=self.enrollment,choices=self.choices,
                  scope_binding=self.scope,expected_predecessor_digest=incumbent.authority.sha,
                  expected_successor_digest=PolicyAdmission(candidate,self.choices,scope_binding=self.scope).sha,
                  expected_companion_digest=digest(snapshot(candidate,inspect_companion)),
                  transition=True,semantic_enrollment=next_semantic)
        review=dict(schemaVersion=1,checkpoint={},proposal={},task='registry-ordinary-release-ready-20261130',
                    actionRevision='1'*40,predecessorAuthorityDigest=incumbent.authority.sha,
                    successorAuthorityDigest=args['expected_successor_digest'],
                    contextDigest=self.enrollment.sha,semanticDigest=next_semantic.sha,
                    authorityWitnessDigest=digest(before),ownerReviewProofDigest='2'*64)
        expansion=ReviewedEnrollmentAddition(previous_context=self.enrollment,previous_semantic=old_semantic,
                                             review=review,expected_digest=digest(review))
        with self.assertRaises(Denied):
            candidate.install_reviewed(**args)
        with self.assertRaises(Denied):
            ReviewedEnrollmentAddition(previous_context=self.enrollment,previous_semantic=old_semantic,
                                       review=review,expected_digest='0'*64)
        candidate.install_reviewed(**args,expansion=expansion)
        after=snapshot(candidate,lambda db:authority_witness(candidate,db))
        self.assertEqual(compare_authority_epoch(before,after,expected_successor_digest=candidate.authority.sha),
                         'AUTHORITY_HISTORY_MATCH_ONLY')
        self.assertEqual(candidate.authority.baseline[added],'DENY')
        self.assertEqual(snapshot(incumbent,lambda db:authority_witness(incumbent,db)),before)
        reopened=self.candidate_core()
        sealed={**history.seal(),'schemaVersion':2,'enrollmentAddition':{
            'previousHistory':old_history.seal(),'previousHistoryDigest':digest(old_history.seal()),
            'previousContext':self.enrollment.metadata(),'previousContextDigest':self.enrollment.sha,
            'previousSemantic':old_semantic.metadata(),'previousSemanticDigest':old_semantic.sha,
            'review':review,'reviewDigest':digest(review)}}
        evidence=ReviewedHistoryEvidence(sc.loads_strict(sc.canonical(sealed)),expected_digest=digest(sealed))
        reopened.policies=dict(self.old_policies)
        current=PolicyAdmission(reopened,self.old_choices,scope_binding=self.old_scope)
        restored,old_choices,old_scope=snapshot(reopened,lambda db:evidence.restore_enrollment(
            reopened,db,current=current,previous_scope=None,predecessor=None))
        self.assertEqual(old_scope,incumbent.authority.scope_binding)
        self.assertEqual(old_choices,dict(incumbent.authority.choices))
        reopened.policies[added]='DENY'
        reopened.install_reviewed(**{**args,'history':restored,'transition':False},
                                  expansion=evidence.expansion,release_active=True)
        self.assertEqual(snapshot(reopened,lambda db:authority_witness(reopened,db)),after)
        self.assertEqual(reopened.execute(result['requestId'])['result'],result['result'])
        self.assertEqual(len(self.binding.effects),2)

        if not adopt_machine:
            return

        from base64 import b64encode
        from hashlib import sha256
        from unittest.mock import patch
        from fortis_approvals import powershell_owner_mount
        from fortis_approvals.extensions.composite_authority import enrollment_successor_scope, project_enrollment_review_authority
        from fortis_approvals.integrations.registry_contracts.semantic_wire import enrollment_choices
        from fortis_approvals.powershell_owner_mount import (
            PREVIOUS_EXECUTOR_GIT_SHA, ReviewedMachineMaterialAdoption,
        )
        from fortis_approvals.powershell_machine import ACCEPTED_EXECUTOR_GIT_SHA

        nonce=str(uuid.uuid4())
        source='c'*40
        spec=dict(schema='fortis-machine-material-adoption-v1',sourceRecordDigest='a'*64,
            predecessorImage='sha256:'+'1'*64,predecessorVolume='fortis-r7-machine-powershell',
            predecessorDigest='2'*64,predecessorExecutorSha=PREVIOUS_EXECUTOR_GIT_SHA,
            successorVolume='fortis-r7-machine-powershell-'+nonce.replace('-',''),successorDigest='3'*64,
            successorExecutorSha=ACCEPTED_EXECUTOR_GIT_SHA,machineMaterialNonce=nonce,
            proposalHeadSha='4'*40,proposalBaseSha=source,reviewedSourceSha='4'*40,
            reviewedImage='sha256:'+'5'*64)
        # Bind the original bytes, including ordinary JSON formatting.
        raw=(sc.canonical(spec)+'\n').encode()
        record=b64encode(raw).decode()
        material_digest=sha256(raw).hexdigest()
        adoption=ReviewedMachineMaterialAdoption(record,expected_digest=material_digest)
        next_rows=[*old_rows,new_row,*[
            {'actor':ACTOR,'service':'release','operation':op,'target':'fortis-approvals',
             'subject':{'repository':repository}}
            for op in ('check_ordinary','read_handoff')]]
        successor_semantic=semantic(next_rows)
        admission={'baseline':[[list(k),v if type(v) is str else 'CONDITIONAL']
                              for k,v in sorted(reopened.authority.baseline.items(),key=lambda row:repr(row[0]))],
                   'choices':[[list(k),sorted(v)] for k,v in sorted(reopened.authority.choices.items())],
                   'scope':reopened.authority.scope_binding}
        successor=project_enrollment_review_authority(admission,expected_predecessor_digest=reopened.authority.sha,
            previous_context=self.enrollment,previous_semantic=next_semantic,enrollment=self.enrollment,
            semantic=successor_semantic,review={'schemaVersion':3,'ownerPrincipal':ACTOR},machine_adoption=adoption)
        self.assertEqual(adoption.predecessor_scope(successor['scope'])['machineShell'],admission['scope']['machineShell'])
        self.assertEqual(successor['scope']['machineShell']['executorGitSha'],ACCEPTED_EXECUTOR_GIT_SHA)
        checkpoint=dict(sourceRevision=13,sourceCursor=source,snapshotRevision=16,eventDigest='6'*64,
                        profileDigest='7'*64,catalogSha256='8'*64,scopeDigest='9'*64,instanceId=str(uuid.uuid4()))
        proposal=dict(repository=repository,number=309,baseSha=source,headSha='4'*40,treeSha='5'*40,
                      bodyDigest='a'*64,impactDigest='b'*64,pathsDigest='c'*64,ciDigest='d'*64,
                      catalogSha256=checkpoint['catalogSha256'],profileDigest=checkpoint['profileDigest'],
                      expectedSourceRevision=13,classification='no-deployment',targets=[],dependencies=[],
                      dependencyDigest=digest([]))
        prior_edge=dict(reviewDigest=evidence.expansion.sha,evidenceDigest='a'*64,
                        predecessorAuthorityDigest=review['predecessorAuthorityDigest'],
                        sourceReceipt=dict(schemaVersion=6,instanceId=checkpoint['instanceId'],operationId=str(uuid.uuid4()),
                                           sourceRevision=13,sourceCursor=source,eventDigest='b'*64,requestDigest='c'*64,
                                           kind='OWNER_REVIEWED_ENROLLMENT_EDGE',
                                           deploymentAuthorized=False,integrityModel='LOCAL_EVENT_CHAIN_ONLY'))
        next_review=dict(schemaVersion=3,checkpoint=checkpoint,proposal=proposal,
            task='fixture-executor-adoption',actionRevision='6'*40,ownerPrincipal=ACTOR,
            predecessorEdge=prior_edge,deliveryDigest='d'*64,ownerReviewProofDigest='e'*64,
            authorityWitnessDigest=digest(after),predecessorAuthorityDigest=reopened.authority.sha,
            successorAuthorityDigest=digest(successor),contextDigest=self.enrollment.sha,
            semanticDigest=successor_semantic.sha,machineMaterialAdoptionDigest=material_digest)
        current_history=snapshot(reopened,lambda db:ReviewedHistory(reopened,db,
            expected_witness_digest=digest(after)))
        addition={'previousHistory':sealed,'previousHistoryDigest':digest(sealed),
                  'previousContext':self.enrollment.metadata(),'previousContextDigest':self.enrollment.sha,
                  'previousSemantic':next_semantic.metadata(),'previousSemanticDigest':next_semantic.sha,
                  'review':next_review,'reviewDigest':digest(next_review)}
        next_evidence={**current_history.seal(),'schemaVersion':3,'enrollmentAddition':addition}
        with self.assertRaisesRegex(Denied,'MACHINE_POWERSHELL_AUTHORITY_ADOPTION_CHANGED'):
            ReviewedHistoryEvidence(next_evidence,expected_digest=digest(next_evidence))
        addition['machineMaterialAdoption']=b64encode(raw+b' ').decode()
        with self.assertRaisesRegex(Denied,'MACHINE_POWERSHELL_AUTHORITY_ADOPTION_CHANGED'):
            ReviewedHistoryEvidence(next_evidence,expected_digest=digest(next_evidence))
        addition['machineMaterialAdoption']=record
        admitted_evidence=ReviewedHistoryEvidence(next_evidence,expected_digest=digest(next_evidence))
        self.assertEqual(admitted_evidence.machine_adoption.successor_material_digest,spec['successorDigest'])

        live_scope=adoption.successor_scope(self.old_scope)
        with patch.object(powershell_owner_mount,'reviewed_machine_mount_digest',return_value=spec['predecessorDigest']):
            with self.assertRaisesRegex(Denied,'MACHINE_POWERSHELL_AUTHORITY_ADOPTION_CHANGED'):
                admitted_evidence.historical_base_scope(live_scope,machine_actor=ACTOR)
        new_policies={tuple(k):v for k,v in successor['baseline']}
        adopted_choices={tuple(k):set(v) for k,v in successor['choices']}
        def reconstruct(transition):
            target=self.candidate_core()
            target.policies=dict(self.old_policies)
            target.adapters['release']=self.ordinary
            reloaded=ReviewedHistoryEvidence(next_evidence,expected_digest=digest(next_evidence))
            def restore(base_scope):
                current=PolicyAdmission(target,self.old_choices,scope_binding=base_scope)
                return snapshot(target,lambda db:reloaded.restore_enrollment(
                    target,db,current=current,previous_scope=None,predecessor=None,
                    release_active=not transition))[0]
            if transition:
                with self.assertRaisesRegex(Denied,'R7_REGISTRY_INCUMBENT_AUTHORITY_CHANGED'):
                    restore(live_scope)
            with patch.object(powershell_owner_mount,'reviewed_machine_mount_digest',return_value=spec['successorDigest']) as read_mount:
                base_scope=reloaded.historical_base_scope(live_scope,machine_actor=ACTOR)
            read_mount.assert_called_once_with(expected_actor=ACTOR)
            old_history=restore(base_scope)
            self.assertEqual(old_history.incumbent.sha,reopened.authority.sha)
            for k in successor_semantic.coordinates()-set(target.policies):
                self.assertEqual(new_policies[k],'DENY')
                self.assertEqual(adopted_choices[k],enrollment_choices(k))
                target.policies[k]='DENY'
            target_scope=enrollment_successor_scope(old_history.incumbent.scope_binding,self.enrollment,
                successor_semantic,reloaded.expansion.machine_adoption)
            self.assertEqual(target_scope,successor['scope'])
            target.install_reviewed(history=old_history,enrollment=self.enrollment,choices=adopted_choices,
                scope_binding=target_scope,expected_predecessor_digest=reopened.authority.sha,
                expected_successor_digest=digest(successor),expected_companion_digest=args['expected_companion_digest'],
                transition=transition,semantic_enrollment=successor_semantic,release_active=not transition,
                expansion=reloaded.expansion)
            return target
        installed=reconstruct(transition=True)
        installed_witness=snapshot(installed,lambda db:authority_witness(installed,db))
        self.assertEqual(compare_authority_epoch(after,installed_witness,expected_successor_digest=digest(successor)),
                         'AUTHORITY_HISTORY_MATCH_ONLY')
        restarted=reconstruct(transition=False)
        self.assertEqual(restarted.authority.sha,installed.authority.sha)
        self.assertEqual(snapshot(restarted,lambda db:authority_witness(restarted,db)),installed_witness)

    def test_full_stopped_gateway_receipts_after_real_enrollment_epoch(self):
        import os
        import shutil
        from unittest.mock import patch
        from test_orphaned_worker_claim_release import OrphanedClaimStateTests
        from fortis_approvals.deploy import github_pilot_helpers as h
        from fortis_approvals.extensions.composite_authority import ReviewedEnrollmentAddition
        from fortis_approvals.extensions.semantic_enrollment import SemanticEnrollment
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        from fortis_approvals import r7_registry_reader_mount as mount
        row={'actor':ACTOR,'service':'registry','operation':'get_component','target':'scope',
             'subject':{'repository':'Owner/repo','targetId':'a','environment':'test'}}
        def semantic(rows):
            return SemanticEnrollment(rows,source_digest=fixture.SOURCE,
                expected_digest=sc.digest({'schemaVersion':1,'sourceDigest':fixture.SOURCE,
                                            'grants':sorted(rows,key=sc.canonical)}))
        old_semantic=semantic([row])
        coord=(ACTOR,'registry','get_component','scope')
        self.policies[coord]='DENY';self.choices[coord]=ALL
        self.scope['semanticScope']=old_semantic.sha
        incumbent=self.candidate_core()
        incumbent.install_reviewed(**self.args(incumbent,transition=True),semantic_enrollment=old_semantic)
        before=snapshot(incumbent,lambda db:authority_witness(incumbent,db))
        history=snapshot(incumbent,lambda db:ReviewedHistory(incumbent,db,expected_witness_digest=digest(before)))
        companion=digest(snapshot(incumbent,inspect_companion))

        # Complete on-disk Gateway layout, with actual Core from above.
        volumes=OrphanedClaimStateTests('test_explicit_claimed_id_preserves_all_bytes_and_unknown_state')
        volumes.setUp();self.addCleanup(volumes.doCleanups)
        source,target=volumes.source,volumes.target
        shutil.copyfile(self.path,source/'private/approvals.sqlite')
        with sqlite3.connect(source/'private/native-git/workflow.sqlite') as db:
            db.execute('DELETE FROM jobs')
        identity={'uid':os.geteuid(),'gid':os.getegid()}
        before_receipt=h.clone_state(source,target,github=True,native=True,**identity)
        self.assertEqual(h.inspect_state(target,github=True,native=True,**identity),before_receipt)
        self.path=target/'private/approvals.sqlite'
        next_semantic=semantic([row,{**row,'operation':'list_components'}])
        self.scope={**self.scope,'semanticScope':next_semantic.sha}
        added=(ACTOR,'registry','list_components','scope')
        self.policies={**self.policies,added:'DENY'};self.choices={**self.choices,added:ALL}
        candidate=self.candidate_core()
        args=dict(history=history,enrollment=self.enrollment,choices=self.choices,scope_binding=self.scope,
                  expected_predecessor_digest=incumbent.authority.sha,
                  expected_successor_digest=PolicyAdmission(candidate,self.choices,scope_binding=self.scope).sha,
                  expected_companion_digest=companion,transition=True,semantic_enrollment=next_semantic)
        review=dict(schemaVersion=1,checkpoint={},proposal={},task='registry-ordinary-release-ready-20261130',
                    actionRevision='1'*40,predecessorAuthorityDigest=incumbent.authority.sha,
                    successorAuthorityDigest=args['expected_successor_digest'],contextDigest=self.enrollment.sha,
                    semanticDigest=next_semantic.sha,authorityWitnessDigest=digest(before),ownerReviewProofDigest='2'*64)
        expansion=ReviewedEnrollmentAddition(previous_context=self.enrollment,previous_semantic=old_semantic,
                                             review=review,expected_digest=digest(review))
        auth={'schemaVersion':1,'targetNonce':str(uuid.uuid4()),'gatewayReceiptDigest':digest(before_receipt),
              'authorityWitnessDigest':digest(before),'predecessorAuthorityDigest':incumbent.authority.sha,
              'successorAuthorityDigest':args['expected_successor_digest']}
        value={'action':'expanding_gateway_return','authorization':auth,'authorityWitness':before,
               'companionDigest':companion,'configurationDigest':'4'*64,'targetPresent':True,
               'preserveUncertainIds':[],'preserveClaimedIds':[]}
        with patch.object(mount,'_check_owner_readonly_mount'):
            def prove():return h.expanding_gateway_return(value,source=source,target=target,**identity)
            self.assertEqual(prove()['targetReceiptDigest'],digest(before_receipt))
            candidate.install_reviewed(**args,expansion=expansion)
            actual=h.inspect_state(target,github=True,native=True,**identity)
            self.assertEqual(prove()['targetReceiptDigest'],digest(actual))
            self.assertEqual(prove()['targetAuthorityDigest'],candidate.authority.sha)
            self.assertEqual(h.inspect_state(source,github=True,native=True,**identity),before_receipt)
            with sqlite3.connect(target/'private/github-receipts.sqlite') as db:
                db.execute('INSERT INTO receipts VALUES (?,?)',('effect','unexpected'))
            with self.assertRaisesRegex(RuntimeError,'PILOT_EXPANDING_RETURN_EFFECT_CHANGED'):prove()

    def test_exact_epoch_migration_and_existing_editor(self):
        core = self.install()
        after = snapshot(core, lambda db: authority_witness(core, db))
        self.assertEqual(compare_authority_epoch(self.before, after,
                        expected_successor_digest=core.authority.sha), 'AUTHORITY_HISTORY_MATCH_ONLY')
        self.assertEqual(after['epochCount'], 2)
        self.assertEqual(core._policy(ACTOR, dict(service='synthetic', operation='set_free',
                                                  target='record')), 'DENY')
        with self.assertRaises(Denied):
            core.client('machine', 'submit', self.request())
        for child in CHILDREN:
            self.change(child, 'DENY', 'ASK')
        self.change(PARENT, 'DENY', 'ALLOW')
        self.assertEqual(core.client('machine', 'submit', self.request())['state'], 'EXECUTED')
        self.assertEqual(len(self.binding.effects), 2)
        self.change(CHILDREN[0], 'ASK', 'DENY')
        with self.assertRaises(Denied):
            core.client('machine', 'submit', self.request())
        self.assertEqual(len(self.binding.effects), 2)
        portal = UnifiedPolicyPortal(core, self.owner, editor=self.editor)
        self.assertIs(portal.editor, self.editor)
        row = next(r for r in self.editor.inventory()['operations']
                   if r['operation'] == PARENT[2])
        self.assertEqual(row['currentPolicy'], 'ALLOW')
        self.assertEqual(row['effectivePolicy'], 'UNKNOWN')
        self.assertEqual(set(row['editablePolicies']), ALL)

    def restore_history(self, core):
        record = self.history.seal()
        evidence = ReviewedHistoryEvidence(record, expected_digest=digest(record))
        current = PolicyAdmission(core, self.old_choices, scope_binding=self.old_scope,
                                  historical_baseline=self.old_policies)
        return snapshot(core, lambda db: evidence.restore(
            core, db, current=current, previous_scope=None, predecessor=None))

    def test_restart_replays_old_and_new_events_without_new_epoch(self):
        core = self.candidate_core()
        sealed = self.args(core, transition=True)
        core.install_reviewed(**sealed)
        self.core = core
        self.editor = self.make_editor(core)
        for child in CHILDREN:
            self.change(child, 'DENY', 'ASK')
        self.change(PARENT, 'DENY', 'ALLOW')
        result = core.client('machine', 'submit', self.request())
        before = snapshot(core, lambda db: authority_witness(core, db))
        reopened = self.candidate_core()
        restored = self.restore_history(reopened)
        self.assertEqual(restored.seal(), self.history.seal())
        # Docker restart retains the exact original profile, including its
        # first-transition permission and the original empty companion pin.
        reopened.install_reviewed(**{**sealed, 'history':restored, 'release_active':True})
        self.assertTrue(reopened.successor_ready)
        self.assertEqual(snapshot(reopened, lambda db: authority_witness(reopened, db)), before)
        self.assertEqual(reopened.execute(result['requestId'])['result'], result['result'])
        self.assertEqual(len(self.binding.effects), 2)

    def test_successor_inspector_pins_exact_companion_and_schema(self):
        from fortis_approvals.extensions.composite_preservation import sealed_companion

        core=self.install()
        witness=snapshot(core,inspect_companion)
        args={'expected_schema_digest':witness['schemaDigest'],
              'expected_companion_digest':digest(witness)}
        self.assertEqual(sealed_companion(core.path,**args),witness)
        for pin in args:
            with self.subTest(pin=pin),self.assertRaisesRegex(Denied,'PRESERVATION_PIN_CHANGED'):
                sealed_companion(core.path,**{**args,pin:'f'*64})

    def test_frozen_staged_witness_preserves_completed_parent_and_policy_history(self):
        from fortis_approvals.extensions.composite_preservation import inspect_staged_successor

        core = self.install()
        initial_digest = digest(snapshot(core, inspect_companion))
        for child in CHILDREN:
            self.change(child, 'DENY', 'ASK')
        self.change(PARENT, 'DENY', 'ALLOW')
        self.assertEqual(core.client('machine', 'submit', self.request())['state'], 'EXECUTED')
        history = self.history.seal()
        evidence = ReviewedHistoryEvidence(history, expected_digest=digest(history))
        verify_history = lambda db: evidence.verify_successor_storage(db, core.authority.sha)
        grown = snapshot(core, inspect_companion)
        self.assertEqual(grown['parentStates'], {'EXECUTED': 1})
        current_digest = digest(grown)
        before = core.path.read_bytes()
        with self.assertRaisesRegex(Denied, 'COMPOSITE_PRESERVATION_PIN_CHANGED'):
            inspect_staged_successor(core.path, expected_digest=current_digest,
                                     verify_history=verify_history)
        with self.assertRaisesRegex(Denied, 'COMPOSITE_PRESERVATION_PIN_CHANGED'):
            inspect_staged_successor(core.path, expected_digest=initial_digest,
                                     verify_history=verify_history, require_empty=False)
        self.assertEqual(inspect_staged_successor(core.path, expected_digest=current_digest,
                        verify_history=verify_history, require_empty=False, require_quiescent=True), {
            'schemaDigest': grown['schemaDigest'], 'companionDigest': current_digest,
            'authorityWitnessDigest': digest(snapshot(core, verify_history)),
        })
        # A pinned witness of an unresolved parent is still not quiescent.
        pending={**grown,'parentStates':{'UNCERTAIN':1}}
        from unittest.mock import patch
        with patch('fortis_approvals.extensions.composite_preservation.inspect_companion',return_value=pending):
            with self.assertRaisesRegex(Denied,'MAINTENANCE_COMPOSITE_NOT_QUIESCENT'):
                inspect_staged_successor(core.path,expected_digest=digest(pending),
                    verify_history=verify_history,require_empty=False,require_quiescent=True)
        self.assertEqual(core.path.read_bytes(), before)

    def test_unready_and_generic_install_refused(self):
        core = self.candidate_core()
        with self.assertRaises(Denied):
            core.submit(ACTOR, self.request())
        with self.assertRaises(Denied):
            core.install_policy_authority(self.choices)
        with self.assertRaises(Denied):
            self.make_editor(core)

    def test_wrong_companion_pin_or_transition_mode_refused(self):
        core = self.candidate_core()
        args = self.args(core, transition=True)
        for changes in ({'expected_companion_digest': 'f'*64}, {'transition': False},
                        {'expected_predecessor_digest': 'f'*64},
                        {'expected_successor_digest': 'f'*64}):
            with self.subTest(changes=changes), self.assertRaises(Denied):
                core.install_reviewed(**{**args, **changes})
            self.assertFalse(core.successor_ready)

    def test_old_clone_history_drift_refused(self):
        core = self.candidate_core()
        args = self.args(core, transition=True)
        # Isolated fixture tampering, not a supported migration.
        with core._db() as db:
            db.execute("UPDATE owner_local_policy_v2_events SET owner='changed' WHERE revision=1")
        with self.assertRaises(Denied):
            core.install_reviewed(**args)
        self.assertFalse(core.successor_ready)

    def test_restart_rejects_mutation_of_old_event_even_if_replay_valid(self):
        core = self.install()
        self.change(CHILDREN[0], 'DENY', 'ASK')
        with core._db() as db:
            db.execute("UPDATE owner_local_policy_v2_events SET owner='changed' WHERE revision=1")
        reopened = self.candidate_core()
        with self.assertRaisesRegex(Denied, 'HISTORICAL_PREFIX_CHANGED'):
            self.restore_history(reopened)
        self.assertFalse(reopened.successor_ready)

    def test_same_profile_restart_after_installed_epoch(self):
        core = self.candidate_core()
        sealed = self.args(core, transition=True)
        core.install_reviewed(**sealed)
        before = snapshot(core, lambda db: authority_witness(core, db))
        reopened = self.candidate_core()
        reopened.install_reviewed(**sealed, release_active=True)
        self.assertTrue(reopened.successor_ready)
        self.assertEqual(snapshot(reopened, lambda db: authority_witness(reopened, db)), before)

    def test_discovery_ledger_empty_parent_restart_preserves_original_pin(self):
        from types import SimpleNamespace
        from uuid import uuid4
        from fortis_approvals.extensions.discovery_attempts import DiscoveryAttempts,_TABLE
        core=self.candidate_core()
        sealed=self.args(core,transition=True)
        core.install_reviewed(**sealed)
        before=snapshot(core,inspect_companion)
        self.assertEqual(before['parents'],0)
        def attempts(value):
            access=SimpleNamespace(core=value,gate=value._gate(),
                discovery_authorizer=lambda *_:lambda:True,
                discover=lambda *args,**kwargs:[])
            return DiscoveryAttempts(access,'Owner/fortis-approvals','scope',lambda *_:[])
        original=str(uuid4())
        attempt=attempts(core)
        attempt.prepare(ACTOR,{'requestId':original,'previous':None})
        self.assertEqual(attempt.execute(ACTOR,{'requestId':original}),[])
        row=attempt.status(ACTOR,original)['attempt']
        self.assertEqual(row['state'],'COMPLETE')
        after=snapshot(core,inspect_companion)
        self.assertNotEqual(after['schemaDigest'],before['schemaDigest'])
        # Staged/unactivated inspection remains pinned to exact schema.
        inactive=self.candidate_core()
        with self.assertRaisesRegex(Denied,'COMPANION_PIN_CHANGED'):
            inactive.install_reviewed(**sealed)
        reopened=self.candidate_core()
        reopened.install_reviewed(**sealed,release_active=True)
        self.assertTrue(reopened.successor_ready)
        self.assertEqual(attempts(reopened).status(ACTOR,original)['attempt'],row)
        self.assertEqual(snapshot(reopened,inspect_companion),after)
        # The staged witness keeps the full new schema; the exact whole
        # state copy preserves the original attempt, not a projected row.
        from fortis_approvals.extensions.composite_preservation import sealed_companion
        from copy import copy
        clone=core.path.with_name('discovery-sealed-copy.sqlite')
        clone.write_bytes(core.path.read_bytes())
        self.addCleanup(clone.unlink)
        clone.chmod(0o600)
        self.assertEqual(sealed_companion(clone,expected_schema_digest=after['schemaDigest'],
            expected_companion_digest=digest(after)),after)
        copied=copy(reopened);copied.path=clone
        self.assertEqual(attempts(copied).status(ACTOR,original)['attempt'],row)
        self.assertEqual(clone.read_bytes(),core.path.read_bytes())
        # The legacy projection is not a wildcard for other schema changes.
        with core._db() as db:
            db.execute('CREATE TABLE unexpected_discovery_extra (id INTEGER)')
        with self.assertRaisesRegex(Denied,'COMPANION_PIN_CHANGED'):
            self.candidate_core().install_reviewed(**sealed,release_active=True)
        with core._db() as db:
            db.execute('DROP TABLE unexpected_discovery_extra')
            db.execute('UPDATE '+_TABLE+' SET previous_id=? WHERE attempt_id=?',
                       (str(uuid4()),original))
        with self.assertRaises(Denied):
            self.candidate_core().install_reviewed(**sealed,release_active=True)

    def test_corrective_exact_stock_clone_preserves_unknown_discovery_original(self):
        import os,shutil,sqlite3
        from types import SimpleNamespace
        from copy import copy
        from fortis_approvals.core import Conflict
        from fortis_approvals.extensions.discovery_attempts import DiscoveryAttempts
        from fortis_approvals.extensions.composite_preservation import sealed_companion
        from fortis_approvals.deploy import github_pilot_helpers as host
        from fortis_approvals.tests.test_orphaned_worker_claim_release import OrphanedClaimStateTests
        core=self.candidate_core()
        original_seal=self.args(core,transition=True)
        core.install_reviewed(**original_seal)
        scan_id,child_id=str(uuid.uuid4()),str(uuid.uuid4())
        def interrupted(*args,before_mutation,**kwargs):
            before_mutation('SUBMIT',child_id)
            raise RuntimeError('fixture lost submit outcome')
        def attempts(value,reader):
            access=SimpleNamespace(core=value,gate=value._gate(),
                discovery_authorizer=lambda *_:lambda:True,discover=reader)
            return DiscoveryAttempts(access,'Owner/fortis-approvals','scope',lambda *_:[])
        scan=attempts(core,interrupted)
        scan.prepare(ACTOR,{'requestId':scan_id,'previous':None})
        with self.assertRaises(RuntimeError):scan.execute(ACTOR,{'requestId':scan_id})
        original=scan.status(ACTOR,scan_id)['attempt']
        self.assertEqual((original['state'],original['mutations']),
                         ('UNKNOWN',[{'kind':'SUBMIT','requestId':child_id}]))
        companion=snapshot(core,inspect_companion)
        # Exact stock stopped-state Gateway clone, not just a SQLite API
        # backup or reconstructed table. All fixture volume files hashed.
        volumes=OrphanedClaimStateTests('test_explicit_claimed_id_preserves_all_bytes_and_unknown_state')
        volumes.setUp();self.addCleanup(volumes.doCleanups)
        source,target=volumes.source,volumes.target
        shutil.copyfile(core.path,source/'private/approvals.sqlite')
        with sqlite3.connect(source/'private/native-git/workflow.sqlite') as db:
            db.execute('DELETE FROM jobs')
        identity={'uid':os.geteuid(),'gid':os.getegid(),'github':True,'native':True}
        receipt=host.clone_state(source,target,**identity)
        self.assertEqual(host.inspect_state(target,**identity),receipt)
        clone=target/'private/approvals.sqlite'
        self.assertEqual(clone.read_bytes(),core.path.read_bytes())
        self.assertEqual(sealed_companion(clone,expected_schema_digest=companion['schemaDigest'],
                         expected_companion_digest=digest(companion)),companion)
        # New compatible runtime reads the exact original bytes; do not
        # normalize UNKNOWN or create a synthetic completed attempt.
        copied=copy(core);copied.path=clone
        def forbidden(*args,**kwargs):self.fail('a second discovery executed')
        next_scan=attempts(copied,forbidden)
        self.assertEqual(next_scan.status(ACTOR,scan_id)['attempt'],original)
        for action,payload in (
            (next_scan.prepare,{'requestId':str(uuid.uuid4()),'previous':scan_id}),
            (next_scan.execute,{'requestId':scan_id}),
            (next_scan.cancel,{'requestId':scan_id}),
            (next_scan.acknowledge,{'requestId':scan_id,'digest':original['digest']})):
            with self.assertRaises(Conflict):action(ACTOR,payload)
        self.assertEqual(next_scan.status(ACTOR,scan_id)['attempt'],original)
        self.assertEqual(host.inspect_state(source,**identity),receipt)
        self.assertEqual(host.inspect_state(target,**identity),receipt)

    def test_activated_predecessor_refused_without_migration(self):
        core = self.candidate_core()
        sealed = self.args(core, transition=True)
        with self.assertRaisesRegex(Denied, 'MODE_MISMATCH'):
            core.install_reviewed(**sealed, release_active=True)
        self.assertFalse(core.successor_ready)

    def test_inactive_reopen_requires_original_companion_pin(self):
        core = self.candidate_core()
        sealed = self.args(core, transition=True)
        core.install_reviewed(**sealed)
        reopened = self.candidate_core()
        with self.assertRaisesRegex(Denied, 'COMPANION_PIN_CHANGED'):
            reopened.install_reviewed(**{**sealed, 'expected_companion_digest':'f'*64})
        self.assertFalse(reopened.successor_ready)
        reopened = self.candidate_core()
        reopened.install_reviewed(**sealed)
        self.assertTrue(reopened.successor_ready)

    def test_active_reopen_rejects_corrupt_companion_after_growth(self):
        core = self.candidate_core()
        sealed = self.args(core, transition=True)
        core.install_reviewed(**sealed)
        self.core = core
        self.editor = self.make_editor(core)
        for child in CHILDREN:
            self.change(child, 'DENY', 'ASK')
        self.change(PARENT, 'DENY', 'ALLOW')
        result = core.client('machine', 'submit', self.request())
        self.assertEqual(result['state'], 'EXECUTED')
        # A nonempty journal no longer matches the original snapshot, but
        # its internal receipts and parent coverage remain mandatory.
        with core._db() as db:
            db.execute("DELETE FROM composite_step_events WHERE parent_id=?",
                       (result['requestId'],))
        reopened = self.candidate_core()
        with self.assertRaises(Denied):
            reopened.install_reviewed(**sealed, release_active=True)
        self.assertFalse(reopened.successor_ready)
        self.assertEqual(len(self.binding.effects), 2)

    def test_unreviewed_historical_digest_refused(self):
        core = self.install()
        with core._db() as db:
            db.execute("UPDATE owner_local_policy_v2_authority_epochs SET old_authority=? WHERE id=1",
                       ('f'*64,))
        with self.assertRaises(Denied):
            core.policy_version
        reopened = self.candidate_core()
        with self.assertRaises(Denied):
            reopened.install_reviewed(**self.args(reopened, transition=False))
        self.assertFalse(reopened.successor_ready)


if __name__ == '__main__':
    unittest.main()
