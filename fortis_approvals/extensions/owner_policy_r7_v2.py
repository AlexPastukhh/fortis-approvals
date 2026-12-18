"""Trusted R7 composition for explicit owner-reviewed policy editor V2.

No machine request or unreviewed environment flag selects this candidate.
Only the owner release configuration and trusted builder bind identities.
Native synchronous READ and mandatory ASK execution contracts remain intact.
"""
from dataclasses import asdict, dataclass
import re

from ..core import Denied
from .owner_policy_engine_v2 import POLICIES, UnifiedPolicyCore


@dataclass(frozen=True)
class R7UnifiedPolicySourceOptIn:
    source_digest: str
    credential_generation: object
    allow_label_policy_upgrade: bool = False
    allow_all_method_policy_upgrade: bool = False
    release_handoff_generation: object = None
    allow_bootstrap_main_policy_upgrade: bool = False

    def __post_init__(self):
        if (type(self.source_digest) is not str or
                not re.fullmatch(r"[a-f0-9]{64}",self.source_digest) or
                not callable(self.credential_generation) or
                type(self.allow_label_policy_upgrade) is not bool or
                type(self.allow_all_method_policy_upgrade) is not bool or
                type(self.allow_bootstrap_main_policy_upgrade) is not bool or
                (self.release_handoff_generation is not None and
                 not callable(self.release_handoff_generation))):
            raise Denied("R7_UNIFIED_POLICY_IDENTITY_REQUIRED")


# Explicit effect ceilings, not guessed from the current ASK/ALLOW string.
# These operations keep existing typed adapter validation and Core dispatch.
# Mandatory release-label/CI/merge/workflow controls never auto-approve.
_GITHUB_FLEXIBLE = frozenset(("create_pull_request","publish_visual_review",
                             "append_visual_revision"))
_GITHUB_ASK_ONLY = frozenset(("mark_pr_ready","merge_pull_request","update_pull_request",
    "update_workflow_file","create_release_label","add_pr_release_labels",
    "remove_pr_release_label","bootstrap_main"))


def derive_admission(core, broker, *, native, extension_runtime,
                     allow_label_policy_upgrade=False,
                     allow_all_method_policy_upgrade=False):
    """Only installed, actor-granted, literal policy rows may become editable.

    READ-ASK needs a new deferred result protocol, not a misleading selector.
    Conditional push/cleanup and publisher profile guards are not replaced.
    Exact configuration DENY is not a new grant: leave it fixed.
    """
    if not isinstance(core,UnifiedPolicyCore) or broker.core is not core:
        raise Denied("R7_UNIFIED_POLICY_COMPOSITION_REQUIRED")
    from ..workflow.common import WORKSPACE_OPS
    from ..integrations.github.analysis_contract import ACTIONS as CI_ACTIONS
    from ..integrations.github.publisher_profile import ACTOR as PUBLISHER_ACTOR
    if (type(allow_label_policy_upgrade) is not bool or
            type(allow_all_method_policy_upgrade) is not bool):
        raise Denied("R7_UNIFIED_POLICY_UPGRADE_FLAG_INVALID")
    if allow_all_method_policy_upgrade:
        return _derive_registered_method_admission(core,broker,native=native,
                                                    extension_runtime=extension_runtime)
    rt = extension_runtime
    choices = {}
    for key, baseline in core.policies.items():
        if (len(key) not in (3,4) or type(baseline) is not str or
                baseline not in ("ASK","ALLOW") or not core.auth.active(key[0]) or
                key[0]==PUBLISHER_ACTOR or key[1] not in core.adapters):
            continue
        actor, service, operation = key[:3]
        pair = (service,operation)
        permitted = None
        if rt is not None and service in rt.credentials:
            if len(key)!=4 or rt.rules.get(key)!=baseline:
                continue
            op = rt.operations[pair]
            aliases = rt.credentials[service]
            if not op.ready or any(role and role not in aliases for role in
                                   (op.credential,op.signing_credential)):
                continue
            # An extension-specific WRITE may enforce mandatory owner proof
            # or narrower host authority beyond the generic Core contract.
            # Only existing ALLOW (restrict/restore) or READ can gain ALLOW.
            if op.signing_credential:
                permitted = {"DENY","ASK"}
            elif op.kind=="read" or baseline=="ALLOW":
                permitted = POLICIES
            else:
                permitted = {"DENY","ASK"}
        elif pair in broker.actor_read_operations.get(actor,()):
            # Direct synchronous read cannot execute an ASK ceremony.
            if baseline=="ALLOW" and service in broker.read_adapters:
                permitted = {"DENY","ALLOW"}
        elif pair in broker.actor_operations.get(actor,()):
            if service=="sonarcloud":
                permitted = {"DENY","ASK"}
            elif service=="github" and native is not None:
                if operation in _GITHUB_FLEXIBLE:
                    permitted = POLICIES
                elif operation in _GITHUB_ASK_ONLY or pair in CI_ACTIONS:
                    permitted = (POLICIES if allow_label_policy_upgrade and
                        operation in ("create_release_label","add_pr_release_labels",
                                      "remove_pr_release_label") and
                        actor == native["actor"] else {"DENY","ASK"})
        elif native is not None and actor==native["actor"]:
            if service=="workspace" and operation in WORKSPACE_OPS:
                # All literal operations use Core's DISPATCHED worker contract.
                # cleanup_task is conditional and already excluded above.
                permitted = POLICIES
            elif service=="powershell" and operation=="execute" and len(key)==4:
                permitted = {"DENY","ASK"}
        if permitted is not None and baseline in permitted:
            choices[key] = frozenset(permitted)
    return choices


def _derive_registered_method_admission(core,broker,*,native,extension_runtime):
    """Outer owner policy: choice is NOT keyed to the method's name.

    Actor grants, exact configured extension target, installed handler and
    provider readiness are mandatory. The inner executor and provider still
    validate every request independently, including conditional callbacks.
    A missing actor grant is NEVER created by making an existing rule editable.
    """
    from ..workflow.common import WORKSPACE_OPS
    rt = extension_runtime
    choices = {}
    for key, baseline in core.policies.items():
        if (type(key) is not tuple or len(key) not in (3,4)
                or not all(type(x) is str for x in key)
                or not core.auth.active(key[0]) or key[1] not in core.adapters
                or not (baseline in POLICIES if type(baseline) is str
                        else callable(baseline))):
            continue
        actor, service, operation = key[:3]
        pair=(service,operation)
        enrolled=False
        if rt is not None and service in rt.credentials:
            if len(key)!=4 or key not in rt.rules or rt.rules[key]!=baseline:
                continue
            op=rt.operations.get(pair)
            aliases=rt.credentials[service]
            enrolled=(op is not None and op.ready and
                      all(not role or role in aliases
                          for role in (op.credential,op.signing_credential)))
        elif (pair in broker.actor_read_operations.get(actor,())
                and service in broker.read_adapters):
            enrolled=True
        elif pair in broker.actor_operations.get(actor,()):
            enrolled=True
        elif (native is not None and actor==native["actor"] and
                service=="workspace" and native.get("workspace") is not None
                and operation in WORKSPACE_OPS):
            # Workspace's native typed ingress is a separate registered path
            # from the generic RepoIntentBroker action grant.
            enrolled=True
        elif (native is not None and actor==native["actor"] and
                service=="powershell" and len(key)==4
                and getattr(core.adapters[service],"actor",None)==actor
                and getattr(core.adapters[service],"target",None)==key[3]):
            enrolled=True
        if enrolled:
            # Hard-ASK ceiling: bootstrap_main may only be ASK or DENY even
            # when the owner enables the all-methods outer policy editor.
            choices[key] = ({"DENY", "ASK"} if pair == ("github", "bootstrap_main")
                            else POLICIES)
    return choices


def trusted_scope_binding(*,organizations,region,project_keys,github_pilot,
                          analysis_review,profile,machine_shell,runtime,broker):
    """Persist only the authority digest, not secrets or mutable host paths.

    A changed owner/repo/project/actor/definition scope must not inherit
    a previously approved ALLOW silently. A reviewed migration is required.
    """
    github = asdict(github_pilot) if github_pilot is not None else None
    if github is not None:
        # Bootstrap task is lifecycle metadata, not provider authority.
        github.pop("bootstrap_task",None)
        # Preserve the exact legacy authority digest while the new gate is
        # default-disabled; enabling it is an explicit scope change.
        if github.get("bootstrap_main") is False:
            github.pop("bootstrap_main",None)
    review = None if analysis_review is None else {
        "owner":analysis_review.owner,"bindings":analysis_review.bindings,
        "sonarMutations":analysis_review.sonar_mutations}
    machine = None if machine_shell is None else {
        "actor":machine_shell.actor,"target":machine_shell.target,
        "executorGitSha":machine_shell.executor_git_sha,
        "executorIdentity":machine_shell.executor_identity}
    extensions = None if runtime is None else {
        "credentials":runtime.credentials,
        "definitions":{name:{"source":provider.source_digest,
            "operations":[[op.name,op.version,op.kind,op.ready,op.credential,op.signing_credential]
                          for op in sorted(provider.operations,key=lambda item:item.name)]}
            for name,provider in runtime.providers.items()}}
    return {"region":region,"organizations":sorted(organizations),
            "projects":None if project_keys is None else sorted(project_keys),
            "github":github,"analysis":review,"publisher":asdict(profile),
            "machineShell":machine,"extensions":extensions,
            "readGrants":{a:sorted(ops) for a,ops in broker.actor_read_operations.items()},
            "writeGrants":{a:sorted(ops) for a,ops in broker.actor_operations.items()}}


# Reviewed one-release compatibility pair for the Mirror v1 inventory ceiling.
# The exact provider source digest changes, but operations, routes, grants,
# credentials and every other scope field must remain identical.
_MIRROR_V1_CAPACITY_SOURCE_BEFORE = "9671fbcb7c457dfa0be94339a5ecf61fba12ea95e8acabb4e48046eb20356bb0"
_MIRROR_V1_CAPACITY_SOURCE_AFTER = "cee77ef6c7913f25f4d74114e8c741a64f43ea1ae2b821ca1f31f734d734c239"


def reviewed_mirror_v1_previous_scope(scope, *, all_methods):
    """Reconstruct only the exact reviewed predecessor, never ambient drift."""
    if not all_methods or scope.get("extensions") is None:
        return None
    mirror = scope["extensions"]["definitions"].get("mirror")
    if mirror is None or mirror["source"] != _MIRROR_V1_CAPACITY_SOURCE_AFTER:
        return None
    from copy import deepcopy
    previous = deepcopy(scope)
    previous["extensions"]["definitions"]["mirror"]["source"] = (
        _MIRROR_V1_CAPACITY_SOURCE_BEFORE)
    return previous


class BootstrapMainAuthorityPredecessor:
    """Source-derived predecessor for enabling hard-ASK github.bootstrap_main.

    Removes only the new config-gate coordinate/grant/scope field from the
    reviewed current composition. The old authority digest remains the
    decisive comparison; arbitrary scope drift, missing/extra grants or
    non-bootstrap baseline changes are rejected by PolicyAdmission/history.
    """

    def __init__(self, core, scope, choices, *, all_methods=False):
        from copy import deepcopy
        if type(all_methods) is not bool:
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        self._scope = deepcopy(scope)
        self._all_methods = all_methods
        self._baseline = dict(core.policies)
        github = self._scope.get('github')
        if (type(github) is not dict or
                github.get('bootstrap_main') is not True):
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        removed_baseline = {
            key: value for key, value in self._baseline.items()
            if (type(key) is tuple and len(key) >= 3 and
                key[1:3] == ('github', 'bootstrap_main'))}
        if (not removed_baseline or
                any(len(key) != 3 or value != 'ASK'
                    for key, value in removed_baseline.items())):
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        bootstrap_choices = {
            key: value for key, value in choices.items()
            if (type(key) is tuple and len(key) >= 3 and
                key[1:3] == ('github', 'bootstrap_main'))}
        if (set(bootstrap_choices) != set(removed_baseline) or
                any(type(value) not in (set, frozenset, tuple) or
                    set(value) != {'DENY', 'ASK'}
                    for value in bootstrap_choices.values())):
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        self._bootstrap_baseline = dict(removed_baseline)
        self._bootstrap_choices = {
            key: frozenset(value) for key, value in bootstrap_choices.items()}
        self._baseline = {
            key: value for key, value in self._baseline.items()
            if key not in removed_baseline}
        self.choices = {
            key: value for key, value in choices.items()
            if key not in bootstrap_choices}
        github.pop('bootstrap_main')
        self._github_old = deepcopy(github)
        grants_found = False
        bootstrap_grant_actors = set()
        for section in ('readGrants', 'writeGrants'):
            grants = self._scope.get(section)
            if type(grants) is not dict:
                raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
            for actor, operations in list(grants.items()):
                if type(operations) is not list:
                    raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
                kept = []
                for operation in operations:
                    if operation in (('github', 'bootstrap_main'),
                                     ['github', 'bootstrap_main']):
                        if section != 'writeGrants':
                            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
                        grants_found = True
                        bootstrap_grant_actors.add(actor)
                    else:
                        kept.append(operation)
                if len(kept) != len(operations):
                    if kept:
                        grants[actor] = kept
                    else:
                        grants.pop(actor)
        if not grants_found:
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        self._bootstrap_grant_actors = tuple(sorted(bootstrap_grant_actors))

    def baseline_additions(self):
        return dict(self._bootstrap_baseline)

    def choice_additions(self):
        return dict(self._bootstrap_choices)

    def predecessor_scope(self):
        from copy import deepcopy
        return deepcopy(self._scope)

    def apply_choices(self, predecessor_choices):
        if type(predecessor_choices) is not dict:
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        if any(type(key) is tuple and len(key) >= 3 and
               key[1:3] == ('github', 'bootstrap_main')
               for key in predecessor_choices):
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        result = dict(predecessor_choices)
        result.update(self._bootstrap_choices)
        return result

    def apply_scope(self, predecessor_scope):
        from copy import deepcopy
        if type(predecessor_scope) is not dict:
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        result = deepcopy(predecessor_scope)
        github = result.get('github')
        if type(github) is not dict or github != self._github_old:
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        result['github'] = {**github, 'bootstrap_main': True}
        read = result.get('readGrants')
        write = result.get('writeGrants')
        if type(read) is not dict or type(write) is not dict:
            raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        def has_bootstrap(operations):
            return any(operation in (('github', 'bootstrap_main'),
                                     ['github', 'bootstrap_main'])
                       for operation in operations)
        for operations in read.values():
            if type(operations) is not list or has_bootstrap(operations):
                raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        for actor, operations in write.items():
            if type(operations) is not list:
                raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
            if has_bootstrap(operations) and actor not in self._bootstrap_grant_actors:
                raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
        for actor in self._bootstrap_grant_actors:
            operations = write.get(actor)
            if type(operations) is not list or has_bootstrap(operations):
                raise Denied('OWNER_POLICY_BOOTSTRAP_PREDECESSOR_INVALID')
            operation = (['github', 'bootstrap_main']
                         if any(type(item) is list for item in operations)
                         else ('github', 'bootstrap_main'))
            write[actor] = sorted([*operations, operation])
        return result

    def variants(self):
        from copy import deepcopy
        scopes = [deepcopy(self._scope)]
        old = reviewed_mirror_v1_previous_scope(
            self._scope, all_methods=self._all_methods)
        if old is not None:
            scopes.append(old)
        return [(scope, dict(self._baseline)) for scope in scopes]


# Reviewed Registry provider source transition: #254/#259/#262/#265/#268
# -> #270/#271 managed listener client. These are provider digests, NOT
# image IDs or the composite installed Gateway source digest.
_REGISTRY_MANAGED_SOURCE_BEFORE = "1298c276fa8d1863ed9c272b428086fc039eea3935ca9cd42424b421337a6f7a"
_REGISTRY_MANAGED_SOURCE_AFTER = "3e15015c5eb975c3747066451556de7aa60a8293b412d60541272ca86b1779e8"


class RegistryAuthorityPredecessor:
    """Finite source-derived predecessors of owner-sealed Registry activation.

    Only remove the exact new Registry READ and internal ASK coordinates;
    all previous actors, providers, credentials, rules and ceilings stay
    unchanged. Stored authority SHA is still the decisive comparison.
    No caller or DB supplies a historical scope/baseline.
    """
    def __init__(self, core, scope, choices, *, previous_functional_digests=(),
                 bootstrap_predecessor=None):
        from copy import deepcopy
        from ..integrations.github.gateway.review_attestation import ACTOR, SERVICE, BUNDLE_OPERATION
        from ..integrations.registry.read_contract import PLANNER_ACTOR
        base_scope=deepcopy(scope)
        base_baseline=dict(core.policies)
        base_choices=dict(choices)
        if bootstrap_predecessor is not None:
            if type(bootstrap_predecessor) is not BootstrapMainAuthorityPredecessor:
                raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')
            baseline_add=bootstrap_predecessor.baseline_additions()
            choice_add=bootstrap_predecessor.choice_additions()
            if not (baseline_add and choice_add and
                    all(base_baseline.get(key)==value
                        for key,value in baseline_add.items()) and
                    all(key in base_choices and
                        frozenset(base_choices[key])==value
                        for key,value in choice_add.items())):
                raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')
            base_scope=bootstrap_predecessor.predecessor_scope()
            base_baseline={k:v for k,v in base_baseline.items()
                           if k not in baseline_add}
            base_choices={k:v for k,v in base_choices.items()
                          if k not in choice_add}
            choices=base_choices
        self._scope=deepcopy(base_scope)
        self._baseline=base_baseline
        self._full_baseline=dict(base_baseline)
        new_asks={(ACTOR,SERVICE,BUNDLE_OPERATION,'fortis-approvals'),
                  (PLANNER_ACTOR,'registry','ingest_merged','fortis-approvals')}
        read_ops={'candidate_head','candidate_list_desired','candidate_original_operation'}
        definitions=self._scope['extensions']['definitions']
        credentials=self._scope['extensions']['credentials']
        registry=definitions.get('registry')
        registry_functional=self._scope.get('registryFunctional')
        if (type(registry_functional) is not str
                or not re.fullmatch('[0-9a-f]{64}',registry_functional)
                or registry is None or credentials.get('registry')!={}
                or {row[0] for row in registry['operations']}!=read_ops
                or any(row[2]!='read' or row[3] is not True or row[4:]!=[None,None]
                       for row in registry['operations'])
                or not new_asks <= set(self._baseline)):
            raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')
        removed=set()
        for k,v in self._baseline.items():
            if k in new_asks:
                if not callable(v) or k in choices:
                    raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')
                removed.add(k)
            elif k[1]=='registry':
                if len(k)!=4 or k[2] not in read_ops or k[3]!='fortis-approvals' or v not in POLICIES:
                    raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')
                removed.add(k)
            elif k[0] in (ACTOR,PLANNER_ACTOR) or k[1]==SERVICE:
                raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')
        if not removed-new_asks:
            raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')
        self._baseline={k:v for k,v in self._baseline.items() if k not in removed}
        self.choices={k:v for k,v in choices.items() if k in self._baseline}
        self._scope.pop('registryFunctional')
        definitions.pop('registry'); credentials.pop('registry')
        # Registry is an extension, not an additional broker machine grant.
        if any(any(op[0] in ('registry',SERVICE) for op in ops)
               for name in ('readGrants','writeGrants') for ops in self._scope[name].values()):
            raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')

        from ..integrations.github.gateway.functional_review_runtime import _CUTOVER_273_CONFIG_SHA256
        reviewed_post285 = (previous_functional_digests == (
            _CUTOVER_273_CONFIG_SHA256,
            'daaa52a095d101dd36f69a52e2a4c26a54153b9b96cac36f1de452e4bd8561c7',
            'f723dc5dd0bb569e3fb59780a32a9ba7cf03d95a8123c1c61083f112397a706b',
            'c907b51c43397e14b44a9bed29d72dde99cf30e7ceaa39eed3cdc97f2ddd0d8e',
            '41d27088b48ab14887ab99602f6d86dd3ebcaf7e8e4d30b9c5b409cf6f337bb4',
            '581381a958f9d2736810c657524582497eea71db13fa478971e136d8c822059b',
        ) and registry['source'] == _REGISTRY_MANAGED_SOURCE_AFTER)
        if (type(previous_functional_digests) is not tuple
                or (len(previous_functional_digests)>5 and not reviewed_post285)
                or (_CUTOVER_273_CONFIG_SHA256 in previous_functional_digests and not reviewed_post285)
                or any(type(digest) is not str or not re.fullmatch('[0-9a-f]{64}',digest)
                       or digest==registry_functional for digest in previous_functional_digests)
                or len(set(previous_functional_digests))!=len(previous_functional_digests)):
            raise Denied('OWNER_POLICY_REGISTRY_PREDECESSOR_INVALID')
        # The immediate predecessor and older functional epochs can both
        # include Registry. Keep the same baseline and every other scope
        # field. The policy engine matches each stored hash independently.
        self._functional_predecessors = []
        for digest in previous_functional_digests:
            previous_scope = deepcopy(base_scope)
            previous_scope['registryFunctional'] = digest
            # Five promoted pre-managed releases and exact managed #273.
            # Reconstruct the provider source with its reviewed config digest;
            # do not offer a cross-product of old and current definitions.
            # An unknown successor digest gets no compatibility variant.
            previous_registry = previous_scope['extensions']['definitions']['registry']
            if (previous_registry['source'] == _REGISTRY_MANAGED_SOURCE_AFTER
                    and not (reviewed_post285 and digest == _CUTOVER_273_CONFIG_SHA256)):
                previous_registry['source'] = _REGISTRY_MANAGED_SOURCE_BEFORE
            self._functional_predecessors.append((previous_scope, dict(self._full_baseline)))
        if self._functional_predecessors:
            self.choices = dict(choices)

    def variants(self):
        from copy import deepcopy
        scopes=[self._scope]
        old=reviewed_mirror_v1_previous_scope(self._scope,all_methods=True)
        if old is not None:
            scopes.append(old)
        variants = [(deepcopy(scope), dict(self._baseline)) for scope in scopes]
        variants.extend((deepcopy(scope),dict(baseline))
                        for scope,baseline in self._functional_predecessors)
        return variants
