"""Owner-pinned evidence for the staged #286 transition and bounded initial-delivery repairs."""
from contextlib import contextmanager, closing
import hashlib
import os
import re
import tempfile
from pathlib import Path
from types import SimpleNamespace

import yaml

from ..core import Denied

from ..extensions.successor_impact import SuccessorImpact
from ..integrations.github.publisher_source import import_source_bundle
from ..integrations.registry_contracts import semantic_contract as sc
from ..integrations.registry_contracts import source_lineage_contract as lineage
from ..integrations.registry_contracts import transition_contract as transition
from ..r7_registry_reader_mount import _check_owner_readonly_mount
from ..workflow.common import Git, MAX_BUNDLE
from . import source_event_journal as sources
from .local_candidate_read_service import _owner_runtime_bytes
from .release_domain import ReleaseDomain
from .semantic_unix_service import _read_release_profiles

VALIDATOR_MOUNT = Path('/run/fortis-registry-source')
_ACTION = 'AlexPastukhh/fortis-release-impact-action@'



def _reviewed_workflows(ci, proposal, validator_revision):
    sc.fields(ci, ('schemaVersion','repository','number','baseSha','headSha','policyDigest',
                   'rulesDigest','runs','checks','validatorRevision','validatedImpactDigest',
                   'compositionDigest'))
    sc.need(type(ci['schemaVersion']) is int and ci['schemaVersion']==1
            and sc.digest(ci)==proposal['ciDigest']
            and all(ci[k]==proposal[k] for k in ('repository','number','baseSha','headSha'))
            and ci['validatorRevision']==validator_revision, 'SOURCE_TRANSITION_CI_CHANGED')
    for key in ('policyDigest','rulesDigest','compositionDigest','validatedImpactDigest'):
        sc.hex_id(ci[key],64)
    return _workflow_check_pins(ci['runs'],ci['checks'],proposal)


def _workflow_check_pins(runs,checks,proposal):
    sc.need(type(runs) is list and 2<=len(runs)<=4 and type(checks) is list and 3<=len(checks)<=80
            and all(type(row) is dict for row in (*runs,*checks)), 'SOURCE_TRANSITION_CI_INCOMPLETE')
    check_ids = {(row.get('name'),row.get('checkRunId'),row.get('runId'),
                  row.get('attempt'),row.get('workflowId')) for row in checks
                 if row.get('headSha')==proposal['headSha'] and row.get('conclusion')=='success'}
    sc.need(len(check_ids)==len(checks), 'SOURCE_TRANSITION_CI_INCOMPLETE')
    workflows, jobs = [], set()
    for run in runs:
        path, digest = run.get('workflowPath'), run.get('workflowSha256')
        sc.need(type(path) is str and re.fullmatch(r'\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml',path)
                and type(run.get('jobs')) is list and 0<len(run['jobs'])<=20,
                'SOURCE_TRANSITION_CI_INCOMPLETE')
        sc.hex_id(digest,64)
        workflows.append(SimpleNamespace(path=path,sha256=digest))
        for job in run['jobs']:
            sc.need(type(job) is dict and job.get('status')=='completed'
                    and job.get('conclusion')=='success' and type(job.get('name')) is str,
                    'SOURCE_TRANSITION_CI_INCOMPLETE')
            item = (job['name'],job.get('id'),run.get('runId'),run.get('attempt'),run.get('workflowId'))
            sc.need(item in check_ids and job['name'] not in jobs, 'SOURCE_TRANSITION_CI_INCOMPLETE')
            check_ids.remove(item)
            jobs.add(job['name'])
    sc.need(not check_ids and {'offline-tests','audit-projections','release-impact'}<=jobs,
            'SOURCE_TRANSITION_CI_INCOMPLETE')
    return workflows


def _verify_action_pin(git, repo, head, action_revision):
    workflow = git.run(['--no-replace-objects','cat-file','blob',
                        head+':.github/workflows/release-impact.yml'],
                       cwd=repo)[1]
    sc.need(0<len(workflow)<=65536, 'SOURCE_TRANSITION_ACTION_PIN_CHANGED')
    try:
        steps = yaml.safe_load(workflow)['jobs']['release-impact']['steps']
    except (KeyError,TypeError,ValueError,yaml.YAMLError):
        raise Denied('SOURCE_TRANSITION_ACTION_PIN_CHANGED') from None
    sc.need(type(steps) is list and all(type(step) is dict for step in steps),
            'SOURCE_TRANSITION_ACTION_PIN_CHANGED')
    uses = [step['uses'] for step in steps if isinstance(step.get('uses'),str)
            and step['uses'].lower().startswith(_ACTION.lower())]
    sc.need(uses==[_ACTION+action_revision],
            'SOURCE_TRANSITION_ACTION_PIN_CHANGED')


def _verify_git(*, config, base_catalog, action_revision, proposal, observation,
                body, bundle, workflows, gap=None):
    _check_owner_readonly_mount(VALIDATOR_MOUNT)
    with tempfile.TemporaryDirectory(prefix='registry-transition-') as path:
        work = Path(path)
        git = Git(work/'git', protocols='file')
        repo = work/'source.git'
        git.run(['init','--bare','--template=',repo])
        bundle_file = work/'main.bundle'
        bundle_file.write_bytes(bundle)
        merge = observation['mergeSha']
        import_source_bundle(git, repo, bundle_file, expected=merge, target='main')

        return _verify_imported_git(git,repo,work,config=config,base_catalog=base_catalog,
            action_revision=action_revision,proposal=proposal,observation=observation,
            body=body,workflows=workflows,gap=gap)


def _verify_imported_git(git,repo,work,*,config,base_catalog,action_revision,proposal,
                         observation,body,workflows,gap=None):
    writer=config['sourceWrite']
    merge=observation['mergeSha']
    old_catalog = git.run(['--no-replace-objects','cat-file','blob',
                           proposal['baseSha']+':release/targets.yaml'],cwd=repo)[1]
    sc.need(hashlib.sha256(old_catalog).hexdigest()==base_catalog,
            'SOURCE_TRANSITION_OLD_CATALOG_CHANGED')

    # Recheck the actual original graph. The pre-publication owner witness
    # separately anchors historical intake and the protected state.
    if gap is not None:
        history = git.text(['--no-replace-objects','rev-list','--first-parent',
                            '--merges','--parents','--reverse','--max-count=32',
                            lineage.BASELINE+'..'+proposal['baseSha']], cwd=repo)
        rows = [row.split() for row in history.splitlines()]
        sc.need(len(rows)==len(gap['merges']) and all(
            len(row)==3 and (row[0],row[2])==(item['mergeSha'],item['headSha'])
            for row,item in zip(rows,gap['merges'])), 'SOURCE_TRANSITION_GIT_GAP_CHANGED')

    _verify_action_pin(git,repo,proposal['headSha'],action_revision)
    impact = SuccessorImpact(validator_repository=VALIDATOR_MOUNT/'validator.git',
        validator_revision=writer['validatorRevision'], source_repository=repo,
        state_root=work, repository=proposal['repository'], binding=writer['impactBinding'],
        build_pins=writer['buildPins'], profile_digest=proposal['profileDigest'])
    impact.verify_workflows(proposal['headSha'],workflows)
    return impact.merged_impact(proposal, merge, body)


def reviewed_transition(root, config, *, expected_evidence_sha256, expected_source_sha):
    """Build the first event from protected owner input and verified Git."""
    sc.hex_id(expected_evidence_sha256,64)
    sc.hex_id(expected_source_sha,40)
    raw = _owner_runtime_bytes(root/'transition-evidence.json',262144)
    sc.need(hashlib.sha256(raw).hexdigest()==expected_evidence_sha256,
            'SOURCE_TRANSITION_EVIDENCE_PIN_CHANGED')
    envelope = sc.loads_strict(raw)
    sc.fields(envelope,('manifest','oldState','gap','gapObservation','proposal','observation',
                        'ci','body','bundleSha256'))
    sc.need(sc.canonical(envelope).encode()==raw,'SOURCE_TRANSITION_EVIDENCE_INVALID')

    manifest = envelope['manifest']
    pins = config['semantic']
    witness = transition.bind_old_state(manifest,envelope['oldState'],
                                       expected_manifest_digest=pins['transitionDigest'])
    proposal = lineage.proposal(envelope['proposal'])
    observed = lineage.observation(envelope['observation'],proposal)
    gap, gap_observed = envelope['gap'], envelope['gapObservation']
    sc.need(gap_observed=={'baseSha':lineage.BASELINE,'endSha':transition.BASE_SHA,
                          'gapDigest':sc.digest(gap)},'SOURCE_TRANSITION_GAP_READBACK_CHANGED')
    detail = {'manifest':manifest,'gap':gap,'oldStateDigest':witness['oldStateDigest'],
              'gapObservationDigest':sc.digest(gap_observed)}
    lineage.transition(detail,proposal,observed,pins['legacyWitness'],config['scope'],
                       pins['transitionDigest'])
    writer = config['sourceWrite']
    sc.need(observed['mergeSha']==expected_source_sha
            and proposal['profileDigest']==pins['successorProfileDigest']
            and writer['validatorRevision']==manifest['successor']['validatorRevision']
            and writer['policyAuthorityDigest']==manifest['successor']['authorityDigest'],
            'SOURCE_TRANSITION_RUNTIME_PINS_CHANGED')
    ci = envelope['ci']
    workflows = _reviewed_workflows(ci,proposal,writer['validatorRevision'])
    bundle = _owner_runtime_bytes(root/'transition-main.bundle',MAX_BUNDLE)
    sc.need(hashlib.sha256(bundle).hexdigest()==envelope['bundleSha256'],
            'SOURCE_TRANSITION_BUNDLE_CHANGED')
    body = envelope['body']
    sc.need(type(body) is str and 0<len(body.encode())<=20000,'SOURCE_TRANSITION_BODY_INVALID')
    impact = _verify_git(config=config,base_catalog=manifest['old']['catalogSha256'],
                         action_revision=manifest['successor']['actionRevision'],proposal=proposal,
                         observation=observed,body=body,bundle=bundle,gap=gap,workflows=workflows)
    sc.need(ci.get('validatedImpactDigest')==sc.digest(impact),
            'SOURCE_TRANSITION_CI_IMPACT_CHANGED')
    return {'operationId':manifest['transitionId'],'kind':'TRANSITION','parentRequestId':None,
            'proposal':proposal,'observation':observed,'evidenceDigest':expected_evidence_sha256,
            'transition':detail}


def _repair_material(revision):
    sc.need(revision in (1, 2), 'SOURCE_DELIVERY_REPAIR_SCOPE')
    return 'delivery-repair' if revision == 1 else 'delivery-repair-2'


def _retained_source_evidence(root, name, request):
    raw = _owner_runtime_bytes(root/name,262144)
    sc.need(hashlib.sha256(raw).hexdigest()==request['evidenceDigest'],
            'SOURCE_DELIVERY_REPAIR_ORIGINAL_EVIDENCE_CHANGED')
    evidence = sc.loads_strict(raw)
    sc.need(evidence['proposal']==request['proposal']
            and evidence['observation']==request['observation']
            and sc.digest(evidence['ci'])==request['proposal']['ciDigest'],
            'SOURCE_DELIVERY_REPAIR_ORIGINAL_EVIDENCE_CHANGED')
    return evidence


def _workflow_pins(proof):
    return sorted((run['workflowId'],run['workflowPath'],run['workflowSha256'],
                   sorted(job['name'] for job in run['jobs'])) for run in proof['runs'])


def _same_delivery_ci(ci, previous_ci, proposal, validator_revision, *, error):
    workflows = _reviewed_workflows(ci,proposal,validator_revision)

    sc.need(all(ci[k]==previous_ci[k] for k in ('policyDigest','rulesDigest','compositionDigest'))
            and _workflow_pins(ci)==_workflow_pins(previous_ci)
            and all(check.get('appId')==15368 and check.get('appSlug')=='github-actions'
                    for check in ci['checks']),error)
    return workflows


def reviewed_delivery_repair(root, config, *, expected_evidence_sha256, expected_source_sha,
                             retained_transition, retained_predecessor):
    """Verify the same protected scope and CI epoch on the next Git edge."""
    sc.hex_id(expected_evidence_sha256, 64)
    sc.hex_id(expected_source_sha, 40)
    predecessor, receipt, _ = retained_predecessor
    material = _repair_material(receipt['sourceRevision'])
    raw = _owner_runtime_bytes(root/(material+'-evidence.json'), 262144)
    sc.need(hashlib.sha256(raw).hexdigest() == expected_evidence_sha256,
            'SOURCE_DELIVERY_REPAIR_EVIDENCE_PIN_CHANGED')
    envelope = sc.loads_strict(raw)
    sc.fields(envelope, ('predecessorReceipt', 'proposal', 'observation', 'ci', 'body', 'bundleSha256'))
    sc.need(sc.canonical(envelope).encode() == raw, 'SOURCE_DELIVERY_REPAIR_EVIDENCE_INVALID')

    sc.need(envelope['predecessorReceipt'] == receipt, 'SOURCE_DELIVERY_REPAIR_PREDECESSOR')
    transition_request, transition_receipt, _ = retained_transition

    original = _retained_source_evidence(root,'transition-evidence.json',transition_request)
    if receipt['sourceRevision'] == 2:
        previous = _retained_source_evidence(root,'delivery-repair-evidence.json',predecessor)
        sc.need(previous['predecessorReceipt'] == transition_receipt,
                'SOURCE_DELIVERY_REPAIR_PREDECESSOR')

    proposal = lineage.proposal(envelope['proposal'])
    observation = lineage.observation(envelope['observation'], proposal)
    writer = config['sourceWrite']
    manifest = transition_request['transition']['manifest']
    sc.need(proposal['baseSha'] == receipt['sourceCursor']
            and proposal['expectedSourceRevision'] == receipt['sourceRevision']
            and proposal['number'] > predecessor['proposal']['number']
            and observation['mergeSha'] == expected_source_sha
            and proposal['catalogSha256'] == predecessor['proposal']['catalogSha256']
            and proposal['profileDigest'] == predecessor['proposal']['profileDigest']
            and proposal['profileDigest'] == config['semantic']['successorProfileDigest']
            and writer['validatorRevision'] == manifest['successor']['validatorRevision'],
            'SOURCE_DELIVERY_REPAIR_RUNTIME_PINS_CHANGED')

    ci, previous_ci = envelope['ci'], original['ci']
    workflows = _same_delivery_ci(ci,previous_ci,proposal,writer['validatorRevision'],
                                  error='SOURCE_DELIVERY_REPAIR_CI_CHANGED')

    bundle = _owner_runtime_bytes(root/(material+'-main.bundle'), MAX_BUNDLE)
    sc.need(hashlib.sha256(bundle).hexdigest() == envelope['bundleSha256'],
            'SOURCE_DELIVERY_REPAIR_BUNDLE_CHANGED')
    body = envelope['body']
    sc.need(type(body) is str and 0 < len(body.encode()) <= 20000, 'SOURCE_TRANSITION_BODY_INVALID')
    impact = _verify_git(config=config, base_catalog=proposal['catalogSha256'],
                         action_revision=manifest['successor']['actionRevision'], proposal=proposal,
                         observation=observation, body=body, bundle=bundle, workflows=workflows)
    sc.need(ci['validatedImpactDigest'] == sc.digest(impact), 'SOURCE_TRANSITION_CI_IMPACT_CHANGED')
    return {
        'operationId': sources.delivery_repair_id(receipt['operationId'], expected_source_sha),
        'kind': sources.DELIVERY_REPAIR, 'parentRequestId': None,
        'proposal': proposal, 'observation': observation, 'evidenceDigest': expected_evidence_sha256,
        'transition': {'predecessorOperationId': receipt['operationId'],
                       'predecessorEventDigest': receipt['eventDigest']},
    }


def _bootstrap_rows(rows):
    kinds=tuple(row[0]['kind'] for row in rows[3:])
    if len(rows)>3 and type(rows[3][0]['transition']) is dict and rows[3][0]['transition'].get('schemaVersion')==5:
        return kinds==sources.postmerge_kinds(rows[3][0]['transition']['terminalRevision'])
    return kinds in ((),(sources.BOOTSTRAP_MIGRATION,),sources.RECOVERY_KINDS,sources.CONTINUATION_KINDS,sources.REBIND_KINDS)


def bootstrap_prefix(view, store):
    """The exact pre-product prefix, also checked on a readback of its one append."""
    rows = sorted(view['sourceOperations'].values(),key=lambda row:row[1]['sourceRevision'])
    sc.need(3<=view['sourceRevision']<=sources.MAX_SOURCE_EVENTS and view['snapshotRevision']==view['sourceRevision']
            and not view['operations'] and not view['sourceTransitionPending']
            and len(rows)==view['sourceRevision'] and all(row[2]==0 for row in rows)
            and all(state['activeAttempt'] is None and state['installed'] is None
                    and state['ownerReported'] is None for state in view['states'].values())
            and _bootstrap_rows(rows),
            'SOURCE_BOOTSTRAP_STATE_CHANGED')
    return bootstrap_source_prefix(view,store)


def bootstrap_source_prefix(view,store):
    # Also used to read back the exact first paired begin after ACK loss.
    # This never relaxes bootstrap_prefix's pre-product accounting guard.
    prior=sources.bootstrap_predecessor(view['sourceOperations'])
    rows=sorted(view['sourceOperations'].values(),key=lambda row:row[1]['sourceRevision'])
    sc.need(3<=len(rows)<=sources.MAX_SOURCE_EVENTS and all(row[2]==0 for row in rows)
            and _bootstrap_rows(rows),
            'SOURCE_BOOTSTRAP_STATE_CHANGED')
    return {'instanceId':store.instance_id,'scopeDigest':sc.digest(store.scope),
            'legacyWitnessDigest':sc.digest(store.expected_legacy),
            'transitionDigest':store.transition_digest,'sourcePrefixDigest':sc.digest(rows[:3]),
            'predecessorReceipt':prior[1]}


def _pinned_bootstrap_material(root,name,pin):
    sc.hex_id(pin,64)
    raw=_owner_runtime_bytes(root/name,262144)
    sc.need(hashlib.sha256(raw).hexdigest()==pin,'SOURCE_BOOTSTRAP_EVIDENCE_PIN_CHANGED')
    value=sc.loads_strict(raw)
    sc.need(sc.canonical(value).encode()==raw,'SOURCE_BOOTSTRAP_EVIDENCE_INVALID')
    return value


def read_bootstrap_review(root, expected_review_sha256):
    review=_pinned_bootstrap_material(root,'bootstrap-review.json',expected_review_sha256)
    version=review.get('schemaVersion')
    sc.need(type(version) is int and version in (1,2,3,4,5),'SOURCE_BOOTSTRAP_REVIEW_CHANGED')
    if version==5:
        from ..integrations.registry_contracts import bootstrap_continuation as bc
        return bc.postmerge_prepare_contract(review)
    if version in (3,4):
        from ..integrations.registry_contracts import bootstrap_continuation as bc
        return (bc.review_contract if version==3 else bc.rebind_review_contract)(review)
    fields=('schemaVersion','prefix','proposal','authorityDigest','authorityWitnessDigest',
            'primaryRecordDigest','gatewayBackupDigest','registryBackupDigest','ownerReviewProofDigest')
    sc.fields(review,fields+('external','reviewInputDigest') if version==2 else fields)
    if version==2:
        sc.hex_id(review['reviewInputDigest'],64)
        external=review['external']
        sc.fields(external,('proposal','observation','materialDigest','mergedAt',
                            'preMergeReview','historicalRules','bodyAtMerge'))
        lineage.observation(external['observation'],external['proposal'])
        sc.hex_id(external['materialDigest'],64)
        sc.need(type(external['mergedAt']) is int and external['mergedAt']>0
                and external['preMergeReview']=='NOT_PERFORMED'
                and external['historicalRules']=='UNKNOWN'
                and external['bodyAtMerge']=='UNKNOWN',
                'SOURCE_BOOTSTRAP_RECOVERY_PROVENANCE')
    for k in ('authorityDigest','authorityWitnessDigest','primaryRecordDigest',
              'gatewayBackupDigest','registryBackupDigest','ownerReviewProofDigest'):
        sc.hex_id(review[k],64)
    return review


def prepare_bootstrap_review_candidate(verifier, observed, ci, *, predecessor, action_revision, recovery_successor=False, continuation_successor=False, rebind_successor=False):
    """Offline candidate projection, before owner review. No source event or merge.

    The caller obtains fresh native typed PR/body/CI evidence and the exact
    local Git objects through the existing reviewed source workflow. The
    owner still independently verifies the current predecessor and rules.
    """
    sc.need(type(verifier) is SuccessorImpact,'SOURCE_BOOTSTRAP_REVIEW_CHANGED')
    old=predecessor['proposal']
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    sc.need(sum((recovery_successor,continuation_successor,rebind_successor))<=1,'SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
    if rebind_successor:
        sc.need((old['number'],old['headSha'],old['treeSha'],old['baseSha'])==
                (293,bc.HEAD_293,bc.TREE_293,bc.MERGE_292),bc.REBIND_ERROR)
    if continuation_successor:
        sc.need((old['number'],old['headSha'],old['treeSha'],old['baseSha'])==
                (292,bc.HEAD_292,bc.TREE_292,bc.BASE_292),'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')
    if recovery_successor:
        sc.need(old['number']==291 and old['headSha']==sources._RECOVERY_291_HEAD
                and old['treeSha']==sources._RECOVERY_291_TREE
                and old['baseSha']==sources._BOOTSTRAP_BASE,'SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
    base=bc.MERGE_293 if rebind_successor else bc.MERGE_292 if continuation_successor else sources._RECOVERY_291 if recovery_successor else sources._BOOTSTRAP_BASE
    sc.need(observed['baseSha']==predecessor['observation']['mergeSha']==base
            and observed['number']>(293 if rebind_successor else 292 if continuation_successor else 291 if recovery_successor else 289)
            and observed['catalogSha256']==old['catalogSha256']
            and verifier.profile_digest==old['profileDigest']
            and verifier.repository==old['repository'],
            'SOURCE_BOOTSTRAP_REVIEW_CHANGED')
    impact=verifier.verify(observed)
    # This field is the local pinned-validator result, not a reported
    # GitHub check. A supplied value must agree; derive once if omitted.
    impact_digest=sc.digest(impact)
    sc.need(ci.get('validatedImpactDigest') in (None,impact_digest),
            'SOURCE_BOOTSTRAP_CI_IMPACT_CHANGED')
    ci={**ci,'validatedImpactDigest':impact_digest}
    p={k:observed[k] for k in ('repository','number','baseSha','headSha','treeSha',
                              'catalogSha256','bodyDigest','impactDigest','pathsDigest')}
    p.update({k:impact[k] for k in ('profileDigest','classification','targets','dependencies')})
    p= lineage.proposal({**p,'expectedSourceRevision':6 if rebind_successor else 5 if continuation_successor else 4 if recovery_successor else 3,'ciDigest':sc.digest(ci),
                         'dependencyDigest':sc.digest(impact['dependencies'])})
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects
    required=list(paired_subjects(p['repository']).values())
    sc.need(p['classification']=='deployment'
            and all(any(r['subject']==subject and 'image-rebuild' in r['actions']
                        for r in p['targets']) for subject in required)
            and ci['validatedImpactDigest']==sc.digest(impact),
            'SOURCE_BOOTSTRAP_REVIEW_CHANGED')
    workflows=_same_delivery_ci(ci,predecessor['ci'],p,verifier.revision,
                                error='SOURCE_BOOTSTRAP_CI_CHANGED')
    verifier.verify_workflows(p['headSha'],workflows)
    with tempfile.TemporaryDirectory(dir=verifier.state,prefix='bootstrap-review-') as tmp:
        git=Git(Path(tmp)/'git',protocols='file')
        _verify_action_pin(git,verifier.source,p['headSha'],action_revision)
    return {'proposal':p,'ci':ci}


def verify_bootstrap_owner_review(review, raw, *, merged_at):
    # The owner controller reads the original ACL-protected record, never
    # a post-merge reconstruction. merged_at is the independently observed
    # GitHub merge timestamp retained by the owner, not a local clock proof.
    sc.need(type(raw) is bytes and 0<len(raw)<=4096
            and hashlib.sha256(raw).hexdigest()==review['ownerReviewProofDigest'],
            'SOURCE_BOOTSTRAP_OWNER_REVIEW_CHANGED')
    proof=sc.loads_strict(raw)
    sc.fields(proof,('schema','decision','reviewContentDigest','reviewedAt'))
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    recovery=review.get('schemaVersion')==2
    continuation=review.get('schemaVersion')==3
    rebind=review.get('schemaVersion')==4
    sc.need(proof['schema']==(bc.REBIND_SCHEMA if rebind else 'fortis-registry-bootstrap-continuation-v3' if continuation else
                              'fortis-registry-bootstrap-recovery-v2' if recovery else
                              'fortis-registry-bootstrap-review-v1')
            and proof['decision']==(bc.REBIND_DECISION if rebind else 'APPROVE_BOOTSTRAP_DELIVERY_CORRECTION' if continuation else
                                    'ACCOUNT_EXTERNAL_291_AND_APPROVE_SUCCESSOR' if recovery else
                                    'APPROVE_BOOTSTRAP_MERGE')
            and proof['reviewContentDigest']==sc.digest({k:v for k,v in review.items()
                                                        if k!='ownerReviewProofDigest'})
            and type(proof['reviewedAt']) is int and type(merged_at) is int
            and 0<proof['reviewedAt']<merged_at
            and (not recovery or 0<review['external']['mergedAt']<proof['reviewedAt'])
            and (not continuation or bc.ORIGINAL_MERGED_AT<proof['reviewedAt'])
            and (not rebind or bc.MERGED_293_AT<proof['reviewedAt']),
            'SOURCE_BOOTSTRAP_OWNER_REVIEW_ORDER_UNPROVEN')
    return proof


def reviewed_bootstrap_migration(root, config, *, expected_review_sha256,
                                 expected_evidence_sha256, expected_source_sha, view, store):
    """Owner-pinned pre-merge review + independently observed exact merge.

    The controller must authenticate and retain the review and evidence pins,
    actual host backup/authority records, exclusive clone and quiescence. This
    verifier checks their binding, not owner identity or permission to stop.
    No public ingress or generic historical accounting.
    """
    sc.hex_id(expected_source_sha,40)
    review=read_bootstrap_review(root,expected_review_sha256)
    sc.need(review['schemaVersion']==1,'SOURCE_BOOTSTRAP_REVIEW_CHANGED')
    evidence=_pinned_bootstrap_material(root,'bootstrap-evidence.json',expected_evidence_sha256)
    sc.fields(evidence,('reviewDigest','observation','ci','body','bundleSha256','mergedAt'))
    sc.need(type(evidence['mergedAt']) is int and evidence['mergedAt']>0,
            'SOURCE_BOOTSTRAP_OWNER_REVIEW_ORDER_UNPROVEN')
    sc.need(evidence['reviewDigest']==expected_review_sha256
            and review['prefix']==bootstrap_prefix(view,store),'SOURCE_BOOTSTRAP_REVIEW_CHANGED')
    proposal = lineage.proposal(review['proposal'])
    observed = lineage.observation(evidence['observation'],proposal)
    first, first_receipt, _ = sources.delivery_repair_predecessor(view['sourceOperations'])
    second, second_receipt, _ = sources.delivery_repair_predecessor(view['sourceOperations'],2)
    third, third_receipt, _ = sources.bootstrap_predecessor(view['sourceOperations'])
    original = _retained_source_evidence(root,'transition-evidence.json',first)
    prior = _retained_source_evidence(root,'delivery-repair-evidence.json',second)
    last = _retained_source_evidence(root,'delivery-repair-2-evidence.json',third)
    manifest = first['transition']['manifest']
    writer = config['sourceWrite']
    sc.need(prior['predecessorReceipt']==first_receipt and last['predecessorReceipt']==second_receipt
            and proposal['baseSha']==third_receipt['sourceCursor']
            and proposal['expectedSourceRevision']==3 and proposal['number']>289
            and proposal['classification']=='deployment'
            and observed['mergeSha']==expected_source_sha
            and proposal['catalogSha256']==third['proposal']['catalogSha256']
            and proposal['profileDigest']==third['proposal']['profileDigest']==config['semantic']['successorProfileDigest']
            and writer['validatorRevision']==manifest['successor']['validatorRevision']
            and review['authorityDigest']==writer['policyAuthorityDigest']==manifest['successor']['authorityDigest'],
            'SOURCE_BOOTSTRAP_RUNTIME_PINS_CHANGED')
    ci=evidence['ci']
    workflows=_same_delivery_ci(ci,original['ci'],proposal,writer['validatorRevision'],
                                error='SOURCE_BOOTSTRAP_CI_CHANGED')
    bundle=_owner_runtime_bytes(root/'bootstrap-main.bundle',MAX_BUNDLE)
    sc.need(hashlib.sha256(bundle).hexdigest()==evidence['bundleSha256'],'SOURCE_BOOTSTRAP_BUNDLE_CHANGED')
    body=evidence['body']
    sc.need(type(body) is str and 0<len(body.encode())<=20000,'SOURCE_TRANSITION_BODY_INVALID')
    impact=_verify_git(config=config,base_catalog=proposal['catalogSha256'],
        action_revision=manifest['successor']['actionRevision'],proposal=proposal,
        observation=observed,body=body,bundle=bundle,workflows=workflows)
    sc.need(ci['validatedImpactDigest']==sc.digest(impact),'SOURCE_TRANSITION_CI_IMPACT_CHANGED')
    return sources.request({'operationId':sources.bootstrap_migration_id(third_receipt['operationId'],expected_source_sha),
        'kind':sources.BOOTSTRAP_MIGRATION,'parentRequestId':None,'proposal':proposal,
        'observation':observed,'evidenceDigest':expected_evidence_sha256,
        'transition':{'schemaVersion':1,'predecessorOperationId':third_receipt['operationId'],
                      'predecessorEventDigest':third_receipt['eventDigest'],
                      'reviewDigest':expected_review_sha256}},store)


def _recovery_ci_association(ci,association,proposal,*,allow_missing=False):
    sc.need(type(association) is list and len(association)==len(ci['runs']),
            'SOURCE_BOOTSTRAP_RECOVERY_CI_ASSOCIATION')
    expected={row['runId']:row for row in ci['runs']}
    for row in association:
        sc.fields(row,('id','attempt','workflowId','workflowPath','event','headSha','repository',
                       'headRepository','pullRequests','status','conclusion'))
        want=expected.pop(row['id'],None)
        sc.need(want is not None and row['attempt']==want['attempt']
                and row['workflowId']==want['workflowId'] and row['workflowPath']==want['workflowPath']
                and row['event']=='pull_request' and row['headSha']==proposal['headSha']
                and row['repository']==row['headRepository']==proposal['repository']
                and (row['pullRequests']==[{k:proposal[k] for k in ('number','headSha','baseSha')}]
                     or (allow_missing and row['pullRequests']==[]))
                and row['status']=='completed' and row['conclusion']=='success',
                'SOURCE_BOOTSTRAP_RECOVERY_CI_ASSOCIATION')
    sc.need(not expected,'SOURCE_BOOTSTRAP_RECOVERY_CI_ASSOCIATION')


def _reviewed_bootstrap_recovery_edges(root,config,*,review,evidence,expected_review_sha256,
                               expected_evidence_sha256,expected_source_sha,view,store,authority_provenance=None):
    """Two concrete accepted edges, one pinned Git import, no synthetic parent.

    Caller checks the original protected owner decision before clone staging.
    The #291 historical facts explicitly remain UNKNOWN where not retained.
    """
    sc.need(review['schemaVersion']==2 and sc.digest(review)==expected_review_sha256
            and sc.digest(evidence)==expected_evidence_sha256
            and review['prefix']==bootstrap_prefix(view,store),
            'SOURCE_BOOTSTRAP_RECOVERY_REVIEW_CHANGED')
    sc.fields(evidence,('reviewDigest','observation','ci','body','bundleSha256','mergedAt','external','association'))
    ext=review['external']
    material=evidence['external']
    sc.fields(material,('observation','ci','body','association'))
    sc.need(evidence['reviewDigest']==expected_review_sha256
            and material['observation']==ext['observation']
            and sc.digest(material)==ext['materialDigest'],
            'SOURCE_BOOTSTRAP_RECOVERY_EVIDENCE_CHANGED')
    first,first_receipt,_=sources.delivery_repair_predecessor(view['sourceOperations'])
    second,second_receipt,_=sources.delivery_repair_predecessor(view['sourceOperations'],2)
    third,third_receipt,_=sources.bootstrap_predecessor(view['sourceOperations'])
    original=_retained_source_evidence(root,'transition-evidence.json',first)
    prior=_retained_source_evidence(root,'delivery-repair-evidence.json',second)
    last=_retained_source_evidence(root,'delivery-repair-2-evidence.json',third)
    manifest=first['transition']['manifest']
    writer=config['sourceWrite']
    sc.need(prior['predecessorReceipt']==first_receipt and last['predecessorReceipt']==second_receipt
            and writer['validatorRevision']==manifest['successor']['validatorRevision']
            and review['authorityDigest']==writer['policyAuthorityDigest'],
            'SOURCE_BOOTSTRAP_RUNTIME_PINS_CHANGED')
    if authority_provenance is None:
        sc.need(writer['policyAuthorityDigest']==manifest['successor']['authorityDigest'],
                'SOURCE_BOOTSTRAP_RUNTIME_PINS_CHANGED')
    else:
        _verify_authority_rebind(authority_provenance,config,manifest,(first,second,third),(original,prior,last))
    edges=[]
    for proposal,record,base,revision in ((ext['proposal'],material,third_receipt['sourceCursor'],3),
            (review['proposal'],evidence,sources._RECOVERY_291,4)):
        p=lineage.proposal(proposal)
        o=lineage.observation(record['observation'],p)
        sc.need(p['baseSha']==base and p['expectedSourceRevision']==revision
                and p['catalogSha256']==third['proposal']['catalogSha256']
                and p['profileDigest']==third['proposal']['profileDigest']==config['semantic']['successorProfileDigest']
                and p['classification']=='deployment','SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
        if revision==3:
            sc.need((p['number'],p['headSha'],p['treeSha'],o['mergeSha'])==
                    (291,sources._RECOVERY_291_HEAD,sources._RECOVERY_291_TREE,sources._RECOVERY_291),
                    'SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
        else:
            sc.need(p['number']>291 and o['mergeSha']==expected_source_sha,
                    'SOURCE_BOOTSTRAP_RECOVERY_SCOPE')
        workflows=_same_delivery_ci(record['ci'],original['ci'],p,writer['validatorRevision'],
                                    error='SOURCE_BOOTSTRAP_CI_CHANGED')
        _recovery_ci_association(record['ci'],record['association'],p)
        if revision==4:
            sc.need(all(run.get('association')==next((r for r in record['association']
                            if r['id']==run['runId']),None) for run in record['ci']['runs']),
                    'SOURCE_BOOTSTRAP_RECOVERY_CI_ASSOCIATION')
        body=record['body']
        sc.need(type(body) is str and 0<len(body.encode())<=20000,'SOURCE_TRANSITION_BODY_INVALID')
        edges.append((p,o,record,workflows))
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects
    required=list(paired_subjects(config['scope']['repository']).values())
    sc.need(all(any(r['subject']==subject and 'image-rebuild' in r['actions']
                    for r in edges[-1][0]['targets']) for subject in required),
            'SOURCE_BOOTSTRAP_RECOVERY_PAIR_IMPACT_REQUIRED')
    return edges,manifest,original,third


def _verify_recovery_bundle(root,config,evidence,expected_source_sha,edges,manifest):
    bundle=_owner_runtime_bytes(root/'bootstrap-main.bundle',MAX_BUNDLE)
    return _verify_recovery_bundle_bytes(bundle,config,evidence,expected_source_sha,edges,manifest)


def _verify_recovery_bundle_bytes(bundle,config,evidence,expected_source_sha,edges,manifest):
    sc.need(type(bundle) is bytes and 0<len(bundle)<=MAX_BUNDLE
            and hashlib.sha256(bundle).hexdigest()==evidence['bundleSha256'],'SOURCE_BOOTSTRAP_BUNDLE_CHANGED')
    _check_owner_readonly_mount(VALIDATOR_MOUNT)
    with tempfile.TemporaryDirectory(prefix='registry-transition-') as path:
        work=Path(path);git=Git(work/'git',protocols='file');repo=work/'source.git'
        git.run(['init','--bare','--template=',repo])
        bundle_file=work/'main.bundle';bundle_file.write_bytes(bundle)
        import_source_bundle(git,repo,bundle_file,expected=expected_source_sha,target='main')
        for p,o,record,workflows in edges:
            impact=_verify_imported_git(git,repo,work,config=config,base_catalog=p['catalogSha256'],
                action_revision=manifest['successor']['actionRevision'],proposal=p,observation=o,
                body=record['body'],workflows=workflows)
            sc.need(record['ci']['validatedImpactDigest']==sc.digest(impact),
                    'SOURCE_TRANSITION_CI_IMPACT_CHANGED')
    return [{'proposal':p,'observation':o} for p,o,_,_ in edges]



def reviewed_bootstrap_recovery(root,config,*,review,evidence,expected_review_sha256,
                               expected_evidence_sha256,expected_source_sha,view,store):
    edges,manifest,_,_=_reviewed_bootstrap_recovery_edges(root,config,review=review,evidence=evidence,
        expected_review_sha256=expected_review_sha256,expected_evidence_sha256=expected_evidence_sha256,
        expected_source_sha=expected_source_sha,view=view,store=store)
    return _verify_recovery_bundle(root,config,evidence,expected_source_sha,edges,manifest)


def continuation_material(review,evidence):
    """Read the exact prior canonical records embedded in the new evidence."""
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    bc.review_contract(review)
    sc.fields(evidence,('reviewDigest','observation','ci','body','bundleSha256','mergedAt','association',
                        'priorReview','priorEvidence','priorOwnerProof','delivery'))
    import base64
    old,prior,encoded=(evidence[k] for k in ('priorReview','priorEvidence','priorOwnerProof'))
    sc.need(type(encoded) is str and len(encoded)<=5500,'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')
    proof_raw=base64.b64decode(encoded,validate=True)
    sc.need(sc.digest(old)==bc.REVIEW_292 and sc.digest(prior)==bc.EVIDENCE_292
            and hashlib.sha256(proof_raw).hexdigest()==bc.PROOF_292 and old['schemaVersion']==2
            and old['ownerReviewProofDigest']==bc.PROOF_292 and old['authorityWitnessDigest']==bc.ORIGINAL_WITNESS
            and prior['reviewDigest']==bc.REVIEW_292 and prior['mergedAt']==bc.ORIGINAL_MERGED_AT
            and old['proposal']['number']==292
            and prior['observation']['mergeSha']==bc.MERGE_292
            and all(review[k]==old[k] for k in ('prefix','authorityDigest','primaryRecordDigest',
                                               'gatewayBackupDigest','registryBackupDigest')),
            'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')
    proof=verify_bootstrap_owner_review(old,proof_raw,merged_at=prior['mergedAt'])
    sc.need(proof['reviewedAt']==bc.ORIGINAL_REVIEWED_AT,'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')
    bc.delivery_contract(review,evidence['delivery'])
    sc.need(evidence['reviewDigest']==sc.digest(review)
            and evidence['mergedAt']==evidence['delivery']['mergedAt']
            and evidence['observation']['mergeSha']==evidence['delivery']['mergeSha'],
            'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')
    return old,prior


def reviewed_bootstrap_continuation(root,config,*,review,evidence,expected_review_sha256,
                                  expected_evidence_sha256,expected_source_sha,view,store):
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    sc.need(sc.digest(review)==expected_review_sha256 and sc.digest(evidence)==expected_evidence_sha256
            and review['prefix']==bootstrap_prefix(view,store),'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')
    old,prior=continuation_material(review,evidence)
    edges,manifest,original,third=_reviewed_bootstrap_recovery_edges(root,config,review=old,evidence=prior,
        expected_review_sha256=bc.REVIEW_292,expected_evidence_sha256=bc.EVIDENCE_292,
        expected_source_sha=bc.MERGE_292,view=view,store=store)
    edge=_continuation_edge(config,review,evidence,expected_source_sha,original,third)
    return _verify_recovery_bundle(root,config,evidence,expected_source_sha,[*edges,edge],manifest)


def _continuation_edge(config,review,evidence,expected_source_sha,original,third):
    p=lineage.proposal(review['proposal'])
    o=lineage.observation(evidence['observation'],p)
    sc.need(o['mergeSha']==expected_source_sha and p['catalogSha256']==third['proposal']['catalogSha256']
            and p['profileDigest']==third['proposal']['profileDigest']==config['semantic']['successorProfileDigest'],
            'SOURCE_BOOTSTRAP_CONTINUATION_CHANGED')
    workflows=_same_delivery_ci(evidence['ci'],original['ci'],p,config['sourceWrite']['validatorRevision'],
                                error='SOURCE_BOOTSTRAP_CI_CHANGED')
    _recovery_ci_association(evidence['ci'],evidence['association'],p)
    sc.need(all(run.get('association')==next((r for r in evidence['association']
                    if r['id']==run['runId']),None) for run in evidence['ci']['runs']),
            'SOURCE_BOOTSTRAP_RECOVERY_CI_ASSOCIATION')
    sc.need(type(evidence['body']) is str and 0<len(evidence['body'].encode())<=20000,
            'SOURCE_TRANSITION_BODY_INVALID')
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects
    sc.need(all(any(r['subject']==subject and 'image-rebuild' in r['actions']
                    for r in p['targets']) for subject in paired_subjects(config['scope']['repository']).values()),
            'SOURCE_BOOTSTRAP_RECOVERY_PAIR_IMPACT_REQUIRED')
    return (p,o,evidence,workflows)


def _verify_authority_provenance(provenance):
    """Check the pinned factual projection independently of the runtime inputs."""
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    sc.need(sc.digest(provenance)==bc.AUTHORITY_PROVENANCE,bc.REBIND_ERROR)
    r,g=provenance['registry'],provenance['gateway']
    sc.need(provenance['pairedBindingsMatch'] is True and provenance['protectedReviewsMatch'] is True
            and r['registryWriterPreserved'] is True and g['gatewayCompositionPreserved'] is True
            and g['policyHistoryPreserved'] is True
            and r['binding288']==g['binding288'] and r['binding289']==g['binding289']
            and r['profile289Sha256']==bc.REGISTRY_289 and g['profile289Sha256']==bc.GATEWAY_289
            and r['transitionManifestDigest']==bc.TRANSITION_287
            and r['historicalAuthorityDigest']==bc.HISTORICAL_AUTHORITY
            and r['historicalPredecessorPolicyDigest']==g['historicalPredecessorPolicyDigest']==bc.PREDECESSOR_POLICY
            and r['authority288']==r['authority289']==g['authority288']==g['authority289']==bc.CURRENT_AUTHORITY
            and bc.HISTORICAL_AUTHORITY!=bc.CURRENT_AUTHORITY
            and provenance['closedPrefix']['deliveryProofSha256']==bc.DELIVERY_293
            and provenance['closedPrefix']['deliveryWitnessDigest']==bc.WITNESS_293,bc.REBIND_ERROR)


def _verify_authority_rebind(provenance,config,manifest,rows,retained):
    """Exact reviewed #287-289 provenance; no general historic equality bypass.

    Source pins anchor the independently read original protected profiles;
    original retained envelope bytes and journal identity are checked again.
    The owner entrypoint also verifies the exact incumbent profile and writer
    before cloning. A supplied hash alone cannot select another authority.
    """
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    _verify_authority_provenance(provenance)
    r=provenance['registry']
    sc.need(sc.digest(manifest)==config['semantic']['transitionDigest']==r['transitionManifestDigest']
            and manifest['successor']['authorityDigest']==r['historicalAuthorityDigest']
            and sc.digest(manifest['old']['policy'])==r['historicalPredecessorPolicyDigest']
            and config['sourceWrite']['policyAuthorityDigest']==r['authority289']
            and config['sourceWrite']['validatorRevision']==r['validatorRevision']==manifest['successor']['validatorRevision']
            and tuple(row['evidenceDigest'] for row in rows)==bc.ORIGINAL_EVIDENCE_PINS
            and tuple(sc.digest(record) for record in retained)==bc.ORIGINAL_EVIDENCE_PINS,bc.REBIND_ERROR)


def rebind_material(review,evidence):
    """Verify unchanged #292/#293 originals and genuine new chronology."""
    import base64
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    bc.rebind_review_contract(review)
    sc.fields(evidence,('reviewDigest','observation','ci','body','bundleSha256','mergedAt','association',
                        'priorEvidence','priorOwnerProof','authorityProvenance','delivery'))
    prior=evidence['delivery']['prior']['review'];previous=evidence['priorEvidence']
    encoded=evidence['priorOwnerProof']
    sc.need(type(encoded) is str and len(encoded)<=5500,bc.REBIND_ERROR)
    raw=base64.b64decode(encoded,validate=True)
    sc.need(sc.digest(prior)==bc.REVIEW_293 and sc.digest(previous)==bc.EVIDENCE_293
            and hashlib.sha256(raw).hexdigest()==bc.PROOF_293
            and sc.digest(evidence['authorityProvenance'])==review['authorityProvenanceDigest']==bc.AUTHORITY_PROVENANCE
            and previous['delivery']==evidence['delivery']['prior']['delivery']
            and previous['mergedAt']==bc.MERGED_293_AT,bc.REBIND_ERROR)
    old,original=continuation_material(prior,previous)
    proof=verify_bootstrap_owner_review(prior,raw,merged_at=previous['mergedAt'])
    sc.need(proof['reviewedAt']==bc.REVIEWED_293_AT,bc.REBIND_ERROR)
    bc.rebind_delivery_contract(review,evidence['delivery'])
    sc.need(evidence['reviewDigest']==sc.digest(review)
            and evidence['mergedAt']==evidence['delivery']['mergedAt']
            and evidence['observation']['mergeSha']==evidence['delivery']['mergeSha'],bc.REBIND_ERROR)
    return old,original,prior,previous


def reviewed_bootstrap_rebind(root,config,*,review,evidence,expected_review_sha256,
                             expected_evidence_sha256,expected_source_sha,view,store):
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    sc.need(sc.digest(review)==expected_review_sha256 and sc.digest(evidence)==expected_evidence_sha256
            and review['prefix']==bootstrap_prefix(view,store),bc.REBIND_ERROR)
    old,prior,review293,evidence293=rebind_material(review,evidence)
    edges,manifest,original,third=_reviewed_bootstrap_recovery_edges(root,config,review=old,evidence=prior,
        expected_review_sha256=bc.REVIEW_292,expected_evidence_sha256=bc.EVIDENCE_292,
        expected_source_sha=bc.MERGE_292,view=view,store=store,
        authority_provenance=evidence['authorityProvenance'])
    edges.append(_continuation_edge(config,review293,evidence293,bc.MERGE_293,original,third))
    edges.append(_continuation_edge(config,review,evidence,expected_source_sha,original,third))
    return _verify_recovery_bundle(root,config,evidence,expected_source_sha,edges,manifest)


def _provider_epoch(value):
    from datetime import datetime
    sc.need(type(value) is str and value.endswith('Z'),'SOURCE_BOOTSTRAP_PROVIDER_TIME')
    try:
        dt=datetime.fromisoformat(value[:-1]+'+00:00')
        sc.need(dt.microsecond==0,'SOURCE_BOOTSTRAP_PROVIDER_TIME')
        at=int(dt.timestamp())
    except (ValueError,OverflowError,OSError):
        raise Denied('SOURCE_BOOTSTRAP_PROVIDER_TIME') from None
    sc.need(at>0,'SOURCE_BOOTSTRAP_PROVIDER_TIME')
    return at


def _postmerge_owner_observation(edge,record):
    """Bound original owner-side provider bytes, never Git commit time."""
    import base64
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    encoded=record['ownerMergeBase64']
    sc.need(type(encoded) is str and 0<len(encoded)<=87384,bc.POSTMERGE_ERROR)
    try:
        raw=base64.b64decode(encoded,validate=True)
    except ValueError:
        raise Denied(bc.POSTMERGE_ERROR) from None
    sc.need(0<len(raw)<=65536,bc.POSTMERGE_ERROR)
    pr=sc.loads_strict(raw)
    p=edge['proposal'];o=edge['observation']
    body=record['body']
    sc.need(type(body) is str and 0<len(body.encode())<=20000
            and hashlib.sha256(body.encode()).hexdigest()==p['bodyDigest']
            and type(pr['number']) is int and pr['number']==p['number']
            and pr['state']=='closed' and pr['merged'] is True and pr['draft'] is False
            and pr['merge_commit_sha']==o['mergeSha']
            and pr['head']['sha']==p['headSha'] and pr['base']['sha']==p['baseSha']
            and pr['head']['ref']=='task/'+edge['task'] and pr['base']['ref']=='main'
            and pr['head']['repo']['full_name']==pr['base']['repo']['full_name']==p['repository']
            and pr['merged_by']['login']==p['repository'].split('/')[0]
            and pr['body']==body and _provider_epoch(pr['merged_at'])==edge['mergedAt'],
            bc.POSTMERGE_ERROR)


def _postmerge_workflows(ci,edge,original_ci):
    """Verify exact-head facts; expected policy pins are NOT historical rules.

    The native observation producer separately checks latest attempts and
    stable provider inventory. The protected material binds its exact rows.
    """
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    p=edge['proposal']
    sc.fields(ci,('kind','repository','number','baseSha','headSha','expectedPolicyPins',
                  'runs','checks','historicalRules','bodyAtMerge','historicalAssociation',
                  'preMergeReview','validatedImpactDigest'))
    sc.need(ci['kind']=='POSTMERGE_EXACT_HEAD_FACTS' and sc.digest(ci)==p['ciDigest']
            and all(ci[k]==p[k] for k in ('repository','number','baseSha','headSha'))
            and ci['expectedPolicyPins']=={k:original_ci[k] for k in
                ('policyDigest','rulesDigest','compositionDigest','validatorRevision')}
            and ci['historicalRules']==ci['bodyAtMerge']=='UNKNOWN'
            and ci['preMergeReview']=='NOT_PERFORMED',bc.POSTMERGE_ERROR)
    sc.hex_id(ci['validatedImpactDigest'],64)
    workflows=_workflow_check_pins(ci['runs'],ci['checks'],p)
    sc.need(_workflow_pins(ci)==_workflow_pins(original_ci),bc.POSTMERGE_ERROR)
    assoc=[r['association'] for r in ci['runs']]
    _recovery_ci_association(ci,assoc,p,allow_missing=True)
    sc.need(ci['historicalAssociation']==('UNKNOWN' if any(not a['pullRequests'] for a in assoc)
                    else 'OBSERVED_AFTER_MERGE'),bc.POSTMERGE_ERROR)
    run_ids=set();workflow_ids=set();job_ids=set()
    for r in ci['runs']:
        sc.fields(r,('runId','attempt','workflowId','workflowPath','workflowSha256',
                     'runNumber','jobs','association'))
        sc.need(all(type(r[k]) is int and r[k]>0 for k in ('runId','attempt','workflowId','runNumber'))
                and r['runId'] not in run_ids and r['workflowId'] not in workflow_ids,bc.POSTMERGE_ERROR)
        run_ids.add(r['runId']);workflow_ids.add(r['workflowId'])
        for j in r['jobs']:
            sc.fields(j,('id','name','status','conclusion'))
            sc.need(type(j['id']) is int and j['id']>0 and j['id'] not in job_ids,bc.POSTMERGE_ERROR)
            job_ids.add(j['id'])
    checks=set()
    for c in ci['checks']:
        sc.fields(c,('name','headSha','checkRunId','appId','appSlug','runId','attempt','workflowId',
                     'startedAt','completedAt','conclusion'))
        sc.need(all(type(c[k]) is int and c[k]>0 for k in ('checkRunId','runId','attempt','workflowId','appId'))
                and c['appId']==15368 and c['appSlug']=='github-actions'
                and c['checkRunId'] not in checks
                and _provider_epoch(c['startedAt'])<=_provider_epoch(c['completedAt'])<=edge['mergedAt'],
                bc.POSTMERGE_ERROR)
        checks.add(c['checkRunId'])
    sc.need(checks==job_ids,bc.POSTMERGE_ERROR)
    return workflows


def postmerge_material(prepare,evidence):
    """Authenticate original historical bytes and bound factual material.

    The new Prepare proof is a distinct postmerge decision. The evidence
    digest is in that decision's content (no digest/approval cycle).
    """
    import base64
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    bc.postmerge_prepare_contract(prepare)
    sc.fields(evidence,('bundleSha256','priorEvidence','priorOwnerProof','authorityProvenance',
                        'delivery','edgeEvidence'))
    sc.need(sc.digest(evidence)==prepare['evidenceDigest'],bc.POSTMERGE_ERROR)
    sc.hex_id(evidence['bundleSha256'],64)
    delivery=bc.postmerge_delivery_contract(prepare,evidence['delivery'])
    review293=delivery['prior']['review'];previous=evidence['priorEvidence']
    encoded=evidence['priorOwnerProof']
    sc.need(type(encoded) is str and len(encoded)<=5500,bc.POSTMERGE_ERROR)
    try:
        raw=base64.b64decode(encoded,validate=True)
    except ValueError:
        raise Denied(bc.POSTMERGE_ERROR) from None
    sc.need(sc.digest(previous)==bc.EVIDENCE_293 and hashlib.sha256(raw).hexdigest()==bc.PROOF_293
            and sc.digest(evidence['authorityProvenance'])==bc.AUTHORITY_PROVENANCE
            and previous['delivery']==delivery['prior']['delivery']
            and previous['mergedAt']==bc.MERGED_293_AT,bc.POSTMERGE_ERROR)
    old,prior=continuation_material(review293,previous)
    proof=verify_bootstrap_owner_review(review293,raw,merged_at=previous['mergedAt'])
    sc.need(proof['reviewedAt']==bc.REVIEWED_293_AT,bc.POSTMERGE_ERROR)
    records=evidence['edgeEvidence']
    sc.need(type(records) is list and len(records)==len(delivery['edges']),bc.POSTMERGE_ERROR)
    for edge,record in zip(delivery['edges'],records):
        sc.fields(record,('ci','body','ownerMergeBase64'))
        _postmerge_owner_observation(edge,record)
    return old,prior,review293,previous


def assemble_postmerge_prepare(basis,*,prior,prior_evidence,prior_owner_proof,authority_provenance,
                               owner_merges,prefix,authority_digest,authority_witness_digest):
    """Pure owner material producer; original provider bytes, no authorization.

    The caller must independently verify current Core history before the
    existing protected Prepare confirmation. Only that confirmation can
    produce an ACL-protected owner proof.
    """
    import base64
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    sc.fields(basis,('schemaVersion','sourceSha','bundleSha256','edges'))
    rows=basis['edges']
    sc.need(type(basis['schemaVersion']) is int and basis['schemaVersion']==1
            and type(rows) is list and 1<=len(rows)<=bc.POSTMERGE_MAX_SUFFIX
            and type(owner_merges) is list and len(owner_merges)==len(rows),bc.POSTMERGE_ERROR)
    edges=[];records=[]
    for row,raw in zip(rows,owner_merges):
        sc.fields(row,('proposal','observation','task','publication','sync','ci','body'))
        sc.need(type(raw) is bytes and 0<len(raw)<=65536,bc.POSTMERGE_ERROR)
        owner=sc.loads_strict(raw)
        edge={k:row[k] for k in ('proposal','observation','task','publication','sync')}
        edge['mergedAt']=_provider_epoch(owner['merged_at'])
        edges.append(edge)
        records.append(dict(ci=row['ci'],body=row['body'],ownerMergeBase64=base64.b64encode(raw).decode()))
    sc.need(type(prior_owner_proof) is bytes and 0<len(prior_owner_proof)<=4096,bc.POSTMERGE_ERROR)
    delivery=dict(schemaVersion=3,prior=prior,edges=edges,deliveryWitnessDigest=authority_witness_digest)
    evidence=dict(bundleSha256=basis['bundleSha256'],priorEvidence=prior_evidence,
        priorOwnerProof=base64.b64encode(prior_owner_proof).decode(),authorityProvenance=authority_provenance,
        delivery=delivery,edgeEvidence=records)
    content=postmerge_prepare_content(evidence,prefix=prefix,authority_digest=authority_digest,
                                      authority_witness_digest=authority_witness_digest)
    sc.need(content['sourceSha']==basis['sourceSha'],bc.POSTMERGE_ERROR)
    return {'content':content,'evidence':evidence}


def postmerge_prepare_content(evidence,*,prefix,authority_digest,authority_witness_digest):
    """Derive exact unsigned material for the existing owner Prepare prompt.

    No owner decision is created here. The temporary zero proof pin is only
    a shape check; it is never returned, stored or accepted as a proof.
    """
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    delivery=evidence['delivery']
    old=bc.closed_293_contract(delivery['prior'])['review']
    edges=delivery['edges']
    sc.need(type(edges) is list and 1<=len(edges)<=bc.POSTMERGE_MAX_SUFFIX,bc.POSTMERGE_ERROR)
    content={k:old[k] for k in ('primaryRecordDigest','gatewayBackupDigest','registryBackupDigest')}
    content.update(schemaVersion=bc.POSTMERGE_VERSION,prefix=prefix,authorityDigest=authority_digest,
        authorityWitnessDigest=authority_witness_digest,deliveryDigest=sc.digest(delivery),
        evidenceDigest=sc.digest(evidence),sourceSha=edges[-1]['observation']['mergeSha'],
        terminalRevision=6+len(edges))
    _,_,_,previous=postmerge_material({**content,'ownerPrepareProofDigest':'0'*64},evidence)
    for edge,record in zip(edges,evidence['edgeEvidence']):
        _postmerge_workflows(record['ci'],edge,previous['ci'])
    sc.need(len(sc.canonical(evidence).encode())<=262144 and len(sc.canonical(content).encode())<=262144,
            bc.POSTMERGE_ERROR)
    return content


def verify_bootstrap_postmerge_prepare(prepare,evidence,raw):
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    postmerge_material(prepare,evidence)
    sc.need(type(raw) is bytes and 0<len(raw)<=4096
            and hashlib.sha256(raw).hexdigest()==prepare['ownerPrepareProofDigest'],bc.POSTMERGE_ERROR)
    proof=sc.loads_strict(raw)
    sc.fields(proof,('schema','decision','prepareContentDigest','confirmedAt'))
    sc.need(proof['schema']==bc.POSTMERGE_SCHEMA and proof['decision']==bc.POSTMERGE_DECISION
            and proof['prepareContentDigest']==sc.digest({k:v for k,v in prepare.items()
                                                        if k!='ownerPrepareProofDigest'})
            and type(proof['confirmedAt']) is int
            and evidence['delivery']['edges'][-1]['mergedAt']<=proof['confirmedAt']<=sc.MAX_REVISION,
            bc.POSTMERGE_ERROR)
    return proof


def postmerge_journal_edges(prepare,evidence):
    """Exact persisted identity, including distinct per-edge evidence pins."""
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    old,prior,review293,previous=postmerge_material(prepare,evidence)
    result=[
        {'proposal':old['external']['proposal'],'observation':prior['external']['observation'],
         'evidenceDigest':bc.EVIDENCE_292},
        {'proposal':old['proposal'],'observation':prior['observation'],'evidenceDigest':bc.EVIDENCE_292},
        {'proposal':review293['proposal'],'observation':previous['observation'],'evidenceDigest':bc.EVIDENCE_293}]
    for edge,record in zip(evidence['delivery']['edges'],evidence['edgeEvidence']):
        result.append({'proposal':edge['proposal'],'observation':edge['observation'],
                       'evidenceDigest':sc.digest({'edge':edge,'evidence':record})})
    return result


def reviewed_bootstrap_postmerge(root,config,*,review,evidence,expected_review_sha256,
                                  expected_evidence_sha256,expected_source_sha,view,store):
    return _reviewed_bootstrap_postmerge(root,config,review=review,evidence=evidence,
        expected_review_sha256=expected_review_sha256,expected_evidence_sha256=expected_evidence_sha256,
        expected_source_sha=expected_source_sha,view=view,store=store)


def _reviewed_bootstrap_postmerge(root,config,*,review,evidence,expected_review_sha256,
                                 expected_evidence_sha256,expected_source_sha,view,store,bundle=None):
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    sc.need(sc.digest(review)==expected_review_sha256 and sc.digest(evidence)==expected_evidence_sha256
            and review['prefix']==bootstrap_prefix(view,store)
            and review['sourceSha']==expected_source_sha,bc.POSTMERGE_ERROR)
    old,prior,review293,previous=postmerge_material(review,evidence)
    edges,manifest,original,third=_reviewed_bootstrap_recovery_edges(root,config,review=old,evidence=prior,
        expected_review_sha256=bc.REVIEW_292,expected_evidence_sha256=bc.EVIDENCE_292,
        expected_source_sha=bc.MERGE_292,view=view,store=store,
        authority_provenance=evidence['authorityProvenance'])
    edges.append(_continuation_edge(config,review293,previous,bc.MERGE_293,original,third))
    for edge,record in zip(evidence['delivery']['edges'],evidence['edgeEvidence']):
        p=edge['proposal'];o=edge['observation']
        sc.need(p['catalogSha256']==third['proposal']['catalogSha256']
                and p['profileDigest']==third['proposal']['profileDigest']==config['semantic']['successorProfileDigest'],
                bc.POSTMERGE_ERROR)
        workflows=_postmerge_workflows(record['ci'],edge,original['ci'])
        edges.append((p,o,record,workflows))
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects
    sc.need(all(any(r['subject']==subject and 'image-rebuild' in r['actions']
                    for r in edges[-1][0]['targets']) for subject in paired_subjects(config['scope']['repository']).values()),
            'SOURCE_BOOTSTRAP_RECOVERY_PAIR_IMPACT_REQUIRED')
    verified=(_verify_recovery_bundle(root,config,evidence,expected_source_sha,edges,manifest)
              if bundle is None else _verify_recovery_bundle_bytes(bundle,config,evidence,expected_source_sha,edges,manifest))
    expected=postmerge_journal_edges(review,evidence)
    sc.need(verified==[{k:r[k] for k in ('proposal','observation')} for r in expected],bc.POSTMERGE_ERROR)
    return expected


def preflight_bootstrap_postmerge(journal,root,config,*,content,evidence,bundle):
    """Validate actual unsigned material against a private copy of a RO incumbent.

    No owner proof is generated, no source event is appended and no candidate
    mount is written. The later protected accounting repeats the verifier with
    a genuine proof and independent clone/host admission.
    """
    from ..integrations.registry_contracts import bootstrap_continuation as bc
    _check_owner_readonly_mount(root)
    sc.need('ownerPrepareProofDigest' not in content,bc.POSTMERGE_ERROR)
    review={**content,'ownerPrepareProofDigest':'0'*64}
    pins=config['semantic']
    with _corrective_snapshot_copy(journal, live_readers=True) as copy:
        view=staged_domain(copy,root,pins).snapshot()
        sc.need(view['sourceRevision']==3 and not view['operations'],bc.POSTMERGE_ERROR)
        edges=_reviewed_bootstrap_postmerge(root,config,review=review,evidence=evidence,
            expected_review_sha256=sc.digest(review),expected_evidence_sha256=sc.digest(evidence),
            expected_source_sha=review['sourceSha'],view=view,store=copy,bundle=bundle)
        sc.need(review['terminalRevision']==view['sourceRevision']+len(edges),bc.POSTMERGE_ERROR)
    return {'result':'BOOTSTRAP_POSTMERGE_PREFLIGHT_NOT_GO','contentDigest':sc.digest(content),
            'evidenceDigest':sc.digest(evidence),'sourceSha':review['sourceSha'],
            'terminalRevision':review['terminalRevision'],'sourceRevision':view['sourceRevision'],
            'edgeCount':len(edges),'admissionAllowed':False}


def staged_domain(journal, root, pins):
    legacy, successor = _read_release_profiles(root)
    return ReleaseDomain(journal,legacy,expected_profile_digest=pins['legacyProfileDigest'],
                         successor_profile=successor,
                         expected_successor_profile_digest=pins['successorProfileDigest'])




@contextmanager
def _corrective_snapshot_copy(journal, *, live_readers=False):
    """Private scratch copy of a stable RO-mounted DB and WAL.

    A running but owner-quiescent source may be copied for staging only.
    DB/WAL identities and full replay must match. Only live read staging
    permits SHM timestamp churn: SHM is never copied, and its presence,
    identity, size and private permissions still have to match. Frozen
    recovery retains the strict comparison of all files. Neither mode
    establishes writer exclusion; admission requires stopped replay.
    """
    import os
    import shutil
    import stat
    from .release_event_journal import ReleaseEventJournal
    from .state_journal import _private

    source = journal.path
    _check_owner_readonly_mount(source.parent)
    journal._paths()

    def identity(path):
        st = path.lstat()
        # SQLite readers can update the volatile WAL index without changing
        # any durable DB/WAL bytes. Do not ignore its identity or permissions.
        times = (None, None) if live_readers and path.name == source.name+'-shm' else (
            st.st_mtime_ns, st.st_ctime_ns)
        return (st.st_dev, st.st_ino, st.st_size, *times,
                st.st_mode, st.st_uid, st.st_gid, st.st_nlink)

    def inputs():
        paths = [source]
        for suffix in ('-wal','-shm','-journal'):
            item = Path(str(source)+suffix)
            if item.exists() or item.is_symlink():
                _private(item)
                sc.need(suffix!='-journal','SOURCE_CORRECTIVE_ROLLBACK_JOURNAL')
                paths.append(item)
        return {item:identity(item) for item in paths}

    before = inputs()
    sc.need(sum(meta[2] for meta in before.values()) <= 536870912,
            'SOURCE_CORRECTIVE_SCRATCH_LIMIT')
    with tempfile.TemporaryDirectory(prefix='registry-frozen-') as scratch:
        dest = Path(scratch)/source.name
        for path, meta in before.items():
            if path.name.endswith('-shm'):
                continue
            fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'rb') as stream:
                st = os.fstat(stream.fileno())
                sc.need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,
                         st.st_mode,st.st_uid,st.st_gid,st.st_nlink)==meta
                        and stat.S_ISREG(st.st_mode),'SOURCE_CORRECTIVE_FROZEN_CHANGED')
                outfd=os.open(Path(scratch)/path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(outfd,'wb') as out:
                    shutil.copyfileobj(stream,out,length=1048576)
                sc.need((Path(scratch)/path.name).stat().st_size==meta[2],
                        'SOURCE_CORRECTIVE_FROZEN_CHANGED')
        sc.need(inputs()==before,'SOURCE_CORRECTIVE_FROZEN_CHANGED')
        copy = ReleaseEventJournal(dest,instance_id=journal.instance_id,scope=journal.scope,
            expected_legacy=journal.expected_legacy,transition_digest=journal.transition_digest)
        yield copy
        sc.need(inputs()==before,'SOURCE_CORRECTIVE_FROZEN_CHANGED')


def frozen_corrective_checkpoint(journal, root, pins, *, expected_revision, expected_source_sha):
    """Replay a stopped source; the controller establishes writer exclusion."""
    with _corrective_snapshot_copy(journal) as copy:
        return corrective_checkpoint(staged_domain(copy,root,pins),
            expected_revision=expected_revision,expected_source_sha=expected_source_sha)


def frozen_paired_completion_readback(journal, root, pins, *, pair, items, actor):
    """Reuse the confined RO snapshot replay after uncertain completion.

    The controller must establish writer exclusion and authenticate the
    independently retained completion intent. No active restore, journal
    write, startup admission or publication is performed here.
    """
    _check_owner_readonly_mount(root)
    with _corrective_snapshot_copy(journal) as copy:
        return staged_domain(copy,root,pins).protected_pair_completion_readback(pair,items,actor=actor)


def stage_corrective_registry(journal, root, pins, *, target, expected_checkpoint):
    """Clone the pre-product journal onto one fresh private inactive volume.

    The caller pins the independently read original checkpoint and owns
    the exclusive host preparation lock. Original mounts are RO. No
    accounting, source approval, listener start or effect occurs here.
    """
    def checkpoint(domain, view):
        store=domain.store
        return corrective_checkpoint_view(view,instance_id=store.instance_id,scope=store.scope,
            legacy_witness=store.expected_legacy,transition_digest=store.transition_digest,
            expected_revision=2,expected_source_sha=sources._DELIVERY_288)
    return _stage_registry_snapshot(journal,root,pins,target=target,
                                    expected_checkpoint=expected_checkpoint,checkpoint=checkpoint)


def stage_bootstrap_registry(journal, root, pins, *, target, expected_prefix):
    """Use the same confined clone path, restricted to the exact #289 prefix."""
    def checkpoint(domain,view):
        sc.need(view['sourceRevision']==3,'SOURCE_BOOTSTRAP_STATE_CHANGED')
        return bootstrap_prefix(view,domain.store)
    return _stage_registry_snapshot(journal,root,pins,target=target,
                                    expected_checkpoint=expected_prefix,checkpoint=checkpoint,
                                    live_readers=True)


def _stage_registry_snapshot(journal, root, pins, *, target, expected_checkpoint, checkpoint,
                             live_readers=False):
    import os
    import sqlite3
    from ..r7_registry_reader_mount import _exact_mountinfo
    from .release_event_journal import ReleaseEventJournal
    from .state_journal import _private
    target=Path(target)
    _check_owner_readonly_mount(root)
    _private(target.parent,True)
    sc.need(target.is_absolute() and target.parent.resolve()==target.parent
            and target.name==journal.path.name
            and _exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),target.parent,b'rw')
            and not os.statvfs(target.parent).f_flag & os.ST_RDONLY
            and not list(target.parent.iterdir()), 'SOURCE_CORRECTIVE_TARGET_NOT_FRESH')
    with _corrective_snapshot_copy(journal, live_readers=live_readers) as copy:
        domain=staged_domain(copy,root,pins)
        sc.need(checkpoint(domain,domain.snapshot())==expected_checkpoint,
                'SOURCE_CORRECTIVE_STAGE_SOURCE_CHANGED')
        fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        os.close(fd)
        # SQLite backup retains committed WAL pages, not transient SHM.
        with copy._read_only_db() as db, closing(sqlite3.connect(target)) as dst:
            db.backup(dst)
            sc.need(dst.execute('PRAGMA journal_mode=WAL').fetchone()==('wal',),
                    'SOURCE_CORRECTIVE_STAGE_WAL_REQUIRED')
        new=ReleaseEventJournal(target,instance_id=journal.instance_id,scope=journal.scope,
            expected_legacy=journal.expected_legacy,transition_digest=journal.transition_digest)
        target_domain=staged_domain(new,root,pins)
        with new._db() as db:
            result=checkpoint(target_domain,target_domain._project(db))
        sc.need(result==expected_checkpoint,'SOURCE_CORRECTIVE_STAGE_CLONE_CHANGED')
        sc.need(set(p.name for p in target.parent.iterdir())=={target.name},
                'SOURCE_CORRECTIVE_STAGE_UNCHECKPOINTED')
        for path in (target,target.parent):
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
        return result


def corrective_checkpoint(domain, *, expected_revision, expected_source_sha):
    """Read-only pre-product T4 receipt for an original or a staged Registry.

    This proves the exact source-event prefix, not Docker writer exclusion
    or authorization to switch the pair. Both remain controller obligations.
    """
    store = domain.store
    return corrective_checkpoint_view(domain.snapshot(), instance_id=store.instance_id,
        scope=store.scope, legacy_witness=store.expected_legacy,
        transition_digest=store.transition_digest, expected_revision=expected_revision,
        expected_source_sha=expected_source_sha)


def corrective_checkpoint_view(view, *, instance_id, scope, legacy_witness, transition_digest,
                               expected_revision, expected_source_sha):
    # Also consumes the independently replayed snapshot from the exact
    # retained #288 image, which predates the corrective checkpoint helper.
    sc.need(type(expected_revision) is int and expected_revision in (2, 3),
            'SOURCE_CORRECTIVE_REVISION_DENIED')
    sc.hex_id(expected_source_sha, 40)
    sc.uuid_id(instance_id)
    sc.hex_id(transition_digest, 64)
    sc.need(legacy_witness['instanceId']==instance_id
            and legacy_witness['scopeDigest']==sc.digest(scope),'SOURCE_CORRECTIVE_STATE_CHANGED')
    prior = sources.delivery_repair_predecessor(view['sourceOperations'], 2)
    rows = sorted(view['sourceOperations'].values(), key=lambda row: row[1]['sourceRevision'])
    sc.need(view['sourceRevision'] == expected_revision
            and view['snapshotRevision'] == expected_revision
            and view['sourceCursor'] == expected_source_sha
            and not view['operations'] and not view['sourceTransitionPending']
            and len(rows) == expected_revision
            and all(row[2] == 0 and not row[1]['deploymentAuthorized'] for row in rows)
            and all(state['activeAttempt'] is None and state['installed'] is None
                    and state['ownerReported'] is None for state in view['states'].values()),
            'SOURCE_CORRECTIVE_STATE_CHANGED')
    tail = rows[-1]
    sc.need(tail[0]['kind'] == sources.DELIVERY_REPAIR
            and (expected_revision == 2 or tail[0]['transition'] == {
                'predecessorOperationId': prior[1]['operationId'],
                'predecessorEventDigest': prior[1]['eventDigest']}),
            'SOURCE_CORRECTIVE_EDGE_CHANGED')
    return {'instanceId': instance_id, 'scopeDigest': sc.digest(scope),
            'legacyWitnessDigest': sc.digest(legacy_witness),
            'transitionDigest': transition_digest,
            'catalogSha256': view['catalogSha256'], 'profileDigest': view['profileDigest'],
            'sourcePrefixDigest': sc.digest(rows[:2]),
            'sourceRevision': expected_revision, 'sourceCursor': expected_source_sha,
            'eventDigest': view['eventDigest'], 'receipt': tail[1]}


def verify_corrective_pair(source, target, *, expected_source_sha):
    """Pair replayed checkpoints, never a new write or a deployment receipt."""
    sc.hex_id(expected_source_sha, 40)
    keys = ('instanceId', 'scopeDigest', 'legacyWitnessDigest', 'transitionDigest',
            'catalogSha256', 'profileDigest', 'sourcePrefixDigest')
    sc.need(source['sourceRevision'] == 2 and target['sourceRevision'] == 3
            and source['sourceCursor'] == sources._DELIVERY_288
            and source['receipt']['eventDigest'] == sources._DELIVERY_288_EVENT
            and target['sourceCursor'] == expected_source_sha
            and expected_source_sha != source['sourceCursor']
            and all(source[k] == target[k] for k in keys),
            'SOURCE_CORRECTIVE_PAIR_CHANGED')
    return {'source': source, 'target': target}


def account_on_clone(domain, db, request):
    req = sources.request(request,domain.store)
    view = domain._project(db)
    sc.need(req['kind']=='TRANSITION' and view['sourceRevision']==0 and not view['operations'],
            'SOURCE_TRANSITION_STAGED_STATE_CHANGED')
    receipt = sources.append(domain.store,db,req,view['operations'])
    domain._project(db)
    return receipt


def enrollment_checkpoint(domain, view):
    """Exact source/release prefix, with no pending hold, for the finite edge."""
    sc.need(not view['sourceTransitionPending'] and not domain._maintenance_snapshot(view)['holds'],
            'SOURCE_ENROLLMENT_EDGE_BUSY')
    return {**{k:view[k] for k in ('sourceCursor','sourceRevision','snapshotRevision',
                                  'eventDigest','catalogSha256','profileDigest')},
            'instanceId':domain.store.instance_id,'scopeDigest':sc.digest(domain.store.scope)}


def _manual_delivery(config, domain, delivery, bundle, *, action_revision):
    """Verify real first-parent merges, their individual CI/impact and exact final tree."""
    sc.fields(delivery,('edges','bundleSha256'))
    edges=delivery['edges']
    sc.need(type(edges) is list and 1<=len(edges)<=sources.MAX_MANUAL_ENROLLMENT_EDGES
            and type(bundle) is bytes and 0<len(bundle)<=MAX_BUNDLE
            and hashlib.sha256(bundle).hexdigest()==delivery['bundleSha256'],
            'SOURCE_MANUAL_DELIVERY_CHANGED')
    cp=enrollment_checkpoint(domain,domain.snapshot())
    existing=config['semantic'].get('enrollment')
    if existing is None:
        sc.need(cp['sourceCursor']==sources._ENROLLMENT_BASE
                and cp['sourceRevision']==sources._ENROLLMENT_REVISION,'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
        last_number=298
    else:
        view=domain.snapshot()
        epoch=sources.verify_epoch_predecessor(view['sourceOperations'],existing['edge'])
        sc.need(epoch[0]['transition']['successorAuthorityDigest']==existing['authorityDigest']
                ==config['sourceWrite']['policyAuthorityDigest'],'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
        last_number=None
    base=cp['sourceCursor'];last_time=0
    writer=config['sourceWrite']
    checked=[];numbers=set() if existing is None else {r[0]['proposal']['number'] for r in view['sourceOperations'].values()}
    for index,edge in enumerate(edges):
        sc.fields(edge,('proposal','observation','ci','body','task','ownerMergeBase64','mergedAt'))
        p=lineage.proposal(edge['proposal']);o=lineage.observation(edge['observation'],p)
        sc.need(p['baseSha']==base and p['expectedSourceRevision']==cp['sourceRevision']+index
                and p['repository']==domain.store.scope['repository']
                and p['catalogSha256']==cp['catalogSha256'] and p['profileDigest']==cp['profileDigest']
                and p['number'] not in numbers and (existing is not None or p['number']>last_number)
                and type(edge['mergedAt']) is int and edge['mergedAt']>=last_time
                and edge['mergedAt']>0 and type(edge['task']) is str
                and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}',edge['task']),
                'SOURCE_MANUAL_DELIVERY_CHAIN_CHANGED')
        if index==0:domain.source_preflight(p)
        _postmerge_owner_observation(edge,edge)
        workflows=_reviewed_workflows(edge['ci'],p,writer['validatorRevision'])
        sc.need(all(c.get('appId')==15368 and c.get('appSlug')=='github-actions'
                    for c in edge['ci']['checks']),'SOURCE_ENROLLMENT_EDGE_CI_CHANGED')
        checked.append((p,o,edge,workflows))
        numbers.add(p['number']);base=o['mergeSha'];last_number=p['number'];last_time=edge['mergedAt']
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects
    impacted={sc.canonical(row['subject']):row['actions'] for row in checked[-1][0]['targets']}
    sc.need(all('image-rebuild' in impacted.get(sc.canonical(subject),[])
                for subject in paired_subjects(checked[-1][0]['repository']).values()),
            'SOURCE_ENROLLMENT_EDGE_PAIRED_IMPACT_REQUIRED')
    _check_owner_readonly_mount(VALIDATOR_MOUNT)
    with tempfile.TemporaryDirectory(prefix='registry-manual-delivery-') as path:
        work=Path(path);git=Git(work/'git',protocols='file');repo=work/'source.git'
        git.run(['init','--bare','--template=',repo])
        b=work/'main.bundle';b.write_bytes(bundle)
        import_source_bundle(git,repo,b,expected=base,target='main')
        for p,o,edge,workflows in checked:
            impact=_verify_imported_git(git,repo,work,config=config,base_catalog=cp['catalogSha256'],
                action_revision=action_revision,proposal=p,observation=o,body=edge['body'],workflows=workflows)
            sc.need(edge['ci']['validatedImpactDigest']==sc.digest(impact),'SOURCE_ENROLLMENT_EDGE_IMPACT_CHANGED')
    sc.need(enrollment_checkpoint(domain,domain.snapshot())==cp,'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
    return edges


def _enrollment_owner_decision(review,evidence,proof):
    sc.fields(proof,('schema','decision','reviewContentDigest','reviewedAt'))
    version=review['schemaVersion']
    sc.need(proof['schema']=='fortis-registry-enrollment-edge-v'+str(version)
            and proof['decision']=='APPROVE_EXACT_ENROLLMENT_EDGE'
            and proof['reviewContentDigest']==sc.digest({k:v for k,v in review.items() if k!='ownerReviewProofDigest'})
            and type(proof['reviewedAt']) is int and proof['reviewedAt']>0,
            'SOURCE_ENROLLMENT_EDGE_OWNER_REVIEW_CHANGED')
    if version==1:
        sc.need(type(evidence['mergedAt']) is int and proof['reviewedAt']<evidence['mergedAt'],
                'SOURCE_ENROLLMENT_EDGE_OWNER_REVIEW_CHANGED')
    else:
        sc.need(type(evidence['delivery']['edges'][-1]['mergedAt']) is int
                and proof['reviewedAt']>=evidence['delivery']['edges'][-1]['mergedAt'],
                'SOURCE_ENROLLMENT_EDGE_OWNER_REVIEW_CHANGED')


def preview_enrollment_review(config, domain, *, proposal, ci, body, head_bundle,
                              action_revision, predecessor_authority, successor_authority,
                              context_digest, semantic_digest, authority_witness_digest, delivery=None,
                              machine_material_adoption_digest=None):
    """Produce exact review content BEFORE merge, never an approval or a merge fact.

    The caller must independently read the live incumbent and owner/provider facts.
    The head bundle contains the reviewed base in its ancestry; no synthetic
    merge commit, source event, or provisional CI success is generated here.
    """
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects
    from ..integrations.github.gateway.retained_impact import _records
    p=lineage.proposal(proposal)
    checkpoint=enrollment_checkpoint(domain,domain.snapshot())
    writer=config['sourceWrite']
    for pin in (predecessor_authority,successor_authority,context_digest,
                semantic_digest,authority_witness_digest):
        sc.hex_id(pin,64)
    sc.hex_id(action_revision,40)
    if delivery is not None:
        sc.need(config['scope']==domain.store.scope and config['instanceId']==domain.store.instance_id
                and writer['policyAuthorityDigest']==predecessor_authority
                and predecessor_authority!=successor_authority,'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
        edges=_manual_delivery(config,domain,delivery,head_bundle,action_revision=action_revision)
        final=edges[-1]
        sc.need(p==final['proposal'] and ci==final['ci'] and body==final['body'],'SOURCE_MANUAL_DELIVERY_CHANGED')
        existing=config['semantic'].get('enrollment')
        content={'schemaVersion':3 if existing is not None else 2,'checkpoint':checkpoint,'proposal':p,'task':final['task'],
                 'actionRevision':action_revision,'deliveryDigest':sc.digest(delivery),
                 'predecessorAuthorityDigest':predecessor_authority,'successorAuthorityDigest':successor_authority,
                 'contextDigest':context_digest,'semanticDigest':semantic_digest,
                 'authorityWitnessDigest':authority_witness_digest}
        if existing is not None:
            content.update(ownerPrincipal=writer['ownerActor'],predecessorEdge=existing['edge'])
        if machine_material_adoption_digest is not None:
            sc.need(existing is not None,'SOURCE_ENROLLMENT_EDGE_REVIEW_CHANGED')
            sc.hex_id(machine_material_adoption_digest,64)
            content['machineMaterialAdoptionDigest']=machine_material_adoption_digest
        transition.enrollment_review_fields(content,proof=False)
        return {'result':'ENROLLMENT_REVIEW_CONTENT_ONLY','reviewContent':content,
                'reviewContentDigest':sc.digest(content),'deploymentAuthorized':False}
    sc.need(machine_material_adoption_digest is None,'SOURCE_ENROLLMENT_EDGE_REVIEW_CHANGED')
    sc.need(config['scope']==domain.store.scope and config['instanceId']==domain.store.instance_id
            and checkpoint['sourceCursor']==p['baseSha']==sources._ENROLLMENT_BASE
            and checkpoint['sourceRevision']==p['expectedSourceRevision']==sources._ENROLLMENT_REVISION
            and writer['policyAuthorityDigest']==predecessor_authority
            and predecessor_authority!=successor_authority,
            'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
    domain.source_preflight(p)
    impacted={sc.canonical(row['subject']):row['actions'] for row in p['targets']}
    sc.need(all('image-rebuild' in impacted.get(sc.canonical(subject),[])
                for subject in paired_subjects(p['repository']).values()),
            'SOURCE_ENROLLMENT_EDGE_PAIRED_IMPACT_REQUIRED')
    workflows=_reviewed_workflows(ci,p,writer['validatorRevision'])
    sc.need(all(c.get('appId')==15368 and c.get('appSlug')=='github-actions' for c in ci['checks']),
            'SOURCE_ENROLLMENT_EDGE_CI_CHANGED')
    sc.need(type(head_bundle) is bytes and 0<len(head_bundle)<=MAX_BUNDLE,
            'SOURCE_ENROLLMENT_EDGE_BUNDLE_CHANGED')
    _check_owner_readonly_mount(VALIDATOR_MOUNT)
    with tempfile.TemporaryDirectory(prefix='registry-enrollment-review-') as path:
        work=Path(path);git=Git(work/'git',protocols='file');repo=work/'source.git'
        git.run(['init','--bare','--template=',repo])
        bundle=work/'head.bundle';bundle.write_bytes(head_bundle)
        import_source_bundle(git,repo,bundle,expected=p['headSha'],target='reviewed-head')
        old=git.run(['--no-replace-objects','cat-file','blob',p['baseSha']+':release/targets.yaml'],cwd=repo)[1]
        raw=git.run(['--no-replace-objects','cat-file','blob',p['headSha']+':release/targets.yaml'],cwd=repo)[1]
        sc.need(hashlib.sha256(old).hexdigest()==checkpoint['catalogSha256'],
                'SOURCE_TRANSITION_OLD_CATALOG_CHANGED')
        _verify_action_pin(git,repo,p['headSha'],action_revision)
        verifier=SuccessorImpact(validator_repository=VALIDATOR_MOUNT/'validator.git',
            validator_revision=writer['validatorRevision'],source_repository=repo,state_root=work,
            repository=p['repository'],binding=writer['impactBinding'],build_pins=writer['buildPins'],
            profile_digest=p['profileDigest'])
        verifier.verify_workflows(p['headSha'],workflows)
        impact=verifier.verify({**p,'body':body,'catalog':raw.decode('utf-8'),
            'catalogBlobSha':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),
            'paths':_records(git,repo,p['baseSha'],p['headSha'],p['baseSha'])})
        sc.need(all(impact[k]==p[k] for k in ('profileDigest','classification','targets','dependencies'))
                and ci['validatedImpactDigest']==sc.digest(impact),'SOURCE_ENROLLMENT_EDGE_IMPACT_CHANGED')
    sc.need(enrollment_checkpoint(domain,domain.snapshot())==checkpoint,
            'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
    content={'schemaVersion':1,'checkpoint':checkpoint,'proposal':p,
             'task':'registry-ordinary-release-ready-20261130','actionRevision':action_revision,
             'predecessorAuthorityDigest':predecessor_authority,'successorAuthorityDigest':successor_authority,
             'contextDigest':context_digest,'semanticDigest':semantic_digest,
             'authorityWitnessDigest':authority_witness_digest}
    return {'result':'ENROLLMENT_REVIEW_CONTENT_ONLY','reviewContent':content,
            'reviewContentDigest':sc.digest(content),'deploymentAuthorized':False}


def reviewed_enrollment_edge(root, config, domain, *, review_digest, evidence_digest):
    """Verify one external owner-reviewed edge, without inventing a Core parent.

    Independent owner controller pins the original pre-merge review and
    post-merge provider evidence on a dedicated RO mount. This is not a
    publisher, a live source writer, or an authorization to deploy.
    """
    from ..integrations.registry_contracts.maintenance_contract import paired_subjects
    _check_owner_readonly_mount(root)
    review=_pinned_bootstrap_material(root,'enrollment-review.json',review_digest)
    evidence=_pinned_bootstrap_material(root,'enrollment-evidence.json',evidence_digest)
    if review.get('schemaVersion') in (2,3):
        transition.enrollment_review_fields(review)
        existing=config['semantic'].get('enrollment')
        version=review['schemaVersion']
        sc.need((existing is not None)==(version==3),'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
        if version==3:
            sc.need(review['predecessorEdge']==existing['edge'] and review['ownerPrincipal']==config['sourceWrite']['ownerActor'],
                    'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
        sc.fields(evidence,('schemaVersion','reviewDigest','delivery'))
        sc.need(evidence['schemaVersion']==version and evidence['reviewDigest']==review_digest
                and sc.digest(evidence['delivery'])==review['deliveryDigest']
                and review['checkpoint']==enrollment_checkpoint(domain,domain.snapshot())
                and config['scope']==domain.store.scope and config['instanceId']==domain.store.instance_id
                and config['sourceWrite']['policyAuthorityDigest']==review['predecessorAuthorityDigest']
                and review['predecessorAuthorityDigest']!=review['successorAuthorityDigest'],
                'SOURCE_ENROLLMENT_EDGE_REVIEW_CHANGED')
        proof=_pinned_bootstrap_material(root,'enrollment-owner-review.json',review['ownerReviewProofDigest'])
        bundle=_owner_runtime_bytes(root/'enrollment-main.bundle',MAX_BUNDLE)
        edges=_manual_delivery(config,domain,evidence['delivery'],bundle,action_revision=review['actionRevision'])
        sc.need(review['proposal']==edges[-1]['proposal'] and review['task']==edges[-1]['task'],
                'SOURCE_MANUAL_DELIVERY_CHANGED')
        _enrollment_owner_decision(review,evidence,proof)
        return sources.manual_enrollment_requests(domain.store,domain.snapshot(),edges,
            review_digest=review_digest,evidence_digest=evidence_digest,review=review)
    sc.fields(review,('schemaVersion','checkpoint','proposal','task','actionRevision',
                      'predecessorAuthorityDigest','successorAuthorityDigest',
                      'contextDigest','semanticDigest','authorityWitnessDigest','ownerReviewProofDigest'))
    sc.fields(evidence,('schemaVersion','reviewDigest','observation','ci','body',
                        'bundleSha256','ownerMergeBase64','mergedAt'))
    sc.need(type(review['schemaVersion']) is int and review['schemaVersion']==1
            and type(evidence['schemaVersion']) is int and evidence['schemaVersion']==1
            and evidence['reviewDigest']==review_digest
            and review['task']=='registry-ordinary-release-ready-20261130',
            'SOURCE_ENROLLMENT_EDGE_REVIEW_CHANGED')
    for k in ('predecessorAuthorityDigest','successorAuthorityDigest','contextDigest',
              'semanticDigest','authorityWitnessDigest','ownerReviewProofDigest'):
        sc.hex_id(review[k],64)
    sc.hex_id(review['actionRevision'],40)
    p=lineage.proposal(review['proposal'])
    o=lineage.observation(evidence['observation'],p)
    view=domain.snapshot()
    checkpoint=enrollment_checkpoint(domain,view)
    writer=config['sourceWrite']
    sc.need(checkpoint==review['checkpoint'] and config['scope']==domain.store.scope
            and config['instanceId']==domain.store.instance_id
            and writer['policyAuthorityDigest']==review['predecessorAuthorityDigest']
            and review['predecessorAuthorityDigest']!=review['successorAuthorityDigest']
            and p['baseSha']==sources._ENROLLMENT_BASE and p['expectedSourceRevision']==sources._ENROLLMENT_REVISION,
            'SOURCE_ENROLLMENT_EDGE_PREDECESSOR')
    domain.source_preflight(p)
    impacted={sc.canonical(row['subject']):row['actions'] for row in p['targets']}
    sc.need(all('image-rebuild' in impacted.get(sc.canonical(subject),[])
                for subject in paired_subjects(p['repository']).values()),
            'SOURCE_ENROLLMENT_EDGE_PAIRED_IMPACT_REQUIRED')
    # Original protected owner decision binds the entire pre-merge candidate,
    # including both enrollment digests and the unchanged domain checkpoint.
    raw=_owner_runtime_bytes(root/'enrollment-owner-review.json',4096)
    sc.need(hashlib.sha256(raw).hexdigest()==review['ownerReviewProofDigest'],
            'SOURCE_ENROLLMENT_EDGE_OWNER_REVIEW_CHANGED')
    proof=sc.loads_strict(raw)
    _enrollment_owner_decision(review,evidence,proof)
    _postmerge_owner_observation({'proposal':p,'observation':o,'task':review['task'],
                                  'mergedAt':evidence['mergedAt']},evidence)
    workflows=_reviewed_workflows(evidence['ci'],p,writer['validatorRevision'])
    sc.need(all(check.get('appId')==15368 and check.get('appSlug')=='github-actions'
                for check in evidence['ci']['checks']),'SOURCE_ENROLLMENT_EDGE_CI_CHANGED')
    bundle=_owner_runtime_bytes(root/'enrollment-main.bundle',MAX_BUNDLE)
    sc.need(hashlib.sha256(bundle).hexdigest()==evidence['bundleSha256'],
            'SOURCE_ENROLLMENT_EDGE_BUNDLE_CHANGED')
    impact=_verify_git(config=config,base_catalog=checkpoint['catalogSha256'],
                       action_revision=review['actionRevision'],proposal=p,observation=o,
                       body=evidence['body'],bundle=bundle,workflows=workflows)
    sc.need(evidence['ci']['validatedImpactDigest']==sc.digest(impact),
            'SOURCE_ENROLLMENT_EDGE_IMPACT_CHANGED')
    prior=list(view['sourceOperations'].values())[-1][1]
    return sources.request({'operationId':sources.enrollment_edge_id(prior['operationId'],o['mergeSha']),
        'kind':sources.ENROLLMENT_EDGE,'parentRequestId':None,'proposal':p,'observation':o,
        'evidenceDigest':evidence_digest,'transition':{'schemaVersion':1,
            'predecessorOperationId':prior['operationId'],'predecessorEventDigest':prior['eventDigest'],
            'reviewDigest':review_digest,'predecessorAuthorityDigest':review['predecessorAuthorityDigest'],
            'successorAuthorityDigest':review['successorAuthorityDigest']}},domain.store)


def account_enrollment_clone(journal, root, config, *, target, evidence_root,
                             review_digest, evidence_digest, expected_target):
    """Only an independently fenced, inactive clone may receive this edge.

    On restart verify the exact original prefix and receipt; never re-merge.
    The original journal is always mounted RO. Root/holder and owner-review
    provenance still belong to the existing protected owner controller.
    """
    import os
    from ..r7_registry_reader_mount import _exact_mountinfo
    from .release_event_journal import ReleaseEventJournal
    from .state_journal import _CommitUncertain, _private
    target=Path(target)
    _check_owner_readonly_mount(root)
    _check_owner_readonly_mount(journal.path.parent)
    _private(target.parent,True)
    sc.fields(expected_target,('device','inode'))
    sc.need(all(type(expected_target[k]) is int and 0<=expected_target[k]<2**64 for k in ('device','inode')),
            'SOURCE_ENROLLMENT_EDGE_TARGET_CHANGED')
    def pin_target():
        row=target.parent.stat(follow_symlinks=False)
        old=journal.path.parent.stat(follow_symlinks=False)
        sc.need(target.is_absolute() and target.parent.resolve()==target.parent
                and target.name==journal.path.name
                and (row.st_dev,row.st_ino)==(expected_target['device'],expected_target['inode'])
                and (row.st_dev,row.st_ino)!=(old.st_dev,old.st_ino)
                and _exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),target.parent,b'rw')
                and not os.statvfs(target.parent).f_flag & os.ST_RDONLY,
                'SOURCE_ENROLLMENT_EDGE_TARGET_CHANGED')
    pin_target()
    pins=config['semantic']
    with _corrective_snapshot_copy(journal) as copy:
        before=staged_domain(copy,root,pins)
        request=reviewed_enrollment_edge(evidence_root,config,before,review_digest=review_digest,
                                        evidence_digest=evidence_digest)
        requests=request if type(request) is list else [request]
        request=requests[-1]
        expected_requests={r['operationId']:r for r in requests}
        baseline=before.snapshot()
        expected=enrollment_checkpoint(before,baseline)
        if not list(target.parent.iterdir()):
            _stage_registry_snapshot(journal,root,pins,target=target,
                                     expected_checkpoint=expected,checkpoint=enrollment_checkpoint)
        pin_target()
        _private(target)
        clone=ReleaseEventJournal(target,instance_id=journal.instance_id,scope=journal.scope,
                                 expected_legacy=journal.expected_legacy,transition_digest=journal.transition_digest)
        domain=staged_domain(clone,root,pins)
        result=None
        try:
            with clone._db() as db:
                view=domain._project(db)
                existing=view['sourceOperations'].get(request['operationId'])
                sc.need(view['operations']==baseline['operations']
                        and {k:v for k,v in view['sourceOperations'].items() if k not in expected_requests}
                            ==baseline['sourceOperations']
                        and not domain._maintenance_snapshot(view)['holds'],
                        'SOURCE_ENROLLMENT_EDGE_CLONE_CHANGED')
                if existing is None:
                    sc.need(not (set(view['sourceOperations']) & set(expected_requests)),
                            'SOURCE_ENROLLMENT_EDGE_CLONE_CHANGED')
                    sc.need(enrollment_checkpoint(domain,view)==expected,'SOURCE_ENROLLMENT_EDGE_CLONE_CHANGED')
                    result=(sources.append_manual_enrollment(clone,db,requests,view['operations'])[-1]
                            if request['transition']['schemaVersion'] in (2,3) else sources._append(clone,db,request,view['operations']))
                    domain._project(db)
                else:
                    sc.need(all(view['sourceOperations'].get(k,(None,))[0]==r for k,r in expected_requests.items()),
                            'SOURCE_ENROLLMENT_EDGE_CLONE_CHANGED')
                    result=existing[1]
        except _CommitUncertain:
            pass
        pin_target()
        # Only exact readback is success. A lost ACK can return UNKNOWN,
        # and a later call checks the same immutable identity on this clone.
        try:
            actual=domain.snapshot()
            row=actual['sourceOperations'].get(request['operationId'])
            if row is not None and row[0]==request and (result is None or row[1]==result):
                sc.need(actual['sourceRevision']==baseline['sourceRevision']+len(requests)
                        and all(actual['sourceOperations'].get(k,(None,))[0]==r for k,r in expected_requests.items())
                        and actual['sourceCursor']==request['observation']['mergeSha']
                        and actual['operations']==baseline['operations']
                        and {k:v for k,v in actual['sourceOperations'].items() if k not in expected_requests}
                            ==baseline['sourceOperations'],'SOURCE_ENROLLMENT_EDGE_CLONE_CHANGED')
                return row[1]
        except _CommitUncertain:
            pass
        return {'result':'UNKNOWN_OUTCOME','operationId':request['operationId']}


def enrollment_material_names(edge):
    # v1/v2 keep their exact installed filenames. v3 uses its reviewed
    # digest namespace, so the first epoch's files are never overwritten.
    prefix='enrollment-'+edge['reviewDigest'] if edge['sourceReceipt']['schemaVersion']==6 else 'enrollment'
    return {f'{prefix}-{suffix}':f'enrollment-{suffix}' for suffix in
            ('review.json','evidence.json','owner-review.json','main.bundle')}


def verify_registry_enrollment_edge(enrollment, view, *, root, incoming=False):
    """Pin the exact reviewed source edge and retain its earlier evidence."""
    edge=enrollment['edge'];receipt=edge['sourceReceipt']
    row=view['sourceOperations'].get(receipt['operationId'])
    sc.need(row is not None and row[1]==receipt and row[0]['kind']==receipt['kind']
            and row[0]['parentRequestId'] is None
            and row[0]['evidenceDigest']==edge['evidenceDigest']
            and row[0]['transition']['reviewDigest']==edge['reviewDigest']
            and row[0]['transition']['predecessorAuthorityDigest']==edge['predecessorAuthorityDigest']
            and row[0]['transition']['successorAuthorityDigest']==enrollment['authorityDigest'],
            'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
    names=enrollment_material_names(edge)
    by_original={v:k for k,v in names.items()}
    def material(name,pin):
        return _pinned_bootstrap_material(root,name if incoming else by_original[name],pin)
    review=material('enrollment-review.json',edge['reviewDigest'])
    evidence=material('enrollment-evidence.json',edge['evidenceDigest'])
    # Select the retained contract from the already replayed journal, not
    # an optional field of the historical review material. New batches must
    # carry an explicit v2 review and receipt; legacy material stays unchanged.
    version=row[0]['transition']['schemaVersion']
    sc.need(type(version) is int and version in (1,2,3)
            and receipt['schemaVersion']=={1:4,2:5,3:6}[version]
            and review.get('schemaVersion',1)==version
            and evidence.get('schemaVersion',1)==version,
            'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
    if version in (2,3):
        transition.enrollment_review_fields(review)
        sc.fields(evidence,('schemaVersion','reviewDigest','delivery'))
        delivery=evidence['delivery']
        sc.need(evidence['schemaVersion']==version and sc.digest(delivery)==review['deliveryDigest'],
                'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
        edges=delivery['edges']
        matching=sorted((v[0] for v in view['sourceOperations'].values()
                         if v[0]['evidenceDigest']==edge['evidenceDigest']),
                         key=lambda r:r['proposal']['expectedSourceRevision'])
        sc.need(len(matching)==len(edges)==row[0]['transition']['batchSize']
                and all(r['proposal']==e['proposal'] and r['observation']==e['observation']
                        and r['transition']['reviewDigest']==edge['reviewDigest']
                        for r,e in zip(matching,edges)) and matching[-1]==row[0],
                'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
        observation=edges[-1]['observation'];bundle_pin=delivery['bundleSha256']
    else:
        observation=evidence['observation'];bundle_pin=evidence['bundleSha256']
    sc.need(review['proposal']==row[0]['proposal']
            and review['contextDigest']==enrollment['contextDigest']
            and review['semanticDigest']==enrollment['semanticDigest']
            and review['predecessorAuthorityDigest']==edge['predecessorAuthorityDigest']
            and review['successorAuthorityDigest']==enrollment['authorityDigest']
            and evidence['reviewDigest']==edge['reviewDigest']
            and observation==row[0]['observation'],
            'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
    proof=material('enrollment-owner-review.json',review['ownerReviewProofDigest'])
    if version in (2,3):
        _enrollment_owner_decision(review,evidence,proof)
    else:
        sc.need(proof['schema']=='fortis-registry-enrollment-edge-v1'
                and proof['decision']=='APPROVE_EXACT_ENROLLMENT_EDGE'
                and proof['reviewContentDigest']==sc.digest({k:v for k,v in review.items() if k!='ownerReviewProofDigest'})
                and type(proof['reviewedAt']) is int and type(evidence['mergedAt']) is int
                and 0<proof['reviewedAt']<evidence['mergedAt'],'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
    sc.hex_id(bundle_pin,64)
    pins={by_original[k]:v for k,v in {
        'enrollment-review.json':edge['reviewDigest'],
        'enrollment-evidence.json':edge['evidenceDigest'],
        'enrollment-owner-review.json':review['ownerReviewProofDigest'],
        'enrollment-main.bundle':bundle_pin}.items()}
    if version==3:
        prior=review['predecessorEdge']
        sc.need(row[0]['transition']['epochPredecessor']==prior,'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
        prefix={k:v for k,v in view['sourceOperations'].items()
                if v[1]['sourceRevision']<=review['checkpoint']['sourceRevision']}
        old=sources.verify_epoch_predecessor(prefix,prior)
        sc.need(old[0]['transition']['successorAuthorityDigest']==review['predecessorAuthorityDigest'],
                'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
        if not incoming:
            old_names=enrollment_material_names(prior)
            old_review=_pinned_bootstrap_material(root,next(k for k,v in old_names.items()
                if v=='enrollment-review.json'),prior['reviewDigest'])
            old_pins=verify_registry_enrollment_edge({'edge':prior,
                'authorityDigest':review['predecessorAuthorityDigest'],
                'contextDigest':old_review['contextDigest'],'semanticDigest':old_review['semanticDigest']},
                view,root=root)
            sc.need(not set(old_pins)&set(pins),'SEMANTIC_ENROLLMENT_EDGE_CHANGED')
            pins.update(old_pins)
    return pins


def prepare_expanding_pair(journal, root, config, *, target, evidence_root,
                           authorization, normal, artifacts, expected_target,
                           verify_only=False):
    """Account and begin only on the fenced inactive clone; replay on retry.

    The owner controller independently owns the fence and durable intent.
    No publication or runtime admission here. Verify-only can read the
    stopped clone after publication has advanced.
    """
    from .release_event_journal import ReleaseEventJournal
    from .release_domain import key
    from .state_journal import _private
    from ..r7_registry_reader_mount import _exact_mountinfo
    from ..integrations.registry_contracts import maintenance_contract as mc
    from ..extensions.maintenance_interlock_reader import read_latest_interlock, InterlockReservations

    sc.need(type(verify_only) is bool and 'edgeReceipt' not in authorization,
            'SOURCE_EXPANDING_PAIR_INTENT_CHANGED')
    target=Path(target)
    _check_owner_readonly_mount(root)
    _check_owner_readonly_mount(journal.path.parent)
    _private(target.parent,True)
    def pin_target():
        row=target.parent.stat(follow_symlinks=False)
        old=journal.path.parent.stat(follow_symlinks=False)
        sc.need(target.is_absolute() and target.parent.resolve()==target.parent
                and target.name==journal.path.name
                and {'device':row.st_dev,'inode':row.st_ino}==expected_target
                and (row.st_dev,row.st_ino)!=(old.st_dev,old.st_ino)
                and _exact_mountinfo(Path('/proc/self/mountinfo').read_bytes(),target.parent,
                                    b'ro' if verify_only else b'rw')
                and bool(os.statvfs(target.parent).f_flag & os.ST_RDONLY)==verify_only,
                'SOURCE_EXPANDING_PAIR_TARGET_CHANGED')
    pins=config['semantic']
    def phase():
        if not verify_only:
            rec,projection=read_latest_interlock(instance_id=journal.instance_id,
                scope_digest=sc.digest(journal.scope),generation=pins['generation'])
            sc.need(rec==normal and projection==mc.latest_projection(normal,committed=True,registry_digest=None),
                    'SOURCE_EXPANDING_PAIR_PHASE_CHANGED')
    def clone_domain():
        return staged_domain(ReleaseEventJournal(target,instance_id=journal.instance_id,
            scope=journal.scope,expected_legacy=journal.expected_legacy,
            transition_digest=journal.transition_digest),root,pins)
    with InterlockReservations().exclusive() as exclusive:
        sc.need(exclusive,'SOURCE_EXPANDING_PAIR_BUSY')
        phase();pin_target()
        with _corrective_snapshot_copy(journal) as original:
            before=staged_domain(original,root,pins)
            baseline=before.snapshot()
            cp=enrollment_checkpoint(before,baseline)
            review=_pinned_bootstrap_material(evidence_root,'enrollment-review.json',authorization['reviewDigest'])
            sc.need((review['schemaVersion']==3)==(authorization['schemaVersion']==3)
                    and (review['schemaVersion']!=3 or review['predecessorEdge']==authorization['predecessorEdge']),
                    'SOURCE_EXPANDING_PAIR_ORIGINAL_CHANGED')
            sc.need(cp==authorization['originalCheckpoint']==review['checkpoint']
                    and all(authorization[k]==review[k] for k in (
                        'predecessorAuthorityDigest','successorAuthorityDigest','authorityWitnessDigest')),
                    'SOURCE_EXPANDING_PAIR_ORIGINAL_CHANGED')
            request=reviewed_enrollment_edge(evidence_root,config,before,
                review_digest=authorization['reviewDigest'],evidence_digest=authorization['evidenceDigest'])
            requests=request if type(request) is list else [request]
            request=requests[-1]
            expected_requests={r['operationId']:r for r in requests}
            # If already begun, never send the clone back through source append.
            if not verify_only:
                prior=None
                if target.exists():
                    prior=clone_domain().snapshot()
                if prior is None or prior['operations']==baseline['operations']:
                    result=account_enrollment_clone(journal,root,config,target=target,evidence_root=evidence_root,
                        review_digest=authorization['reviewDigest'],evidence_digest=authorization['evidenceDigest'],
                        expected_target=expected_target)
                    sc.need(result.get('kind')=='OWNER_REVIEWED_ENROLLMENT_EDGE',
                            'SOURCE_EXPANDING_PAIR_ACCOUNT_UNKNOWN')
            pin_target()
            clone=clone_domain()
            def replay(domain, *, write):
                view=domain.snapshot()
                row=view['sourceOperations'].get(request['operationId'])
                sc.need(row is not None and row[0]==request
                        and all(view['sourceOperations'].get(k,(None,))[0]==r for k,r in expected_requests.items())
                        and {k:v for k,v in view['sourceOperations'].items() if k not in expected_requests}
                            ==baseline['sourceOperations'],'SOURCE_EXPANDING_PAIR_ACCOUNT_CHANGED')
                auth={**authorization,'edgeReceipt':row[1]}
                ids=[mc.paired_operation_id(auth['attemptId'],role) for role in ('registry','gateway')]
                extra={k:v for k,v in view['operations'].items() if k not in baseline['operations']}
                sc.need({k:v for k,v in view['operations'].items() if k not in ids}==baseline['operations']
                        and (not extra or set(extra)==set(ids)),'SOURCE_EXPANDING_PAIR_CLONE_CHANGED')
                if extra:
                    pair=extra[ids[0]][0]['pair']
                    sc.need(pair==mc.expanding_pair(normal,auth,pair['checkpoint'],pair['items'],artifacts),
                            'SOURCE_EXPANDING_PAIR_INTENT_CHANGED')
                else:
                    sc.need(write,'SOURCE_EXPANDING_PAIR_BEGIN_ABSENT')
                    items={}
                    for role,subject in mc.paired_subjects(config['scope']['repository']).items():
                        state=view['states'][key(subject)];desired=state['desired']
                        sc.need(desired is not None and desired['evidenceVerified'] is True,
                                'SOURCE_EXPANDING_PAIR_DESIRED_CHANGED')
                        items[role]={'subject':subject,'source':desired['source'],
                            'expected':{'targetRevision':state['targetRevision'],
                                'desiredRecordId':desired['recordId'],'catalogSha256':view['catalogSha256']}}
                    checkpoint={k:view[k] for k in ('sourceRevision','sourceCursor','snapshotRevision',
                                                    'eventDigest','profileDigest')}
                    pair=mc.expanding_pair(normal,auth,checkpoint,items,artifacts)
                    domain._protected_verify=lambda req: (phase() is None and pin_target() is None
                        and req['kind']=='PROTECTED_PAIRED_BEGIN' and req['actor']=='owner-release-controller'
                        and req['pair']==pair)
                    domain.protected_begin_pair(pair,actor='owner-release-controller',recorded_at=auth['recordedAt'])
                actual=domain.protected_pair_begin_readback(pair,actor='owner-release-controller')
                plan=mc.expanding_phase_plan(normal,auth,pair,actual['receipts'],actual['holdSnapshot'])
                return {'normal':normal,'authorization':auth,'pair':pair,'begin':actual,'phasePlan':plan,
                        'deploymentAuthorized':False}
            if verify_only:
                with _corrective_snapshot_copy(clone.store) as copy:
                    result=replay(staged_domain(copy,root,pins),write=False)
            else:
                result=replay(clone,write=True)
            phase();pin_target()
            return result
