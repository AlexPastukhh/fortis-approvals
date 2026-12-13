"""Successor evidence tests: isolated Git objects and reviewed validator fixture.

The optional cross-repo fixture copies only the validator/schema files into
a temporary local Git repo; it does not publish or select live authority.
"""
import copy
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import Mock, patch

from fortis_approvals.core import Denied, Stale
from fortis_approvals.workflow.common import Git
from fortis_approvals.extensions.successor_impact import SuccessorImpact
from fortis_approvals.extensions.successor_ci import SuccessorCI
from fortis_approvals.extensions.successor_projector import SuccessorProjector
from fortis_approvals.integrations.github.gateway.adapter import GitHubAdapter
from fortis_approvals.integrations.github.gateway.analysis_adapter import AnalysisGitHubAdapter
from fortis_approvals.integrations.github.tests import test_path_ci_observation as ci_fixture
from fortis_approvals.integrations.github.tests import publisher_fixture as pub_fixture
from fortis_approvals.integrations.github.release_label_ci import WORKFLOWS
from fortis_approvals.extensions.native_merge_receipt import NativeMergeReceiptReader
from fortis_approvals.extensions.native_merge_discovery import NativeMergeDiscovery
from fortis_approvals.extensions.composite_executor import StepContext
from fortis_approvals.integrations.registry_contracts import source_lineage_contract as lc
import uuid
from fortis_approvals.integrations.github.gateway.component_bindings import _resolved
from fortis_approvals.integrations.github.post_merge_proof_bindings import _impact_yaml
from fortis_approvals.integrations.registry_contracts.release_profile import from_resolved_catalog
from fortis_approvals.integrations.registry_contracts import semantic_contract as sc


def sha(raw):return hashlib.sha256(raw).hexdigest()


class HistoricalAuthorityPinsTests(unittest.TestCase):
    def test_owner_observed_provenance_matches_unmodified_production_pins(self):
        from fortis_approvals.registry.protected_transition import _verify_authority_provenance
        from fortis_approvals.integrations.registry_contracts import source_lineage_contract as bc
        raw=(Path(__file__).parent/'fixtures/bootstrap-authority-provenance.json').read_bytes()
        value=sc.loads_strict(raw)
        self.assertEqual(raw,sc.canonical(value).encode())
        self.assertEqual(sha(raw),bc.AUTHORITY_PROVENANCE)
        _verify_authority_provenance(value)
        # Compare factual evidence directly to untouched production literals.
        self.assertEqual(tuple(value['registry'][k] for k in (
            'originalTransitionEvidenceSha256','originalRepair288Sha256','originalRepair289Sha256')),
            bc.ORIGINAL_EVIDENCE_PINS)
        def walk(v):
            if isinstance(v,dict):
                for key,item in v.items():
                    if key.endswith(('Digest','Sha256')):
                        self.assertRegex(item,r'^[0-9a-f]{64}$',key)
                    walk(item)
        walk(value)
        bad=copy.deepcopy(value)
        bad['gateway']['profile289Sha256']='e12d8c21684cfbf4f4998fac5c590237a613fa4b940e0ceb0b31abe5a4f2e8'
        with self.assertRaisesRegex(Denied,bc.REBIND_ERROR):
            _verify_authority_provenance(bad)


class EnrollmentEvidenceBoundsTests(unittest.TestCase):
    def test_scoped_exact_evidence_bounds(self):
        from fortis_approvals.registry import protected_transition as pt
        cap=pt.MAX_ENROLLMENT_EVIDENCE_BYTES
        self.assertEqual(cap,393216)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            root.chmod(0o700)
            for name in ('enrollment-evidence.json','enrollment-'+'a'*64+'-evidence.json',
                         'bootstrap-evidence.json','enrollment-review.json',
                         'enrollment-'+'A'*64+'-evidence.json'):
                limit=cap if name in ('enrollment-evidence.json','enrollment-'+'a'*64+'-evidence.json') else 262144
                self.assertEqual(pt.enrollment_material_limit(name),limit)
                path=root/name
                for length in (limit,limit+1):
                    value={'x':'x'*(length-len(sc.canonical({'x':''}).encode()))}
                    raw=sc.canonical(value).encode()
                    self.assertEqual(len(raw),length)
                    path.write_bytes(raw);path.chmod(0o600)
                    if length==limit:
                        self.assertEqual(pt._pinned_bootstrap_material(root,name,sha(raw)),value)
                        with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_EVIDENCE_PIN_CHANGED'):
                            pt._pinned_bootstrap_material(root,name,'0'*64)
                    else:
                        with self.assertRaisesRegex(Denied,'REGISTRY_PRIVATE_READ_CONFIG_INVALID'):
                            pt._pinned_bootstrap_material(root,name,sha(raw))


class ImpactTests(unittest.TestCase):
    def setUp(self):
        validator=os.getenv('FORTIS_SUCCESSOR_VALIDATOR_FIXTURE')
        if not validator:self.skipTest('explicit cross-repo validator fixture not supplied')
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.git=Git(self.root/'git')
        self.code=self.root/'validator';self.source=self.root/'source';self.state=self.root/'state'
        for p in (self.code,self.source,self.state):p.mkdir(mode=0o700)
        for repo in (self.code,self.source):
            self.git.run(['init','-q'],cwd=repo)
        for name in ('tools/release/validate.py','docs/schemas/build-target-catalog-v1.schema.json',
                     'docs/schemas/build-target-catalog-v2.schema.json','docs/schemas/release-impact-v1.schema.json'):
            dest=self.code/name;dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(Path(validator)/name,dest)
        self.pin=self.commit(self.code)
        self.repo='Owner/fortis-approvals'
        self.catalog={'schemaVersion':2,'repository':'fortis-approvals','buildUnits':[],
            'targets':[{'id':'app','inputs':['src.py'],'deployment':{'kind':'owner-controlled',
             'procedure':'README.md','environments':['test']},'verification':['health'],
             'maintenance':{'beginRequired':False,'stateFreeze':False,'blockedOperations':[],'notes':[]}}],
            'noDeploymentPaths':['README.md']}
        self.binding={'bindings':[{'targetId':'app','environment':'test','componentId':'app'}],
                      'components':[{'id':'app','resources':['app-state'],'requires':[]}]}
        (self.source/'release').mkdir()
        self.catalog_text=json.dumps(self.catalog)
        (self.source/'release/targets.yaml').write_text(self.catalog_text)
        (self.source/'src.py').write_text('pass\n')
        (self.source/'README.md').write_text('UC\n')
        # Exact reviewed workflow bytes in the fixture source tree.
        for w in WORKFLOWS:
            path=self.source/w.path;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes((pub_fixture.ROOT/w.path).read_bytes())

        self.base=self.commit(self.source)
        (self.source/'src.py').write_text('raise RuntimeError("PR code must not execute")\n')
        self.head=self.commit(self.source)
        self.profile=from_resolved_catalog(self.catalog,_resolved(self.binding,self.catalog),
            repository=self.repo,catalog_sha256=sha(self.catalog_text.encode()),build_pins={})
        self.verifier=SuccessorImpact(validator_repository=self.code,validator_revision=self.pin,
            source_repository=self.source,state_root=self.state,repository=self.repo,
            binding=self.binding,build_pins={},profile_digest=sc.digest(self.profile))
        self.impact={'releaseImpact':{'schemaVersion':1,'classification':'deployment',
             'reason':'Changed source file','targets':[{'id':'app','actions':['config-deploy']}],
             'dependencies':{'pullRequests':[],'targets':[]},'verification':['tests']}}
        self.observed=self.observation()

    def commit(self,repo):
        self.git.run(['add','.'],cwd=repo)
        self.git.run(['-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                      'commit','-qm','fixture'],cwd=repo)
        return self.git.text(['rev-parse','HEAD'],cwd=repo)

    def observation(self):
        # JSON is a valid YAML document. Existing delimiter contract unchanged.
        body='<!-- fortis-release-impact:start -->\n```yaml\n'+json.dumps(self.impact)+'\n```\n<!-- fortis-release-impact:end -->'
        paths=[{'path':'src.py','status':'modified','previousPath':None}]
        raw=self.catalog_text.encode()
        return {'repository':self.repo,'number':12,'baseSha':self.base,'headSha':self.head,
                'treeSha':self.git.text(['rev-parse',self.head+'^{tree}'],cwd=self.source),
                'headBranch':'fixture','body':body,'bodyDigest':sha(body.encode()),
                'impactDigest':sha(_impact_yaml(body).encode()),'catalog':self.catalog_text,
                'catalogSha256':sha(raw),'catalogBlobSha':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),
                'paths':paths,'pathsDigest':sc.digest(paths)}

    def test_expanding_receiver_roots_readback(self):
        from types import SimpleNamespace
        from fortis_approvals.registry.owner_functional_v1_bootstrap import inspect_expanding_receiver_roots
        roots={k:self.root/k for k in ('validator-mount','socket','evidence')}
        for k,mode in zip(roots,(0o700,0o2710,0o2750)):
            roots[k].mkdir()
            roots[k].chmod(mode)
        self.git.run(['clone','--bare',self.code,roots['validator-mount']/'validator.git'],
                     cwd=self.root,protocols='file')
        config={'readerUid':os.geteuid(),'readerGid':os.getegid(),
                'sourceWrite':{'validatorRevision':self.pin}}
        original=Path.read_bytes
        def read(path):
            if path==Path('/proc/self/mountinfo'):
                return ''.join(f'{i+1} 0 0:1 / {r} ro - tmpfs fixture ro\n'
                               for i,r in enumerate(roots.values())).encode()
            return original(path)
        def check():
            return inspect_expanding_receiver_roots(config,validator=roots['validator-mount'],
                                                   socket=roots['socket'],evidence=roots['evidence'])
        with patch.object(Path,'read_bytes',read),patch.object(os,'statvfs',return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            result=check()
            self.assertEqual(result,{k:{'device':r.stat().st_dev,'inode':r.stat().st_ino}
                                    for k,r in zip(('validator','socket','evidence'),roots.values())})
            (roots['socket']/'unexpected').touch()
            with self.assertRaisesRegex(Denied,'SOURCE_EXPANDING_RECEIVER_ROOT_CHANGED'):
                check()
            (roots['socket']/'unexpected').unlink()
            roots['evidence'].chmod(0o700)
            with self.assertRaises(Denied):
                check()

    def test_enrollment_preview_produces_review_content_before_merge(self):
        self._enrollment_edge_fixture(preview_only=True)

    def test_premerge_registry_input_adapter(self):
        self._enrollment_edge_fixture(preview_only=True, preview_adapter=True)

    def test_enrollment_edge_verifier_rederives_git_evidence(self):
        self._enrollment_edge_fixture()

    def test_manual_delivery_rederives_two_actual_git_merges(self):
        self._enrollment_edge_fixture(manual=True)

    def _enrollment_edge_fixture(self, *, preview_only=False, preview_adapter=False, manual=False):
        # Real local bundle, catalog, validator and merge tree; provider and
        # owner observations are explicitly synthetic test fixtures.
        import base64
        from types import SimpleNamespace
        from fortis_approvals.registry import protected_transition as pt, source_event_journal as sources
        from fortis_approvals.integrations.registry_contracts.maintenance_contract import paired_subjects
        from fortis_approvals.integrations.registry.read_contract import REPOSITORY
        repo=self.repo=REPOSITORY
        self.verifier.repository=repo
        subjects=list(paired_subjects(repo).values())
        template=self.catalog['targets'][0]
        self.catalog['buildUnits']=[{'id':'app-image','artifactType':'docker-image','recipe':'src.py','inputs':['src.py']}]
        self.catalog['targets']=[]
        for subject in subjects:
            row=copy.deepcopy(template);row.pop('inputs');row['buildUnit']='app-image'
            row['id']=subject['targetId'];row['deployment']['environments']=[subject['environment']]
            self.catalog['targets'].append(row)
        self.binding={'bindings':[{'targetId':r['targetId'],'environment':r['environment'],'componentId':r['targetId']} for r in subjects],
                      'components':[{'id':r['targetId'],'resources':[r['targetId']+'-state'],'requires':[]} for r in subjects]}
        self.catalog_text=json.dumps(self.catalog)
        (self.source/'release/targets.yaml').write_text(self.catalog_text)
        self.base=self.commit(self.source)
        (self.source/'src.py').write_text('raise RuntimeError("fixture must not execute")\n')
        self.head=self.commit(self.source)
        self.impact['releaseImpact']['targets']=[{'id':r['targetId'],'actions':['image-rebuild']} for r in subjects]
        self.profile=from_resolved_catalog(self.catalog,_resolved(self.binding,self.catalog),
            repository=repo,catalog_sha256=sha(self.catalog_text.encode()),build_pins={})
        self.verifier.binding=sc.canonical(self.binding);self.verifier.profile_digest=sc.digest(self.profile)
        observed={**self.observation(),'number':299}
        impact=self.verifier.verify(observed)
        merge=(self.base if preview_only else self.git.text(['-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
            'commit-tree',observed['treeSha'],'-p',self.base,'-p',self.head,'-m','test-only merge'],cwd=self.source))
        self.git.run(['branch','transfer',merge],cwd=self.source)
        bundle=self.root/'next.bundle'
        self.git.run(['bundle','create',bundle,'refs/heads/transfer'],cwd=self.source)
        root=self.root/'enrollment-input';root.mkdir(mode=0o700)
        validator=self.root/'validator-mount';validator.mkdir(mode=0o700)
        self.git.run(['clone','--bare',self.code,validator/'validator.git'],cwd=self.root,protocols='file')
        ci={k:observed[k] for k in ('repository','number','baseSha','headSha')}
        runs=[];checks=[]
        for w in WORKFLOWS:
            run=len(runs)+1;jobs=[]
            for name in w.jobs:
                ident=len(checks)+1;jobs.append({'id':ident,'name':name,'status':'completed','conclusion':'success'})
                checks.append({'name':name,'checkRunId':ident,'runId':run,'attempt':1,'workflowId':w.ident,
                    'headSha':self.head,'conclusion':'success','appId':15368,'appSlug':'github-actions'})
            runs.append({'workflowPath':w.path,'workflowSha256':w.sha256,'runId':run,'attempt':1,'workflowId':w.ident,'jobs':jobs})
        ci.update(schemaVersion=1,policyDigest='a'*64,rulesDigest='b'*64,compositionDigest='c'*64,
                  runs=runs,checks=checks,validatorRevision=self.pin,validatedImpactDigest=sc.digest(impact))
        p={k:observed[k] for k in ('repository','number','baseSha','headSha','treeSha','catalogSha256','bodyDigest','impactDigest','pathsDigest')}
        p.update({k:impact[k] for k in ('profileDigest','classification','targets','dependencies')},
                 expectedSourceRevision=11,ciDigest=sc.digest(ci),dependencyDigest=sc.digest([]))
        o={k:p[k] for k in ('repository','number','headSha','treeSha','catalogSha256','bodyDigest','impactDigest','pathsDigest','ciDigest')}
        o.update(mergeSha=merge,mainSha=merge,parents=[self.base,self.head])
        instance=str(uuid.uuid4());scope={'repository':repo}
        prior={'operationId':str(uuid.uuid4()),'eventDigest':'d'*64}
        view=dict(sourceCursor=self.base,sourceRevision=11,snapshotRevision=15,eventDigest='e'*64,
                  catalogSha256=p['catalogSha256'],profileDigest=p['profileDigest'],
                  sourceTransitionPending=False,sourceOperations={prior['operationId']:(None,prior,0)})
        domain=SimpleNamespace(store=SimpleNamespace(scope=scope,instance_id=instance),
            snapshot=lambda:view,_maintenance_snapshot=lambda v:{'holds':[]},source_preflight=lambda p:None)
        config={'scope':scope,'instanceId':instance,'sourceWrite':{'policyAuthorityDigest':'1'*64,
                'validatorRevision':self.pin,'impactBinding':self.binding,'buildPins':{}}}
        checkpoint=pt.enrollment_checkpoint(domain,view)
        r=dict(schemaVersion=1,checkpoint=checkpoint,proposal=p,task='registry-ordinary-release-ready-20261130',
            actionRevision='8b82564728c55807c57d1c9e1f0f974ea14fd6d6',predecessorAuthorityDigest='1'*64,
            successorAuthorityDigest='2'*64,contextDigest='3'*64,semanticDigest='4'*64,authorityWitnessDigest='5'*64)
        if manual:
            def edge(proposal,observation,checks,body,task,at):
                from datetime import datetime,timezone
                pr={'number':proposal['number'],'state':'closed','merged':True,'draft':False,
                    'merge_commit_sha':observation['mergeSha'],
                    'head':{'sha':proposal['headSha'],'ref':'task/'+task,'repo':{'full_name':repo}},
                    'base':{'sha':proposal['baseSha'],'ref':'main','repo':{'full_name':repo}},
                    'merged_by':{'login':repo.split('/')[0]},'body':body,
                    'merged_at':datetime.fromtimestamp(at,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
                return dict(proposal=proposal,observation=observation,ci=checks,body=body,task=task,
                            ownerMergeBase64=base64.b64encode(sc.canonical(pr).encode()).decode(),mergedAt=at)
            first=edge(p,o,ci,observed['body'],r['task'],101)
            old_base=self.base
            self.git.run(['checkout','--detach',merge],cwd=self.source)
            self.base=merge
            (self.source/'src.py').write_text('raise RuntimeError("second source must not execute")\n')
            self.head=self.commit(self.source)
            observed2={**self.observation(),'number':300}
            impact2=self.verifier.verify(observed2)
            merge2=self.git.text(['-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                'commit-tree',observed2['treeSha'],'-p',merge,'-p',self.head,'-m','fixture second merge'],cwd=self.source)
            self.git.run(['branch','-f','transfer',merge2],cwd=self.source)
            finalbundle=self.root/'manual.bundle'
            self.git.run(['bundle','create',finalbundle,'refs/heads/transfer'],cwd=self.source)
            raw=finalbundle.read_bytes()
            ci2=copy.deepcopy(ci);ci2.update(number=300,baseSha=merge,headSha=self.head,validatedImpactDigest=sc.digest(impact2))
            for c in ci2['checks']:c['headSha']=self.head
            p2={**p,**{k:observed2[k] for k in ('number','baseSha','headSha','treeSha','bodyDigest','impactDigest','pathsDigest')},
                'expectedSourceRevision':12,'ciDigest':sc.digest(ci2)}
            o2={k:p2[k] for k in ('repository','number','headSha','treeSha','catalogSha256','bodyDigest','impactDigest','pathsDigest','ciDigest')}
            o2.update(mergeSha=merge2,mainSha=merge2,parents=[merge,self.head])
            second=edge(p2,o2,ci2,observed2['body'],'manual-delivery-fixture',102)
            delivery={'edges':[first,second],'bundleSha256':sha(raw)}
            prior.update(sourceRevision=11,sourceCursor=old_base)
            view['operations']={str(uuid.uuid4()):(None,{'eventDigest':'e'*64})}
            params=dict(proposal=p2,ci=ci2,body=observed2['body'],head_bundle=raw,
                action_revision=r['actionRevision'],predecessor_authority=r['predecessorAuthorityDigest'],
                successor_authority=r['successorAuthorityDigest'],context_digest=r['contextDigest'],
                semantic_digest=r['semanticDigest'],authority_witness_digest=r['authorityWitnessDigest'],delivery=delivery)
            def put(name,value):
                data=value if isinstance(value,bytes) else sc.canonical(value).encode()
                path=root/name;path.write_bytes(data);path.chmod(0o600);return sha(data)
            with patch.object(pt,'VALIDATOR_MOUNT',validator),patch.object(pt,'_check_owner_readonly_mount'),patch.object(sources,'_ENROLLMENT_BASE',old_base):
                result=pt.preview_enrollment_review(config,domain,**params)
                review=result['reviewContent'];self.assertEqual(review['schemaVersion'],2)
                self.assertEqual(review['deliveryDigest'],sc.digest(delivery))
                self.assertFalse(result['deploymentAuthorized'])
                proof={'schema':'fortis-registry-enrollment-edge-v2','decision':'APPROVE_EXACT_ENROLLMENT_EDGE',
                       'reviewContentDigest':sc.digest(review),'reviewedAt':103}
                review['ownerReviewProofDigest']=put('enrollment-owner-review.json',proof)
                rp=put('enrollment-review.json',review)
                e={'schemaVersion':2,'reviewDigest':rp,'delivery':delivery}
                ep=put('enrollment-evidence.json',e);put('enrollment-main.bundle',raw)
                def verify():return pt.reviewed_enrollment_edge(root,config,domain,review_digest=rp,evidence_digest=ep)
                out=verify()
                self.assertEqual([x['kind'] for x in out],[sources.MANUAL_MERGE,sources.ENROLLMENT_EDGE])
                self.assertEqual([x['observation']['mergeSha'] for x in out],[merge,merge2])
                self.assertEqual(out,verify())
                for bad in (dict(delivery,edges=[second]),dict(delivery,edges=[second,first]),dict(delivery,bundleSha256='0'*64)):
                    with self.assertRaises(Denied):pt.preview_enrollment_review(config,domain,**{**params,'delivery':bad})
                # Real Git mismatch even when a new provider-shaped DTO matches it.
                bad=copy.deepcopy(delivery);bad['edges'][0]['observation']['mergeSha']='f'*40
                bad['edges'][0]['observation']['mainSha']='f'*40
                with self.assertRaises(Denied):pt.preview_enrollment_review(config,domain,**{**params,'delivery':bad})
                proof['reviewedAt']=100
                with self.assertRaises(Denied):pt._enrollment_owner_decision(review,e,proof)
            return
        if preview_only:
            self.git.run(['branch','-f','transfer',self.head],cwd=self.source)
            head_bundle=self.root/'head.bundle'
            self.git.run(['bundle','create',head_bundle,'refs/heads/transfer'],cwd=self.source)
            params=dict(proposal=p,ci=ci,body=observed['body'],head_bundle=head_bundle.read_bytes(),
                action_revision=r['actionRevision'],predecessor_authority=r['predecessorAuthorityDigest'],
                successor_authority=r['successorAuthorityDigest'],context_digest=r['contextDigest'],
                semantic_digest=r['semanticDigest'],authority_witness_digest=r['authorityWitnessDigest'])
            if preview_adapter:
                # Real Git/CI/impact rederivation, exact private input files and
                # protected adapter. The already-accounted domain readback is
                # a fixture here; the linked controller test uses real journals.
                from contextlib import nullcontext
                from fortis_approvals.registry import owner_functional_v1_bootstrap as boot
                from fortis_approvals.registry import release_event_journal as rej
                from fortis_approvals.extensions import maintenance_interlock_reader as ir
                from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc
                from fortis_approvals import r7_registry_reader_mount as mount
                from fortis_approvals.registry.release_domain import key
                view['states']={key(sub):{} for sub in subjects}
                config['sourceWrite'].update(latestPin=True,target='fortis-approvals')
                pins={'generation':'a'*64,'legacyWitness':'b'*64,'transitionDigest':'c'*64,
                      'peerKeyDigest':'d'*64,'frameKeyDigest':'e'*64,'internalActor':'internal'}
                normal={'phase':'NORMAL'}
                # The phase projection is a physical host-boundary fixture,
                # not a new grant or fabricated live publication.
                projection={'phase':'NORMAL','state':'Committed'}
                keyroot=self.root/'preview-keys';keyroot.mkdir(mode=0o700)
                for name,raw in (('semantic-peer.key',b'x'*32),('semantic-frame.key',b'y'*32)):
                    (keyroot/name).write_bytes(raw);(keyroot/name).chmod(0o600)
                path=root/'enrollment-head.bundle';path.write_bytes(head_bundle.read_bytes());path.chmod(0o600)
                en={'sourceDigest':'f'*64,'semantic':[{'actor':'owner','service':'registry','operation':'get_component',
                    'target':'fortis-approvals','subject':subjects[0]}],'context':[],
                    'semanticDigest':'4'*64,'contextDigest':'3'*64}
                witness={'fixture':True}
                spec={'schema':'fortis-first-enrollment-preview-v1','proposal':p,'ci':ci,'body':observed['body'],
                      'actionRevision':r['actionRevision'],'headBundleDigest':sha(path.read_bytes()),
                      'incumbentAdmission':{},'enrollment':en,'peerKeyDigest':sha(b'x'*32),'frameKeyDigest':sha(b'y'*32)}
                gw={'root':{},'result':'EXPANDING_GATEWAY_REVIEW_ONLY','authorityWitness':witness,
                    'companionDigest':'6'*64,'enrollment':{**en,'authorityDigest':'2'*64},
                    'predecessorAuthorityDigest':'1'*64,'successorAuthorityDigest':'2'*64,'deploymentAuthorized':False}
                with patch.object(boot,'_successor_inputs',return_value=(config,root,pins)), \
                     patch.object(rej,'ReleaseEventJournal',return_value=object()), \
                     patch.object(pt,'_corrective_snapshot_copy',side_effect=lambda *a,**kw:nullcontext(object())), \
                     patch.object(pt,'staged_domain',return_value=domain), \
                     patch.object(ir.InterlockReservations,'exclusive',return_value=nullcontext(True)), \
                     patch.object(ir,'read_latest_interlock',return_value=(normal,projection)), \
                     patch.object(mc,'latest_projection',return_value=projection), \
                     patch.object(mount,'_check_owner_readonly_mount'), \
                     patch.object(pt,'VALIDATOR_MOUNT',validator),patch.object(pt,'_check_owner_readonly_mount'), \
                     patch.object(sources,'_ENROLLMENT_BASE',self.base):
                    out=boot.preview_expanding_registry('0'*64,normal=normal,spec=spec,gateway=gw,evidence_root=root,key_root=keyroot)
                    expected={**r,'authorityWitnessDigest':sc.digest(witness)}
                    self.assertEqual(out['reviewContent'],expected)
                    self.assertEqual(out['reviewContentDigest'],sc.digest(expected))
                    self.assertFalse(out['deploymentAuthorized'])
                    with self.assertRaisesRegex(Denied,'BUNDLE_CHANGED'):
                        boot.preview_expanding_registry('0'*64,normal=normal,spec={**spec,'headBundleDigest':'0'*64},gateway=gw,evidence_root=root,key_root=keyroot)
                    view['states']={}
                    with self.assertRaisesRegex(Denied,'DOMAIN_SCOPE_CHANGED'):
                        boot.preview_expanding_registry('0'*64,normal=normal,spec=spec,gateway=gw,evidence_root=root,key_root=keyroot)
                    self.assertEqual(list(root.iterdir()),[path])
                return
            with patch.object(pt,'VALIDATOR_MOUNT',validator),patch.object(pt,'_check_owner_readonly_mount'),patch.object(sources,'_ENROLLMENT_BASE',self.base):
                result=pt.preview_enrollment_review(config,domain,**params)
                self.assertEqual(result,{'result':'ENROLLMENT_REVIEW_CONTENT_ONLY',
                    'reviewContent':r,'reviewContentDigest':sc.digest(r),'deploymentAuthorized':False})
                for changed in ({'body':observed['body']+'drift'}, {'head_bundle':bundle.read_bytes()},
                                {'action_revision':'0'*40}):
                    with self.assertRaises(Denied):
                        pt.preview_enrollment_review(config,domain,**{**params,**changed})
                view['sourceCursor']='0'*40
                with self.assertRaises(Denied):pt.preview_enrollment_review(config,domain,**params)
            self.assertEqual(list(root.iterdir()),[])
            return
        def put(name,value):
            raw=value if isinstance(value,bytes) else sc.canonical(value).encode()
            path=root/name;path.write_bytes(raw);path.chmod(0o600);return sha(raw)
        proof={'schema':'fortis-registry-enrollment-edge-v1','decision':'APPROVE_EXACT_ENROLLMENT_EDGE',
               'reviewContentDigest':sc.digest(r),'reviewedAt':100}
        r['ownerReviewProofDigest']=put('enrollment-owner-review.json',proof)
        review_pin=put('enrollment-review.json',r)
        pr={'number':299,'state':'closed','merged':True,'draft':False,'merge_commit_sha':merge,
            'head':{'sha':self.head,'ref':'task/'+r['task'],'repo':{'full_name':repo}},
            'base':{'sha':self.base,'ref':'main','repo':{'full_name':repo}},
            'merged_by':{'login':repo.split('/')[0]},'body':observed['body'],'merged_at':'1970-01-01T00:01:41Z'}
        e=dict(schemaVersion=1,reviewDigest=review_pin,observation=o,ci=ci,body=observed['body'],
               bundleSha256=put('enrollment-main.bundle',bundle.read_bytes()),
               ownerMergeBase64=base64.b64encode(sc.canonical(pr).encode()).decode(),mergedAt=101)
        epin=put('enrollment-evidence.json',e)
        with patch.object(pt,'VALIDATOR_MOUNT',validator),patch.object(pt,'_check_owner_readonly_mount'),patch.object(sources,'_ENROLLMENT_BASE',self.base):
            def verify(pin=epin):
                return pt.reviewed_enrollment_edge(root,config,domain,review_digest=review_pin,evidence_digest=pin)
            out=verify()
            self.assertEqual(out['observation']['mergeSha'],merge)
            self.assertEqual(out['kind'],sources.ENROLLMENT_EDGE);self.assertIsNone(out['parentRequestId'])
            self.assertEqual(verify(),out)
            # Even newly pinned evidence cannot replace the reviewed exact CI.
            bad=copy.deepcopy(e);bad['ci']['checks'][0]['appId']=1
            with self.assertRaises(Denied):verify(put('enrollment-evidence.json',bad))
            put('enrollment-evidence.json',e)
            # Bundle bytes and expected predecessor are independently checked.
            put('enrollment-main.bundle',bundle.read_bytes()+b'x')
            with self.assertRaises(Denied):verify()
            put('enrollment-main.bundle',bundle.read_bytes())
            view['snapshotRevision']+=1
            with self.assertRaises(Denied):verify()

    def test_exact_v2_impact_profile_and_no_pr_execution(self):
        out=self.verifier.verify(self.observed)
        self.assertEqual(out['validatorRevision'],self.pin)
        self.assertEqual(out['targets'][0]['actions'],['config-deploy'])
        self.assertEqual(out['profileDigest'],sc.digest(self.profile))

    def test_false_no_deployment_or_unresolved_pr_refused(self):
        self.impact['releaseImpact'].update(classification='no-deployment',targets=[])
        with self.assertRaises(Denied):self.verifier.verify(self.observation())
        self.impact['releaseImpact'].update(classification='deployment',targets=[{'id':'app','actions':['config-deploy']}])
        self.impact['releaseImpact']['dependencies']['pullRequests']=[{'repository':'fortis-approvals','number':11}]
        with self.assertRaises(Denied):self.verifier.verify(self.observation())

    def test_tree_and_path_drift(self):
        with self.assertRaises(Denied):self.verifier.verify({**self.observed,'treeSha':'f'*40})
        paths=[{'path':'README.md','status':'modified','previousPath':None}]
        with self.assertRaises(Denied):self.verifier.verify({**self.observed,'paths':paths,'pathsDigest':sc.digest(paths)})

    def test_real_projector_and_original_upstream_receipt(self):
        api=CheckProvider()
        api.head=self.head;api.base=self.base;api.ci_head=self.head
        # The existing REST fixture's repo and PR number are fixed.
        # This test uses the same actual source/profile under that scope.
        repo=pub_fixture.OWNER+'/fortis-approvals'
        self.verifier.repository=repo
        profile=from_resolved_catalog(self.catalog,_resolved(self.binding,self.catalog),
            repository=repo,catalog_sha256=sha(self.catalog_text.encode()),build_pins={})
        self.verifier.profile_digest=sc.digest(profile)
        observed={**self.observed,'repository':repo,'number':7,'headBranch':api.branch}
        ci=make_ci(api,self.root/'ci.sqlite')
        pin=sc.digest({'repository':repo,'validatorRevision':self.pin,
                       'ciPolicyDigest':ci.pin,'profileDigest':self.verifier.profile_digest})
        with self.assertRaises(Denied):
            SuccessorProjector(self.verifier,ci,source_revision=lambda:1,expected_composition_digest='f'*64)
        projector=SuccessorProjector(self.verifier,ci,source_revision=lambda:1,expected_composition_digest=pin)
        api.body=observed['body']
        class PreAPI:
            def request(self,method,path,**kw):
                assert method=='GET'
                if path.endswith('/pulls'):return [{**api.pr(),'changed_files':1}]
                if path.endswith('/pulls/7'):return {**api.pr(),'changed_files':1}
                if path.endswith('/branches/main'):return {'name':'main','commit':{'sha':api.base}}
                if path.endswith('/git/commits/'+api.head):return {'sha':api.head,'tree':{'sha':observed['treeSha']}}
                if '/compare/' in path:return {'status':'ahead','ahead_by':1,'base_commit':{'sha':api.base},
                    'merge_base_commit':{'sha':api.base},'files':[{'filename':'src.py','status':'modified'}]}
                if path.endswith('/contents/release/targets.yaml'):
                    raw=observed['catalog'].encode()
                    return {'type':'file','path':'release/targets.yaml','encoding':'base64','size':len(raw),
                            'content':base64.b64encode(raw).decode(),'sha':observed['catalogBlobSha']}
                raise AssertionError(path)
        pre=GitHubAdapter(PreAPI(),owner=pub_fixture.OWNER,repositories=['fortis-approvals'],
                            receipt_store=self.root/'pre.sqlite')
        discovery=NativeMergeDiscovery(pre,repository=repo,read_guard=lambda *_:True,
                        branch_guard=lambda *_:True,project=projector)
        p=discovery('agent',repo)[0]
        same,material=discovery.review('agent',p)
        self.assertEqual(p,same)
        with self.assertRaises(Stale):
            discovery.review('agent',{**p,'bodyDigest':'f'*64})
        self.assertEqual(p['ciDigest'],sc.digest(material['ci']))
        self.assertEqual(p['targets'][0]['subject']['repository'],repo)
        self.assertEqual(p['expectedSourceRevision'],1)
        self.assertEqual(material['ci']['validatorRevision'],self.pin)
        self.assertEqual(len(material['ci']['checks']),3)
        parent=str(uuid.uuid4());exp=lc.merge_expansion(parent,p);step=exp['steps'][0]
        ctx=StepContext('agent',parent,'a'*64,'v1','owner','scope',exp['definitionDigest'],
                        'b'*64,step['stepId'],0,step['operation'],sc.canonical(step['params']))
        retained={'stepId':ctx.step_id,'material':material,'materialDigest':sc.digest(material)}
        merge=self.git.text(['-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
              'commit-tree',p['treeSha'],'-p',self.base,'-p',self.head,'-m','Fixture merge'],cwd=self.source)
        class PostAPI:
            def __init__(self):self.body=observed['body'];self.parents=[p['baseSha'],p['headSha']];self.main=merge;self.calls=0
            def request(self,method,path,**kw):
                assert method=='GET';self.calls+=1
                if path.endswith('/pulls/7'):
                    return {**api.pr(),'state':'closed','merged':True,'merge_commit_sha':merge,'body':self.body}
                if path.endswith('/branches/main'):
                    return {'name':'main','commit':{'sha':self.main}}
                if path.endswith('/git/commits/'+merge):
                    return {'sha':merge,'tree':{'sha':p['treeSha']},'parents':[{'sha':v} for v in self.parents]}
                raise AssertionError(path)
        post=PostAPI()
        native=GitHubAdapter(post,owner=pub_fixture.OWNER,repositories=['fortis-approvals'],
                            receipt_store=self.root/'merge.sqlite')
        reader=NativeMergeReceiptReader(native,source_repository=self.source,state_root=self.state,
                                        read_guard=lambda *_:True)
        self.assertIsNone(reader.lookup(ctx,retained))
        self.assertEqual(post.calls,0)
        # Fixture only: simulate the original provider acknowledgement,
        # not a new receipt reconstructed from the visible merged PR.
        native._save_receipt(ctx.step_id,{'requestId':ctx.step_id,'operation':'merge_pull_request',
                  'repository':'fortis-approvals','number':7,'merged':True,'sha':merge})
        receipt=reader.lookup(ctx,retained)
        self.assertEqual(receipt['observation']['parents'],[self.base,self.head])
        self.assertEqual(receipt['observation']['mergeSha'],merge)
        self.assertEqual(reader.lookup(ctx,retained),receipt)
        post.main='f'*40
        with self.assertRaises(Denied):reader.lookup(ctx,retained)
        post.main=merge;post.parents=[self.head,self.base]
        with self.assertRaises(Denied):reader.lookup(ctx,retained)

    def test_prepared_transition_replays_real_bundle_and_commits_once(self):
        self._prepared_transition_replays_real_bundle_and_commits_once()

    def test_four_edge_production_accounting(self):
        self._prepared_transition_replays_real_bundle_and_commits_once(rebind=True)

    def test_postmerge_production_accounting(self):
        self._prepared_transition_replays_real_bundle_and_commits_once(rebind=True,postmerge=1)

    def test_postmerge_two_suffix_edges(self):
        self._prepared_transition_replays_real_bundle_and_commits_once(rebind=True,postmerge=2)

    def test_postmerge_three_suffix_edges(self):
        self._prepared_transition_replays_real_bundle_and_commits_once(rebind=True,postmerge=3)

    def test_postmerge_four_suffix_edges_with_live_readers(self):
        self._prepared_transition_replays_real_bundle_and_commits_once(rebind=True,postmerge=4)

    def _prepared_transition_replays_real_bundle_and_commits_once(self, *, rebind=False,postmerge=0):
        from contextlib import ExitStack
        from unittest.mock import patch
        from fortis_approvals.registry import owner_functional_v1_bootstrap as boot
        from fortis_approvals.registry import local_candidate_read_service as entry
        from fortis_approvals.registry import protected_transition as protected
        from fortis_approvals.registry.transition_preservation import legacy_prefix_witness
        from fortis_approvals.registry.release_event_journal import ReleaseEventJournal
        from fortis_approvals.integrations.registry_contracts import transition_contract as tc
        from fortis_approvals.integrations.registry_contracts import source_lineage_contract as lc
        from fortis_approvals.tests.test_registry_transition_contract import manifest as fixture_manifest

        # This integrated fixture exercises an image deployment, including
        # the recovery-specific paired image-rebuild requirement. Other
        # tests retain the config-only fixture from setUp.
        self.catalog['buildUnits']=[{'id':'app-image','artifactType':'docker-image',
                                    'recipe':'src.py','inputs':['src.py']}]
        self.catalog['targets'][0].pop('inputs')
        self.catalog['targets'][0]['buildUnit']='app-image'
        if rebind:
            # Exercise the actual paired-subject predicate with two test
            # catalog components. The single-app fixture stays unchanged.
            import copy
            targets=(('fortis-gateway','production'),('fortis-registry-pilot','non-production'))
            template=self.catalog['targets'][0]
            self.catalog['targets']=[]
            for target,environment in targets:
                row=copy.deepcopy(template)
                row['id']=target;row['deployment']['environments']=[environment]
                self.catalog['targets'].append(row)
            self.binding={'bindings':[{'targetId':target,'environment':environment,'componentId':target}
                                      for target,environment in targets],
                          'components':[{'id':target,'resources':[target+'-state'],'requires':[]}
                                        for target,_ in targets]}
            self.verifier.binding=sc.canonical(self.binding)
            self.impact['releaseImpact']['targets']=[{'id':target,'actions':['image-rebuild']} for target,_ in targets]
        self.catalog_text=json.dumps(self.catalog)
        (self.source/'release/targets.yaml').write_text(self.catalog_text)
        self.base=self.commit(self.source)
        (self.source/'src.py').write_text('raise RuntimeError("image fixture must not execute")\n')
        self.head=self.commit(self.source)
        self.impact['releaseImpact']['targets'][0]['actions']=['image-rebuild']
        self.observed=self.observation()
        baseline = self.base
        base_tree = self.git.text(['rev-parse', baseline+'^{tree}'], cwd=self.source)
        head_tree = self.observed['treeSha']

        def commit(tree, parents, label):
            args = ['-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                    'commit-tree',tree]
            for parent in parents:
                args += ['-p',parent]
            return self.git.text([*args,'-m',label],cwd=self.source)

        merges, base = [], baseline
        for number in range(256,287):
            task = commit(base_tree,[base],f'task {number}')
            base = commit(base_tree,[base,task],f'merge {number}')
            merges.append({'number':number,'headSha':task,'mergeSha':base,'impact':{}})
        head = commit(head_tree,[base],'successor')
        merge = commit(head_tree,[base,head],'deliver successor')
        self.git.run(['branch','transfer',merge],cwd=self.source)
        bundle_path=self.root/'transition.bundle'
        self.git.run(['bundle','create',bundle_path,'refs/heads/transfer'],cwd=self.source)
        bundle=bundle_path.read_bytes()
        gap={'disposition':'OWNER_REVIEWED_POST_285_CAPTURE_GAP','merges':merges}
        catalog_sha=self.observed['catalogSha256']
        authority='d'*64
        config_root=self.root/'owner-config'
        config_root.mkdir(mode=0o700)
        validator_mount=self.root/'validator-mount'
        validator_mount.mkdir(mode=0o700)
        self.git.run(['clone','--bare',self.code,validator_mount/'validator.git'],cwd=self.root,protocols='file')
        self.verifier.repository=tc.REPOSITORY
        profile=from_resolved_catalog(self.catalog,_resolved(self.binding,self.catalog),
            repository=tc.REPOSITORY,catalog_sha256=catalog_sha,build_pins={})
        profile_pin=sc.digest(profile)
        self.verifier.profile_digest=profile_pin
        observed={**self.observed,'repository':tc.REPOSITORY,'number':287,'baseSha':base,'headSha':head}
        impact=self.verifier.verify(observed)
        ci={k:observed[k] for k in ('repository','number','baseSha','headSha')}
        runs, checks = [], []
        for workflow in WORKFLOWS:
            run_id = len(runs)+1
            jobs = []
            for name in workflow.jobs:
                ident=len(checks)+1
                jobs.append({'id':ident,'name':name,'status':'completed','conclusion':'success'})
                checks.append({'name':name,'checkRunId':ident,'runId':run_id,'attempt':1,
                               'workflowId':workflow.ident,'headSha':head,'conclusion':'success'})
            runs.append({'workflowPath':workflow.path,'workflowSha256':workflow.sha256,
                         'runId':run_id,'attempt':1,'workflowId':workflow.ident,'jobs':jobs})
        ci.update(schemaVersion=1,policyDigest='a'*64,rulesDigest='b'*64,compositionDigest='c'*64,
                  runs=runs,checks=checks,validatorRevision=self.pin,validatedImpactDigest=sc.digest(impact))
        proposal={k:observed[k] for k in ('repository','number','baseSha','headSha','treeSha',
                  'catalogSha256','bodyDigest','impactDigest','pathsDigest')}
        proposal.update({k:impact[k] for k in ('profileDigest','classification','targets','dependencies')},
                        expectedSourceRevision=0,ciDigest=sc.digest(ci),dependencyDigest=sc.digest([]))

        with ExitStack() as contexts:
            def fixture(module,attr,value):
                contexts.enter_context(patch.object(module,attr,value))
            for module,attr,value in ((lc,'BASELINE',baseline),(lc,'FINAL_GAP',merges[-1]),
                (tc,'BASE_SHA',base),(tc,'BASE_CATALOG',catalog_sha),(tc,'GAP_PREFIX',sc.digest(merges[:-1])),
                (protected,'VALIDATOR_MOUNT',validator_mount),(protected,'_check_owner_readonly_mount',lambda _:None),
                (boot,'_runtime_confinement',lambda:None),(entry,'_readonly_owner_runtime',lambda _:config_root),
                (boot.os,'getgroups',lambda:[])):
                fixture(module,attr,value)
            manifest=fixture_manifest()
            manifest['old']['historicalGapDigest']=sc.digest(gap)
            manifest['pr'].update({k:proposal[k] for k in ('number','baseSha','headSha','treeSha',
                                   'bodyDigest','impactDigest','pathsDigest','ciDigest')})
            manifest['successor'].update(catalogSha256=catalog_sha,validatorRevision=self.pin,
                                         actionRevision='8b82564728c55807c57d1c9e1f0f974ea14fd6d6')
            scope={'repository':tc.REPOSITORY,'enrollmentId':manifest['transitionId'],
                   'baselineSha':baseline,'baselineDigest':'a'*64,'catalogSha256':catalog_sha,
                   'bindingDigest':'b'*64,'policyReferenceDigest':'c'*64}
            state_path=self.state/'registry.sqlite'
            config_path=config_root/'profile.json'
            socket_path=self.root/'socket'/'reader.sock'
            for attr,value in (('STATE_PATH',state_path),('CONFIG_PATH',config_path),('SOCKET_PATH',socket_path)):
                fixture(boot,attr,value)
            instance=manifest['old']['registry']['instanceId']
            original=boot.FunctionalV1CandidateJournal.initialize(self.root/'original.sqlite',
                instance_id=instance,scope=scope,plan_reader=boot._disabled)
            shutil.copy2(original.path,state_path)
            before=original.path.read_bytes()
            witness=legacy_prefix_witness(original)
            manifest['old']['registry']=witness
            manifest_pin=sc.digest(manifest)
            post={k:proposal[k] for k in ('repository','number','headSha','treeSha','catalogSha256',
                                         'bodyDigest','impactDigest','pathsDigest','ciDigest')}
            post.update(mergeSha=merge,mainSha=merge,parents=[base,head])
            envelope={'manifest':manifest,'oldState':manifest['old'],'gap':gap,
                      'gapObservation':{'baseSha':baseline,'endSha':base,'gapDigest':sc.digest(gap)},
                      'proposal':proposal,'observation':post,'ci':ci,'body':observed['body'],
                      'bundleSha256':sha(bundle)}
            pins={'legacyWitness':witness,'transitionDigest':manifest_pin,
                  'legacyProfileDigest':profile_pin,'successorProfileDigest':profile_pin,
                  'generation':'a'*64,'internalActor':'internal','peerKeyDigest':sha(b'p'*32),
                  'frameKeyDigest':sha(b'f'*32),'readGrants':[{'actor':'agent-1',
                  'operation':'get_component','subject':profile['subjects'][0]['subject']}]}
            cfg={'schemaVersion':3,'instanceId':instance,'scope':scope,'registryStatePath':str(state_path),
                 'socketPath':str(socket_path),'readerUid':10001,'readerGid':10001,'semantic':pins,
                 'sourceWrite':{'policyAuthorityDigest':authority,'validatorRevision':self.pin,
                                'impactBinding':self.binding,'buildPins':{},'ownerActor':'owner',
                                'ownerName':'owner','target':'app','interlockDigest':'b'*64}}

            def write(name, data):
                target=config_root/name
                target.write_bytes(data if isinstance(data,bytes) else sc.canonical(data).encode())
                target.chmod(0o600)
                return sha(target.read_bytes())

            profile_file_sha=write('profile.json',cfg)
            evidence_sha=write('transition-evidence.json',envelope)
            write('transition-main.bundle',bundle)
            write('successor-release-profile.json',profile)
            write('semantic-peer.key',b'p'*32)
            write('semantic-frame.key',b'f'*32)

            def prepare(evidence=evidence_sha):
                return boot.prepare_successor(profile_file_sha,transition_evidence_sha256=evidence,
                                              source_sha=merge)

            with self.assertRaisesRegex(Denied,'SOURCE_TRANSITION_EVIDENCE_PIN_CHANGED'):
                prepare('0'*64)
            alternate=sc.loads_strict(sc.canonical(profile))
            alternate['subjects'][0]['resources']=['remapped-state']
            pins['legacyProfileDigest']=write('legacy-release-profile.json',alternate)
            profile_file_sha=write('profile.json',cfg)
            with self.assertRaisesRegex(Denied,'SOURCE_PROFILE_REMAP_REQUIRED'):
                prepare()
            self.assertEqual(state_path.read_bytes(),before)
            pins['legacyProfileDigest']=write('legacy-release-profile.json',profile)
            profile_file_sha=write('profile.json',cfg)

            receipt=prepare()
            self.assertFalse(receipt['sourceTransitionPending'])
            accepted=receipt['sourceTransitionReceipt']
            self.assertEqual(accepted['operationId'],manifest['transitionId'])
            self.assertEqual(accepted['sourceCursor'],merge)
            self.assertFalse(accepted['deploymentAuthorized'])
            self.assertEqual(original.path.read_bytes(),before)
            store=ReleaseEventJournal(state_path,instance_id=instance,scope=scope,
                expected_legacy=witness,transition_digest=manifest_pin)
            domain=protected.staged_domain(store,config_root,pins)
            self.assertEqual(domain.source_operation(manifest['transitionId']),accepted)
            state=next(iter(domain.snapshot()['states'].values()))
            self.assertEqual(state['desired']['provenance'],'REVIEWED_TRANSITION')
            self.assertIsNone(state['installed'])

            # The normal writer entry point opens that exact migrated DB.
            from fortis_approvals.tests.test_semantic_wire import read_service_via_entrypoint
            from fortis_approvals.registry import protected_source_write as writer
            fixture(writer.ProtectedSourceWrite,'_check_source',lambda *_:None)
            fixture(writer,'read_owner_interlock',lambda **_:{'phase':'NORMAL'})
            fixture(writer,'InterlockReservations',Mock)
            selected=read_service_via_entrypoint(config_path,readonly=False,expected_profile=profile_file_sha)
            self.assertEqual(selected.frames.service.domain.source_operation(manifest['transitionId']),accepted)
            self.assertEqual(selected.frames.service.domain.snapshot()['sourceCursor'],merge)
            with self.assertRaises(Denied):
                prepare()
            self.assertEqual(domain.source_operation(manifest['transitionId']),accepted)

            # The repair uses a new real Git merge with the exact staged
            # transition as first parent. The retained source event stays intact.
            from copy import deepcopy
            from fortis_approvals.registry import source_event_journal as source_events
            fixture(source_events, '_DELIVERY_287', merge)
            (self.source/'src.py').write_text('raise RuntimeError("repair code must not execute")\n')
            self.git.run(['add','src.py'], cwd=self.source)
            repair_tree = self.git.text(['write-tree'], cwd=self.source)
            repair_head = commit(repair_tree, [merge], 'repair head')
            repair_merge = commit(repair_tree, [merge,repair_head], 'repair merge')
            observed_repair = {**observed,'number':288,'baseSha':merge,'headSha':repair_head,
                               'treeSha':repair_tree}
            repair_impact = self.verifier.verify(observed_repair)
            repair_ci = {**deepcopy(ci),'number':288,'baseSha':merge,'headSha':repair_head,
                         'validatedImpactDigest':sc.digest(repair_impact)}
            for check in repair_ci['checks']:
                check.update(headSha=repair_head,appId=15368,appSlug='github-actions')
            repair_proposal = {**proposal,'number':288,'baseSha':merge,'headSha':repair_head,
                               'treeSha':repair_tree,'expectedSourceRevision':1,
                               'ciDigest':sc.digest(repair_ci)}
            repair_post = {**post,'number':288,'headSha':repair_head,'treeSha':repair_tree,
                           'mergeSha':repair_merge,'mainSha':repair_merge,'parents':[merge,repair_head],
                           'ciDigest':repair_proposal['ciDigest']}

            def repair_bundle(merge_sha, material='delivery-repair'):
                self.git.run(['branch','-f','transfer',merge_sha],cwd=self.source)
                self.git.run(['bundle','create',bundle_path,'refs/heads/transfer'],cwd=self.source)
                return write(material+'-main.bundle',bundle_path.read_bytes())

            repair_evidence = {'predecessorReceipt':accepted,'proposal':repair_proposal,
                               'observation':repair_post,'ci':repair_ci,'body':observed_repair['body'],
                               'bundleSha256':repair_bundle(repair_merge)}

            def repair(evidence, source=repair_merge):
                pin = write('delivery-repair-evidence.json',evidence)
                return boot.account_delivery_repair(profile_file_sha,repair_evidence_sha256=pin,source_sha=source)

            before_repair = state_path.read_bytes()
            wrong_predecessor = {**repair_evidence,'predecessorReceipt':{**accepted,'eventDigest':'0'*64}}
            with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_PREDECESSOR'):
                repair(wrong_predecessor)
            wrong_ci = deepcopy(repair_evidence)
            wrong_ci['ci']['checks'][0]['appId'] = 1
            wrong_pin = sc.digest(wrong_ci['ci'])
            wrong_ci['proposal']['ciDigest'] = wrong_ci['observation']['ciDigest'] = wrong_pin
            with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_CI_CHANGED'):
                repair(wrong_ci)
            bad_merge = commit(repair_tree,[base,repair_head],'skipped transition')
            bad_ancestry = {**repair_evidence,
                'observation':{**repair_post,'mergeSha':bad_merge,'mainSha':bad_merge},
                'bundleSha256':repair_bundle(bad_merge)}
            with self.assertRaisesRegex(Denied,'SUCCESSOR_MERGE_GIT_OBJECT_CHANGED'):
                repair(bad_ancestry,bad_merge)
            self.assertEqual(state_path.read_bytes(),before_repair)
            self.assertEqual(repair_bundle(repair_merge),repair_evidence['bundleSha256'])

            result = repair(repair_evidence)
            self.assertEqual(result['predecessorReceipt'],accepted)
            self.assertEqual(result['legacyPrefixDigest'],witness['prefixDigest'])
            self.assertFalse(result['admissionAllowed'])
            source_receipt = result['sourceRepairReceipt']
            self.assertEqual(source_receipt['kind'],'DELIVERY_REPAIR')
            self.assertEqual(source_receipt['sourceRevision'],2)
            self.assertEqual(source_receipt['sourceCursor'],repair_merge)
            self.assertFalse(source_receipt['deploymentAuthorized'])
            after_repair = state_path.read_bytes()
            self.assertEqual(repair(repair_evidence),result)
            self.assertEqual(state_path.read_bytes(),after_repair)

            reopened = read_service_via_entrypoint(config_path,readonly=False,expected_profile=profile_file_sha)
            view = reopened.frames.service.domain.snapshot()
            self.assertEqual(view['sourceCursor'],repair_merge)
            self.assertEqual(view['sourceOperations'][accepted['operationId']][1],accepted)
            req, saved, _ = view['sourceOperations'][source_receipt['operationId']]
            self.assertEqual(saved,source_receipt)
            with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_OFFLINE_REQUIRED'):
                reopened.frames.service.domain.register_source(req)
            state = next(iter(view['states'].values()))
            self.assertEqual(state['desired']['provenance'],'REVIEWED_DELIVERY_REPAIR')
            self.assertIsNone(state['installed'])
            self.assertEqual(original.path.read_bytes(),before)
            running_domain = reopened.frames.service.domain
            with self.assertRaisesRegex(Stale,'SOURCE_PREVIEW_STALE'):
                running_domain.source_preflight(repair_proposal)
            next_pr = {**repair_proposal,'number':289,'baseSha':repair_merge,
                       'expectedSourceRevision':2}
            self.assertEqual(running_domain.source_preflight(next_pr)['sourceCursor'],repair_merge)

            # The next correction is prepared on an inactive separate
            # copy. Keep the revision-two source readable for Return until
            # activation, without exposing the new receipt as accepted.
            frozen_state = state_path
            frozen_config = config_root
            frozen_files = {p.name:p.read_bytes() for p in frozen_config.iterdir()}
            frozen_view = running_domain.snapshot()
            state_path = self.state/'corrective'/'registry.sqlite'
            state_path.parent.mkdir(mode=0o700)
            shutil.copy2(frozen_state,state_path)
            config_root=self.root/'corrective-config'
            shutil.copytree(frozen_config,config_root)
            config_path=config_root/'profile.json'
            cfg={**cfg,'registryStatePath':str(state_path)}
            profile_file_sha=write('profile.json',cfg)
            fixture(boot,'STATE_PATH',state_path)
            fixture(boot,'CONFIG_PATH',config_path)
            self.assertEqual(state_path.read_bytes(),after_repair)
            fixture(source_events, '_DELIVERY_288', repair_merge)
            fixture(source_events, '_DELIVERY_288_EVENT', source_receipt['eventDigest'])
            (self.source/'src.py').write_text('raise RuntimeError("restart repair fixture")\n')
            self.git.run(['add','src.py'],cwd=self.source)
            next_tree=self.git.text(['write-tree'],cwd=self.source)
            next_head=commit(next_tree,[repair_merge],'restart repair head')
            next_merge=commit(next_tree,[repair_merge,next_head],'restart repair merge')
            next_observed={**observed_repair,'number':289,'baseSha':repair_merge,
                           'headSha':next_head,'treeSha':next_tree}
            next_impact=self.verifier.verify(next_observed)
            next_ci={**deepcopy(repair_ci),'number':289,'baseSha':repair_merge,
                     'headSha':next_head,'validatedImpactDigest':sc.digest(next_impact)}
            for check in next_ci['checks']:
                check['headSha']=next_head
            next_proposal={**repair_proposal,'number':289,'baseSha':repair_merge,
                           'headSha':next_head,'treeSha':next_tree,'expectedSourceRevision':2,
                           'ciDigest':sc.digest(next_ci)}
            next_post={**repair_post,'number':289,'headSha':next_head,'treeSha':next_tree,
                       'mergeSha':next_merge,'mainSha':next_merge,'parents':[repair_merge,next_head],
                       'ciDigest':next_proposal['ciDigest']}
            next_evidence={'predecessorReceipt':source_receipt,'proposal':next_proposal,
                           'observation':next_post,'ci':next_ci,'body':next_observed['body'],
                           'bundleSha256':repair_bundle(next_merge,'delivery-repair-2')}

            def second_repair(evidence=next_evidence, revision=2):
                pin=write('delivery-repair-2-evidence.json',evidence)
                return boot.account_delivery_repair(profile_file_sha,repair_evidence_sha256=pin,
                    source_sha=next_merge,predecessor_revision=revision)

            with patch.object(source_events,'_DELIVERY_288_EVENT','0'*64):
                with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_PREDECESSOR'):
                    second_repair()
            with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_SCOPE'):
                second_repair(revision=3)
            with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_PREDECESSOR'):
                second_repair({**next_evidence,'predecessorReceipt':accepted})
            old_material=(config_root/'delivery-repair-evidence.json').read_bytes()
            write('delivery-repair-evidence.json',b'{}')
            with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_ORIGINAL_EVIDENCE_CHANGED'):
                second_repair()
            write('delivery-repair-evidence.json',old_material)
            self.assertEqual(state_path.read_bytes(),after_repair)

            second_result=second_repair()
            third=second_result['sourceRepairReceipt']
            self.assertEqual(second_result['predecessorReceipt'],source_receipt)
            self.assertEqual(third['sourceRevision'],3)
            self.assertEqual(third['sourceCursor'],next_merge)
            self.assertFalse(third['deploymentAuthorized'])
            after_second=state_path.read_bytes()
            self.assertEqual(second_repair(),second_result)
            self.assertEqual(state_path.read_bytes(),after_second)
            self.assertEqual((config_root/'delivery-repair-evidence.json').read_bytes(),old_material)
            final_view=read_service_via_entrypoint(
                config_path,readonly=False,expected_profile=profile_file_sha).frames.service.domain.snapshot()
            self.assertEqual(final_view['sourceCursor'],next_merge)
            for original_receipt in (accepted,source_receipt,third):
                self.assertEqual(final_view['sourceOperations'][original_receipt['operationId']][1],
                                 original_receipt)
            with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_STAGED_STATE_CHANGED'):
                repair(repair_evidence)
            self.assertEqual(state_path.read_bytes(),after_second)
            self.assertIsNone(next(iter(final_view['states'].values()))['installed'])
            # Even after target preparation, the original source and its
            # two receipts remain unchanged and independently readable.
            self.assertEqual(frozen_state.read_bytes(),after_repair)
            self.assertEqual({p.name:p.read_bytes() for p in frozen_config.iterdir()},frozen_files)
            self.assertEqual(running_domain.snapshot(),frozen_view)
            self.assertEqual(frozen_view['sourceRevision'],2)
            self.assertNotIn(third['operationId'],frozen_view['sourceOperations'])
            source_checkpoint=protected.corrective_checkpoint(running_domain,
                expected_revision=2,expected_source_sha=repair_merge)
            target_checkpoint=protected.corrective_checkpoint(
                read_service_via_entrypoint(config_path,readonly=False,
                    expected_profile=profile_file_sha).frames.service.domain,
                expected_revision=3,expected_source_sha=next_merge)
            self.assertEqual(protected.verify_corrective_pair(source_checkpoint,target_checkpoint,
                expected_source_sha=next_merge),{'source':source_checkpoint,'target':target_checkpoint})
            # Simulate the stopped-source RO mount. Real SQLite scratch
            # replay must include committed WAL and leave original files
            # byte-identical; the host mount guard is substituted here only.
            import sqlite3
            from contextlib import closing
            from fortis_approvals.registry.release_event_journal import ReleaseEventJournal
            wal_dir=self.root/'frozen-wal-fixture'
            wal_dir.mkdir(mode=0o700)
            wal_state=wal_dir/frozen_state.name
            shutil.copy2(frozen_state,wal_state)
            old_store=running_domain.store
            wal_store=ReleaseEventJournal(wal_state,instance_id=old_store.instance_id,
                scope=old_store.scope,expected_legacy=old_store.expected_legacy,
                transition_digest=old_store.transition_digest)
            with closing(sqlite3.connect(wal_state)) as db:
                db.execute('PRAGMA wal_autocheckpoint=0')
                db.execute('PRAGMA user_version=4')
                db.commit()
                wal=Path(str(wal_state)+'-wal')
                self.assertGreater(wal.stat().st_size,32)
                original={p.name:p.read_bytes() for p in wal_dir.iterdir()}
                with patch.object(protected,'_check_owner_readonly_mount'):
                    self.assertEqual(protected.frozen_corrective_checkpoint(
                        wal_store,frozen_config,
                        sc.loads_strict((frozen_config/'profile.json').read_bytes())['semantic'],
                        expected_revision=2,expected_source_sha=repair_merge),source_checkpoint)
                self.assertEqual({p.name:p.read_bytes() for p in wal_dir.iterdir()},original)
                # Real stage helper copies the committed snapshot to a
                # distinct empty target and verifies the exact source receipt.
                target_root=self.root/'corrective-copy-fixture'
                target_root.mkdir(mode=0o700)
                with (patch.object(protected,'_check_owner_readonly_mount'),
                      patch('fortis_approvals.r7_registry_reader_mount._exact_mountinfo',return_value=True)):
                    self.assertEqual(protected.stage_corrective_registry(
                        wal_store,frozen_config,
                        sc.loads_strict((frozen_config/'profile.json').read_bytes())['semantic'],
                        target=target_root/wal_state.name,expected_checkpoint=source_checkpoint),
                        source_checkpoint)
                    with self.assertRaisesRegex(Denied,'SOURCE_CORRECTIVE_TARGET_NOT_FRESH'):
                        protected.stage_corrective_registry(wal_store,frozen_config,
                            sc.loads_strict((frozen_config/'profile.json').read_bytes())['semantic'],
                            target=target_root/wal_state.name,expected_checkpoint=source_checkpoint)
                self.assertEqual({p.name:p.read_bytes() for p in wal_dir.iterdir()},original)

            with self.assertRaisesRegex(Denied,'SOURCE_CORRECTIVE_STATE_CHANGED'):
                protected.corrective_checkpoint(running_domain,expected_revision=3,
                                                 expected_source_sha=next_merge)
            with self.assertRaisesRegex(Denied,'SOURCE_CORRECTIVE_PAIR_CHANGED'):
                protected.verify_corrective_pair(source_checkpoint,
                    {**target_checkpoint,'sourcePrefixDigest':'0'*64},expected_source_sha=next_merge)
            with self.assertRaisesRegex(Denied,'SOURCE_CORRECTIVE_PAIR_CHANGED'):
                protected.verify_corrective_pair(source_checkpoint,target_checkpoint,
                                                 expected_source_sha=repair_merge)
            self.assertEqual(frozen_state.read_bytes(),after_repair)
            self.assertEqual(state_path.read_bytes(),after_second)
            # The earlier regular readback can leave empty SQLite sidecars.
            # Exact offline accounting retry closes them via SQLite, never
            # by unlinking the journal. This is the actual preview boundary.
            self.assertEqual(second_repair(),second_result)
            self.assertEqual(state_path.read_bytes(),after_second)
            # Preview uses the actual entrypoint and the same sealed profile,
            # but physically read-only state and no mutable frame admission.
            with self.assertRaisesRegex(Denied,'REGISTRY_SEMANTIC_READONLY_STATE_REQUIRED'):
                read_service_via_entrypoint(config_path,readonly=False,expected_profile=profile_file_sha,
                                            corrective_preview_sha=next_merge)
            with self.assertRaisesRegex(Denied,'SOURCE_CORRECTIVE_STATE_CHANGED'):
                read_service_via_entrypoint(config_path,readonly=True,expected_profile=profile_file_sha,
                                            corrective_preview_sha=repair_merge)
            # A stale/uncheckpointed sidecar must not be silently ignored
            # by immutable SQLite. Exercise the exact negative before reopen.
            side=Path(str(state_path)+'-wal')
            self.assertFalse(side.exists())
            side.write_bytes(b'fixture')
            side.chmod(0o600)
            try:
                with self.assertRaisesRegex(Denied,'REGISTRY_CORRECTIVE_PREVIEW_UNCHECKPOINTED'):
                    read_service_via_entrypoint(config_path,readonly=True,expected_profile=profile_file_sha,
                                                corrective_preview_sha=next_merge)
            finally:
                side.unlink()
            preview=read_service_via_entrypoint(config_path,readonly=True,expected_profile=profile_file_sha,
                                                corrective_preview_sha=next_merge)
            with self.assertRaisesRegex(Denied,'REGISTRY_CORRECTIVE_PREVIEW_READ_ONLY'):
                preview.frames.store._db()
            self.assertIsNone(preview.frames.source_authorize)
            self.assertIsNone(preview.frames.source_reservation)
            self.assertIsNotNone(preview.frames.source_delivery)
            actor=preview.frames.internal_actor
            from fortis_approvals.integrations.registry_contracts import semantic_wire as wire
            import uuid
            def signed(action,body):
                pins=preview.frames.pins
                request=wire.request({'schemaVersion':2,'requestId':str(uuid.uuid4()),
                    'instanceId':pins['instance'],'scopeDigest':pins['scope'],
                    'generation':pins['generation'],'actor':actor,'action':action,'body':body},**pins)
                frame=wire.seal(preview.frames.key,request)
                # Same host mount substitution used at preview entrypoint;
                # the database itself opens through real immutable SQLite.
                with patch('fortis_approvals.r7_registry_reader_mount._check_owner_readonly_mount'):
                    return wire.open_reply(preview.frames.key,request,preview.frames.dispatch(frame))
            self.assertEqual(signed('HOLD_SNAPSHOT',{})['snapshotRevision'],3)
            for op in ('WRITE','BEGIN_GROUP','SOURCE_REGISTER','SOURCE_REGISTER_EXTERNAL','SOURCE_PREFLIGHT','READ'):
                self.assertFalse(preview.frames.authorize(actor,op,{}))
                self.assertFalse(preview.frames.authorize('owner-actor',op,{}))
            with self.assertRaisesRegex(Denied,'SEMANTIC_WIRE_SCOPE_DENIED'):
                signed('SOURCE_PREFLIGHT',{'proposal':next_proposal})
            self.assertEqual(state_path.read_bytes(),after_second)

            # A separately reviewed bootstrap is not a third repair. Use
            # the real Git/CI/SQLite fixture with synthetic owner proof pins.
            # Patch only the exact historical edge constants for this repo.
            fixture(source_events,'_BOOTSTRAP_BASE',next_merge)
            fixture(source_events,'_BOOTSTRAP_EVENT',third['eventDigest'])
            incumbent_path,incumbent_config=state_path,config_root
            incumbent_files={p.name:p.read_bytes() for p in config_root.iterdir()}
            fixture(boot,'_BOOTSTRAP_INCUMBENT_PROFILE',sha(incumbent_files['profile.json']))
            fixture(boot,'_BOOTSTRAP_INCUMBENT_CONFIG',incumbent_config/'profile.json')
            fixture(boot,'_BOOTSTRAP_INCUMBENT_STATE',incumbent_path)
            fixture(boot,'_BOOTSTRAP_INSTALLED_STATE',incumbent_path)
            incumbent_store=ReleaseEventJournal(incumbent_path,instance_id=instance,scope=scope,
                expected_legacy=witness,transition_digest=manifest_pin)
            prefix=protected.bootstrap_prefix(final_view,incumbent_store)
            state_path=self.state/'bootstrap-clone'/'registry.sqlite'
            state_path.parent.mkdir(mode=0o700)
            with (patch.object(protected,'_check_owner_readonly_mount'),
                  patch('fortis_approvals.r7_registry_reader_mount._exact_mountinfo',return_value=True)):
                with self.assertRaisesRegex(Denied,'SOURCE_CORRECTIVE_STAGE_SOURCE_CHANGED'):
                    protected.stage_bootstrap_registry(incumbent_store,incumbent_config,pins,
                        target=state_path,expected_prefix={**prefix,'sourcePrefixDigest':'0'*64})
                self.assertFalse(state_path.exists())
                self.assertEqual(protected.stage_bootstrap_registry(incumbent_store,incumbent_config,pins,
                    target=state_path,expected_prefix=prefix),prefix)
                with self.assertRaisesRegex(Denied,'SOURCE_CORRECTIVE_TARGET_NOT_FRESH'):
                    protected.stage_bootstrap_registry(incumbent_store,incumbent_config,pins,
                        target=state_path,expected_prefix=prefix)
            config_root=self.root/'bootstrap-config'
            shutil.copytree(incumbent_config,config_root)
            config_path=config_root/'profile.json'
            cfg={**cfg,'registryStatePath':str(state_path)}
            profile_file_sha=write('profile.json',cfg)
            fixture(boot,'STATE_PATH',state_path)
            fixture(boot,'CONFIG_PATH',config_path)
            (self.source/'src.py').write_text('raise RuntimeError("bootstrap code must not execute")\n')
            self.git.run(['add','src.py'],cwd=self.source)
            migration_tree=self.git.text(['write-tree'],cwd=self.source)
            migration_head=commit(migration_tree,[next_merge],'bootstrap head')
            migration_merge=commit(migration_tree,[next_merge,migration_head],'bootstrap merge')
            migration_observed={**next_observed,'number':291,'baseSha':next_merge,
                                'headSha':migration_head,'treeSha':migration_tree}
            migration_impact=self.verifier.verify(migration_observed)
            migration_ci={**deepcopy(next_ci),'number':291,'baseSha':next_merge,'headSha':migration_head,
                          'validatedImpactDigest':sc.digest(migration_impact)}
            for check in migration_ci['checks']:check['headSha']=migration_head
            migration_proposal={**next_proposal,'number':291,'baseSha':next_merge,'headSha':migration_head,
                'treeSha':migration_tree,'expectedSourceRevision':3,'ciDigest':sc.digest(migration_ci)}
            migration_post={**next_post,'number':291,'headSha':migration_head,'treeSha':migration_tree,
                'mergeSha':migration_merge,'mainSha':migration_merge,'parents':[next_merge,migration_head],
                'ciDigest':migration_proposal['ciDigest']}
            review={'schemaVersion':1,'prefix':prefix,'proposal':migration_proposal,'authorityDigest':authority,
                    'authorityWitnessDigest':'1'*64,'primaryRecordDigest':'2'*64,'gatewayBackupDigest':'3'*64,
                    'registryBackupDigest':'4'*64}
            def proof_for(content):
                recovery=content['schemaVersion']==2
                return sc.canonical({'schema':'fortis-registry-bootstrap-recovery-v2' if recovery else 'fortis-registry-bootstrap-review-v1',
                    'decision':'ACCOUNT_EXTERNAL_291_AND_APPROVE_SUCCESSOR' if recovery else 'APPROVE_BOOTSTRAP_MERGE','reviewContentDigest':sc.digest(
                        {k:v for k,v in content.items() if k!='ownerReviewProofDigest'}),'reviewedAt':100}).encode()
            proof_raw=proof_for(review)
            review['ownerReviewProofDigest']=sha(proof_raw)
            review_pin=write('bootstrap-review.json',review)
            evidence={'reviewDigest':review_pin,'observation':migration_post,'ci':migration_ci,
                'body':migration_observed['body'],'bundleSha256':repair_bundle(migration_merge,'bootstrap'),'mergedAt':101}
            clone_before=state_path.read_bytes()
            def account(review_value=review,evidence_value=evidence,*,pin=None,source=migration_merge,mount=True,proof=None):
                if proof is None:
                    proof=proof_for(review_value)
                    updated={**review_value,'ownerReviewProofDigest':sha(proof)}
                    if evidence_value['reviewDigest']==sc.digest(review_value):
                        evidence_value={**evidence_value,'reviewDigest':sc.digest(updated)}
                    review_value=updated
                reviewed_pin=write('bootstrap-review.json',review_value)
                evidence_pin=write('bootstrap-evidence.json',evidence_value)
                with patch('fortis_approvals.r7_registry_reader_mount._exact_mountinfo',return_value=mount):
                    return boot.account_bootstrap_migration(profile_file_sha,
                        review_sha256=pin or reviewed_pin,evidence_sha256=evidence_pin,source_sha=source,owner_review_raw=proof)
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_OWNER_REVIEW_CHANGED'):
                account(proof=b'{}')
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_OWNER_REVIEW_ORDER_UNPROVEN'):
                account(evidence_value={**evidence,'mergedAt':100})
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_CLONE_MOUNT_REQUIRED'):
                account(mount=False)
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_EVIDENCE_PIN_CHANGED'):
                account(pin='0'*64)
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_REVIEW_CHANGED'):
                account(evidence_value={**evidence,'reviewDigest':'0'*64})
            for bad,code in (({**review,'prefix':{**prefix,'sourcePrefixDigest':'0'*64}},
                              'SOURCE_BOOTSTRAP_REVIEW_CHANGED'),
                             ({**review,'authorityDigest':'0'*64},'SOURCE_BOOTSTRAP_RUNTIME_PINS_CHANGED')):
                with self.assertRaisesRegex(Denied,code):
                    account(bad,{**evidence,'reviewDigest':sc.digest(bad)})
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_RUNTIME_PINS_CHANGED'):
                account(source=next_merge)
            bad_ci=deepcopy(migration_ci);bad_ci['checks'][0]['appId']=1
            bad_review={**review,'proposal':{**migration_proposal,'ciDigest':sc.digest(bad_ci)}}
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_CI_CHANGED'):
                account(bad_review,{**evidence,'reviewDigest':sc.digest(bad_review),'ci':bad_ci,
                    'observation':{**migration_post,'ciDigest':sc.digest(bad_ci)}})
            bad_merge=commit(migration_tree,[repair_merge,migration_head],'skipped incumbent')
            with self.assertRaisesRegex(Denied,'SUCCESSOR_MERGE_GIT_OBJECT_CHANGED'):
                account(evidence_value={**evidence,'observation':{**migration_post,
                    'mergeSha':bad_merge,'mainSha':bad_merge},
                    'bundleSha256':repair_bundle(bad_merge,'bootstrap')},source=bad_merge)
            self.assertEqual(repair_bundle(migration_merge,'bootstrap'),evidence['bundleSha256'])
            self.assertEqual(state_path.read_bytes(),clone_before)
            self.assertEqual(incumbent_path.read_bytes(),after_second)
            # The actual launcher now stages a fresh clone itself. Keep
            # the negative-case fixture and its SQLite sidecars untouched.
            state_path=self.state/'bootstrap-integrated'/'registry.sqlite'
            state_path.parent.mkdir(mode=0o700)
            cfg={**cfg,'registryStatePath':str(state_path)}
            profile_file_sha=write('profile.json',cfg)
            fixture(boot,'STATE_PATH',state_path)
            self.assertFalse(list(state_path.parent.iterdir()))
            with patch.object(boot,'_BOOTSTRAP_INCUMBENT_PROFILE','0'*64):
                with self.assertRaisesRegex(Denied,'REGISTRY_SUCCESSOR_PROFILE_PIN_CHANGED'):account()
            self.assertFalse(list(state_path.parent.iterdir()))
            migration_result=account()
            migration_receipt=migration_result['sourceMigrationReceipt']
            self.assertEqual(migration_receipt['kind'],source_events.BOOTSTRAP_MIGRATION)
            self.assertEqual(migration_receipt['sourceRevision'],4)
            self.assertEqual(migration_receipt['sourceCursor'],migration_merge)
            self.assertFalse(migration_receipt['deploymentAuthorized'])
            self.assertFalse(migration_result['hostAccepted'])
            self.assertFalse(migration_result['admissionAllowed'])
            clone_after=state_path.read_bytes()
            self.assertEqual(account(),migration_result)
            self.assertEqual(state_path.read_bytes(),clone_after)
            migrated=read_service_via_entrypoint(config_path,readonly=False,expected_profile=profile_file_sha)
            migrated_domain=migrated.frames.service.domain
            migrated_view=migrated_domain.snapshot()
            for old_receipt in (accepted,source_receipt,third):
                self.assertEqual(migrated_view['sourceOperations'][old_receipt['operationId']][1],old_receipt)
            req,saved,_=migrated_view['sourceOperations'][migration_receipt['operationId']]
            self.assertEqual(saved,migration_receipt)
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_OFFLINE_REQUIRED'):
                migrated_domain.register_source(req)
            self.assertEqual(migrated_view['sourceRevision'],4)
            self.assertEqual(migrated_view['sourceCursor'],migration_merge)
            self.assertEqual(migrated_domain.source_preflight({**migration_proposal,'number':292,
                'baseSha':migration_merge,'expectedSourceRevision':4})['sourceCursor'],migration_merge)
            state=next(iter(migrated_view['states'].values()))
            self.assertEqual(state['desired']['provenance'],'REVIEWED_BOOTSTRAP_MIGRATION')
            self.assertIsNone(state['installed'])
            self.assertIsNone(state['activeAttempt'])
            self.assertEqual(incumbent_path.read_bytes(),after_second)
            self.assertEqual({p.name:p.read_bytes() for p in incumbent_config.iterdir()},incumbent_files)
            print('BOOTSTRAP_MIGRATION_LOCAL_PREFIX_AND_READBACK_PASS')

            # Same real Git/validator/SQLite environment, distinct inactive
            # clone. Only actual host mount/owner/paired subject identities
            # are substituted; both merge trees and impacts are rederived.
            fixture(source_events,'_RECOVERY_291',migration_merge)
            fixture(source_events,'_RECOVERY_291_HEAD',migration_head)
            fixture(source_events,'_RECOVERY_291_TREE',migration_tree)
            from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc
            # This Git fixture has one app; the real two-target lifecycle is
            # exercised separately by test_exceptional_pair_and_subsequent_ordinary_lifecycle.
            if not rebind:
                fixture(mc,'paired_subjects',lambda repo:{'fixture':migration_proposal['targets'][0]['subject']})
            def association(p,ci):
                return [{'id':r['runId'],'attempt':r['attempt'],'workflowId':r['workflowId'],
                    'workflowPath':r['workflowPath'],'event':'pull_request','headSha':p['headSha'],
                    'repository':p['repository'],'headRepository':p['repository'],
                    'pullRequests':[{k:p[k] for k in ('number','headSha','baseSha')}],
                    'status':'completed','conclusion':'success'} for r in ci['runs']]
            ext_material={'observation':migration_post,'ci':migration_ci,'body':migration_observed['body'],
                          'association':association(migration_proposal,migration_ci)}
            (self.source/'src.py').write_text('raise RuntimeError("recovery candidate must not execute")\n')
            self.git.run(['add','src.py'],cwd=self.source)
            correction_tree=self.git.text(['write-tree'],cwd=self.source)
            correction_head=commit(correction_tree,[migration_merge],'correction head')
            correction_merge=commit(correction_tree,[migration_merge,correction_head],'correction merge')
            correction_observed={**migration_observed,'number':292,'baseSha':migration_merge,
                                 'headSha':correction_head,'treeSha':correction_tree}
            correction_impact=self.verifier.verify(correction_observed)
            correction_ci={**deepcopy(migration_ci),'number':292,'baseSha':migration_merge,'headSha':correction_head,
                           'validatedImpactDigest':sc.digest(correction_impact)}
            for run in correction_ci['runs']:
                run['runId']+=1000
                for job in run['jobs']:job['id']+=1000
            for check in correction_ci['checks']:
                check['headSha']=correction_head;check['checkRunId']+=1000;check['runId']+=1000
            correction_proposal={**migration_proposal,'number':292,'baseSha':migration_merge,'headSha':correction_head,
                                 'treeSha':correction_tree,'expectedSourceRevision':4}
            assoc=association(correction_proposal,correction_ci)
            for run,row in zip(correction_ci['runs'],assoc):run['association']=row
            correction_proposal['ciDigest']=sc.digest(correction_ci)
            correction_post={**migration_post,'number':292,'headSha':correction_head,'treeSha':correction_tree,
                'mergeSha':correction_merge,'mainSha':correction_merge,'parents':[migration_merge,correction_head],
                'ciDigest':correction_proposal['ciDigest']}
            combined_review={**review,'schemaVersion':2,'reviewInputDigest':'6'*64,'proposal':correction_proposal,'external':{
                'proposal':migration_proposal,'observation':migration_post,'materialDigest':sc.digest(ext_material),
                'mergedAt':80,'preMergeReview':'NOT_PERFORMED','historicalRules':'UNKNOWN','bodyAtMerge':'UNKNOWN'}}
            combined_proof=proof_for(combined_review)
            combined_review['ownerReviewProofDigest']=sha(combined_proof)
            combined_evidence={'reviewDigest':sc.digest(combined_review),'observation':correction_post,'ci':correction_ci,
                'body':correction_observed['body'],'bundleSha256':repair_bundle(correction_merge,'bootstrap'),
                'mergedAt':101,'external':ext_material,'association':assoc}
            state_path=self.state/'recovery-integrated'/'registry.sqlite'
            state_path.parent.mkdir(mode=0o700)
            cfg={**cfg,'registryStatePath':str(state_path)}
            profile_file_sha=write('profile.json',cfg)
            fixture(boot,'STATE_PATH',state_path)
            def recover(r=combined_review,e=combined_evidence):
                return account(r,e,source=correction_merge)
            wrong_review=deepcopy(combined_review);wrong_review['external']['mergedAt']=100
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_OWNER_REVIEW_ORDER_UNPROVEN'):
                recover(wrong_review,{**combined_evidence,'reviewDigest':sc.digest(wrong_review)})
            self.assertFalse(state_path.exists())
            wrong=deepcopy(combined_evidence);wrong['association']=deepcopy(wrong['association']);wrong['association'][0]['pullRequests']=[]
            with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_RECOVERY_CI_ASSOCIATION'):recover(e=wrong)
            with patch.object(protected,'import_source_bundle',wraps=protected.import_source_bundle) as imported:
                recovered=recover()
                self.assertEqual(imported.call_count,1)
            receipts=recovered['sourceRecoveryReceipts']
            self.assertEqual([r['sourceRevision'] for r in receipts],[4,5])
            self.assertEqual([r['kind'] for r in receipts],list(source_events.RECOVERY_KINDS))
            self.assertEqual(recovered['checkpoint']['sourceCursor'],correction_merge)
            self.assertEqual(recovered['sourceMigrationReceipt'],receipts[-1])
            self.assertEqual(recover(),recovered)
            self.assertEqual(incumbent_path.read_bytes(),after_second)
            self.assertEqual({p.name:p.read_bytes() for p in incumbent_config.iterdir()},incumbent_files)
            print('BOOTSTRAP_RECOVERY_TWO_REAL_GIT_EDGES_ATOMIC_SQLITE_PASS')

            # New Review MUST precede the mandatory subsequent sync. The
            # same Git fixture now validates all three actual merge trees
            # and CI/Impact bindings from a single imported bundle.
            from fortis_approvals.integrations.registry_contracts import source_lineage_contract as bc
            from fortis_approvals.extensions import bootstrap_delivery_history as h
            from fortis_approvals.tests.test_bootstrap_delivery_history import HistoryFixture,uid
            import base64
            for name,value in (('BASE_292',migration_merge),('HEAD_292',correction_head),
                ('TREE_292',correction_tree),('MERGE_292',correction_merge)):
                fixture(bc,name,value)
            (self.source/'src.py').write_text('raise RuntimeError("initial CI candidate must not execute")\n')
            self.git.run(['add','src.py'],cwd=self.source)
            initial_tree=self.git.text(['write-tree'],cwd=self.source)
            initial_head=commit(initial_tree,[correction_merge],'initial continuation head')
            (self.source/'src.py').write_text('raise RuntimeError("continuation candidate must not execute")\n')
            self.git.run(['add','src.py'],cwd=self.source)
            final_tree=self.git.text(['write-tree'],cwd=self.source)
            final_head=commit(final_tree,[initial_head],'continuation CI repair')
            final_merge=commit(final_tree,[correction_merge,final_head],'continuation merge')
            final_observed={**correction_observed,'number':293,'baseSha':correction_merge,
                            'headSha':final_head,'treeSha':final_tree}
            final_impact=self.verifier.verify(final_observed)
            final_ci={**deepcopy(correction_ci),'number':293,'baseSha':correction_merge,
                      'headSha':final_head,'validatedImpactDigest':sc.digest(final_impact)}
            for run in final_ci['runs']:
                run['runId']+=1000
                for job in run['jobs']:job['id']+=1000
            for check in final_ci['checks']:
                check['headSha']=final_head;check['checkRunId']+=1000;check['runId']+=1000
            final_proposal={**correction_proposal,'number':293,'baseSha':correction_merge,
                'headSha':final_head,'treeSha':final_tree,'expectedSourceRevision':5}
            final_assoc=association(final_proposal,final_ci)
            for run,row in zip(final_ci['runs'],final_assoc):run['association']=row
            final_proposal['ciDigest']=sc.digest(final_ci)
            final_post={**correction_post,'number':293,'headSha':final_head,'treeSha':final_tree,
                'mergeSha':final_merge,'mainSha':final_merge,'parents':[correction_merge,final_head],
                'ciDigest':final_proposal['ciDigest']}
            fx=HistoryFixture(self.root,contexts,final_proposal,body=final_observed['body'],
                              authority=authority,merge=final_merge,repair=True,initial_head=initial_head)
            old_review=deepcopy(combined_review)
            old_review['authorityWitnessDigest']=bc.ORIGINAL_WITNESS
            old_proof=sc.canonical({'schema':'fortis-registry-bootstrap-recovery-v2',
                'decision':'ACCOUNT_EXTERNAL_291_AND_APPROVE_SUCCESSOR',
                'reviewContentDigest':sc.digest({k:v for k,v in old_review.items() if k!='ownerReviewProofDigest'}),
                'reviewedAt':bc.ORIGINAL_REVIEWED_AT}).encode()
            old_review['ownerReviewProofDigest']=sha(old_proof)
            old_evidence={**combined_evidence,'reviewDigest':sc.digest(old_review),'mergedAt':bc.ORIGINAL_MERGED_AT}
            for name,value in (('REVIEW_292',sc.digest(old_review)),('EVIDENCE_292',sc.digest(old_evidence)),
                                ('PROOF_292',sha(old_proof))):fixture(bc,name,value)
            final_review={k:v for k,v in old_review.items() if k!='external'}
            final_review.update(schemaVersion=3,proposal=final_proposal,
                authorityWitnessDigest=fx.pre['authorityWitnessDigest'],continuity=fx.pre['continuity'],
                priorReviewDigest=bc.REVIEW_292,priorEvidenceDigest=bc.EVIDENCE_292)
            final_proof=sc.canonical({'schema':'fortis-registry-bootstrap-continuation-v3',
                'decision':'APPROVE_BOOTSTRAP_DELIVERY_CORRECTION',
                'reviewContentDigest':sc.digest({k:v for k,v in final_review.items() if k!='ownerReviewProofDigest'}),
                'reviewedAt':fx.reviewed_at}).encode()
            final_review['ownerReviewProofDigest']=sha(final_proof)
            delivery=fx.delivery(final_review,request_id=uid(),recover="diagnostic")
            with fx.snapshot() as db:
                h.verify_delivery_history(db,review=final_review,delivery=delivery)
            final_evidence={'reviewDigest':sc.digest(final_review),'observation':final_post,'ci':final_ci,
                'body':final_observed['body'],'bundleSha256':repair_bundle(final_merge,'bootstrap'),
                'mergedAt':fx.merged_at,'association':final_assoc,'priorReview':old_review,
                'priorEvidence':old_evidence,'priorOwnerProof':base64.b64encode(old_proof).decode(),'delivery':delivery}
            state_path=self.state/'continuation-integrated'/'registry.sqlite'
            state_path.parent.mkdir(mode=0o700)
            cfg={**cfg,'registryStatePath':str(state_path)}
            profile_file_sha=write('profile.json',cfg)
            fixture(boot,'STATE_PATH',state_path)
            def continue_account(e=final_evidence):
                return account(final_review,e,source=final_merge,proof=final_proof)
            wrong=deepcopy(final_evidence)
            wrong['priorEvidence']['mergedAt']+=1
            with self.assertRaises(Denied):continue_account(wrong)
            self.assertFalse(state_path.exists())
            with patch.object(protected,'import_source_bundle',wraps=protected.import_source_bundle) as imported:
                continued=continue_account()
                self.assertEqual(imported.call_count,1)
            self.assertEqual([r['sourceRevision'] for r in continued['sourceRecoveryReceipts']],[4,5,6])
            self.assertEqual([r['kind'] for r in continued['sourceRecoveryReceipts']],list(source_events.CONTINUATION_KINDS))
            self.assertEqual(continued['checkpoint']['sourceCursor'],final_merge)
            self.assertFalse(continued['admissionAllowed'])
            self.assertEqual(continue_account(),continued)
            self.assertEqual(incumbent_path.read_bytes(),after_second)
            self.assertEqual({p.name:p.read_bytes() for p in incumbent_config.iterdir()},incumbent_files)
            print('BOOTSTRAP_CONTINUATION_REVIEW_THEN_SYNC_THREE_REAL_GIT_EDGES_ATOMIC_SQLITE_PASS')
            if rebind:
                # The distinct authority epoch is an isolated test config,
                # not a change to the original fixture or a real profile.
                # All original source records come from the real preceding
                # fixture transactions. Do not copy any owner/live data.
                current=sha(b'fixture current authority')
                self.assertNotEqual(current,manifest['successor']['authorityDigest'])
                rebind_incumbent=self.root/'rebind-incumbent-config'
                shutil.copytree(incumbent_config,rebind_incumbent)
                config_root=rebind_incumbent
                test_incumbent=sc.loads_strict(incumbent_files['profile.json'])
                test_incumbent['sourceWrite']['policyAuthorityDigest']=current
                incumbent_pin=write('profile.json',test_incumbent)
                fixture(boot,'_BOOTSTRAP_INCUMBENT_CONFIG',rebind_incumbent/'profile.json')
                fixture(boot,'_BOOTSTRAP_INCUMBENT_PROFILE',incumbent_pin)
                rebind_incumbent_files={p.name:p.read_bytes() for p in rebind_incumbent.iterdir()}

                # Use the established test-only history adapter with a
                # separate disposable database and independent fixture IDs.
                from fortis_approvals.tests.test_four_edge_history_component import append_recovery_publication
                fixture(bc,'ORIGINAL_SYNC_ID',uid())
                fixture(bc,'ORIGINAL_REVIEWED_AT',1000)
                fixture(bc,'ORIGINAL_MERGED_AT',1100)
                fxroot=self.root/'rebind-history';fxroot.mkdir(mode=0o700)
                fx=HistoryFixture(fxroot,contexts,final_proposal,body=final_observed['body'],
                                  authority=current,merge=final_merge,repair=True,initial_head=initial_head)
                def test_proof(content,schema,decision,at):
                    raw=sc.canonical({'schema':schema,'decision':decision,
                        'reviewContentDigest':sc.digest(content),'reviewedAt':at}).encode()
                    return {**content,'ownerReviewProofDigest':sha(raw)},raw
                old_content={k:v for k,v in old_review.items() if k!='ownerReviewProofDigest'}
                old_content.update(authorityDigest=current,authorityWitnessDigest=bc.ORIGINAL_WITNESS)
                previous_review,previous_proof=test_proof(old_content,'fortis-registry-bootstrap-recovery-v2',
                    'ACCOUNT_EXTERNAL_291_AND_APPROVE_SUCCESSOR',bc.ORIGINAL_REVIEWED_AT)
                previous_evidence={**old_evidence,'reviewDigest':sc.digest(previous_review),
                    'mergedAt':bc.ORIGINAL_MERGED_AT}
                for name,value in (('REVIEW_292',sc.digest(previous_review)),
                    ('EVIDENCE_292',sc.digest(previous_evidence)),('PROOF_292',sha(previous_proof))):
                    fixture(bc,name,value)
                prior_content={k:v for k,v in final_review.items() if k!='ownerReviewProofDigest'}
                prior_content.update(authorityDigest=current,authorityWitnessDigest=fx.pre['authorityWitnessDigest'],
                    continuity=fx.pre['continuity'],priorReviewDigest=bc.REVIEW_292,priorEvidenceDigest=bc.EVIDENCE_292)
                prior_review,prior_proof=test_proof(prior_content,'fortis-registry-bootstrap-continuation-v3',
                    'APPROVE_BOOTSTRAP_DELIVERY_CORRECTION',fx.reviewed_at)
                prior_delivery=fx.delivery(prior_review)
                prior={'review':prior_review,'delivery':prior_delivery}
                prior_evidence={**final_evidence,'reviewDigest':sc.digest(prior_review),'mergedAt':fx.merged_at,
                    'priorReview':previous_review,'priorEvidence':previous_evidence,
                    'priorOwnerProof':base64.b64encode(previous_proof).decode(),'delivery':prior_delivery}
                with fx.snapshot() as db:
                    h.verify_delivery_history(db,**prior)
                # Provenance inputs are exclusively fixture-owned values;
                # no owner evidence or actual authorization is fabricated.
                originals=tuple(sc.digest(e) for e in (envelope,repair_evidence,next_evidence))
                historical=manifest['successor']['authorityDigest']
                predecessor_policy=sc.digest(manifest['old']['policy'])
                rp=incumbent_pin;gp=sha(b'fixture gateway profile identity')
                binding288=sha(b'fixture binding 288');binding289=sha(b'fixture binding 289')
                provenance={'pairedBindingsMatch':True,'protectedReviewsMatch':True,
                    'registry':{'registryWriterPreserved':True,'binding288':binding288,'binding289':binding289,
                        'profile289Sha256':rp,'transitionManifestDigest':manifest_pin,
                        'historicalAuthorityDigest':historical,'historicalPredecessorPolicyDigest':predecessor_policy,
                        'authority288':current,'authority289':current,'validatorRevision':self.pin},
                    'gateway':{'gatewayCompositionPreserved':True,'policyHistoryPreserved':True,
                        'binding288':binding288,'binding289':binding289,'profile289Sha256':gp,
                        'historicalPredecessorPolicyDigest':predecessor_policy,'authority288':current,'authority289':current},
                    'closedPrefix':{'deliveryProofSha256':sc.digest(prior),
                                    'deliveryWitnessDigest':prior_delivery['deliveryWitnessDigest']}}
                for name,value in (('MERGE_293',final_merge),('HEAD_293',final_head),('TREE_293',final_tree),
                    ('REVIEW_293',sc.digest(prior_review)),('EVIDENCE_293',sc.digest(prior_evidence)),
                    ('PROOF_293',sha(prior_proof)),('DELIVERY_293',sc.digest(prior)),
                    ('WITNESS_293',prior_delivery['deliveryWitnessDigest']),
                    ('REVIEWED_293_AT',prior_delivery['reviewedAt']),('MERGED_293_AT',prior_delivery['mergedAt']),
                    ('SYNC_293',prior_delivery['sync']['requestId']),('CURRENT_AUTHORITY',current),
                    ('HISTORICAL_AUTHORITY',historical),('TRANSITION_287',manifest_pin),
                    ('ORIGINAL_EVIDENCE_PINS',originals),('PREDECESSOR_POLICY',predecessor_policy),
                    ('REGISTRY_289',rp),('GATEWAY_289',gp),('AUTHORITY_PROVENANCE',sc.digest(provenance))):
                    fixture(bc,name,value)

                # One new real local graph edge with independently validated
                # workflow and Impact material, using only fixture CI input.
                (self.source/'src.py').write_text('raise RuntimeError("rebind test source must not execute")\n')
                self.git.run(['add','src.py'],cwd=self.source)
                new_tree=self.git.text(['write-tree'],cwd=self.source)
                new_head=commit(new_tree,[final_merge],'fixture rebind head')
                new_merge=commit(new_tree,[final_merge,new_head],'fixture rebind merge')
                new_observed={**final_observed,'number':294,'baseSha':final_merge,'headSha':new_head,'treeSha':new_tree}
                new_impact=self.verifier.verify(new_observed)
                new_ci={**deepcopy(final_ci),'number':294,'baseSha':final_merge,'headSha':new_head,
                        'validatedImpactDigest':sc.digest(new_impact)}
                for run in new_ci['runs']:
                    run['runId']+=1000
                    for job in run['jobs']:job['id']+=1000
                for check in new_ci['checks']:
                    check['headSha']=new_head;check['checkRunId']+=1000;check['runId']+=1000
                new_proposal={**final_proposal,'number':294,'baseSha':final_merge,'headSha':new_head,
                              'treeSha':new_tree,'expectedSourceRevision':6}
                new_assoc=association(new_proposal,new_ci)
                for run,row in zip(new_ci['runs'],new_assoc):run['association']=row
                new_proposal['ciDigest']=sc.digest(new_ci)
                new_post={**final_post,'number':294,'headSha':new_head,'treeSha':new_tree,
                          'mergeSha':new_merge,'mainSha':new_merge,'parents':[final_merge,new_head],
                          'ciDigest':new_proposal['ciDigest']}
                task='fixture-rebind';sync_id=uid()
                publication=append_recovery_publication(fx,new_proposal,task=task,body=new_observed['body'])
                with fx.snapshot() as db:
                    pre=h._recovery_review_history(db,prior=prior,publication=publication,proposal=new_proposal,
                                                  task=task,sync_request_id=sync_id)
                new_content={k:v for k,v in prior_review.items() if k!='ownerReviewProofDigest'}
                new_content.update(schemaVersion=4,proposal=new_proposal,
                    authorityWitnessDigest=pre['authorityWitnessDigest'],continuity=pre['continuity'],
                    priorReviewDigest=bc.REVIEW_293,priorEvidenceDigest=bc.EVIDENCE_293,
                    priorDeliveryDigest=bc.DELIVERY_293,authorityProvenanceDigest=bc.AUTHORITY_PROVENANCE)
                at=fx.now+10;merged=at+10;fx.now=merged+10
                new_review,new_proof=test_proof(new_content,bc.REBIND_SCHEMA,bc.REBIND_DECISION,at)
                sync=h.receipt_pin(fx.sync(new_proposal['number'],final_merge,new_head,new_merge,sync_id))
                new_delivery=dict(schemaVersion=2,reviewSha256=sc.digest(new_review),
                    reviewedAt=at,mergedAt=merged,mergeSha=new_merge,prior=prior,
                    publication=publication,sync=sync,deliveryWitnessDigest=fx.witness())
                with fx.snapshot() as db:
                    h.verify_rebind_delivery_history(db,review=new_review,delivery=new_delivery)

                # Exact production entrypoint, fresh local clone, real
                # retained evidence and Git/CI/Impact predicates. Mount and
                # process confinement are the existing fixture substitutions.
                config_root=self.root/'rebind-target-config'
                shutil.copytree(rebind_incumbent,config_root)
                config_path=config_root/'profile.json'
                state_path=self.state/'rebind-integrated'/'registry.sqlite'
                state_path.parent.mkdir(mode=0o700)
                cfg={**test_incumbent,'registryStatePath':str(state_path)}
                profile_file_sha=write('profile.json',cfg)
                fixture(boot,'CONFIG_PATH',config_path)
                fixture(boot,'STATE_PATH',state_path)
                new_evidence={'reviewDigest':sc.digest(new_review),'observation':new_post,'ci':new_ci,
                    'body':new_observed['body'],'bundleSha256':repair_bundle(new_merge,'bootstrap'),
                    'mergedAt':merged,'association':new_assoc,'priorEvidence':prior_evidence,
                    'priorOwnerProof':base64.b64encode(prior_proof).decode(),
                    'authorityProvenance':provenance,'delivery':new_delivery}
                def account_v4(e=new_evidence):
                    return account(new_review,e,source=new_merge,proof=new_proof)
                def independent_snapshot():
                    reopened=ReleaseEventJournal(state_path,instance_id=instance,scope=scope,
                        expected_legacy=witness,transition_digest=manifest_pin)
                    return protected.staged_domain(reopened,config_root,pins).snapshot()
                if postmerge:
                    from datetime import datetime,timezone
                    def utc(at):
                        return datetime.fromtimestamp(at,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                    def factual(p,o,ci,task,at,body,pub,sync):
                        c={k:deepcopy(ci[k]) for k in ('repository','number','baseSha','headSha','runs','checks','validatedImpactDigest')}
                        c.update(kind='POSTMERGE_EXACT_HEAD_FACTS',historicalRules='UNKNOWN',
                                 bodyAtMerge='UNKNOWN',historicalAssociation='UNKNOWN',preMergeReview='NOT_PERFORMED',
                                 expectedPolicyPins={k:ci[k] for k in ('policyDigest','rulesDigest','compositionDigest','validatorRevision')})
                        for r in c['runs']:
                            r['runNumber']=1
                            r['association']['pullRequests']=[]
                        for check in c['checks']:
                            check.update(startedAt=utc(at-2),completedAt=utc(at-1))
                        p={**p,'ciDigest':sc.digest(c)}
                        o={**o,'ciDigest':p['ciDigest']}
                        repo=p['repository']
                        pr=dict(number=p['number'],state='closed',merged=True,draft=False,
                                merge_commit_sha=o['mergeSha'],head=dict(sha=p['headSha'],ref='task/'+task,repo=dict(full_name=repo)),
                                base=dict(sha=p['baseSha'],ref='main',repo=dict(full_name=repo)),
                                merged_by=dict(login=repo.split('/')[0]),body=body,merged_at=utc(at))
                        return dict(proposal=p,observation=o,task=task,mergedAt=at,publication=pub,sync=sync),dict(ci=c,body=body,ownerMergeBase64=base64.b64encode(sc.canonical(pr).encode()).decode())
                    edge,record=factual(new_proposal,new_post,new_ci,task,merged,new_observed['body'],publication,sync)
                    edges=[edge]; records=[record]; tip=new_merge
                    for extra in range(1,postmerge):
                        (self.source/'src.py').write_text(f'raise RuntimeError("postmerge fixture {extra}")\n')
                        self.git.run(['add','src.py'],cwd=self.source)
                        tree=self.git.text(['write-tree'],cwd=self.source)
                        head=commit(tree,[tip],'second factual head')
                        merge=commit(tree,[tip,head],'second factual merge')
                        observed={**new_observed,'number':300+extra,'baseSha':tip,'headSha':head,'treeSha':tree}
                        impact=self.verifier.verify(observed)
                        ci={**deepcopy(new_ci),'number':300+extra,'baseSha':tip,'headSha':head,
                            'validatedImpactDigest':sc.digest(impact)}
                        for r in ci['runs']:
                            r['runId']+=1000*extra
                            for j in r['jobs']:j['id']+=1000*extra
                        for c in ci['checks']:
                            c['headSha']=head;c['checkRunId']+=1000*extra;c['runId']+=1000*extra
                        p={**new_proposal,'number':300+extra,'baseSha':tip,'headSha':head,'treeSha':tree,'expectedSourceRevision':6+extra}
                        for r,row in zip(ci['runs'],association(p,ci)):r['association']=row
                        p['ciDigest']=sc.digest(ci)
                        o={**new_post,'number':300+extra,'headSha':head,'treeSha':tree,'mergeSha':merge,
                           'mainSha':merge,'parents':[tip,head],'ciDigest':p['ciDigest']}
                        task2=f'fixture-factual-next-{extra}'; sid=uid()
                        pub=append_recovery_publication(fx,p,task=task2,body=observed['body'])
                        at2=fx.now+10;fx.now=at2+10
                        sync2=h.receipt_pin(fx.sync(p['number'],tip,head,merge,sid))
                        e,r=factual(p,o,ci,task2,at2,observed['body'],pub,sync2)
                        edges.append(e);records.append(r);tip=merge
                    delivery=dict(schemaVersion=3,prior=prior,edges=edges,deliveryWitnessDigest=fx.witness())
                    evidence=dict(bundleSha256=repair_bundle(tip,'bootstrap'),priorEvidence=prior_evidence,
                        priorOwnerProof=base64.b64encode(prior_proof).decode(),authorityProvenance=provenance,
                        delivery=delivery,edgeEvidence=records)
                    def material(e):
                        d=e['delivery']
                        content={k:prior_review[k] for k in ('prefix','authorityDigest','primaryRecordDigest','gatewayBackupDigest','registryBackupDigest')}
                        content.update(schemaVersion=5,authorityWitnessDigest=d['deliveryWitnessDigest'],
                            deliveryDigest=sc.digest(d),evidenceDigest=sc.digest(e),
                            sourceSha=tip,terminalRevision=6+len(d['edges']))
                        raw=sc.canonical(dict(schema=bc.POSTMERGE_SCHEMA,decision=bc.POSTMERGE_DECISION,
                            prepareContentDigest=sc.digest(content),confirmedAt=fx.now+10)).encode()
                        return {**content,'ownerPrepareProofDigest':sha(raw)},raw
                    prepare,proof=material(evidence)
                    basis=dict(schemaVersion=1,sourceSha=tip,bundleSha256=evidence['bundleSha256'],
                        edges=[{**{k:v for k,v in e.items() if k!='mergedAt'},'ci':r['ci'],'body':r['body']}
                               for e,r in zip(edges,records)])
                    produced=protected.assemble_postmerge_prepare(basis,prior=prior,prior_evidence=prior_evidence,
                        prior_owner_proof=prior_proof,authority_provenance=provenance,
                        owner_merges=[base64.b64decode(r['ownerMergeBase64']) for r in records],
                        prefix=prepare['prefix'],authority_digest=current,authority_witness_digest=fx.witness())
                    self.assertEqual(produced['evidence'],evidence)
                    self.assertEqual(produced['content'],{k:v for k,v in prepare.items() if k!='ownerPrepareProofDigest'})
                    with fx.snapshot() as db:
                        h.verify_postmerge_delivery_history(db,review=prepare,delivery=delivery)
                    # Actual verifier on private scratch with unsigned material;
                    # fixture mount identities are substituted, no owner proof.
                    actual_bundle=(config_root/'bootstrap-main.bundle').read_bytes()
                    if postmerge==4:
                        # Keep a real read-only SQLite connection alive across
                        # preflight, fresh clone, rejected evidence and retry.
                        # Inject only the observed SHM timestamp churn during
                        # the real staged replay; do not mock its predicates.
                        from fortis_approvals.tests.test_registry_source_lineage import live_shm_reader
                        pulse=contexts.enter_context(live_shm_reader(incumbent_path))
                        original_domain=protected.staged_domain
                        live_copies=[]
                        def live_domain(store,*args,**kwargs):
                            result=original_domain(store,*args,**kwargs)
                            if store.path.parent.name.startswith('registry-frozen-'):
                                pulse()
                                live_copies.append(store.path)
                            return result
                        fixture(protected,'staged_domain',live_domain)
                    with patch.object(protected,'import_source_bundle',wraps=protected.import_source_bundle) as imported:
                        preview=protected.preflight_bootstrap_postmerge(incumbent_store,rebind_incumbent,
                            test_incumbent,content=produced['content'],evidence=evidence,bundle=actual_bundle)
                        self.assertEqual(imported.call_count,1)
                    self.assertEqual(preview['result'],'BOOTSTRAP_POSTMERGE_PREFLIGHT_NOT_GO')
                    self.assertEqual(preview['terminalRevision'],6+postmerge)
                    self.assertEqual(preview['edgeCount'],3+postmerge)
                    self.assertFalse(preview['admissionAllowed'])
                    with self.assertRaisesRegex(Denied,'SOURCE_BOOTSTRAP_BUNDLE_CHANGED'):
                        protected.preflight_bootstrap_postmerge(incumbent_store,rebind_incumbent,
                            test_incumbent,content=produced['content'],evidence=evidence,bundle=actual_bundle+b'x')
                    with self.assertRaises(Denied):
                        protected.preflight_bootstrap_postmerge(incumbent_store,rebind_incumbent,
                            test_incumbent,content=prepare,evidence=evidence,bundle=actual_bundle)
                    self.assertEqual(incumbent_path.read_bytes(),after_second)
                    self.assertEqual({p.name:p.read_bytes() for p in rebind_incumbent.iterdir()},rebind_incumbent_files)
                    self.assertFalse(state_path.exists())
                    wrong=deepcopy(evidence)
                    wrong['edgeEvidence'][-1]['ci']['checks'][0]['appId']=1
                    wp=wrong['delivery']['edges'][-1]
                    wp['proposal']['ciDigest']=wp['observation']['ciDigest']=sc.digest(wrong['edgeEvidence'][-1]['ci'])
                    bad,badproof=material(wrong)
                    with self.assertRaises(Denied):
                        account(bad,wrong,source=tip,proof=badproof)
                    self.assertEqual(independent_snapshot(),final_view)
                    with patch.object(protected,'import_source_bundle',wraps=protected.import_source_bundle) as imported:
                        result=account(prepare,evidence,source=tip,proof=proof)
                        self.assertEqual(imported.call_count,1)
                    persisted=independent_snapshot()
                    self.assertEqual(persisted['sourceRevision'],6+postmerge)
                    self.assertEqual(persisted['sourceCursor'],tip)
                    self.assertEqual([r['sourceRevision'] for r in result['sourceRecoveryReceipts']],list(range(4,7+postmerge)))
                    for original_receipt in (accepted,source_receipt,third):
                        ident=original_receipt['operationId']
                        self.assertEqual(persisted['sourceOperations'][ident],final_view['sourceOperations'][ident])
                    self.assertFalse(persisted['operations'])
                    self.assertFalse(result['hostAccepted']);self.assertFalse(result['admissionAllowed'])
                    self.assertEqual(incumbent_path.read_bytes(),after_second)
                    if postmerge==4:
                        # At least preflight, first inactive clone and the
                        # retained clone readback all exercised live staging.
                        self.assertGreaterEqual(len(live_copies),3)
                        print('TEST_ONLY_LIVE_SHM_PREFLIGHT_CLONE_AND_RETRY_PASS',len(live_copies))
                    print('TEST_ONLY_POSTMERGE_PRODUCTION_ACCOUNTING_PASS',postmerge)
                    return
                self.assertEqual(final_view['sourceRevision'],3)
                # No test mocks the authority or retained-evidence predicates.
                with patch.object(bc,'HISTORICAL_AUTHORITY',current):
                    with self.assertRaisesRegex(Denied,bc.REBIND_ERROR):
                        account_v4()
                self.assertEqual(independent_snapshot(),final_view)
                print('TEST_ONLY_V4_WRONG_HISTORICAL_AUTHORITY_DENIED_NO_ACCOUNTING')
                # A changed retained envelope is rejected by the actual
                # production evidence verifier. This is only the disposable
                # target test config; the fixture incumbent is untouched.
                retained_bytes=(config_root/'delivery-repair-evidence.json').read_bytes()
                try:
                    write('delivery-repair-evidence.json',b'{}')
                    with self.assertRaisesRegex(Denied,'SOURCE_DELIVERY_REPAIR_ORIGINAL_EVIDENCE_CHANGED'):
                        account_v4()
                finally:
                    write('delivery-repair-evidence.json',retained_bytes)
                self.assertEqual(independent_snapshot(),final_view)
                print('TEST_ONLY_V4_CHANGED_RETAINED_EVIDENCE_DENIED_NO_ACCOUNTING')
                # The final correction's CI digest must bind its full
                # material, not simply the earlier accepted edges.
                wrong_ci=deepcopy(new_evidence)
                wrong_ci['ci']['checks'][0]['appId']=1
                with self.assertRaisesRegex(Denied,'SOURCE_TRANSITION_CI_CHANGED'):
                    account_v4(wrong_ci)
                self.assertEqual(independent_snapshot(),final_view)
                print('TEST_ONLY_V4_CHANGED_FINAL_CI_DENIED_NO_ACCOUNTING')
                with patch.object(protected,'import_source_bundle',wraps=protected.import_source_bundle) as imported:
                    result=account_v4()
                    self.assertEqual(imported.call_count,1)
                new_receipts=result['sourceRecoveryReceipts']
                self.assertEqual([r['sourceRevision'] for r in new_receipts],[4,5,6,7])
                self.assertEqual([r['kind'] for r in new_receipts],list(source_events.REBIND_KINDS))
                self.assertEqual(result['checkpoint']['sourceCursor'],new_merge)
                self.assertEqual(result['checkpoint']['sourceRevision'],7)
                self.assertFalse(result['hostAccepted']);self.assertFalse(result['admissionAllowed'])
                # Independently reopen a new journal/domain; never substitute
                # the entrypoint's returned receipts for persisted rows.
                persisted=independent_snapshot()
                self.assertEqual(persisted['sourceRevision'],7)
                self.assertEqual(persisted['sourceCursor'],new_merge)
                self.assertEqual(persisted['snapshotRevision'],7)
                self.assertEqual(len(persisted['sourceOperations']),7)
                for original_receipt in (accepted,source_receipt,third):
                    ident=original_receipt['operationId']
                    self.assertEqual(persisted['sourceOperations'][ident],final_view['sourceOperations'][ident])
                    self.assertEqual(persisted['sourceOperations'][ident][1],original_receipt)
                expected_edges=((migration_proposal,migration_post),(correction_proposal,correction_post),
                                (final_proposal,final_post),(new_proposal,new_post))
                expected_pins=(bc.EVIDENCE_292,bc.EVIDENCE_292,bc.EVIDENCE_293,sc.digest(new_evidence))
                previous=third
                for actual,(proposal_value,observation_value),evidence_pin in zip(new_receipts,expected_edges,expected_pins):
                    saved_request,saved_receipt,release_revision=persisted['sourceOperations'][actual['operationId']]
                    self.assertEqual(saved_receipt,actual)
                    self.assertEqual(saved_request['proposal'],proposal_value)
                    self.assertEqual(saved_request['observation'],observation_value)
                    self.assertEqual(saved_request['evidenceDigest'],evidence_pin)
                    self.assertEqual(saved_request['transition']['predecessorOperationId'],previous['operationId'])
                    self.assertEqual(saved_request['transition']['predecessorEventDigest'],previous['eventDigest'])
                    self.assertEqual(release_revision,0)
                    self.assertFalse(actual['deploymentAuthorized'])
                    previous=actual
                self.assertFalse(persisted['operations'])
                self.assertEqual(incumbent_path.read_bytes(),after_second)
                self.assertEqual({p.name:p.read_bytes() for p in rebind_incumbent.iterdir()},rebind_incumbent_files)
                print('TEST_ONLY_V4_PRODUCTION_ACCOUNTING_FOUR_EDGES_AND_INDEPENDENT_READBACK_PASS')




    def test_owner_portal_exact_merge_register_and_shared_read(self):
        self._owner_portal_merge()

    def test_owner_portal_base_race_keeps_original_receipt_without_registration(self):
        self._owner_portal_merge(base_race=True)

    def test_owner_can_confirm_only_the_unstarted_registry_step(self):
        self._owner_portal_merge(partial=True)

    def test_external_merge_registration_uses_own_receipt_and_owner_approval(self):
        self._owner_portal_merge(external=True)

    def test_owner_portal_merge_and_shared_read_over_private_unix(self):
        self._owner_portal_merge(kernel_peer=True)

    def test_corrective_staged_reopen_keeps_compiled_authority(self):
        self._owner_portal_merge(kernel_peer=True, corrective=True)

    def test_rebind_gateway_final_and_ordinary_seals(self):
        # Actual Gateway seal consumer with synthetic Registry v4 receipt;
        # full Registry journal replay is covered by the linked lineage test.
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True)

    def test_premerge_expanding_authority_from_sealed_core(self):
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True, preview_authority=True)

    def test_readonly_admission_scratch_compilation(self):
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True, replay_admission=True)

    def test_expanding_gateway_startup_restores_retained_merge_register_policy(self):
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True,
                                 startup_replay=True)

    def test_expanding_controller_linked_staged_return(self):
        if not os.getenv('FORTIS_EXPANDING_CONTROLLER_PWSH'):self.skipTest('explicit isolated PowerShell fixture required')
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True, linked_controller=True)

    def test_expanding_controller_linked_forward(self):
        if not os.getenv('FORTIS_EXPANDING_CONTROLLER_PWSH'):self.skipTest('explicit isolated PowerShell fixture required')
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True, linked_controller='forward')

    def test_expanding_controller_linked_manual_forward(self):
        if not os.getenv('FORTIS_EXPANDING_CONTROLLER_PWSH'):self.skipTest('explicit isolated PowerShell fixture required')
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True, linked_controller='forward', manual_edges=3)

    def test_next_reviewed_handoff_epoch_stock_forward(self):
        if not os.getenv('FORTIS_EXPANDING_CONTROLLER_PWSH'):self.skipTest('explicit isolated PowerShell fixture required')
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True,
            linked_controller='next_epoch_forward',manual_edges=3)

    def test_next_reviewed_handoff_epoch_stock_return(self):
        if not os.getenv('FORTIS_EXPANDING_CONTROLLER_PWSH'):self.skipTest('explicit isolated PowerShell fixture required')
        self._owner_portal_merge(kernel_peer=True, corrective=True, rebind_seal=True,
            linked_controller='next_epoch_return',manual_edges=3)

    def _owner_portal_merge(self, *, base_race=False, partial=False, external=False,
                            kernel_peer=False, corrective=False, rebind_seal=False, preview_authority=False,
                            linked_controller=False, replay_admission=False, manual_edges=0,
                            startup_replay=False):
        """Real source components with isolated Git, virtual passkey and synthetic GitHub."""
        from time import perf_counter
        from fortis_approvals.core import Authenticator
        from fortis_approvals.extensions.composite_authority import (
            ContextEnrollment, MergeContextGrant, ProviderGuard)
        from fortis_approvals.extensions.composite_contract import definition
        from fortis_approvals.extensions.composite_preservation import (
            install_checked, inspect_companion, legacy_schema_witness)
        from fortis_approvals.extensions.composite_successor import (
            CompositeUnifiedCore, ReviewedHistory, ReviewedRegistrySuccessor)
        from fortis_approvals.extensions.maintenance_gate import MaintenanceGate
        from fortis_approvals.extensions.owner_policy_editor_v2 import UnifiedPolicyPortal
        from fortis_approvals.extensions.owner_policy_engine_v2 import PolicyAdmission, UnifiedPolicyCore
        from fortis_approvals.extensions.owner_policy_r7_v2 import R7UnifiedPolicySourceOptIn
        from fortis_approvals.extensions.semantic_enrollment import SemanticEnrollment
        from fortis_approvals.extensions.native_merge_receipt import NativeMergeProvider
        from fortis_approvals.extensions.transition_authority import authority_witness
        from fortis_approvals.extensions.semantic_gateway import GatewayRegistrySemanticTransport
        from fortis_approvals.extensions.semantic_owner_portal import PREFIX
        from fortis_approvals.integrations.github.pilot import GitHubPilotConfig
        from fortis_approvals.integrations.registry.candidate_gateway import GatewayRegistryUnixCandidateRead
        from fortis_approvals.integrations.registry_contracts.transition_contract import BASE_CATALOG, REPOSITORY
        from fortis_approvals.owner_auth import OwnerWebAuthn
        from fortis_approvals.registry.semantic_unix_service import SemanticFrameService
        from fortis_approvals.repo_action_contract import RepoIntentBroker
        from fortis_approvals.repo_ingress import RepoIngress
        from fortis_approvals.tests.test_maintenance_gate import Controller, OLD
        from fortis_approvals.tests.test_owner_portal import G2WebAuthnTest, VirtualKey
        from fortis_approvals.tests.test_registry_source_lineage import LineageFixture
        from fortis_approvals.tests.test_semantic_access import SemanticAccessTests
        from fortis_approvals.tests.test_composite_successor import snapshot
        from fortis_approvals.synthetic import SyntheticAdapter
        from fortis_approvals.tests.test_semantic_wire import (
            WireTests, owner_read_configuration, read_service_via_entrypoint, start_kernel_semantic_peer)
        from fortis_approvals.workflow.adapters import NativeGitHubAdapter

        repo=REPOSITORY
        release_target='fortis-approvals' if linked_controller in ('next_epoch_forward','next_epoch_return') else 'scope'
        profile=from_resolved_catalog(self.catalog,_resolved(self.binding,self.catalog),
            repository=repo,catalog_sha256=sha(self.catalog_text.encode()),build_pins={})
        self.verifier.repository=repo
        self.verifier.profile_digest=sc.digest(profile)
        lineage=LineageFixture()
        lineage.addCleanup=self.addCleanup
        gateway_config = owner_scope = registry_instance = None
        if kernel_peer:
            from fortis_approvals.tests.test_r7_registry_reader_mount import (
                functional_mount_config, incumbent_286_ci_profile)
            registry_instance = str(uuid.uuid4())
            incumbent_profile = incumbent_286_ci_profile()
            gateway_config, owner_scope = functional_mount_config(
                baseline_sha=lc.BASELINE, catalog_sha=BASE_CATALOG, validator_revision=self.pin,
                instance_id=registry_instance, ci_profile=incumbent_profile)
        lineage.setUp(successor=(profile,self.catalog_text), owner_scope=owner_scope,
                      instance_id=registry_instance)
        transition=lineage.transition()
        from fortis_approvals.registry import source_event_journal as source_events
        transition_base=source_events._DELIVERY_287 if corrective else self.base
        transition['observation'].update(mergeSha=transition_base,mainSha=transition_base)
        transition_receipt=lineage.domain.register_source(transition)  # Synthetic predecessor fixture only.

        def fixture_repair(number, previous, cursor=None):
            # Seed the already verified historical receipt in this product
            # fixture. Actual evidence verification is covered by the existing
            # real Git/bundle test; never use this path for host accounting.
            req=lineage.merge(number=number)
            if cursor is not None:
                req['observation'].update(mergeSha=cursor,mainSha=cursor)
            req.update(kind=source_events.DELIVERY_REPAIR,parentRequestId=None,
                       operationId=source_events.delivery_repair_id(
                           previous['operationId'],req['observation']['mergeSha']),
                       transition={'predecessorOperationId':previous['operationId'],
                                   'predecessorEventDigest':previous['eventDigest']})
            with lineage.store._db() as db:
                view=lineage.domain._project(db)
                receipt=source_events.append(lineage.store,db,source_events.request(req,lineage.store),
                                             view['operations'])
                lineage.domain._project(db)
            return receipt

        if corrective:
            repair_receipt=fixture_repair(288,transition_receipt)
            self.enterContext(patch.object(source_events,'_DELIVERY_288',repair_receipt['sourceCursor']))
            self.enterContext(patch.object(source_events,'_DELIVERY_288_EVENT',repair_receipt['eventDigest']))
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],2)

        api=CheckProvider()
        api.head=self.head;api.base=self.base;api.ci_head=self.head
        observed={**self.observed,'repository':repo,'number':7,'headBranch':api.branch}
        api.body=observed['body']
        def retarget(value):
            return json.loads(json.dumps(value).replace(
                pub_fixture.OWNER+'/fortis-approvals',repo))
        merge=self.git.text(['-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
            'commit-tree',observed['treeSha'],'-p',self.base,'-p',self.head,'-m','Fixture merge'],
            cwd=self.source)
        merged_signal=None
        evidence_root = None
        if kernel_peer:
            evidence_root = self.root/'registry-evidence'
            evidence_root.mkdir(mode=0o700)
            from fortis_approvals.integrations.registry_contracts import merge_evidence as proof
            proof_root = self.root/'proof'
            proof_root.mkdir(mode=0o750)
            proof_root.chmod(0o2750)
            self.enterContext(patch.object(proof, 'MOUNT', proof_root))
            self.enterContext(patch.object(proof, 'check_directory'))
            shutil.copytree(self.code, evidence_root/'validator.git')
            from multiprocessing import get_context
            merged_signal=get_context('fork').Event()

        class GitHub:
            writes=0
            external=False

            @property
            def merged(inner):
                return (inner.external or inner.writes>0 or
                        (merged_signal is not None and merged_signal.is_set()))

            def request(inner,method,path,**kw):
                if method=='PUT' and path.endswith('/pulls/7/merge'):
                    self.assertEqual(kw['body'],{'sha':self.head,'merge_method':'merge'})
                    self.assertEqual(inner.writes,0)
                    inner.writes+=1
                    if merged_signal is not None:
                        merged_signal.set()
                    return {'merged':True,'sha':merge}
                self.assertEqual(method,'GET')
                if path.endswith('/pulls/7'):
                    row=retarget({**api.pr(),'changed_files':1})
                    return ({**row,'state':'closed','merged':True,'merge_commit_sha':merge}
                            if inner.merged else row)
                if path.endswith('/pulls'):
                    return [] if inner.merged else [retarget({**api.pr(),'changed_files':1})]
                if path.endswith('/branches/main') and not path.endswith('/rules/branches/main'):
                    return {'name':'main','commit':{'sha':merge if inner.merged else self.base}}
                if path.endswith('/git/commits/'+merge):
                    return {'sha':merge,'tree':{'sha':observed['treeSha']},
                            'parents':[{'sha':x} for x in ('f'*40 if base_race else self.base,self.head)]}
                if path.endswith('/git/commits/'+self.head):
                    return {'sha':self.head,'tree':{'sha':observed['treeSha']}}
                if '/compare/' in path:
                    return {'status':'ahead','ahead_by':1,'base_commit':{'sha':self.base},
                        'merge_base_commit':{'sha':self.base},
                        'files':[{'filename':'src.py','status':'modified'}]}
                if path.endswith('/contents/release/targets.yaml'):
                    raw=self.catalog_text.encode()
                    return {'type':'file','path':'release/targets.yaml','encoding':'base64',
                            'size':len(raw),'content':base64.b64encode(raw).decode(),
                            'sha':observed['catalogBlobSha']}
                if kernel_peer:
                    return retarget(api.request(method,path.replace(repo,pub_fixture.OWNER+'/fortis-approvals',1),**kw))
                raise AssertionError(path)

        endpoint=GitHub()
        if kernel_peer:
            from fortis_approvals.workflow.git_backend import GitHubGitBackend
            fetches = []

            def fetch_bundle(repository, ref, expected):
                self.assertEqual(repository, 'fortis-approvals')
                current = ((merge if endpoint.merged else self.base) if ref == 'main' else self.head)
                self.assertIn(ref, ('main',api.branch))
                self.assertEqual(expected,current)
                fetches.append((ref,expected))
                with tempfile.TemporaryDirectory(dir=self.root) as tmp:
                    target = Path(tmp)/'upstream.bundle'
                    self.git.run(['update-ref','refs/heads/transfer',current],cwd=self.source)
                    self.git.run(['bundle','create',target,'refs/heads/transfer'],cwd=self.source)
                    data = target.read_bytes()
                return {'repository':repository,'ref':ref,'sha':expected,'bundleSha256':sha(data),
                        'bundle':base64.b64encode(data).decode()}

            self.enterContext(patch.object(GitHubGitBackend, 'fetch_bundle', side_effect=fetch_bundle))
        config_options = (dict(native_worktree=True, ci_reads=True,
                               file_pr_branch='fortis-e2e/'+str(uuid.uuid4())+'-approve',
                               required_workflows=tuple(w.ident for w in WORKFLOWS)) if kernel_peer else {})
        github_config=GitHubPilotConfig(*repo.split('/'), **config_options)
        native=NativeGitHubAdapter(endpoint,config=github_config,
            root=self.root,actor='agent-1',backend=None,store=None)
        class RetargetCI:
            def request(inner,method,path,**kwargs):
                path=path.replace(repo,pub_fixture.OWNER+'/fortis-approvals',1)
                return retarget(api.request(method,path,**kwargs))
        ci=make_ci(api,self.root/'ci.sqlite',repository=repo,transport=RetargetCI())
        projector=SuccessorProjector(self.verifier,ci,
            source_revision=lambda:lineage.domain.snapshot()['sourceRevision'],
            expected_composition_digest=sc.digest({'repository':repo,'validatorRevision':self.pin,
                'ciPolicyDigest':ci.pin,'profileDigest':sc.digest(profile)}))
        discovery=NativeMergeDiscovery(native,repository=repo,
            read_guard=lambda a,r,op,p:a=='owner-actor' and r==repo,
            branch_guard=lambda a,r,b:b==api.branch,project=projector)
        reader=NativeMergeReceiptReader(native,source_repository=self.source,
            state_root=self.state,read_guard=lambda ctx,kind,identity:
                ctx.actor=='owner-actor' and identity['repository']==repo)
        registry_source=SuccessorImpact(validator_repository=self.code,validator_revision=self.pin,
            source_repository=self.source,state_root=self.state,repository=repo,
            binding=self.binding,build_pins={},profile_digest=sc.digest(profile))
        def merged_body(p,observation):
            row=native._api('GET',native._path('fortis-approvals','pulls/'+str(p['number'])))
            self.assertEqual(row['merge_commit_sha'],observation['mergeSha'])
            self.assertTrue(row['merged'])
            return row['body']
        lineage.domain._source_verify=lambda req:registry_source.verify_registered_merge(
            req,read_merged_body=merged_body)
        from fortis_approvals.r7_unified_candidate import ACTOR as primary_actor
        semantic_actor = primary_actor if kernel_peer else 'agent-1'
        lineage.service.authorize=lambda a,op,s:a in ('owner-actor',semantic_actor) and s['repository']==repo
        self.frames=SemanticFrameService(lineage.service,frame_key=b'f'*32,generation=OLD,
            authorize=lambda a,act,b:a in ('owner-actor',semantic_actor,'internal'),
            provenance=lambda a:'OWNER_DIRECT',internal_actor='internal',
            source_authorize=lambda a,act,b:
                (a=='internal' if act=='SOURCE_PREFLIGHT' else a=='owner-actor'))
        from fortis_approvals.extensions.successor_runtime import _RETAINED_288_ENROLLMENT_SOURCE
        enrollment_source = _RETAINED_288_ENROLLMENT_SOURCE if corrective else 'a'*64
        opt_in=R7UnifiedPolicySourceOptIn(enrollment_source,lambda:'b'*64,
                                        allow_all_method_policy_upgrade=True)
        if kernel_peer:
            from functools import partial
            from fortis_approvals import r7_unified_server as server
            from fortis_approvals.extensions.runtime import ExtensionConfig
            from fortis_approvals.integrations.github.gateway.functional_review_runtime import (
                FunctionalRegistryConfiguration, initialize_functional_state)
            from fortis_approvals.r7_unified_candidate import ACTOR as machine_actor, _fresh_r7_state

            runtime_root = self.root/'gateway-state'
            runtime_root.mkdir(mode=0o700)
            _fresh_r7_state(runtime_root)
            initialize_functional_state(runtime_root, gateway_config['collectorInstanceId'])
            protected_source = runtime_root/'registry-functional-v1'
            shutil.rmtree(protected_source/'validator.git')
            shutil.copytree(self.code, protected_source/'validator.git')
            gateway_origin, gateway_host = 'http://localhost:19203', 'host.docker.internal:19204'
            machine_grant = 'A'*64
            extensions = ExtensionConfig({'schemaVersion':1, 'ownerPolicyEditor':'UNIFIED_V2',
                'ownerPolicyAuthorityUpgrade':'OWNER_ALL_METHODS_V1',
                'providers':{'registry':{'credentials':{}, 'operations':{
                    op:{'policy':'DENY', 'targets':['fortis-approvals']} for op in (
                        'candidate_head','candidate_list_desired','candidate_original_operation')}}}})
            incumbent_peer = object.__new__(GatewayRegistryUnixCandidateRead)
            incumbent_peer._instance, incumbent_peer._scope = lineage.instance, lineage.witness['scopeDigest']
            incumbent_peer._owner_pidfd = None
            incumbent_peer._peer_key, incumbent_peer._check_identity = b'p'*32, lambda: None
            # The incumbent binary treats the retained policy as current.
            from fortis_approvals.integrations.github.gateway import registry_review_policy
            with patch.object(registry_review_policy, 'policy', return_value=incumbent_profile):
                incumbent_peer._functional_config = FunctionalRegistryConfiguration(
                    gateway_config, b'p'*32, scope_digest=incumbent_peer._scope)
                old, owner, self.portal, _ = server.build_r7_unified_candidate(
                    state=runtime_root, owner_origin=gateway_origin, ingress_host=gateway_host,
                    ingress_grant=machine_grant, sonar_transport=server.SonarHTTPTransport(
                        region='eu', bearer_token='local-sonar-fixture-only'),
                    organizations=('pilot',), project_keys=('pilot',), github_pilot=github_config,
                    github_transport=endpoint, extensions=extensions, unified_policy_source_opt_in=opt_in,
                    registry_candidate_reader=incumbent_peer)
            old_scope = old.authority.scope_binding
            old_choices = dict(old.authority.choices)
            old_policies = dict(old.policies)
            native = old.adapters['github']
            owner_call = partial(G2WebAuthnTest.call.__get__(self), origin=gateway_origin,
                                 host=gateway_origin.removeprefix('http://'))
        else:
            machine_actor = 'agent-1'
            owner=OwnerWebAuthn(self.root/'owner.sqlite',origin='http://localhost:18990')
            machine=Authenticator({'machine-secret':'agent-1'})
            old_policies={('agent-1','synthetic','set_ask','existing'):'ASK'}
            old_choices={coord:{'DENY','ASK'} for coord in old_policies}
            old_scope={'fixture':'isolated predecessor'}
            synthetic=SyntheticAdapter(self.root/'ordinary.sqlite')
            core_path=self.root/'core.sqlite'
            old=UnifiedPolicyCore(core_path,adapters={'synthetic':synthetic},policies=old_policies,
                                 authenticator=machine,owner_verifier=owner)
            old.install_policy_authority(old_choices,scope_binding=old_scope)
            witness=snapshot(old,lambda db:authority_witness(old,db))
            owner_call = G2WebAuthnTest.call.__get__(self)
            self.portal = UnifiedPolicyPortal(old,owner)
        witness=snapshot(old,lambda db:authority_witness(old,db))
        history=snapshot(old,lambda db:ReviewedHistory(old,db,
                                    expected_witness_digest=sc.digest(witness)))

        if kernel_peer:
            from fortis_approvals import r7_registry_reader_mount as mount
            socket_peer = stop_peer = None
            gateway_root = self.root/'gateway-mount'
            gateway_root.mkdir(mode=0o700)
            raw = sc.canonical(gateway_config).encode()
            released = {
                'schemaVersion':5, 'enabled':True, 'purpose':'registry-functional-successor-v1',
                'releaseNonce':str(uuid.uuid4()), 'gatewaySourceDigest':enrollment_source,
                'instanceId':lineage.instance, 'scopeDigest':lineage.witness['scopeDigest'],
                'socketPath':str(self.root/'semantic-peer'/'registry.sock'),
                'registryUid':os.geteuid(), 'registryGid':os.getegid(),
                'readerUid':os.geteuid(), 'readerGid':os.getegid(),
                'functionalConfigSha256':sha(raw), 'plannerKeySha256':sha(b'p'*32),
                'semanticFrameKeySha256':sha(b'f'*32), 'semanticGeneration':OLD,
                'semanticProfileDigest':sc.digest(profile), 'semanticInternalActor':'internal',
                'policyHistorySha256':sc.digest(history.seal()),
            }

            def write_mounted(name, data):
                path = gateway_root/name
                path.write_bytes(data)
                path.chmod(0o600)

            write_mounted('functional.json', raw)
            write_mounted('planner.key', b'p'*32)
            write_mounted('semantic-frame.key', b'f'*32)
            write_mounted('policy-history.json', sc.canonical(history.seal()).encode())

            checkout_scratch = self.root/'controller-copy-scratch'
            checkout_scratch.mkdir(mode=0o700)

            def load_peer(seal, *, interlock=None, incumbent_core=None, reuse=False):
                if reuse:
                    self.assertEqual((gateway_root/'profile.json').read_bytes(),
                                     sc.canonical(seal).encode())
                else:
                    write_mounted('profile.json', sc.canonical(seal).encode())
                # This fixture runs both ends as one UID. The real socket and
                # managed peer proof still authenticate every exchange.
                with patch.object(mount, '_check_owner_readonly_mount'), \
                     patch.object(mount, 'GatewayRegistryUnixCandidateRead', return_value=copy.copy(socket_peer)):
                    pins = dict(root=gateway_root, expected_release_nonce=released['releaseNonce'],
                                expected_source_digest=released['gatewaySourceDigest'])
                    if interlock is not None:
                        return mount.reviewed_successor_delivery(
                            **pins, expected_interlock_digest=interlock, incumbent_core=incumbent_core,
                            scratch_root=checkout_scratch)
                    return mount.load_owner_registry_reader(**pins)

            peer = transport = None
        else:
            peer=object.__new__(GatewayRegistryUnixCandidateRead)
            peer._instance=lineage.instance;peer._scope=lineage.witness['scopeDigest'];peer._peer_key=b'p'*32
            transport=GatewayRegistrySemanticTransport(peer,frame_key=b'f'*32,
                generation=OLD,internal_actor='internal')
            transport._exchange=WireTests.exchange.__get__(self)
        controller=Controller(lineage.instance,lineage.witness['scopeDigest'])
        gate = None
        if not kernel_peer:
            gate=MaintenanceGate(instance_id=lineage.instance,scope_digest=lineage.witness['scopeDigest'],
                generation=OLD,read_interlock=controller.read,read_holds=transport.maintenance_snapshot)
        action=('release','merge_and_register')
        recipe_digest=definition(*action).definition_digest
        grants=(MergeContextGrant('owner-actor',release_target,'github','merge_pull_request',
                     'fortis-approvals',repo,recipe_digest),
                MergeContextGrant('owner-actor',release_target,'registry','register_merge',
                     release_target,repo,recipe_digest))
        grant_rows=sorted([g.record() for g in grants],key=sc.canonical)
        enrollment=ContextEnrollment(grants,source_digest=enrollment_source,
            expected_digest=sc.digest({'schemaVersion':1,'sourceDigest':enrollment_source,'grants':grant_rows}))
        semantic_rows=[
            ('owner-actor',*action,release_target,{'repository':repo}),
            ('owner-actor',*action,release_target,lineage.subjects[0]),
            ('owner-actor','github','list_pull_requests','fortis-approvals',{'repository':repo})]
        for actor in ('owner-actor',machine_actor):
            semantic_rows.append((actor,'registry','get_component',release_target,lineage.subjects[0]))
            for operation in ('list_components','plan_batch'):
                semantic_rows.extend((actor,'registry',operation,release_target,subject)
                                     for subject in ({'repository':repo},lineage.subjects[0]))
        semantic_rows=[dict(zip(('actor','service','operation','target','subject'),r))
                       for r in semantic_rows]
        semantic=SemanticEnrollment(semantic_rows,source_digest=enrollment_source,
            expected_digest=sc.digest({'schemaVersion':1,'sourceDigest':enrollment_source,
                                       'grants':sorted(semantic_rows,key=sc.canonical)}))
        previous_schema=snapshot(old,legacy_schema_witness)
        if kernel_peer:
            import sqlite3
            from contextlib import closing
            from fortis_approvals.extensions.composite_preservation import prepare_staged_companion
            incumbent_core = self.root/'incumbent.sqlite'
            with closing(sqlite3.connect(old.path)) as source, closing(sqlite3.connect(incumbent_core)) as copy_db:
                source.backup(copy_db)
        with old._db() as db:
            db.execute('BEGIN IMMEDIATE')
            install_checked(db,expected=previous_schema)
        companion_digest=sc.digest(snapshot(old,inspect_companion))

        self.owner=owner
        self.key=VirtualKey()
        if kernel_peer:
            self.key.enroll = partial(self.key.enroll, origin=gateway_origin)
            self.key.assert_ = partial(self.key.assert_, origin=gateway_origin)
        self.invite=owner.issue_invitation()
        self.call=owner_call
        G2WebAuthnTest.enroll(self)
        coords=semantic.coordinates() | {tuple(row[key]) for row in grant_rows
                                          for key in ('parent','child')}
        choices={**old_choices,**{c:{'DENY','ASK','ALLOW'} for c in coords}}
        scope={**old_scope,'compositeContext':enrollment.sha,'semanticScope':semantic.sha}
        if kernel_peer:
            from fortis_approvals.extensions import successor_runtime
            from fortis_approvals.extensions.maintenance_interlock_reader import InterlockReservations
            from fortis_approvals.integrations.github.gateway.transport import GitHubHTTPTransport
            from fortis_approvals.integrations.registry_contracts.maintenance_contract import bind_record
            from fortis_approvals.tests.test_r7_unified_candidate import create_test_identity

            cert, key = self.root/'gateway.crt', self.root/'gateway.key'
            create_test_identity(cert, key)
            grant = self.root/'machine-grant'
            grant.write_text(machine_grant)
            grant.chmod(0o600)
            sonar = self.root/'sonar-token'
            sonar.write_text('local-sonar-fixture-only')
            sonar.chmod(0o600)
            reservations = InterlockReservations(self.root)

            def read_interlock(**pins):
                return bind_record(controller.record, **pins)

            interlock_patch = patch.object(successor_runtime, 'read_owner_interlock', side_effect=read_interlock)
            interlock_patch.start()
            self.addCleanup(interlock_patch.stop)
            registry_config = None

            def start_registry_writer(profile_path, *, check_readonly=False):
                from contextlib import nullcontext
                from fortis_approvals.registry import protected_source_write as writer
                # Host and controller provisioning are local fixtures.
                with (patch.object(writer, 'SOURCE_MOUNT', evidence_root),
                      patch.object(writer, '_check_owner_readonly_mount'),
                      patch.object(writer, 'read_owner_interlock', side_effect=read_interlock),
                      patch.object(writer, 'InterlockReservations', return_value=reservations),
                      patch.object(reservations, 'reserve', side_effect=nullcontext)):
                    if check_readonly:
                        with self.assertRaisesRegex(Denied,'REGISTRY_SEMANTIC_WRITE_STATE_REQUIRED'):
                            read_service_via_entrypoint(profile_path)
                    digest = sc.digest(json.loads(profile_path.read_text()))
                    if check_readonly:
                        with self.assertRaisesRegex(Denied,'REGISTRY_SUCCESSOR_PROFILE_PIN_CHANGED'):
                            read_service_via_entrypoint(profile_path, readonly=False, expected_profile='0'*64)
                    selected = read_service_via_entrypoint(profile_path, readonly=False, expected_profile=digest)
                    # The sandbox uses one UID/GID on both sides.
                    selected.frames.source_authorize.__self__._identity['uid'] = os.geteuid()
                    return start_kernel_semantic_peer(self, selected.frames, self.root,
                                                      peer_key=(profile_path.parent/'semantic-peer.key').read_bytes())

        server_pair = None
        startup_options = {}

        def build(*, transition, companion, adapter=native, reopening=False, rebind=False):
            nonlocal peer, transport, socket_peer, stop_peer, registry_config, server_pair
            initial = not reopening and not rebind
            from fortis_approvals.extensions.semantic_enrollment import OwnerPrincipalAuth
            if kernel_peer:
                # Compute the expected staged successor pin from the incumbent
                # baseline and independently reviewed scope. The server
                # rebuilds and verifies that authority on the same clone.
                baseline = {**old_policies, **{key:'DENY' for key in coords if key not in old_policies}}
                digest = sc.digest({
                    'baseline':[[list(k),v if type(v) is str else 'CONDITIONAL']
                                for k,v in sorted(baseline.items(), key=lambda item:repr(item[0]))],
                    'choices':[[list(k),sorted(v)] for k,v in sorted(choices.items())],
                    'scope':scope,
                })
            else:
                def owner_active(name):
                    return name==owner.owner
                # The production method checks the already enrolled active key in owner.sqlite.
                auth=OwnerPrincipalAuth(machine,owners={owner.owner:'owner-actor'},active_owner=owner_active)
                core=CompositeUnifiedCore(core_path,adapters={'synthetic':synthetic,
                    'github':adapter,'registry':synthetic,'release':synthetic},policies=dict(old_policies),
                    authenticator=auth,owner_verifier=owner)
                adapter.observation_core=core
                for coord in coords:
                    core.policies[coord]='DENY'
                digest=PolicyAdmission(core,choices,scope_binding=scope).sha
                for coord in coords:
                    del core.policies[coord]
            if kernel_peer:
                from contextlib import nullcontext
                config = {
                    'schemaVersion':1, 'repository':repo, 'target':release_target, 'ownerPrincipal':'owner-actor',
                    'context':grant_rows, 'contextDigest':enrollment.sha,
                    'semantic':semantic_rows, 'semanticDigest':semantic.sha,
                    'successorDigest':digest, 'companionDigest':companion,
                    'interlockDigest':controller.pin, 'transition':transition, 'frozenHandoff':None,
                    'validatorRevision':self.pin, 'impactBinding':self.binding, 'buildPins':{},
                    'ciPolicy':sc.loads_strict(ci.policy), 'ciPolicyDigest':ci.pin,
                }

                if rebind:
                    config.update(schemaVersion=2, retainedEnrollmentSourceDigest=enrollment_source)
                if initial:
                    source_config = {'ownerActor':'owner-actor', 'ownerName':owner.owner,
                        'target':release_target, 'policyAuthorityDigest':digest, 'interlockDigest':controller.pin,
                        'validatorRevision':self.pin, 'impactBinding':self.binding, 'buildPins':{}}
                    _, registry_config = owner_read_configuration(lineage,self.root,
                        operation=('list_components','plan_batch'),machine_actor=machine_actor,
                        source_write=source_config)

                    socket_peer, stop_peer = start_registry_writer(registry_config, check_readonly=True)

                def mount_successor(payload):
                    write_mounted('successor.json', sc.canonical(payload).encode())
                    released['successorSha256'] = sc.digest(payload)
                    return load_peer(released)

                if reopening:
                    self.assertEqual(released['successorSha256'], sc.digest(config))
                    self.assertEqual((gateway_root/'successor.json').read_bytes(),
                                     sc.canonical(config).encode())
                    peer = load_peer(released,reuse=True)
                else:
                    peer = mount_successor(config)
                if initial:
                    for field, code in (
                        ('semanticFrameKeySha256', 'PLANNER_KEY'),
                        ('policyHistorySha256', 'POLICY_HISTORY_PIN_DENIED'),
                        ('semanticProfileDigest', 'SEMANTIC_PROFILE_CHANGED'),
                        ('successorSha256', 'SUCCESSOR_PIN_DENIED'),
                    ):
                        with self.subTest(field=field), self.assertRaisesRegex(Denied,code):
                            load_peer({**released, field:'0'*64})
                    peer = load_peer(released)
                transport = peer._semantic_transport
                if rebind and not reopening:
                    import sqlite3
                    from contextlib import closing
                    from fortis_approvals.extensions.transition_authority import stored_authority_witness
                    source_profile = transport.profile(source_checkpoint=True)
                    target_view = lineage.domain.snapshot()
                    self.assertEqual(source_profile['sourceRevision'], target_view['sourceRevision'])
                    self.assertEqual(source_profile['sourceCheckpoint'], {
                        **{k: target_view[k] for k in ('sourceCursor', 'snapshotRevision', 'eventDigest')},
                        'registryDigest': sc.digest(lineage.domain.maintenance_snapshot()),
                    })
                    frozen = Path(old.path)
                    before_bytes = frozen.read_bytes()
                    receipt = load_peer(released,interlock=controller.pin,incumbent_core=frozen,reuse=True)
                    self.assertNotIn('legacyCompanion',receipt)
                    self.assertEqual(receipt['existingCompanion'],{
                        'schemaDigest':snapshot(old,inspect_companion)['schemaDigest'],
                        'companionDigest':companion,
                        'authorityWitnessDigest':sc.digest(snapshot(old,stored_authority_witness))})
                    self.assertEqual(frozen.read_bytes(),before_bytes)
                    drifted=self.root/'corrective-drift.sqlite'
                    shutil.copy2(frozen,drifted)
                    with closing(sqlite3.connect(drifted)) as db, db:
                        db.execute('UPDATE owner_local_policy_v2_meta SET authority=?',('0'*64,))
                    with self.assertRaisesRegex(Denied,'COMPOSITE_SUCCESSOR_MODE_MISMATCH'):
                        load_peer(released,interlock=controller.pin,incumbent_core=drifted,reuse=True)
                if initial:
                    self.assertEqual(peer._functional_config.value, gateway_config)
                    with self.assertRaisesRegex(Denied, 'P5_REGISTRY_POLICY_REFERENCE_MISMATCH'):
                        registry_review_policy.policy_reference(
                            lambda: gateway_config['policyReference'], owner_scope['policyReferenceDigest'])
                    with self.assertRaisesRegex(Denied,'R7_REGISTRY_SUCCESSOR_CONTROLLER_PIN_CHANGED'):
                        load_peer(released,interlock='0'*64,incumbent_core=incumbent_core)
                    before = incumbent_core.read_bytes()
                    receipt = load_peer(released,interlock=controller.pin,incumbent_core=incumbent_core)
                    self.assertEqual(receipt['legacyCompanion'],previous_schema)
                    self.assertEqual(receipt['companionDigest'],companion)
                    self.assertEqual(incumbent_core.read_bytes(),before)
                    apply_clone = self.root/'apply-preview.sqlite'
                    shutil.copyfile(incumbent_core,apply_clone)
                    prepare_staged_companion(apply_clone, legacy=receipt['legacyCompanion'],
                        expected_digest=receipt['companionDigest'],
                        verify_history=peer._policy_history.verify_incumbent_storage)

                    # Policy history can drift without changing the Core request rows.
                    import sqlite3
                    from contextlib import closing
                    drifted = self.root/'policy-drift.sqlite'
                    shutil.copyfile(incumbent_core,drifted)
                    with closing(sqlite3.connect(drifted)) as db, db:
                        db.execute('UPDATE owner_local_policy_v2_meta SET legacy_digest=?', ('0'*64,))
                    drifted_bytes = drifted.read_bytes()
                    with self.assertRaisesRegex(Denied,'COMPOSITE_INCUMBENT_CLONE_CHANGED'):
                        load_peer(released,interlock=controller.pin,incumbent_core=drifted)
                    with self.assertRaisesRegex(Denied,'COMPOSITE_INCUMBENT_CLONE_CHANGED'):
                        prepare_staged_companion(drifted, legacy=receipt['legacyCompanion'],
                            expected_digest=receipt['companionDigest'],
                            verify_history=peer._policy_history.verify_incumbent_storage)
                    self.assertEqual(drifted.read_bytes(),drifted_bytes)
                options = dict(state=runtime_root, grant_path=grant, sonar_token_path=sonar,
                    cert_path=cert, key_path=key, region='eu', organizations=('pilot',), project_key='pilot',
                    release_nonce=released['releaseNonce'], bind_host='127.0.0.1',
                    github_pilot=github_config, extensions=extensions)

                from fortis_approvals.extensions.staging import ReleaseGate
                with (patch.object(ReleaseGate, 'ready', return_value=reopening),
                      patch.object(server, '_owner_release_unified_policy', return_value=opt_in),
                      patch.object(server, 'build_r7_unified_candidate',
                                   wraps=server.build_r7_unified_candidate) as candidate,
                      patch.object(server, 'runtime_endpoints', return_value=(gateway_origin,gateway_host)),
                      patch.object(GitHubHTTPTransport, 'from_file', return_value=endpoint),
                      patch.object(server, 'OWNER_PORT', 0), patch.object(server, 'MACHINE_PORT', 0),
                      patch.object(successor_runtime, 'InterlockReservations', return_value=reservations),
                      patch.object(reservations, 'reserve', side_effect=nullcontext)):
                    if initial:
                        invalid = mount_successor({**config, 'interlockDigest':'0'*64})
                        with self.assertRaisesRegex(Denied,'MAINTENANCE_STATE_UNKNOWN'):
                            server.create_servers(**options, registry_candidate_reader=invalid)
                        candidate.assert_not_called()
                        peer = mount_successor(config)
                        transport = peer._semantic_transport
                        location = proof_root.stat()
                        with patch.object(proof, 'mount_binding',
                                return_value={'device':location.st_dev,'inode':location.st_ino+1}):
                            with self.assertRaisesRegex(Denied,'SOURCE_EVIDENCE_BINDING_CHANGED'):
                                server.create_servers(**options, registry_candidate_reader=peer)
                        candidate.assert_not_called()
                    owner_server, machine_server = server.create_servers(**options, registry_candidate_reader=peer)
                if startup_replay:
                    startup_options.update(candidate.call_args.kwargs)
                server_pair = (owner_server, machine_server)
                self.addCleanup(owner_server.server_close)
                self.addCleanup(machine_server.server_close)
                self.assertGreater(owner_server.server_port, 0)
                self.assertGreater(machine_server.server_port, 0)
                self.portal = owner_server.get_app()
                machine_app = machine_server.get_app()

                def ingress(env, start):
                    return machine_app({**env, 'HTTP_HOST':gateway_host, 'wsgi.url_scheme':'https',
                                        'HTTP_AUTHORIZATION':'Bearer '+machine_grant}, start)

                self.ingress = ingress
                # Exercise the actual staged machine wrapper and classifier:
                # metadata catalog is passive; ordinary integration calls are not.
                with patch.object(machine_app.delegate.gate,'reserve',
                                  side_effect=Denied('RELEASE_MAINTENANCE')):
                    status,catalog=SemanticAccessTests.http(self,'/v1/integrations/catalog',{})
                    self.assertEqual(status,200,catalog)
                    self.assertIn('configurationDigest',catalog)
                    self.assertEqual(SemanticAccessTests.http(self,
                        '/v1/integrations/catalog',{'unexpected':True})[0],403)
                    status,caps=SemanticAccessTests.http(self,'/v1/workspace/capabilities',{})
                    self.assertEqual(status,200,caps)
                    self.assertEqual(caps['repository'],'fortis-approvals')
                    self.assertIn('inspect',caps['workspaceOperations'])
                    self.assertEqual(SemanticAccessTests.http(self,
                        '/v1/workspace/capabilities',{'unexpected':True})[0],403)
                if not reopening:
                    blocked = {'service':'registry','operation':'list_components'}
                    self.assertEqual(SemanticAccessTests.http(self, '/v1/reads', blocked),
                                     (403, {'error':'RELEASE_STAGED_MUTATIONS_BLOCKED'}))
                self.portal.gate.ready = lambda: True  # simulated owner activation for the local ports
                # The gate callbacks are used after the factory returns as well.
                reservations.reserve = nullcontext
                return machine_app.broker.core

            def native_provider(current):
                local_discovery=NativeMergeDiscovery(current,repository=repo,
                    read_guard=discovery.read_guard,branch_guard=discovery.branch_guard,project=projector)
                local_reader=NativeMergeReceiptReader(current,source_repository=self.source,
                    state_root=self.state,read_guard=reader.read_guard)
                return NativeMergeProvider(local_discovery,local_reader)
            composition=ReviewedRegistrySuccessor(history=history,
                context=enrollment,
                semantic=semantic,owner_principal='owner-actor',repository=repo,target=release_target,
                build_native_provider=native_provider,transport=transport,gate=gate,
                profile_digest=sc.digest(profile),successor_digest=digest,
                companion_digest=companion,transition=transition,
                provider_guard=lambda a,row,step:
                    ProviderGuard(True,a=='owner-actor','ASK' if step['ordinal']==0 else 'ALLOW','a'*64),
                effect_guard=lambda ctx:ctx.actor=='owner-actor' and ctx.target==release_target,
                ready=lambda *_:True)
            core.auth=composition.owner_auth(machine,owner)
            base=RepoIntentBroker(core,actor_operations={})
            base_ingress=RepoIngress(base,host='localhost:18992',allow_http_local_test=True,max_bytes=32768)
            base_portal=UnifiedPolicyPortal(core,owner)
            base_portal._extension_runtime=None
            self.portal,self.ingress=composition.install(core=core,portal=base_portal,
                ingress=base_ingress,machine_base=base_ingress,native={'adapter':adapter},reader=peer,
                incumbent_choices=old_choices,incumbent_scope=old_scope,opt_in=opt_in,
                release_active=reopening)
            return core
        def change_policy(core, cookie, csrf, coord, revision, desired):
            actor,service,operation,target=coord
            candidate={'actor':actor,'provider':service,'operation':operation,'target':target,
                       'scope':'exact','expectedPolicy':'DENY','desiredPolicy':desired,
                       'expectedRevision':revision,'expectedPolicyVersion':core.policy_version,
                       'reasonCode':'ISOLATED_SCOPE_REVIEW'}
            code,change,_=self.call('/v1/owner/policy/editor/begin',{'candidate':candidate},
                                     cookie=cookie,csrf=csrf)
            self.assertEqual(code,200,change)
            code,saved,_=self.call('/v1/owner/policy/editor/finish',{'ceremonyId':change['ceremonyId'],
                'change':change['change'],'response':self.key.assert_(change)},cookie=cookie,csrf=csrf)
            self.assertEqual(code,200,saved)

        core=build(transition=True,companion=companion_digest)
        retained_policies={}
        if corrective:
            # Reproduce the owner's reported partial configuration before
            # copying the source. No provider execution or product approval.
            cookie,csrf=G2WebAuthnTest.login(self)
            for service,op,target,policy in (
                    ('release','merge_and_register',release_target,'ASK'),
                    ('github','merge_pull_request','fortis-approvals','ASK'),
                    ('github','list_pull_requests','fortis-approvals','ALLOW')):
                coord=('owner-actor',service,op,target)
                self.assertIn(coord,coords)
                change_policy(core,cookie,csrf,coord,len(retained_policies),policy)
                retained_policies[coord]=policy
            self.assertEqual(endpoint.writes,0)
            before = snapshot(core, lambda db: authority_witness(core,db))
            frozen_companion = snapshot(core,inspect_companion)
            self.assertEqual(frozen_companion['parents'],0)
            old_gateway, old_state, old_seal = gateway_root, runtime_root, dict(released)
            old_files = {p.name:p.read_bytes() for p in old_gateway.iterdir()}
            for listener in server_pair:
                listener.server_close()
            stop_peer()
            self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),before)
            runtime_root=self.root/'corrective-state'
            shutil.copytree(old_state,runtime_root)
            gateway_root=self.root/'corrective-mount'
            shutil.copytree(old_gateway,gateway_root)
            new_source='9'*64
            from fortis_approvals.extensions.successor_runtime import project_corrective_profiles
            old_registry = sc.loads_strict(registry_config.read_bytes())
            # The fixture's original initial transition has just been
            # installed. Model the separately sealed #288 recovery profile.
            old_composition={**sc.loads_strict(old_files['successor.json']),
                             'transition':False,'companionDigest':sc.digest(frozen_companion)}
            recovered_seal={**old_seal,'successorSha256':sc.digest(old_composition)}
            old_registry_files={p.name:p.read_bytes() for p in registry_config.parent.iterdir()}
            next_peer,next_frame=b'x'*32,b'y'*32
            kw=dict(expected_gateway_digest=sc.digest(recovered_seal),
                    expected_registry_digest=sc.digest(old_registry),new_source_digest=new_source,
                    nonce=str(uuid.uuid4()),peer_key_digest=sha(next_peer),frame_key_digest=sha(next_frame))
            # The test profile uses the same UID and fixture-specific
            # socket path. Its generation is independently pinned.
            projected=project_corrective_profiles(recovered_seal,old_registry,old_composition,**kw)
            with self.assertRaisesRegex(Denied,'R7_REGISTRY_CORRECTIVE_SOURCE_SEAL_CHANGED'):
                project_corrective_profiles(recovered_seal,old_registry,old_composition,
                                            **{**kw,'expected_gateway_digest':'0'*64})
            with self.assertRaisesRegex(Denied,'R7_REGISTRY_CORRECTIVE_PAIR_CHANGED'):
                project_corrective_profiles(recovered_seal,old_registry,old_composition,
                                            **{**kw,'peer_key_digest':old_registry['semantic']['peerKeyDigest']})
            # Re-project the already-installed v2 profile from a separately
            # checked incumbent. The oldest enrollment pin must survive.
            incumbent=projected
            next_peer,next_frame=b'j'*32,b'k'*32
            next_source='8'*64
            next_inputs=dict(expected_gateway_digest=sc.digest(incumbent['gateway']),
                expected_registry_digest=sc.digest(incumbent['registry']),
                new_source_digest=next_source,nonce=str(uuid.uuid4()),
                peer_key_digest=sha(next_peer),frame_key_digest=sha(next_frame))
            profiles=(incumbent['gateway'],incumbent['registry'],incumbent['successor'])
            deny='R7_REGISTRY_CORRECTIVE_SOURCE_SEAL_CHANGED'
            with self.assertRaisesRegex(Denied,deny):
                project_corrective_profiles(*profiles,**next_inputs)
            next_inputs['expected_gateway_source_digest']=new_source
            with self.assertRaisesRegex(Denied,deny):
                project_corrective_profiles(*profiles,**{**next_inputs,'expected_gateway_source_digest':next_source})
            with self.assertRaisesRegex(Denied,deny):
                project_corrective_profiles(*profiles,**{**next_inputs,'new_source_digest':new_source})
            with self.assertRaisesRegex(Denied,deny):
                project_corrective_profiles(incumbent['gateway'],old_registry,incumbent['successor'],**next_inputs)
            projected=project_corrective_profiles(*profiles,**next_inputs)
            from fortis_approvals.extensions.successor_runtime import project_staged_profiles
            from fortis_approvals.tests.test_maintenance_gate import Controller
            from fortis_approvals.tests.test_registry_semantic_contract import begin
            ctrl=Controller(profiles[0]['instanceId'],profiles[0]['scopeDigest'],
                            profiles[0]['semanticGeneration'])
            target_generation='7'*64
            item=begin(repo=profiles[2]['repository'],target='fortis-gateway')
            attempt={'attemptId':str(uuid.uuid4()),'subject':item['subject'],'source':item['source'],
                     'restrictionDigest':'c'*64,'sourceGeneration':ctrl.record['generation'],
                     'targetGeneration':target_generation}
            ctrl.advance('DRAINING',attempt=attempt)
            for phase in ('FROZEN_BEFORE_CHECK','CHECK_SEALED','APPLY_STOP'):
                ctrl.advance(phase)
            ctrl.advance('STAGED_TARGET_FROZEN',generation=target_generation)
            handoff={'role':'staged_target','attemptId':attempt['attemptId'],
                     'restrictionDigest':attempt['restrictionDigest'],'interlockDigest':ctrl.pin,
                     'registryDigest':'d'*64}
            inputs={**next_inputs,'handoff':handoff,'staged_record':ctrl.record,
                    'staged_companion_digest':'e'*64}
            originals=copy.deepcopy(profiles)
            staged=project_staged_profiles(*profiles,**inputs)
            self.assertEqual(profiles,originals)
            self.assertEqual(staged['gateway']['semanticGeneration'],target_generation)
            self.assertEqual(staged['registry']['semantic']['generation'],target_generation)
            self.assertEqual(staged['registry']['sourceWrite']['interlockDigest'],ctrl.pin)
            self.assertEqual(staged['gateway']['successorSha256'],sc.digest(staged['successor']))
            self.assertEqual(staged['successor'],{**projected['successor'],'schemaVersion':3,'latestPin':True,
                'frozenHandoff':handoff,'interlockDigest':ctrl.pin,'companionDigest':'e'*64})
            self.assertIs(staged['registry']['sourceWrite']['latestPin'],True)
            # Bootstrap already has a fresh checked nonce/keys. Finalization
            # must not rotate either or change the retained authority. This
            # is synthetic phase evidence; real SQLite receipt reconstruction
            # is exercised by the bootstrap source-lineage test.
            from fortis_approvals.extensions.successor_runtime import project_bootstrap_final_profiles
            from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc
            pre_g,pre_r,pre_c=(projected[k] for k in ('gateway','registry','successor'))
            # The local socket fixture uses intentionally different mocked
            # peer UIDs. Model the exact matched host reader here only.
            pre_r={**pre_r,'readerUid':pre_g['readerUid'],'readerGid':pre_g['readerGid']}
            sem=pre_r['semantic']
            binding={'instanceId':pre_r['instanceId'],'scopeDigest':sc.digest(pre_r['scope']),
                'profileDigest':sem['successorProfileDigest'],'generation':sem['generation'],
                'internalActor':sem['internalActor'],'peerKeyDigest':sem['peerKeyDigest'],
                'frameKeyDigest':sem['frameKeyDigest'],'socketPath':pre_r['socketPath'],
                'readerUid':pre_r['readerUid'],'readerGid':pre_r['readerGid'],
                'authorityDigest':pre_r['sourceWrite']['policyAuthorityDigest'],
                'interlockDigest':pre_r['sourceWrite']['interlockDigest']}
            subjects=mc.paired_subjects(repo)
            items={role:{**begin(repo=repo,target=subject['targetId']),'subject':subject}
                   for role,subject in subjects.items()}
            checkpoint={'sourceRevision':4,'snapshotRevision':4,'sourceCursor':items['gateway']['source']['sourceSha'],
                'eventDigest':'a'*64,'profileDigest':sem['successorProfileDigest']}
            from fortis_approvals.extensions.transition_authority import stored_authority_witness
            companion_witness={'schemaDigest':frozen_companion['schemaDigest'],
                'companionDigest':pre_c['companionDigest'],
                'authorityWitnessDigest':sc.digest(snapshot(core,stored_authority_witness))}
            checked={'gateway':{'result':'BOOTSTRAP_GATEWAY_MATERIAL_ONLY','profileDigest':sc.digest(pre_g),
                'sourceDigest':pre_g['gatewaySourceDigest'],'releaseNonce':pre_g['releaseNonce'],
                'incumbentProfileDigest':sc.digest(incumbent['gateway']),'companion':companion_witness,
                'binding':binding},'registry':{'result':'BOOTSTRAP_REGISTRY_MATERIAL_ONLY',
                'profileDigest':sc.digest(pre_r),'binding':binding,'checkpoint':checkpoint,'items':items,
                'sourceMigrationReceipt':{},'review':{'authorityWitnessDigest':companion_witness['authorityWitnessDigest'],'ownerReviewProofDigest':'f'*64}},
                'artifacts':{role:items[role]['source']['artifactSha256'] or 'a'*64 for role in items}}
            if rebind_seal:
                checkpoint.update(sourceRevision=7,snapshotRevision=7)
                delivery={'deliveryProofDigest':'d'*64,'deliveryWitnessDigest':companion_witness['authorityWitnessDigest'],
                          'deliverySourceSha':checkpoint['sourceCursor']}
                checked['gateway'].update(delivery)
                checked['registry']['review'].update(reviewSchemaVersion=4,**delivery)
                checked['registry']['sourceMigrationReceipt'].update(kind='BOOTSTRAP_AUTHORITY_REBIND',
                    sourceRevision=7,sourceCursor=checkpoint['sourceCursor'])
                wrong=copy.deepcopy(checked);wrong['gateway']['deliveryProofDigest']='0'*64
                with self.assertRaises(Denied):mc.bootstrap_compatibility_digest(wrong)
            seed=Controller(pre_g['instanceId'],pre_g['scopeDigest'],pre_g['semanticGeneration']).record
            owner_go={'schemaVersion':1,'attemptId':str(uuid.uuid4()),'checkDigest':'c'*64,
                'sourceRecordDigest':'d'*64,'compatibilityDigest':mc.bootstrap_compatibility_digest(checked),
                'reviewDigest':'e'*64,'evidenceDigest':'1'*64,'reviewProofDigest':'f'*64,
                'targetGeneration':target_generation,'recordedAt':100}
            # The fixture's original interlock pin is the same genesis.
            self.assertEqual(sc.digest(seed),binding['interlockDigest'])
            auth=mc.bootstrap_pair_authorization(checked,owner_go,{'sha256':{},'summary':{}},
                review_sha256='e'*64,evidence_sha256='1'*64,seed_digest=sc.digest(seed))
            pair=mc.paired_begin({'schemaVersion':1,'attemptId':auth['attemptId'],'checkpoint':checkpoint,
                'items':items,'artifacts':checked['artifacts'],'controllerReceiptDigest':sc.digest(auth),
                'compatibilityReadbackDigest':auth['compatibilityDigest']},repo)
            holds={'instanceId':binding['instanceId'],'scopeDigest':binding['scopeDigest'],
                'snapshotRevision':checkpoint['snapshotRevision']+2,'eventDigest':'a'*64,'holds':[]}
            receipts=[]
            for role in ('registry','gateway'):
                ident=mc.paired_operation_id(pair['attemptId'],role)
                holds['holds'].append({'attemptId':ident,'subject':items[role]['subject'],'source':items[role]['source'],
                    'restrictionDigest':'c'*64,'stateFreeze':True,'blockedOperations':[],
                    'pairId':pair['attemptId'],'pairDigest':sc.digest(pair)})
                receipts.append({'operationId':ident,'eventKind':'PROTECTED_PAIRED_BEGIN','instanceId':binding['instanceId'],
                    'subject':items[role]['subject'],'recordedAt':100,'technicalInstallationVerified':False})
            plan=mc.bootstrap_phase_plan(seed,auth,pair,receipts,holds)
            result={'result':'BOOTSTRAP_PAIR_BEGIN_ACCOUNTED_ONLY','pair':pair,'receipts':receipts,
                'holdSnapshot':holds,'registryDigest':plan['registryDigest'],'phasePlan':plan,
                'hostAccepted':False,'admissionAllowed':False}
            publication={'schema':'fortis-successor-maintenance-publication-v2','state':'Committed',
                'sourceRecordHash':auth['sourceRecordDigest'],'record':plan['records'][-2],
                'digest':sc.digest(plan['records'][-2]),'previous':plan['records'][-3],
                'registryDigest':plan['registryDigest'],'previousRegistryDigest':plan['registryDigest']}
            final_inputs=dict(checked=checked,authorization=auth,seed=seed,begin=result,publication=publication)
            pre=(pre_g,pre_r,pre_c);before_final=copy.deepcopy(pre)
            final=project_bootstrap_final_profiles(*pre,**final_inputs)
            self.assertEqual(pre,before_final)
            self.assertEqual(final['gateway'],{**pre_g,'semanticGeneration':target_generation,
                'successorSha256':sc.digest(final['successor'])})
            self.assertEqual(final['registry'],{**pre_r,'semantic':{**sem,'generation':target_generation},
                'sourceWrite':{**pre_r['sourceWrite'],'latestPin':True,'interlockDigest':plan['handoff']['interlockDigest']}})
            self.assertEqual(final['successor'],{**pre_c,'schemaVersion':3,'latestPin':True,
                'frozenHandoff':plan['handoff'],'interlockDigest':plan['handoff']['interlockDigest']})
            with self.assertRaises(Denied):
                project_bootstrap_final_profiles(*pre,**{**final_inputs,'publication':{**publication,'state':'Pending'}})
            with self.assertRaises(Denied):
                project_bootstrap_final_profiles({**pre_g,'releaseNonce':str(uuid.uuid4())},pre_r,pre_c,**final_inputs)
            prepared_root=self.root/'bootstrap-prepared-gateway'
            final_root=self.root/'bootstrap-final-gateway'
            for root in (prepared_root,final_root):root.mkdir(mode=0o700)
            files={**old_files,'profile.json':sc.canonical(pre_g).encode(),
                   'successor.json':sc.canonical(pre_c).encode(),
                   'planner.key':next_peer,'semantic-frame.key':next_frame}
            for name,raw in files.items():
                path=prepared_root/name;path.write_bytes(raw);path.chmod(0o600)
            pin_target={'device':final_root.stat().st_dev,'inode':final_root.stat().st_ino}
            from fortis_approvals.extensions import maintenance_interlock_reader as ir
            from types import SimpleNamespace
            phase=(publication['record'],{'interlockDigest':publication['digest'],
                                          'registryDigest':publication['registryDigest']})
            def seal(verify):
                with (patch.object(mount,'_check_owner_readonly_mount'),
                      patch.object(mount,'GatewayRegistryUnixCandidateRead',return_value=copy.copy(socket_peer)),
                      patch.object(mount,'_exact_mountinfo',return_value=True),
                      patch.object(mount.os,'statvfs',return_value=SimpleNamespace(f_flag=os.ST_RDONLY if verify else 0)),
                      patch.object(ir,'read_latest_interlock',return_value=phase)):
                    return mount.seal_bootstrap_gateway_material(**final_inputs,registry_profile=pre_r,
                        verify_only=verify,expected_target=pin_target,incumbent_core=Path(core.path),
                        root=prepared_root,target=final_root)
            sealed=seal(False)
            self.assertEqual(seal(True),sealed)
            self.assertEqual(sealed['profileDigest'],sc.digest(final['gateway']))
            self.assertEqual(sealed['registryProfileDigest'],sc.digest(final['registry']))
            self.assertEqual({p.name:p.read_bytes() for p in prepared_root.iterdir()},files)
            self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),before)
            # Exercise the actual ordinary material branch on the same
            # preserved Core and the already sealed bootstrap profile.
            from fortis_approvals.extensions.successor_runtime import _project_retained_profiles
            from fortis_approvals.integrations.registry_contracts import maintenance_seal
            prep2=_project_retained_profiles(final['gateway'],final['registry'],final['successor'],
                expected_gateway_digest=sc.digest(final['gateway']),expected_registry_digest=sc.digest(final['registry']),
                expected_gateway_source_digest=pre_g['gatewaySourceDigest'],new_source_digest='9'*64,
                nonce=str(uuid.uuid4()),peer_key_digest=sha(b'l'*32),frame_key_digest=sha(b'm'*32),staged=True)
            g2,r2,c2=(prep2[k] for k in ('gateway','registry','successor'))
            prep_root=self.root/'ordinary-prepared-gateway';target_root=self.root/'ordinary-final-gateway'
            for root in (prep_root,target_root):root.mkdir(mode=0o700)
            files2={**files,'profile.json':sc.canonical(g2).encode(),'successor.json':sc.canonical(c2).encode(),
                    'planner.key':b'l'*32,'semantic-frame.key':b'm'*32}
            normal=plan['records'][-1]
            for phase_name in ('BACKUP_FROZEN','PROMOTE_FROZEN','COMPLETION_PENDING','NORMAL'):
                normal=mc.validate_transition(normal,{**normal,'phase':phase_name,'sequence':normal['sequence']+1,
                    'previousDigest':sc.digest(normal),'proofDigest':'1'*64})
            from contextlib import nullcontext
            # First expansion uses the real sealed incumbent Core and its
            # history, but synthetic reviewed merge and pair observations.
            from fortis_approvals.integrations.registry_contracts.transition_contract import ENROLLMENT_BASE
            from fortis_approvals.extensions.successor_runtime import ProtectedRegistrySuccessor
            exp_old=ProtectedRegistrySuccessor(final['successor'],source_digest=final['gateway']['gatewaySourceDigest'])
            exp_context=exp_old.context.metadata()['grants']
            exp_semantic=exp_old.semantic.metadata()['grants']
            extra=next(row for row in exp_semantic if row['service']=='registry' and row['operation']=='get_component')
            # Pick a valid, absent read scope on the existing operation.
            expanded=exp_semantic+[{**extra,'subject':{'repository':repo,'targetId':'expanding-fixture','environment':'production'}}]
            newsource=g2['gatewaySourceDigest']
            def pin(rows):return sc.digest({'schemaVersion':1,'sourceDigest':newsource,'grants':sorted(rows,key=sc.canonical)})
            witness=snapshot(core,lambda db:authority_witness(core,db))
            if linked_controller:
                from fortis_approvals.tests.test_registry_source_lineage import SourceLineageTests
                from fortis_approvals.tests.expanding_controller_fixture import exercise
                def replay_linked_admission(reader,incumbent_core,expected,evidence_binding):
                    source=(Path(__file__).resolve().parents[1]/'deploy/Manage-Integrations.ps1').read_text()
                    code=source.split('function Read-EnrollmentAdmission {',1)[1].split("$Code=@'\n",1)[1].split("\n'@",1)[0]
                    env={'__name__':'linked_offline_admission_fixture'}
                    exec(compile(code,'<linked-admission-readback>','exec'),env)
                    nonce=reader._release_nonce
                    with (patch.object(server,'_owner_release_unified_policy',return_value=opt_in),
                          patch.object(server,'runtime_endpoints',return_value=(gateway_origin,gateway_host)),
                          patch.object(env['GitHubHTTPTransport'],'request',side_effect=AssertionError('network forbidden'))):
                        return env['compile_admission'](reader,sc.loads_strict(reader._policy_history._raw),expected,
                            region='eu',organizations=('pilot',),project_key='pilot',github_pilot=github_config,
                            extensions=extensions,release_nonce=nonce,publisher_profile=None,publisher_grant=None,
                            machine_shell=None,owner_ready=lambda name:self.assertEqual(name,owner.owner),
                            incumbent_core=incumbent_core,evidence_binding=evidence_binding)
                other=SourceLineageTests()
                self.addCleanup(other.doCleanups)
                other.setUp(owner_scope=owner_scope,instance_id=registry_instance)
                other._bootstrap_offline_pair_exact_check_and_lost_ack(exceptional=True,continuation=True,
                    rebind=True,postmerge=5,enrollment_edge=True,linked_driver=lambda *args:exercise(
                    self,*args,core=core,gateway_root=final_root,gateway_profile=final['gateway'],
                    old_composition=final['successor'],new_source=newsource,old_peer=socket_peer,
                    validator=self.code,forward=linked_controller in ('forward','next_epoch_forward','next_epoch_return'),
                    manual_edges=manual_edges,next_epoch=linked_controller if linked_controller in
                        ('next_epoch_forward','next_epoch_return') else None,
                    base_previous_scope=getattr(old,'_reviewed_previous_scope',None),
                    base_predecessor=getattr(old,'_reviewed_registry_predecessor',None),
                    compile_replay=replay_linked_admission))
                return
            if replay_admission:
                source=(Path(__file__).resolve().parents[1]/'deploy/Manage-Integrations.ps1').read_text()
                code=source.split('function Read-EnrollmentAdmission {',1)[1].split("$Code=@'\n",1)[1].split("\n'@",1)[0]
                env={'__name__':'offline_admission_fixture'}
                exec(compile(code,'<admission-readback>','exec'),env)
                with (patch.object(mount,'_check_owner_readonly_mount'),
                      patch.object(mount,'GatewayRegistryUnixCandidateRead',return_value=copy.copy(socket_peer)),
                      patch.object(server,'_owner_release_unified_policy',return_value=opt_in),
                      patch.object(server,'runtime_endpoints',return_value=(gateway_origin,gateway_host)),
                      patch.object(env['GitHubHTTPTransport'],'request',side_effect=AssertionError('network forbidden'))):
                    replay_reader,_,_=mount._load_sealed_registry_reader(final_root,final['gateway']['releaseNonce'],final['gateway']['gatewaySourceDigest'])
                    history=sc.loads_strict(replay_reader._policy_history._raw)
                    from fortis_approvals.tests.expanding_controller_fixture import admission_mount_fixture, rootpin
                    from fortis_approvals.extensions import successor_source_delivery as delivery
                    writer=delivery.SuccessorSourceDelivery
                    with admission_mount_fixture(proof_root,replay_reader):
                        result=env['compile_admission'](replay_reader,history,core.authority.sha,region='eu',organizations=('pilot',),
                            project_key='pilot',github_pilot=github_config,extensions=extensions,release_nonce=final['gateway']['releaseNonce'],
                            publisher_profile=None,publisher_grant=None,machine_shell=None,owner_ready=lambda name:self.assertEqual(name,owner.owner),
                            evidence_binding=rootpin(proof_root))
                    self.assertIs(delivery.SuccessorSourceDelivery,writer)
                self.assertEqual(sc.digest(result),core.authority.sha)
                self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),witness)
                return
            if preview_authority or startup_replay:
                en={'sourceDigest':newsource,'semantic':expanded,'semanticDigest':pin(expanded),
                    'context':exp_context,'contextDigest':pin(exp_context)}
                next_context=ContextEnrollment.from_reviewed_rows(exp_context,source_digest=newsource,expected_digest=en['contextDigest'])
                next_semantic=SemanticEnrollment(expanded,source_digest=newsource,expected_digest=en['semanticDigest'])
                expected=PolicyAdmission(core,dict(core.authority.choices),scope_binding={
                    **core.authority.scope_binding,'compositeContext':next_context.sha,'semanticScope':next_semantic.sha}).sha
            if preview_authority:
                admission={'baseline':[[list(k),v if type(v) is str else 'CONDITIONAL']
                    for k,v in sorted(core.authority.baseline.items(),key=lambda row:repr(row[0]))],
                    'choices':[[list(k),sorted(v)] for k,v in sorted(core.authority.choices.items())],
                    'scope':core.authority.scope_binding}
                def preview(**changes):
                    args=dict(incumbent_nonce=final['gateway']['releaseNonce'],
                        incumbent_source_digest=final['gateway']['gatewaySourceDigest'],
                        incumbent_profile_digest=sc.digest(final['gateway']),incumbent_admission=admission,
                        enrollment=en,new_source_digest=newsource,incumbent_core=Path(core.path),
                        normal=normal,root=final_root)
                    with (patch.object(mount,'_check_owner_readonly_mount'),
                          patch.object(mount,'GatewayRegistryUnixCandidateRead',return_value=copy.copy(socket_peer)),
                          patch.object(ir.InterlockReservations,'exclusive',return_value=nullcontext(True)),
                          patch.object(ir,'read_latest_interlock',return_value=(normal,mc.latest_projection(normal,committed=True,registry_digest=None)))):
                        return mount.preview_expanding_gateway_authority(**{**args,**changes})
                result=preview()
                self.assertEqual(result['authorityWitness'],witness)
                self.assertEqual(result['successorAuthorityDigest'],expected)
                self.assertEqual(result['enrollment']['authorityDigest'],expected)
                self.assertFalse(result['deploymentAuthorized'])
                with self.assertRaises(Denied):preview(incumbent_admission={**admission,'choices':[]})
                with self.assertRaises(Denied):preview(enrollment={**en,'semantic':exp_semantic,'semanticDigest':pin(exp_semantic)})
                self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),witness)
                return
            ec={**checkpoint,'sourceRevision':11,'snapshotRevision':20,'sourceCursor':ENROLLMENT_BASE,
                'catalogSha256':items['gateway']['source']['catalogSha256'],'instanceId':normal['registryInstanceId'],
                'scopeDigest':normal['scopeDigest']}
            review={'schemaVersion':1,'checkpoint':ec,'proposal':{'expectedSourceRevision':11},
                'task':'registry-ordinary-release-ready-20261130','actionRevision':'4'*40,
                'predecessorAuthorityDigest':final['successor']['successorDigest'],
                'successorAuthorityDigest':expected if startup_replay else '6'*64,
                'authorityWitnessDigest':sc.digest(witness),'contextDigest':pin(exp_context),'semanticDigest':pin(expanded),
                'ownerReviewProofDigest':'5'*64}
            edge={'schemaVersion':4,'instanceId':ec['instanceId'],'operationId':str(uuid.uuid4()),
                'sourceRevision':12,'sourceCursor':'f'*40,'eventDigest':'3'*64,'requestDigest':'2'*64,
                'kind':'OWNER_REVIEWED_ENROLLMENT_EDGE','deploymentAuthorized':False,'integrityModel':'LOCAL_EVENT_CHAIN_ONLY'}
            ea={'schemaVersion':1,'attemptId':str(uuid.uuid4()),'targetNonce':str(uuid.uuid4()),
                'sourceRecordDigest':'1'*64,'targetGeneration':'e'*64,'recordedAt':300,
                'normalDigest':sc.digest(normal),'originalCheckpoint':ec,'gatewayReceiptDigest':'b'*64,
                'reviewDigest':sc.digest(review),'evidenceDigest':'c'*64,'edgeReceipt':edge,
                **{k:review[k] for k in ('authorityWitnessDigest','predecessorAuthorityDigest','successorAuthorityDigest')}}
            ei=copy.deepcopy(items)
            for row in ei.values():row['source']['sourceSha']=edge['sourceCursor']
            ep=mc.expanding_pair(normal,ea,{**checkpoint,'sourceRevision':12,'snapshotRevision':21,
                'sourceCursor':edge['sourceCursor']},ei,checked['artifacts'])
            eh={**holds,'snapshotRevision':23,'holds':[]};er=[]
            for role,h,row in zip(('registry','gateway'),holds['holds'],receipts):
                ident=mc.paired_operation_id(ep['attemptId'],role)
                eh['holds'].append({**h,'source':ei[role]['source'],'attemptId':ident,'pairId':ep['attemptId'],'pairDigest':sc.digest(ep)})
                er.append({**row,'operationId':ident,'recordedAt':ea['recordedAt']})
            eplan=mc.expanding_phase_plan(normal,ea,ep,er,eh)
            first={'authorization':ea,'normal':normal,'pair':ep,'begin':{'receipts':er,'holdSnapshot':eh},'phasePlan':eplan}
            enroll={'sourceDigest':newsource,'semantic':expanded,'semanticDigest':review['semanticDigest'],
                'context':exp_context,'contextDigest':review['contextDigest'],'authorityDigest':ea['successorAuthorityDigest'],
                'edge':{'reviewDigest':ea['reviewDigest'],'evidenceDigest':ea['evidenceDigest'],'sourceReceipt':edge,
                    'predecessorAuthorityDigest':ea['predecessorAuthorityDigest']}}
            ek=self.root/'expanding-gateway-keys';ek.mkdir(mode=0o700)
            et=self.root/'expanding-gateway-final';et.mkdir(mode=0o700)
            for name,raw in (('planner.key',b'x'*32),('semantic-frame.key',b'y'*32)):
                (ek/name).write_bytes(raw);(ek/name).chmod(0o600)
            rr=mc.staged_registry_profile({**final['registry'],'semantic':{**final['registry']['semantic'],
                'enrollment':enroll,'peerKeyDigest':sha(b'x'*32),'frameKeyDigest':sha(b'y'*32)},
                'sourceWrite':{**final['registry']['sourceWrite'],'policyAuthorityDigest':ea['successorAuthorityDigest']}},
                handoff=eplan['handoff'],staged_record=eplan['records'][-1])
            def expand(verify,**changes):
                args=dict(incumbent_nonce=final['gateway']['releaseNonce'],incumbent_source_digest=final['gateway']['gatewaySourceDigest'],
                    incumbent_profile_digest=sc.digest(final['gateway']),incumbent_registry=final['registry'],
                    incumbent_registry_digest=sc.digest(final['registry']),registry_profile=rr,registry_profile_digest=sc.digest(rr),
                    first=first,review=review,authority_witness=witness,companion_digest=final['successor']['companionDigest'],
                    incumbent_core=Path(core.path),new_source_digest=newsource,verify_only=verify,
                    expected_target={'device':et.stat().st_dev,'inode':et.stat().st_ino},root=final_root,target=et,key_root=ek)
                with (patch.object(mount,'_check_owner_readonly_mount'),
                      patch.object(mount,'GatewayRegistryUnixCandidateRead',return_value=copy.copy(socket_peer)),
                      patch.object(mount,'_exact_mountinfo',return_value=True),
                      patch.object(mount.os,'statvfs',side_effect=lambda path:SimpleNamespace(f_flag=os.ST_RDONLY if verify or Path(path)!=et else 0)),
                      patch.object(ir.InterlockReservations,'exclusive',return_value=nullcontext(True)),
                      patch.object(ir,'read_latest_interlock',return_value=(normal,mc.latest_projection(normal,committed=True,registry_digest=None)))):
                    return mount.prepare_expanding_gateway_material(**{**args,**changes})
            with self.assertRaises(Denied):expand(False,authority_witness={**witness,'choicesDigest':'0'*64})
            self.assertFalse(list(et.iterdir()))
            exp=expand(False)
            self.assertEqual(exp,expand(True))
            self.assertEqual(exp,expand(False))
            self.assertEqual(exp['registryProfileDigest'],sc.digest(rr))
            self.assertFalse(exp['deploymentAuthorized'])
            self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),before)
            if startup_replay:
                from fortis_approvals.extensions.merge_register import MergeRegisterAdapter

                parent=('owner-actor','release','merge_and_register',release_target)
                self.assertIn(parent,core.authority.choices)
                staged_state=self.root/'expanding-startup-state'
                shutil.copytree(startup_options['state'],staged_state)
                staged_profile=sc.loads_strict((et/'profile.json').read_bytes())
                # Use the sealed expansion and a fresh production composition.
                # The test supplies the private socket and mount boundary.
                with (patch.object(mount,'_check_owner_readonly_mount'),
                      patch.object(mount,'GatewayRegistryUnixCandidateRead',return_value=copy.copy(socket_peer)),
                      patch.object(successor_runtime,'InterlockReservations',return_value=reservations)):
                    staged_reader,_,_=mount._load_sealed_registry_reader(
                        et,staged_profile['releaseNonce'],newsource)
                    self.assertIsNotNone(staged_reader._policy_history.expansion)
                    composition=staged_reader._successor_config.compose(
                        staged_reader,state=staged_state,project_key='pilot',
                        github_pilot=github_config,credential_generation=opt_in.credential_generation)
                with patch.object(composition,'verify_startup'):
                    staged_core,_,_,_=server.build_r7_unified_candidate(**{
                        **startup_options,'state':staged_state,'registry_candidate_reader':staged_reader,
                        'reviewed_registry_successor':composition})
                self.assertIs(type(staged_core.adapters['release']),MergeRegisterAdapter)
                self.assertEqual(staged_core.authority.choices[parent],core.authority.choices[parent])
                self.assertEqual(staged_core.authority.sha,expected)
                self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),before)
                print('EXPANDING_STARTUP_RETAINED_POLICY_PASS')
                return
            # Actual stopped-state Return proof on a private Core copy. The
            # full receipt helper is exercised separately by release fixtures;
            # here substitute only the outer non-Core receipt and mount facts.
            from fortis_approvals.deploy import github_pilot_helpers as helper
            import sqlite3
            from contextlib import closing
            from fortis_approvals.extensions.staging import ReleaseGate
            source_volume=self.root/'expanding-return-source'
            target_volume=self.root/'expanding-return-target'
            for volume in (source_volume,target_volume):
                (volume/'private').mkdir(parents=True)
                with closing(sqlite3.connect(Path(core.path).absolute().as_uri()+'?mode=ro',uri=True)) as src:
                    with closing(sqlite3.connect(volume/'private/approvals.sqlite')) as dst:src.backup(dst)
            def outer_receipt(volume,**kwargs):
                path=Path(volume)/'private/approvals.sqlite'
                with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
                    digest=db.execute('SELECT authority FROM owner_local_policy_v2_meta WHERE id=1').fetchone()[0]
                return {'sha256':{'approvals.sqlite':sha(path.read_bytes()),'owner.sqlite':'1'*64},
                        'summary':{'localPolicy':digest,'native':{'preservedClaimedIds':[]}}}
            auth={**ea,'gatewayReceiptDigest':sc.digest(outer_receipt(source_volume))}
            proof_input={'action':'expanding_gateway_return','authorization':auth,'authorityWitness':witness,
                'companionDigest':final['successor']['companionDigest'],'configurationDigest':'4'*64,
                'targetPresent':True,'preserveUncertainIds':[],'preserveClaimedIds':[]}
            def return_proof():
                with (patch.object(mount,'_check_owner_readonly_mount'),
                      patch.object(helper,'inspect_state',side_effect=outer_receipt)):
                    return helper.expanding_gateway_return(proof_input,source=source_volume,target=target_volume)
            # Use the exact original bytes for the before-epoch branch.
            target_db=target_volume/'private/approvals.sqlite'
            shutil.copy2(source_volume/'private/approvals.sqlite',target_db)
            readback=return_proof()
            self.assertEqual(readback['targetAuthorityDigest'],auth['predecessorAuthorityDigest'])
            self.assertEqual(readback['targetReceiptDigest'],auth['gatewayReceiptDigest'])
            epoch_choices=sc.canonical([[list(k),sorted(v)] for k,v in sorted(core.authority.choices.items())])
            with sqlite3.connect(target_db) as db:
                db.execute('INSERT INTO owner_local_policy_v2_authority_epochs(through_revision,old_authority,new_authority,old_choices) VALUES(?,?,?,?)',
                    (witness['policy']['revision'],auth['predecessorAuthorityDigest'],auth['successorAuthorityDigest'],epoch_choices))
                db.execute('UPDATE owner_local_policy_v2_meta SET authority=? WHERE id=1',(auth['successorAuthorityDigest'],))
            self.assertEqual(return_proof()['targetAuthorityDigest'],auth['successorAuthorityDigest'])
            marker=target_volume/'.fortis-release-activation.json'
            marker.write_text('invalid but present')
            with self.assertRaisesRegex(RuntimeError,'PILOT_EXPANDING_RETURN_ACTIVATED'):return_proof()
            marker.unlink()
            with sqlite3.connect(target_db) as db:
                db.execute('CREATE TABLE unexpected_effect(value TEXT)')
                db.execute('INSERT INTO unexpected_effect VALUES (?)',('changed',))
            with self.assertRaisesRegex(RuntimeError,'PILOT_EXPANDING_RETURN_COMPANION_CHANGED'):return_proof()
            self.assertEqual(sc.digest(outer_receipt(source_volume)),auth['gatewayReceiptDigest'])
            key_root=self.root/'ordinary-gateway-keys';key_root.mkdir(mode=0o700)
            for name in ('planner.key','semantic-frame.key'):
                (key_root/name).write_bytes(files2[name]);(key_root/name).chmod(0o600)
            def produce(verify,**changes):
                with (patch.object(mount,'_check_owner_readonly_mount'),
                      patch.object(mount,'GatewayRegistryUnixCandidateRead',return_value=copy.copy(socket_peer)),
                      patch.object(mount,'_exact_mountinfo',return_value=True),
                      patch.object(mount.os,'statvfs',side_effect=lambda path:SimpleNamespace(f_flag=os.ST_RDONLY if verify or Path(path)!=prep_root else 0)),
                      patch.object(ir.InterlockReservations,'exclusive',return_value=nullcontext(True)),
                      patch.object(ir,'read_latest_interlock',return_value=(normal,{'registryDigest':None}))):
                    args=dict(incumbent_nonce=final['gateway']['releaseNonce'],
                        incumbent_source_digest=final['gateway']['gatewaySourceDigest'],
                        incumbent_profile_digest=sc.digest(final['gateway']),
                        registry_profile=final['registry'],registry_profile_digest=sc.digest(final['registry']),
                        new_source_digest=g2['gatewaySourceDigest'],nonce=g2['releaseNonce'],
                        peer_key_digest=g2['plannerKeySha256'],frame_key_digest=g2['semanticFrameKeySha256'],
                        companion_digest=final['successor']['companionDigest'],incumbent_core=Path(core.path),
                        normal=normal,verify_only=verify,expected_target={'device':prep_root.stat().st_dev,'inode':prep_root.stat().st_ino},
                        root=final_root,target=prep_root,key_root=key_root)
                    return mount.prepare_ordinary_gateway_material(**{**args,**changes})
            with self.assertRaises(Denied):produce(False,companion_digest='0'*64)
            self.assertFalse(list(prep_root.iterdir()))
            produced=produce(False)
            self.assertEqual(produced,produce(True))
            self.assertEqual(produced,produce(False))
            self.assertEqual(produced['profileDigest'],sc.digest(g2))
            self.assertEqual(produced['registryProfileDigest'],sc.digest(r2))
            self.assertFalse(produced['deploymentAuthorized'])
            self.assertEqual({p.name:p.read_bytes() for p in prep_root.iterdir()},files2)
            with patch.object(mount,'_check_owner_readonly_mount'),patch.object(mount,'GatewayRegistryUnixCandidateRead',return_value=copy.copy(socket_peer)):
                gateway2=mount.reviewed_bootstrap_gateway(expected_release_nonce=g2['releaseNonce'],
                    expected_source_digest=g2['gatewaySourceDigest'],incumbent_nonce=final['gateway']['releaseNonce'],
                    incumbent_source_digest=final['gateway']['gatewaySourceDigest'],incumbent_profile_digest=sc.digest(final['gateway']),
                    incumbent_core=Path(core.path),root=prep_root,incumbent_root=final_root,ordinary=True)
            roots={k:{'device':target_root.stat().st_dev,'inode':target_root.stat().st_ino+i}
                   for i,k in enumerate(('gateway','registry','state','backup'))}
            cp={**checkpoint,'snapshotRevision':12}
            ordinary_checked={'gateway':gateway2,'registry':{'result':'ORDINARY_REGISTRY_MATERIAL_ONLY',
                'profileDigest':sc.digest(r2),'incumbentProfileDigest':sc.digest(final['registry']),
                'binding':gateway2['binding'],'checkpoint':cp,'items':items,
                'holdSnapshot':{**holds,'snapshotRevision':cp['snapshotRevision'],'holds':[]}},
                'artifacts':checked['artifacts'],'roots':roots}
            auth2={'attemptId':str(uuid.uuid4()),'sourceRecordDigest':'6'*64,'targetGeneration':'5'*64,
                'targetNonce':g2['releaseNonce'],'recordedAt':200,'normalDigest':sc.digest(normal),
                'compatibilityDigest':sc.digest(ordinary_checked)}
            intent={'schemaVersion':1,'normal':normal,'compatibility':ordinary_checked,'authorization':auth2}
            pair2=mc.ordinary_pair_intent(intent)
            holds2={**holds,'snapshotRevision':cp['snapshotRevision']+2,'holds':[]}
            receipts2=[]
            for role,h,row in zip(('registry','gateway'),holds['holds'],receipts):
                ident=mc.paired_operation_id(pair2['attemptId'],role)
                holds2['holds'].append({**h,'attemptId':ident,'pairId':pair2['attemptId'],'pairDigest':sc.digest(pair2)})
                receipts2.append({**row,'operationId':ident,'recordedAt':auth2['recordedAt']})
            drain=mc.paired_draining_record(normal,pair2,receipts2,holds2,target_generation=auth2['targetGeneration'],recorded_at=auth2['recordedAt'])
            begin2={'result':'PROTECTED_PAIR_BEGIN_READBACK_ONLY','intentDigest':sc.digest(intent),'pair':pair2,
                'receipts':receipts2,'checkpoint':{**cp,'snapshotRevision':holds2['snapshotRevision']},
                'holdSnapshot':holds2,'draining':drain,'registryDigest':sc.digest(holds2)}
            state={'sha256':{},'summary':{}}
            check={'result':'FREEZE_BINDINGS_MATCH_ONLY','interlockDigest':sc.digest(drain),'registryDigest':begin2['registryDigest'],
                'stateReceiptDigest':sc.digest(state),'companionDigest':gateway2['companion']['companionDigest'],
                'workerAttestationDigest':'8'*64,'attemptId':auth2['attemptId'],'restrictionDigest':drain['attempt']['restrictionDigest']}
            checked_phase=maintenance_seal.checked_transitions(check,drain)['checked']
            stop=maintenance_seal.apply_stop_plan(checked_phase,check,{'sourceRecordDigest':auth2['sourceRecordDigest'],
                'checkedRecordDigest':'9'*64,'targetImageId':'sha256:'+pair2['artifacts']['gateway']})
            pub={**publication,'sourceRecordHash':auth2['sourceRecordDigest'],'record':stop['next'],'digest':sc.digest(stop['next']),
                 'previous':checked_phase,'registryDigest':begin2['registryDigest'],'previousRegistryDigest':begin2['registryDigest']}
            ordinary_proof={'intent':intent,'check':check,'sourceReceipt':state,'stop':stop}
            def seal2(verify):
                with (patch.object(mount,'_check_owner_readonly_mount'),
                      patch.object(mount,'GatewayRegistryUnixCandidateRead',return_value=copy.copy(socket_peer)),
                      patch.object(mount,'_exact_mountinfo',return_value=True),
                      patch.object(mount.os,'statvfs',return_value=SimpleNamespace(f_flag=os.ST_RDONLY if verify else 0)),
                      patch.object(ir,'read_latest_interlock',return_value=(pub['record'],{'interlockDigest':pub['digest'],'registryDigest':pub['registryDigest']})),
                      patch.object(ir,'read_controller_begin',return_value={'intent':intent,'revoked':False})):
                    return mount.seal_bootstrap_gateway_material(checked=ordinary_checked,authorization=auth2,seed=normal,begin=begin2,
                        publication=pub,registry_profile=r2,verify_only=verify,expected_target=roots['gateway'],
                        incumbent_core=Path(core.path),root=prep_root,target=target_root,ordinary=ordinary_proof)
            sealed2=seal2(False)
            self.assertEqual(seal2(True),sealed2)
            self.assertEqual(sealed2['generation'],auth2['targetGeneration'])
            self.assertEqual(sc.loads_strict((target_root/'successor.json').read_bytes())['successorDigest'],final['successor']['successorDigest'])
            self.assertEqual({p.name:p.read_bytes() for p in prep_root.iterdir()},files2)
            self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),before)
            # A later release carries forward the same original enrollment
            # even though its installed profile has an older frozen handoff.
            ctrl2=Controller(staged['gateway']['instanceId'],staged['gateway']['scopeDigest'],target_generation)
            second_attempt={**attempt,'attemptId':str(uuid.uuid4()),'sourceGeneration':target_generation,
                            'targetGeneration':'6'*64}
            ctrl2.advance('DRAINING',attempt=second_attempt)
            for phase in ('FROZEN_BEFORE_CHECK','CHECK_SEALED','APPLY_STOP'):ctrl2.advance(phase)
            ctrl2.advance('STAGED_TARGET_FROZEN',generation='6'*64)
            second=project_staged_profiles(staged['gateway'],staged['registry'],staged['successor'],
                expected_gateway_digest=sc.digest(staged['gateway']),expected_registry_digest=sc.digest(staged['registry']),
                expected_gateway_source_digest=next_source,new_source_digest='9'*64,nonce=str(uuid.uuid4()),
                peer_key_digest=sha(b'l'*32),frame_key_digest=sha(b'm'*32),staged_record=ctrl2.record,
                handoff={**handoff,'attemptId':second_attempt['attemptId'],'interlockDigest':ctrl2.pin},
                staged_companion_digest='f'*64)
            self.assertEqual(second['gateway']['semanticGeneration'],'6'*64)
            self.assertEqual(second['successor']['retainedEnrollmentSourceDigest'],enrollment_source)
            self.assertEqual(second['successor']['successorDigest'],staged['successor']['successorDigest'])
            with self.assertRaises(Denied):
                project_corrective_profiles(staged['gateway'],staged['registry'],staged['successor'],
                    **{**next_inputs,'expected_gateway_digest':sc.digest(staged['gateway']),
                       'expected_registry_digest':sc.digest(staged['registry']),
                       'expected_gateway_source_digest':next_source,'new_source_digest':'9'*64})
            with self.assertRaises(Denied):
                project_staged_profiles(*profiles,**{**inputs,'handoff':{**handoff,'interlockDigest':'0'*64}})
            for change in ({'registryInstanceId':str(uuid.uuid4())},{'scopeDigest':'0'*64},
                           {'attempt':{**attempt,'sourceGeneration':'6'*64}},
                           {'attempt':{**attempt,'sourceGeneration':target_generation}}):
                mixed={**ctrl.record,**change}
                with self.assertRaises(Denied):
                    project_staged_profiles(*profiles,**{**inputs,'staged_record':mixed,
                        'handoff':{**handoff,'interlockDigest':sc.digest(mixed)}})
            self.assertEqual(projected['successor'],incumbent['successor'])
            self.assertEqual(projected['successor']['retainedEnrollmentSourceDigest'],enrollment_source)
            new_source=next_source
            released=projected['gateway']
            write_mounted('planner.key',next_peer)
            write_mounted('semantic-frame.key',next_frame)
            new_registry_root=self.root/'corrective-registry-config'
            shutil.copytree(registry_config.parent,new_registry_root)
            previous_registry_config=registry_config
            registry_config=new_registry_root/'profile.json'
            # Production volumes use the same path inside different
            # containers. The fixture uses distinct local paths instead.
            from fortis_approvals.registry.release_event_journal import ReleaseEventJournal
            original_store=lineage.store
            original_domain=lineage.domain
            original_snapshot=original_domain.snapshot()
            registry_state=self.root/'corrective-registry-state'
            registry_state.mkdir(mode=0o700)
            target_db=registry_state/original_store.path.name
            shutil.copy2(original_store.path,target_db)
            lineage.store=ReleaseEventJournal(target_db,instance_id=original_store.instance_id,
                scope=original_store.scope,expected_legacy=original_store.expected_legacy,
                transition_digest=original_store.transition_digest)
            lineage.domain=lineage.reopen()
            third_receipt=fixture_repair(289,repair_receipt,cursor=self.base)
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],3)
            self.assertEqual(original_domain.snapshot(),original_snapshot)
            projected_registry={**projected['registry'],'registryStatePath':str(target_db)}
            registry_config.write_bytes(sc.canonical(projected_registry).encode())
            (new_registry_root/'semantic-peer.key').write_bytes(next_peer)
            (new_registry_root/'semantic-frame.key').write_bytes(next_frame)
            opt_in=R7UnifiedPolicySourceOptIn(new_source,lambda:'b'*64,
                                            allow_all_method_policy_upgrade=True)
            socket_peer,stop_peer=start_registry_writer(registry_config)
            # This is a new release, not an ordinary restart: seal the
            # actual stopped source, including its already installed epoch
            # schema, rather than the pre-transition companion snapshot.
            corrected=build(transition=False,companion=sc.digest(frozen_companion),rebind=True)
            self.assertEqual(snapshot(corrected,inspect_companion),frozen_companion)
            self.assertEqual(snapshot(corrected,lambda db:authority_witness(corrected,db)),before)
            self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),before)
            self.assertEqual({p.name:p.read_bytes() for p in old_gateway.iterdir()},old_files)
            self.assertEqual({p.name:p.read_bytes() for p in previous_registry_config.parent.iterdir()},
                             old_registry_files)
            self.assertEqual((gateway_root/'successor.json').read_bytes(),
                             sc.canonical(projected['successor']).encode())
            self.assertEqual(released,projected['gateway'])
            self.assertNotEqual(released['releaseNonce'],old_seal['releaseNonce'])
            self.assertEqual(corrected.authority.sha,core.authority.sha)
            self.assertEqual(dict(corrected.authority.choices),dict(core.authority.choices))
            self.assertEqual(endpoint.writes,0)
            # Original source profile is still usable if the staged target
            # must be discarded; no provider effect or authority append.
            self.assertEqual(original_domain.snapshot(),original_snapshot)
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],3)
            # Pre-effect probe on preliminary sealed material, without
            # connecting to either Registry or claiming a live receiver.
            preliminary=project_corrective_profiles(released,projected_registry,projected['successor'],
                expected_gateway_digest=sc.digest(released),expected_registry_digest=sc.digest(projected_registry),
                expected_gateway_source_digest=new_source,new_source_digest='6'*64,
                nonce=str(uuid.uuid4()),peer_key_digest=sha(b'q'*32),frame_key_digest=sha(b'r'*32))
            preliminary_root=self.root/'bootstrap-preliminary'
            shutil.copytree(gateway_root,preliminary_root)
            for name,data in (('profile.json',sc.canonical(preliminary['gateway']).encode()),
                    ('successor.json',sc.canonical(preliminary['successor']).encode()),
                    ('planner.key',b'q'*32),('semantic-frame.key',b'r'*32)):
                (preliminary_root/name).write_bytes(data)
            # Match the exact sealed key of each profile in the same-UID fixture.
            def candidate_reader(**kw):
                result=copy.copy(socket_peer)
                result._peer_key=kw['peer_key']
                return result
            with (patch.object(mount,'_check_owner_readonly_mount'),
                  patch.object(mount,'GatewayRegistryUnixCandidateRead',side_effect=candidate_reader),
                  patch.object(mount,'_check_live_peer',side_effect=AssertionError('bootstrap must stay offline'))):
                arguments=dict(expected_release_nonce=preliminary['gateway']['releaseNonce'],
                    expected_source_digest='6'*64,incumbent_nonce=released['releaseNonce'],
                    incumbent_source_digest=new_source,incumbent_profile_digest=sc.digest(released),
                    incumbent_core=Path(corrected.path),
                    root=preliminary_root,incumbent_root=gateway_root)
                probe=mount.reviewed_bootstrap_gateway(**arguments)
                self.assertEqual(probe['profileDigest'],sc.digest(preliminary['gateway']))
                self.assertEqual(probe['companion']['companionDigest'],sc.digest(frozen_companion))
                self.assertEqual(probe['binding']['authorityDigest'],corrected.authority.sha)
                with self.assertRaisesRegex(Denied,'R7_REGISTRY_BOOTSTRAP_PROFILE_CHANGED'):
                    mount.reviewed_bootstrap_gateway(**{**arguments,'incumbent_profile_digest':'0'*64})
            core=corrected
        cookie,csrf=G2WebAuthnTest.login(self)

        def inventory_rows(expected):
            code,inventory,_=self.call('/v1/owner/provider-inventory',cookie=cookie)
            self.assertEqual(code,200,inventory)
            exact=[r for r in inventory['operations'] if r['scope']=='exact']
            by_coord={(r['actor'],r['provider'],r['operation'],r['target']):r for r in exact}
            self.assertEqual(len(by_coord),len(exact))
            for coord in coords:
                row=by_coord[coord]
                self.assertEqual(row['currentPolicy'],expected[coord])
                self.assertIn(expected[coord],row['editablePolicies'])
                self.assertTrue(row['active'])
                if coord in {tuple(g['child']) for g in grant_rows}:
                    self.assertEqual(row['operationKind'],'context-child')
                    self.assertEqual(row['contextParents'],[
                        {'service':'release','operation':'merge_and_register','target':release_target}])
                    self.assertEqual(row['effectivePolicy'],
                        'DENY' if expected[coord]=='DENY' else 'UNKNOWN')
            if kernel_peer:
                old=[r for r in inventory['operations'] if r['provider']=='registry'
                     and r['operation'].startswith('candidate_')]
                self.assertEqual({r['operation'] for r in old},
                    {'candidate_head','candidate_list_desired','candidate_original_operation'})
                self.assertTrue(all(r['currentPolicy']=='DENY' for r in old))
            return by_coord

        # Real owner HTTP inventory, with the installed Registry extension
        # and reviewed successor sharing the provider name.
        initial=snapshot(core,lambda db:authority_witness(core,db))
        inventory_rows({coord:retained_policies.get(coord,'DENY') for coord in coords})
        self.assertEqual(snapshot(core,lambda db:authority_witness(core,db)),initial)
        desired_policies=dict(retained_policies)
        for coord in sorted(coords-set(retained_policies)):
            operation=coord[2]
            desired='ALLOW' if operation in ('list_components','get_component','list_pull_requests','plan_batch') else 'ASK'
            change_policy(core,cookie,csrf,coord,len(desired_policies),desired)
            desired_policies[coord]=desired

        inventory_rows(desired_policies)
        def discover():
            code,prior,_=self.call(PREFIX+'/discover-status',b'',cookie=cookie,method='GET')
            self.assertEqual(code,200,prior)
            ident=str(uuid.uuid4())
            previous=prior['attempt']['requestId'] if prior['attempt'] else None
            code,reserved,_=self.call(PREFIX+'/discover-prepare',
                {'requestId':ident,'previous':previous},cookie=cookie,csrf=csrf)
            self.assertEqual((code,reserved['attempt']['state']),(200,'RESERVED'),reserved)
            code,rows,headers=self.call(PREFIX+'/discover',{'requestId':ident},cookie=cookie,csrf=csrf)
            self.assertEqual(code,200,rows)
            status,out,_=self.call(PREFIX+'/discover-status/'+ident,b'',cookie=cookie,method='GET')
            self.assertEqual(status,200,out)
            attempt=out['attempt']
            self.assertEqual((attempt['requestId'],attempt['state'],attempt['result']),
                             (ident,'COMPLETE',rows))
            self.assertFalse(attempt['acknowledged'])
            status,ack,_=self.call(PREFIX+'/discover-ack',
                {'requestId':ident,'digest':attempt['digest']},cookie=cookie,csrf=csrf)
            self.assertEqual(status,200,ack)
            self.assertTrue(ack['attempt']['acknowledged'])
            return code,rows,headers
        start=perf_counter()
        code,rows,_=discover()
        self.assertEqual(code,200,rows)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['state'],'PENDING',rows)
        self.assertEqual(endpoint.writes,0)
        discovered=perf_counter()
        discovery_seconds=discovered-start
        decision={'requestId':rows[0]['requestId'],'decision':'approve'}
        def read_board():
            query={'requestId':str(uuid.uuid4()),'service':'registry','operation':'list_components',
                   'target':release_target,'reason':'Fixture board read',
                   'params':{'repository':repo,'page':{'limit':10,'cursor':None}}}
            code,portal,_=self.call(PREFIX+'/read',query,cookie=cookie,csrf=csrf)
            ai_code,ai=SemanticAccessTests.http(self,'/v1/reads',query)
            self.assertEqual((code,ai_code),(200,200))
            self.assertEqual(portal['data'],ai['data'])
            board=portal['data']['data']['items'][0]
            self.assertEqual(board['desired']['source']['sourceSha'],merge)
            self.assertTrue(board['desired']['evidenceVerified'])
            self.assertEqual(board['planningState'],'QUEUED')
            self.assertIsNone(board['installed'])
            return query,ai,board

        if external:
            proposed=core._read(decision['requestId'])['request']['params']
            first,second=lc.merge_expansion(decision['requestId'],proposed)['steps']
            endpoint.external=True
            code,external_rows,_=discover()
            self.assertEqual((code,external_rows),(200,[{'number':7,'state':'BLOCKED',
                                                   'reason':'EXTERNAL_MERGE'}]))
            retired=core._read(decision['requestId'])
            self.assertEqual((retired['state'],retired['failure']),('STALE','MERGE_ALREADY_EXTERNAL'))
            self.assertIsNone(native.receipt(first['stepId']))
            self.assertIsNone(lineage.domain.source_operation(second['stepId']))
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],1)
            self.assertEqual(endpoint.writes,0)
            ident={'requestId':decision['requestId']}
            self.assertEqual(self.call(PREFIX+'/register-confirmed/begin',
                ident,cookie=cookie,csrf=csrf)[0],403)
            path=PREFIX+'/register-external'
            self.assertEqual(self.call(path+'/begin',ident,cookie=cookie,csrf=csrf)[0],403)
            self.frames.external_source_authorize=lambda a,act,body:a=='owner-actor'
            code,proof,_=self.call(path+'/begin',ident,cookie=cookie,csrf=csrf)
            self.assertEqual(code,200,proof)
            self.assertEqual(proof['mergeSha'],merge)
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],1)
            code,registered,_=self.call(path+'/finish',{**ident,'fingerprint':proof['fingerprint'],
                'ceremonyId':proof['ceremonyId'],'response':self.key.assert_(proof)},cookie=cookie,csrf=csrf)
            self.assertEqual((code,registered.get('state')),(200,'EXTERNAL_REGISTERED'),registered)
            receipt=lineage.domain.source_operation(lc.external_operation(decision['requestId']))
            self.assertEqual((receipt['kind'],receipt['sourceCursor']),('EXTERNAL_MERGE',merge))
            self.assertEqual(read_board()[2]['desired']['provenance'],'ACCOUNTED_EXTERNAL_MERGE')
            self.assertEqual(core._read(decision['requestId'])['state'],'STALE')
            self.assertIsNone(native.receipt(first['stepId']))
            self.assertIsNone(lineage.domain.source_operation(second['stepId']))
            self.assertEqual(self.call(path+'/begin',ident,cookie=cookie,csrf=csrf)[1],registered)
            self.assertEqual(endpoint.writes,0)
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],2)
            return
        if not (base_race or partial or corrective):
            rejected={**decision,'decision':'reject'}
            code,challenge,_=self.call('/v1/owner/decision/begin',rejected,cookie=cookie,csrf=csrf)
            self.assertEqual(code,200,challenge)
            code,result,_=self.call('/v1/owner/decision/finish',{**rejected,
                'ceremonyId':challenge['ceremonyId'],'response':self.key.assert_(challenge)},
                cookie=cookie,csrf=csrf)
            self.assertEqual((code,result['state']),(200,'REJECTED'))
            code,refresh,_=discover()
            self.assertEqual((code,refresh[0]['requestId'],refresh[0]['state']),
                             (200,decision['requestId'],'REJECTED'))
            code,new,_=self.call(PREFIX+'/repropose',{'requestId':decision['requestId']},
                                 cookie=cookie,csrf=csrf)
            self.assertEqual((code,new['state']),(200,'PENDING'))
            self.assertNotEqual(new['requestId'],decision['requestId'])
            self.assertEqual(endpoint.writes,0)
            decision['requestId']=new['requestId']
            discovered=perf_counter()
        code,challenge,_=self.call('/v1/owner/decision/begin',decision,cookie=cookie,csrf=csrf)
        self.assertEqual(code,200,challenge)
        self.assertTrue(core._read(decision['requestId'])['preview']['composite'])
        from fortis_approvals.extensions import composite_journal
        from contextlib import nullcontext
        append=composite_journal.append_step
        def interrupt(db,ident,*,ordinal,step_id,state,detail):
            if ordinal==1 and state=='DISPATCHED':
                raise RuntimeError('fixture interruption before Registry dispatch')
            return append(db,ident,ordinal=ordinal,step_id=step_id,state=state,detail=detail)
        case=patch.object(composite_journal,'append_step',side_effect=interrupt) if partial else nullcontext()
        if kernel_peer:
            pending = core._read(decision['requestId'])
            proposed = pending['request']['params']
            expansion = lc.merge_expansion(pending['requestId'], proposed)
            first_step, second_step = expansion['steps']
            observation = {k:proposed[k] for k in (
                'repository','number','headSha','treeSha','catalogSha256',
                'bodyDigest','impactDigest','pathsDigest','ciDigest')}
            observation.update(mergeSha=merge, mainSha=merge, parents=[self.base,self.head])
            remote_receipt = {'operationId':first_step['stepId'], 'parentRequestId':pending['requestId'],
                'proposalDigest':sc.digest(proposed), 'captureDigest':'f'*64, 'observation':observation}
            source_request = {'operationId':second_step['stepId'], 'kind':'MERGE',
                'parentRequestId':pending['requestId'], 'proposal':proposed, 'observation':observation,
                'evidenceDigest':sc.digest(remote_receipt), 'transition':None}
            source_context = {'parentId':pending['requestId'], 'stepId':second_step['stepId'],
                'definitionDigest':expansion['definitionDigest'],
                'authorityDigest':pending['preview']['authorityDigest'],
                'policyAuthorityDigest':core.authority.sha, 'fingerprint':pending['fingerprint'],
                'policyVersion':core.policy_version, 'owner':owner.owner, 'target':release_target}
            proof_path = proof.evidence_path(proof_root, merge)
            with self.assertRaisesRegex(Denied, 'REGISTRY_CANDIDATE_RESPONSE_DENIED'):
                transport.register_source('owner-actor', source_context, source_request, remote_receipt)
            proof_path.write_bytes(b'invalid evidence')
            proof_path.chmod(0o640)
            with self.assertRaisesRegex(Denied, 'REGISTRY_CANDIDATE_RESPONSE_DENIED'):
                transport.register_source('owner-actor', source_context, source_request, remote_receipt)
            proof_path.unlink()
            self.assertIsNone(lineage.domain.source_operation(second_step['stepId']))
            self.assertEqual(endpoint.writes,0)
        with case:
            code,result,_=self.call('/v1/owner/decision/finish',{**decision,
                'ceremonyId':challenge['ceremonyId'],'response':self.key.assert_(challenge)},
                cookie=cookie,csrf=csrf)
        executed=perf_counter()
        p=core._read(decision['requestId'])['request']['params']
        first,second=lc.merge_expansion(decision['requestId'],p)['steps']
        if kernel_peer:
            native = core.adapters['github']
        self.assertEqual(native.receipt(first['stepId'])['sha'],merge)
        if base_race:
            self.assertEqual((code,result.get('state')),(200,'UNCERTAIN'),result)
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],1)
            self.assertIsNone(lineage.domain.source_operation(second['stepId']))
            with self.assertRaisesRegex(Denied,'SUCCESSOR_MERGE_PARENTS_CHANGED'):
                core.reconcile(decision['requestId'])
            self.assertEqual(core._read(decision['requestId'])['state'],'UNCERTAIN')
            self.assertEqual(endpoint.writes,1)
            return
        if partial:
            self.assertEqual((code,result.get('state')),(200,'UNCERTAIN'),result)
            self.assertIsNone(lineage.domain.source_operation(second['stepId']))
            self.assertEqual(core.reconcile(decision['requestId'])['state'],'UNCERTAIN')
            path=PREFIX+'/register-confirmed'
            ident={'requestId':decision['requestId']}
            status,recovery,_=self.call(path+'/begin',ident,cookie=cookie,csrf=csrf)
            self.assertEqual(status,200,recovery)
            self.assertEqual(recovery['mergeSha'],merge)
            code,result,_=self.call(path+'/finish',{**ident,'fingerprint':recovery['fingerprint'],
                'ceremonyId':recovery['ceremonyId'],'response':self.key.assert_(recovery)},
                cookie=cookie,csrf=csrf)
            self.assertEqual(self.call(path+'/begin',ident,cookie=cookie,csrf=csrf)[0],403)
        self.assertEqual((code,result.get('state')),(200,'EXECUTED'),result)
        self.assertEqual(lineage.domain.source_operation(second['stepId'])['sourceCursor'],merge)
        self.assertEqual(endpoint.writes,1)
        if corrective:
            self.assertEqual(p['expectedSourceRevision'],3)
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],4)
            self.assertEqual(lineage.domain.source_operation(second['stepId'])['kind'],'MERGE')
            for receipt in (transition_receipt,repair_receipt,third_receipt):
                self.assertEqual(lineage.domain.source_operation(receipt['operationId']),receipt)
            self.assertEqual(original_domain.snapshot(),original_snapshot)

        query,ai,board=read_board()
        plan={**query,'operation':'plan_batch','params':{'items':[
            {'subject':board['subject'],'source':board['desired']['source']}]}}
        code,planned,_=self.call(PREFIX+'/read',plan,cookie=cookie,csrf=csrf)
        self.assertEqual(code,200,planned)
        self.assertEqual(planned['data']['data']['status'],'PLAN_READY',planned)
        self.assertFalse(planned['data']['data']['deploymentAuthorized'])
        self.frames.service.domain=lineage.reopen()
        reopened_native=NativeGitHubAdapter(endpoint,config=github_config,
            root=self.root,actor='agent-1',backend=None,store=None)
        if not kernel_peer:
            self.assertEqual(reopened_native.receipt(first['stepId']),native.receipt(first['stepId']))
        before_restart = snapshot(core, lambda db: authority_witness(core, db))
        reopened=build(transition=not corrective,
                       companion=sc.digest(frozen_companion) if corrective else companion_digest,
                       adapter=reopened_native,reopening=True,rebind=corrective)
        self.assertEqual(snapshot(reopened, lambda db: authority_witness(reopened, db)),
                         before_restart)
        self.assertEqual(reopened.execute(decision['requestId'])['state'],'EXECUTED')
        self.assertEqual(SemanticAccessTests.http(self,'/v1/reads',query),(200,ai))
        self.assertEqual(endpoint.writes,1)
        if kernel_peer:
            cookie,csrf=G2WebAuthnTest.login(self)
            stop_peer()
            with self.assertRaisesRegex(Denied,'REGISTRY_CANDIDATE_TRANSPORT_UNAVAILABLE'):
                transport.profile_digest()
            socket_peer, _ = start_registry_writer(registry_config)
            self.assertEqual(load_peer(released)._semantic_transport.profile_digest(), sc.digest(profile))
            self.assertEqual(transport.source_operation('owner-actor',source_context,p),
                             lineage.domain.source_operation(second['stepId']))
            self.assertIn((api.branch,self.head),fetches)
            self.assertEqual(fetches.count(('main',merge)),1)
            identity = {'uid':os.geteuid(), 'gid':os.getegid()}
            retained_header,bundle = proof.read_evidence(proof_root,merge,**identity)
            self.assertEqual(retained_header['observation'],observation)
            proof.publish_evidence(proof_root,retained_header,bundle,**identity)
            with self.assertRaisesRegex(Denied,'SOURCE_EVIDENCE_PUBLICATION_CHANGED'):
                proof.publish_evidence(proof_root,{**retained_header,'bundleDigest':'0'*64},
                                       bundle,**identity)
            self.assertEqual(proof.read_evidence(proof_root,merge,**identity),(retained_header,bundle))
            code,after_portal,_=self.call(PREFIX+'/read',query,cookie=cookie,csrf=csrf)
            self.assertEqual(code,200,after_portal)
            self.assertEqual(after_portal['data'],ai['data'])
            self.assertEqual(SemanticAccessTests.http(self,'/v1/reads',query),(200,ai))
            self.assertEqual(endpoint.writes,1)
        if corrective:
            self.assertEqual(lineage.domain.snapshot()['sourceRevision'],4)
            self.assertEqual(original_domain.snapshot(),original_snapshot)
            print('CORRECTIVE_REVISION_3_TO_4_PRODUCT_PASS')
        print('E2_LOCAL_TIMINGS discovery=%.3fs approval_to_merge_and_registry=%.3fs shared_reads=%.3fs'
              % (discovery_seconds,executed-discovered,perf_counter()-executed))

    def test_profile_pin_mismatch(self):
        self.verifier.profile_digest='f'*64
        with self.assertRaises(Denied):self.verifier.verify(self.observed)


class RetainedEnrollmentTests(unittest.TestCase):
    def test_exact_reviewed_source_rebind_does_not_change_enrollment(self):
        from fortis_approvals.extensions.composite_authority import MergeContextGrant
        from fortis_approvals.extensions.composite_contract import definition
        from fortis_approvals.extensions.successor_runtime import (
            ProtectedRegistrySuccessor, _RETAINED_288_ENROLLMENT_SOURCE)
        from fortis_approvals.integrations.registry.read_contract import REPOSITORY

        old = _RETAINED_288_ENROLLMENT_SOURCE
        new = '9'*64  # synthetic newly packaged source, not a live image
        recipe = definition('release','merge_and_register').definition_digest
        context = [MergeContextGrant('owner','scope','github','merge_pull_request',
                                      'fortis-approvals',REPOSITORY,recipe).record()]
        semantic = [{'actor':'agent','service':'registry','operation':'list_components',
                     'target':'scope','subject':{'repository':REPOSITORY}}]
        def pin(rows):
            return sc.digest({'schemaVersion':1,'sourceDigest':old,
                              'grants':sorted(rows,key=sc.canonical)})
        ci = {}
        config = {'schemaVersion':1,'repository':REPOSITORY,'target':'scope',
                  'ownerPrincipal':'owner','context':context,'contextDigest':pin(context),
                  'semantic':semantic,'semanticDigest':pin(semantic),'successorDigest':'a'*64,
                  'companionDigest':'b'*64,'interlockDigest':'c'*64,'transition':False,
                  'frozenHandoff':None,'validatorRevision':'d'*40,'impactBinding':{},
                  'buildPins':{},'ciPolicy':ci,'ciPolicyDigest':sc.digest(ci)}
        original=ProtectedRegistrySuccessor(config,source_digest=old)
        with self.assertRaisesRegex(Denied,'COMPOSITE_CONTEXT_PIN_MISMATCH'):
            ProtectedRegistrySuccessor(config,source_digest=new)
        retained={**config,'schemaVersion':2,'retainedEnrollmentSourceDigest':old}
        revised=ProtectedRegistrySuccessor(retained,source_digest=new)
        self.assertEqual(revised._source_digest,new)
        self.assertEqual(revised.context.metadata(),original.context.metadata())
        self.assertEqual(revised.semantic.metadata(),original.semantic.metadata())
        for changed in ({'transition':True},{'retainedEnrollmentSourceDigest':'0'*64}):
            with self.assertRaisesRegex(Denied,'R7_REGISTRY_RETAINED_ENROLLMENT_DENIED'):
                ProtectedRegistrySuccessor({**retained,**changed},source_digest=new)
        with self.assertRaisesRegex(Denied,'R7_REGISTRY_RETAINED_ENROLLMENT_DENIED'):
            ProtectedRegistrySuccessor(retained,source_digest=old)
        changed=[{**semantic[0],'actor':'other'}]
        with self.assertRaisesRegex(Denied,'SEMANTIC_SCOPE_PIN_CHANGED'):
            ProtectedRegistrySuccessor({**retained,'semantic':changed},source_digest=new)
        changed_context=[{**context[0],'parent':['other',*context[0]['parent'][1:]],
                          'child':['other',*context[0]['child'][1:]]}]
        with self.assertRaisesRegex(Denied,'COMPOSITE_CONTEXT_PIN_MISMATCH'):
            ProtectedRegistrySuccessor({**retained,'context':changed_context},source_digest=new)

    def test_expanded_profile_keeps_exact_edge_and_new_enrollment_on_next_release(self):
        # Only sealed material projection and history pins; no first host
        # handoff or publication is simulated by this test.
        from fortis_approvals.extensions.composite_authority import MergeContextGrant
        from fortis_approvals.extensions.composite_contract import definition
        from fortis_approvals.extensions.composite_successor import ReviewedHistoryEvidence
        from fortis_approvals.extensions.successor_runtime import (
            ProtectedRegistrySuccessor, _project_retained_profiles,
            _registry_enrollment_projection, _RETAINED_288_ENROLLMENT_SOURCE)
        from fortis_approvals.integrations.registry.read_contract import REPOSITORY
        old=_RETAINED_288_ENROLLMENT_SOURCE
        new='9'*64
        repo=REPOSITORY;target='fortis-approvals'
        context=[MergeContextGrant('owner',target,'github','merge_pull_request',target,repo,
                   definition('release','merge_and_register').definition_digest).record()]
        old_rows=[{'actor':'owner','service':'registry','operation':'list_components',
                   'target':target,'subject':{'repository':repo}}]
        rows=old_rows+[{**old_rows[0],'operation':'get_component'}]
        def metadata(grants,source):
            return {'schemaVersion':1,'sourceDigest':source,'grants':sorted(grants,key=sc.canonical)}
        old_context=metadata(context,old);old_sem=metadata(old_rows,old)
        witness={'coreHistoryDigest':'a'*64,'policy':{'revision':1,'authorityDigest':'b'*64,
                 'historyDigest':'a'*64},'unchangedPolicyDigest':'a'*64,'choicesDigest':'a'*64,
                 'epochCount':1,'epochDigest':'a'*64,'previousEpochDigest':'a'*64,'lastEpoch':None}
        previous={'schemaVersion':1,'witness':witness,'policyEvents':{'count':1,'digest':'a'*64},
                  'legacyDigest':'NONE'}
        incumbent={**witness,'epochCount':2,'policy':{**witness['policy'],'authorityDigest':'c'*64}}
        review={'schemaVersion':1,'checkpoint':{},'proposal':{'expectedSourceRevision':11},
                'task':'registry-ordinary-release-ready-20261130','actionRevision':'d'*40,
                'predecessorAuthorityDigest':'c'*64,'successorAuthorityDigest':'d'*64,
                'contextDigest':sc.digest(metadata(context,new)),
                'semanticDigest':sc.digest(metadata(rows,new)),
                'authorityWitnessDigest':sc.digest(incumbent),'ownerReviewProofDigest':'e'*64}
        history={**previous,'schemaVersion':2,'witness':incumbent,'enrollmentAddition':{
            'previousHistory':previous,'previousHistoryDigest':sc.digest(previous),
            'previousContext':old_context,'previousContextDigest':sc.digest(old_context),
            'previousSemantic':old_sem,'previousSemanticDigest':sc.digest(old_sem),
            'review':review,'reviewDigest':sc.digest(review)}}
        evidence=ReviewedHistoryEvidence(history,expected_digest=sc.digest(history))
        instance=str(uuid.uuid4());attempt=str(uuid.uuid4());scope={'repository':repo}
        edge={'reviewDigest':sc.digest(review),'evidenceDigest':'e'*64,
              'predecessorAuthorityDigest':'c'*64,
              'sourceReceipt':{'schemaVersion':4,'instanceId':instance,'operationId':str(uuid.uuid4()),
                 'sourceRevision':12,'sourceCursor':'e'*40,'eventDigest':'e'*64,'requestDigest':'f'*64,
                 'kind':'OWNER_REVIEWED_ENROLLMENT_EDGE','deploymentAuthorized':False,
                 'integrityModel':'LOCAL_EVENT_CHAIN_ONLY'}}
        c={'schemaVersion':3,'repository':repo,'target':target,'ownerPrincipal':'owner',
           'context':context,'contextDigest':review['contextDigest'],'semantic':rows,
           'semanticDigest':review['semanticDigest'],'successorDigest':'d'*64,'companionDigest':'1'*64,
           'interlockDigest':'2'*64,'transition':True,'latestPin':True,
           'retainedEnrollmentSourceDigest':new,'enrollmentEdge':edge,
           'frozenHandoff':{'role':'staged_target','attemptId':attempt,'restrictionDigest':'3'*64,
                            'interlockDigest':'2'*64,'registryDigest':'4'*64},
           'validatorRevision':'a'*40,'impactBinding':{},'buildPins':{},'ciPolicy':{},
           'ciPolicyDigest':sc.digest({})}
        first=ProtectedRegistrySuccessor(c,source_digest=new)
        first.verify_enrollment_history(evidence)
        with self.assertRaises(Denied):
            first.verify_enrollment_history(ReviewedHistoryEvidence(previous,expected_digest=sc.digest(previous)))
        for changes in ({'transition':False},{'retainedEnrollmentSourceDigest':old},
                        {'enrollmentEdge':{**edge,'sourceReceipt':{**edge['sourceReceipt'],'sourceRevision':13}}}):
            with self.assertRaises(Denied):
                ProtectedRegistrySuccessor({**c,**changes},source_digest=new)
        bad={**c,'enrollmentEdge':{**edge,'reviewDigest':'0'*64}}
        with self.assertRaises(Denied):
            ProtectedRegistrySuccessor(bad,source_digest=new).verify_enrollment_history(evidence)
        r={'schemaVersion':3,'instanceId':instance,'scope':scope,'socketPath':'/run/fixture/socket',
           'semantic':{'successorProfileDigest':'5'*64,'generation':'6'*64,'internalActor':'internal',
                       'peerKeyDigest':'7'*64,'frameKeyDigest':'8'*64,
                       'enrollment':_registry_enrollment_projection(c)},
           'sourceWrite':{k:c[k] for k in ('latestPin','target','interlockDigest','validatorRevision',
                                           'impactBinding','buildPins')}}
        r['sourceWrite'].update(ownerActor='owner',policyAuthorityDigest=c['successorDigest'])
        g={'schemaVersion':5,'instanceId':instance,'scopeDigest':sc.digest(scope),
           'gatewaySourceDigest':new,'releaseNonce':str(uuid.uuid4()),'successorSha256':sc.digest(c),
           'semanticProfileDigest':'5'*64,'semanticGeneration':'6'*64,'semanticInternalActor':'internal',
           'socketPath':r['socketPath'],'plannerKeySha256':'7'*64,'semanticFrameKeySha256':'8'*64,
           'policyHistorySha256':sc.digest(history)}
        args=dict(expected_gateway_digest=sc.digest(g),expected_registry_digest=sc.digest(r),
                  expected_gateway_source_digest=new,new_source_digest='a'*64,nonce=str(uuid.uuid4()),
                  peer_key_digest='b'*64,frame_key_digest='c'*64,staged=True)
        projected=_project_retained_profiles(g,r,c,**args)
        self.assertFalse(projected['successor']['transition'])
        self.assertEqual(projected['successor']['enrollmentEdge'],edge)
        self.assertEqual(projected['successor']['retainedEnrollmentSourceDigest'],new)
        self.assertEqual(projected['gateway']['policyHistorySha256'],sc.digest(history))
        self.assertEqual(projected['registry']['semantic']['enrollment'],r['semantic']['enrollment'])
        ProtectedRegistrySuccessor(projected['successor'],source_digest='a'*64).verify_enrollment_history(evidence)
        wrong=copy.deepcopy(r);wrong['semantic'].pop('enrollment')
        with self.assertRaisesRegex(Denied,'R7_REGISTRY_ENROLLMENT_PAIR_CHANGED'):
            _project_retained_profiles(g,wrong,c,**{**args,'expected_registry_digest':sc.digest(wrong)})
        self.assertTrue(c['transition'])
        self.assertEqual(r['semantic']['peerKeyDigest'],'7'*64)


class CITests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.rules=[{'type':'required_status_checks','parameters':{'required_status_checks':[
            {'context':'release-impact','integration_id':15368}]}}]
        self.policy={'schemaVersion':1,'repository':'Owner/fortis-approvals',
             'rulesDigest':sc.digest(self.rules),'workflows':[
             {'name':'Source CI','id':1,'path':'.github/workflows/source-ci.yml',
              'jobs':['offline-tests','audit-projections'],'sha256':'a'*64},
             {'name':'Fortis Release Impact','id':2,'path':'.github/workflows/release-impact.yml',
              'jobs':['release-impact'],'sha256':'b'*64}]}
        self.adapter=AnalysisGitHubAdapter(self,owner='Owner',repositories=['fortis-approvals'],
              receipt_store=self.root/'github.sqlite',
              bindings={'fortis-approvals':{'workflows':{str(w['id']):w['path'] for w in self.policy['workflows']},
                        'projectKey':'fixture','allowCiControl':False}})
        self.allowed=True
        self.ci=SuccessorCI(self.adapter,policy=self.policy,expected_digest=sc.digest(self.policy),
                          read_guard=lambda *_:self.allowed)
        self.observed={'repository':self.policy['repository'],'number':12,
                       'baseSha':'a'*40,'headSha':'b'*40,'headBranch':'fixture'}

    def request(self,method,path,**kwargs):
        self.assertEqual(method,'GET')
        self.assertTrue(path.endswith('/rules/branches/main'))
        return copy.deepcopy(self.rules)

    def test_policy_pin_and_required_workflow(self):
        with self.assertRaises(Denied):SuccessorCI(self.adapter,policy=self.policy,
              expected_digest='f'*64,read_guard=lambda *_:True)
        p=copy.deepcopy(self.policy);p['workflows'][0]['jobs']=['offline-tests']
        with self.assertRaises(Denied):SuccessorCI(self.adapter,policy=p,
              expected_digest=sc.digest(p),read_guard=lambda *_:True)

    def test_changed_rules_and_revoked_read_stop_before_runs(self):
        self.rules[0]['parameters']['required_status_checks'].append({'context':'other','integration_id':15368})
        with self.assertRaises(Denied):self.ci.observe('agent',self.observed)
        self.allowed=False
        with self.assertRaises(Denied):self.ci.observe('agent',self.observed)

    def test_exact_attempt_job_and_check_binding(self):
        # Exercise the new join, with existing independently tested native
        # run/check collectors as explicit fixture seams, not live proof.
        runs=[{'runId':n,'attempt':1,'runNumber':n,'jobs':[{'name':j,'id':100*n+i}
              for i,j in enumerate(w.jobs)]} for n,w in enumerate(self.ci.workflows,1)]
        rows=[{'workflowId':w.ident,'runNumber':n,'runAttempt':1,'id':n,
               'name':w.name,'workflowPath':w.path,'status':'completed','conclusion':'success'}
               for n,w in enumerate(self.ci.workflows,1)]
        checks=[{'name':'release-impact','checkRunId':200}]
        mod='fortis_approvals.extensions.successor_ci.'
        with patch(mod+'_collect_workflow_evidence',return_value=runs),patch(mod+'_inventory',return_value=rows),patch(mod+'observe_check_witnesses',return_value=checks):
            out=self.ci.observe('agent',self.observed)
            self.assertEqual(out['policyDigest'],sc.digest(self.policy))
            self.assertEqual(out['runs'],runs)
            rows[1]['runAttempt']=2
            with self.assertRaises(Denied):self.ci.observe('agent',self.observed)

class CheckProvider(ci_fixture.Provider):
    def __init__(self):
        super().__init__()
        self.rules=[{'type':'required_status_checks','parameters':{'required_status_checks':[
            {'context':name,'integration_id':15368} for w in WORKFLOWS for name in w.jobs]}}]
        self.check_changes={}

    def request(self,method,path,**kwargs):
        if path.endswith('/check-runs') or path.endswith('/status'):
            assert method=='GET'
            suffix=path.split('/fortis-approvals',1)[1]
            self.calls.append((method,suffix,kwargs.get('params'),None))
            if path.endswith('/status'):
                return {'sha':self.head,'total_count':0,'statuses':[]}
            rows=[]
            for run in self.runs():
                w=next(w for w in WORKFLOWS if w.ident==run['workflow_id'])
                for i,name in enumerate(w.jobs):
                    ident=1000+run['id']*10+i
                    row={'id':ident,'head_sha':self.head,'name':name,'app':{'id':15368,'slug':'github-actions'},
                         'status':'completed','conclusion':'success',
                         'details_url':'https://github.com/'+pub_fixture.OWNER+'/fortis-approvals/actions/runs/'+str(run['id'])+'/job/'+str(ident),
                         'started_at':'2026-11-16T01:00:00Z','completed_at':'2026-11-16T01:01:00Z'}
                    row.update(self.check_changes.get(name,{}));rows.append(row)
            return {'total_count':len(rows),'check_runs':rows}
        return super().request(method,path,**kwargs)


def make_ci(api,path,*,repository=pub_fixture.OWNER+'/fortis-approvals',transport=None):
    adapter=AnalysisGitHubAdapter(transport or api,owner=repository.split('/')[0],repositories=['fortis-approvals'],
        receipt_store=path,bindings={'fortis-approvals':{'workflows':{str(w.ident):w.path for w in WORKFLOWS},
                                      'projectKey':'fixture','allowCiControl':False}})
    policy={'schemaVersion':1,'repository':repository,
            'rulesDigest':sc.digest(sorted(api.rules,key=sc.canonical)),
            'workflows':[{'name':w.name,'id':w.ident,'path':w.path,'jobs':list(w.jobs),'sha256':w.sha256}
                         for w in WORKFLOWS]}
    return SuccessorCI(adapter,policy=policy,expected_digest=sc.digest(policy),read_guard=lambda *_:True)


class NativeCITests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.api=CheckProvider();self.ci=make_ci(self.api,Path(temp.name)/'receipts.sqlite')
        self.observed={'repository':pub_fixture.OWNER+'/fortis-approvals','number':7,
                      'baseSha':self.api.base,'headSha':self.api.head,'headBranch':self.api.branch}

    def test_real_collectors_all_exact_head_jobs_checks(self):
        result=self.ci.observe('agent',self.observed)
        self.assertEqual(len(result['runs']),2)
        self.assertEqual(len(result['checks']),3)
        self.assertTrue(all(c[0]=='GET' for c in self.api.calls))

    def test_wrong_app_or_new_attempt_or_changed_workflow(self):
        self.api.check_changes['release-impact']={'app':{'id':1,'slug':'other'}}
        with self.assertRaises(Denied):self.ci.observe('agent',self.observed)
        self.api.check_changes={}
        self.api.job_changes['release-impact']={'run_attempt':2}
        with self.assertRaises(Denied):self.ci.observe('agent',self.observed)
        self.api.job_changes={}
        self.api.sources[WORKFLOWS[0].path]+=b'\n# changed'
        with self.assertRaises(Denied):self.ci.observe('agent',self.observed)
