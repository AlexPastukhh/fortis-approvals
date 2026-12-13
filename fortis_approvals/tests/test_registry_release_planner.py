"""Actual resolved catalog projection and deterministic bounded plan checks."""
import copy
import unittest

from fortis_approvals.core import Denied
from fortis_approvals.integrations.registry_contracts.release_profile import from_resolved_catalog
from fortis_approvals.integrations.github.gateway.component_bindings import _resolved
from fortis_approvals.registry.release_domain import profile_rows,key
from fortis_approvals.registry.release_planner import plan
from fortis_approvals.tests import test_registry_release_domain as fixture


class ProfilePlannerTests(unittest.TestCase):
    def setUp(self):
        self.repo='Owner/fortis-approvals'
        self.deploy={'kind':'owner-controlled','procedure':'UC.md','environments':['test']}
        self.catalog={'schemaVersion':1,'repository':'fortis-approvals',
                      'buildUnits':[{'id':'shared','artifactType':'docker-image','inputs':['src.py']}],
                      'targets':[{'id':n,'buildUnit':'shared','deployment':self.deploy,
                                  'verification':['health']} for n in ('a','b')]}
        self.binding={'bindings':[{'targetId':n,'environment':'test','componentId':n} for n in ('a','b')],
                      'components':[{'id':n,'resources':[n+'-state'],'requires':[]} for n in ('a','b')]}
        self.pins={'shared':{'recipeDigest':'a'*64,'configDigest':'b'*64}}

    def profile(self):
        resolved=_resolved(self.binding,self.catalog)
        return from_resolved_catalog(self.catalog,resolved,repository=self.repo,
                                      catalog_sha256='c'*64,build_pins=self.pins)

    def test_existing_mapping_v1_unknown_and_v2_explicit(self):
        p=self.profile()
        self.assertTrue(all(r['maintenance'] is None for r in p['subjects']))
        self.catalog['schemaVersion']=2
        for t in self.catalog['targets']:
            t['maintenance']=fixture.maintenance()
        p=self.profile()
        self.assertTrue(all(r['maintenance']==fixture.maintenance() for r in p['subjects']))
        self.assertEqual(len(profile_rows(p,self.repo,'c'*64)),2)
        self.catalog['targets'][0]['dependsOn']=[{'repository':'fortis-approvals','target':'b'}]
        self.binding['components'][0]['requires']=['b']
        p=self.profile()
        self.assertEqual(p['subjects'][0]['dependencies'],[p['subjects'][1]['subject']])

    def test_unknown_build_pins_not_assumed(self):
        self.pins={}
        p=self.profile()
        self.assertIsNone(p['subjects'][0]['build']['recipeDigest'])

    def view(self):
        self.catalog['schemaVersion']=2
        for t in self.catalog['targets']:
            t['maintenance']=fixture.maintenance()
        profiles=profile_rows(self.profile(),self.repo,'c'*64)
        source={'sourceSha':'d'*40,'catalogCommitSha':'e'*40,'catalogSha256':'c'*64,
                'artifactSha256':None}
        states={k:{'subject':p['subject'],'desired':{'source':copy.deepcopy(source)},
                   'activeAttempt':None,'outstandingActions':['image-rebuild']} for k,p in profiles.items()}
        view={'states':states,'profiles':profiles,'sourceTransitionPending':True,
              'sourceRequirements':[],'snapshotRevision':0,'eventDigest':'a'*64}
        items=[{'subject':p['subject'],'source':copy.deepcopy(source)} for p in profiles.values()]
        return view,items

    def test_shared_build_not_verified_artifact_and_unselected_preserved(self):
        view,items=self.view()
        result=plan(view,items,visible=lambda _:True)
        self.assertEqual(result['status'],'UNKNOWN')
        self.assertEqual(len(result['buildGroups']),1)
        self.assertEqual(result['buildGroups'][0]['artifactState'],'BUILD_REQUIRED')
        self.assertEqual(len(result['buildGroups'][0]['subjects']),2)
        one=plan(view,items[:1],visible=lambda _:True)
        self.assertEqual(one['buildGroups'][0]['affectedUnselected'],[items[1]['subject']])
        hidden=plan(view,items[:1],visible=lambda s:s==items[0]['subject'])
        self.assertEqual(hidden['buildGroups'][0]['affectedUnselected'],[])
        self.assertIn('SHARED_BUILD_SCOPE_UNAVAILABLE',[c['code'] for c in hidden['checks']])
        self.assertEqual(result,plan(view,items,visible=lambda _:True))

    def test_changed_source_stale_and_no_silent_retarget(self):
        view,items=self.view()
        items[0]['source']['sourceSha']='f'*40
        result=plan(view,items,visible=lambda _:True)
        self.assertEqual(result['status'],'STALE')
        self.assertEqual(result['targets'][0]['source']['sourceSha'],'f'*40)
        self.assertEqual(len(result['buildGroups']),2)

    def test_exact_configuration_and_artifact_binding(self):
        view,items=self.view()
        p=view['profiles'][key(items[1]['subject'])]
        p['build']['configDigest']='f'*64
        result=plan(view,items,visible=lambda _:True)
        self.assertEqual(len(result['buildGroups']),2)
        items[1]['source']['artifactSha256']='a'*64
        view['states'][key(items[1]['subject'])]['desired']['source']=copy.deepcopy(items[1]['source'])
        result=plan(view,items,visible=lambda _:True)
        self.assertEqual({g['artifactState'] for g in result['buildGroups']},{'PINNED','BUILD_REQUIRED'})

    def test_unresolved_external_catalog_dependency_not_guessed(self):
        resolved=_resolved(self.binding,self.catalog)
        self.catalog['targets'][0]['dependsOn']=[{'repository':'other-repo','target':'api'}]
        p=from_resolved_catalog(self.catalog,resolved,repository=self.repo,catalog_sha256='c'*64,
                                build_pins=self.pins)
        self.assertEqual(p['subjects'][0]['unresolvedDependencies'],
                         [{'repository':'other-repo','target':'api'}])
        self.assertEqual(p['subjects'][0]['dependencies'],[])

    def test_missing_dependency_mapping_refused(self):
        resolved=_resolved(self.binding,self.catalog)
        self.catalog['targets'][0]['dependsOn']=[{'repository':'fortis-approvals','target':'b'}]
        with self.assertRaises(Denied):
            from_resolved_catalog(self.catalog,resolved,repository=self.repo,catalog_sha256='c'*64,
                                  build_pins=self.pins)


class OrdinaryBuildInputTests(unittest.TestCase):
    """Source-only binding tests; no live registration, image or owner effect."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        from fortis_approvals.workflow.common import Git
        from fortis_approvals.integrations.registry_contracts.transition_contract import REPOSITORY
        from fortis_approvals.extensions.successor_impact import ordinary_image_specs
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        import hashlib,json
        tmp=tempfile.TemporaryDirectory(prefix='ordinary-build-fixture-')
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name);self.repo=root/'repo';self.git=Git(root/'git')
        self.git.run(['init','--template=',self.repo])
        specs=ordinary_image_specs()
        self.catalog={'schemaVersion':2,'repository':'fortis-approvals',
            'buildUnits':[{'id':s['buildUnitId'],'recipe':s['recipePath']} for s in specs],
            'targets':[{'id':s['targetId'],'buildUnit':s['buildUnitId']} for s in specs]}
        self.catalog_raw=json.dumps(self.catalog,sort_keys=True).encode()
        files={'release/targets.yaml':self.catalog_raw,'.dockerignore':b'**/tests\n',
               '.gitattributes':b'* text=auto eol=lf\n',
               'fortis_approvals/deploy/Manage-Integrations.ps1':(Path(__file__).parents[1]/'deploy/Manage-Integrations.ps1').read_bytes()}
        files.update({s['recipePath']:('FROM scratch\n# '+s['role']+'\n').encode() for s in specs})
        for name,data in files.items():
            path=self.repo/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
        self.git.run(['add','--all'],cwd=self.repo)
        tree=self.git.text(['write-tree'],cwd=self.repo)
        def commit(*parents):
            argv=['-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit-tree',tree]
            for parent in parents:argv+=['-p',parent]
            return self.git.text([*argv,'-m','fixture '+str(len(parents))],cwd=self.repo)
        base=commit();head=commit(base);merge=commit(base,head)
        self.proposal={'repository':REPOSITORY,'number':1,'baseSha':base,'headSha':head,
            'treeSha':tree,'catalogSha256':hashlib.sha256(self.catalog_raw).hexdigest(),
            'bodyDigest':'b'*64,'impactDigest':'c'*64,'pathsDigest':'d'*64,
            'ciDigest':'e'*64,'profileDigest':'f'*64,'expectedSourceRevision':1,
            'classification':'deployment','targets':[{'subject':{'repository':REPOSITORY,
                'targetId':s['targetId'],'environment':s['environment']},'actions':['image-rebuild']} for s in specs],
            'dependencyDigest':sc.digest([]),'dependencies':[]}
        self.observed={k:self.proposal[k] for k in ('repository','number','headSha','treeSha',
            'catalogSha256','bodyDigest','impactDigest','pathsDigest','ciDigest')}
        self.observed.update(mergeSha=merge,mainSha=merge,parents=[base,head])
        self.specs=specs

    def derive(self,p=None,o=None):
        from fortis_approvals.extensions.successor_impact import ordinary_build_inputs_from_git
        return ordinary_build_inputs_from_git(self.git,self.repo,p or self.proposal,o or self.observed)

    def test_real_git_descriptor_exact_role_and_digest(self):
        from fortis_approvals.extensions.successor_impact import validate_ordinary_build_binding
        import hashlib
        first=self.derive();second=self.derive()
        self.assertEqual(first,second)
        self.assertEqual(validate_ordinary_build_binding(first),first)
        self.assertEqual(first['sourceSha'],self.observed['mergeSha'])
        self.assertEqual(first['controllerSha256'],hashlib.sha256(
            (self.repo/'fortis_approvals/deploy/Manage-Integrations.ps1').read_bytes()).hexdigest())
        for row,spec in zip(first['roles'],self.specs):
            self.assertEqual(row['recipeDigest'],hashlib.sha256((self.repo/spec['recipePath']).read_bytes()).hexdigest())
            self.assertEqual(row['argvTemplate'][9:-5],spec['buildArgs'])
        self.assertNotEqual(first['roles'][0]['configDigest'],first['roles'][1]['configDigest'])
        # Detached values cannot change the finite contract.
        changed=copy.deepcopy(first);changed['roles'][0]['argvTemplate'].append('--privileged')
        with self.assertRaises(Denied):validate_ordinary_build_binding(changed)
        for field in ('controllerSha256','archiveDigest','treeSha','profileDigest'):
            changed=copy.deepcopy(first);changed[field]='1'*len(first[field])
            with self.assertRaises(Denied):validate_ordinary_build_binding(changed)

    def test_source_identity_and_exact_pair_refused_on_drift(self):
        p=copy.deepcopy(self.proposal);o=copy.deepcopy(self.observed)
        p['treeSha']=o['treeSha']='1'*40
        with self.assertRaisesRegex(Denied,'ORDINARY_BUILD_SOURCE_CHANGED'):self.derive(p,o)
        p=copy.deepcopy(self.proposal);o=copy.deepcopy(self.observed)
        p['catalogSha256']=o['catalogSha256']='1'*64
        with self.assertRaisesRegex(Denied,'ORDINARY_BUILD_SOURCE_CHANGED'):self.derive(p,o)
        p=copy.deepcopy(self.proposal);p['targets']=p['targets'][:1]
        with self.assertRaisesRegex(Denied,'ORDINARY_BUILD_PAIR_REQUIRED'):self.derive(p)
        p=copy.deepcopy(self.proposal)
        p['targets'][0]['actions']=['config-deploy','image-rebuild']
        with self.assertRaisesRegex(Denied,'ORDINARY_BUILD_PAIR_REQUIRED'):self.derive(p)

    def registered_view(self):
        from types import SimpleNamespace
        from uuid import uuid4
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        from fortis_approvals.integrations.registry_contracts.source_lineage_contract import merge_expansion
        from fortis_approvals.registry.source_event_journal import source_receipt
        parent=str(uuid4());p=self.proposal
        request={'kind':'MERGE','parentRequestId':parent,
                 'operationId':merge_expansion(parent,p)['steps'][1]['stepId'],
                 'proposal':p,'observation':self.observed,'evidenceDigest':'5'*64,'transition':None}
        receipt=source_receipt(SimpleNamespace(instance_id=str(uuid4())),request,
            previous='6'*64,revision=2,anchor=0,anchor_digest='7'*64)
        source={'sourceSha':self.observed['mergeSha'],'catalogSha256':p['catalogSha256'],
                'catalogCommitSha':p['baseSha'],'artifactSha256':None}
        states={};profiles={};items=[]
        for row,spec in zip(p['targets'],self.specs):
            subject=row['subject'];k=key(subject)
            profiles[k]={'subject':subject,'build':{'buildUnitId':spec['buildUnitId'],
                'recipeDigest':None,'configDigest':None},'maintenance':fixture.maintenance(),
                'resources':[spec['role']],'dependencies':[],'unresolvedDependencies':[],
                'deployable':True,'procedure':'UC.md','verification':['source-ci']}
            states[k]={'subject':subject,'desired':{'source':copy.deepcopy(source),
                'sourceRevision':receipt['sourceRevision'],'sourceEventDigest':receipt['eventDigest'],
                'evidenceDigest':request['evidenceDigest'],'evidenceVerified':True},
                'activeAttempt':None,'outstandingActions':['image-rebuild']}
            items.append({'subject':subject,'source':copy.deepcopy(source)})
        view={'states':states,'profiles':profiles,'sourceTransitionPending':False,
              'sourceRequirements':[],'snapshotRevision':2,'sourceRevision':2,
              'sourceCursor':receipt['sourceCursor'],'eventDigest':'8'*64,
              'profileDigest':p['profileDigest'],'catalogSha256':p['catalogSha256'],
              'sourceOperations':{request['operationId']:(request,receipt,0)}}
        return view,items,request,receipt

    def test_registered_binding_plan_exact_receipt_and_source_only_drift(self):
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        view,items,request,receipt=self.registered_view()
        before=copy.deepcopy(view);inputs=self.derive();calls=[]
        def resolve(req):
            calls.append(req);return inputs
        result=plan(view,items,visible=lambda _:True,ordinary_resolver=resolve)
        self.assertEqual(result['status'],'PLAN_READY')
        self.assertFalse(result['deploymentAuthorized'])
        witness=result['ordinaryBuildBinding']
        self.assertEqual(witness['releaseId'],request['parentRequestId'])
        self.assertEqual(witness['registrationDigest'],sc.digest(receipt))
        self.assertEqual(witness['sourceEventDigest'],receipt['eventDigest'])
        self.assertEqual(witness['inputs'],inputs)
        self.assertEqual(result['planFingerprint'],sc.digest({k:v for k,v in result.items() if k!='planFingerprint'}))
        self.assertEqual(len(result['buildGroups']),2)
        self.assertEqual({g['artifactState'] for g in result['buildGroups']},{'BUILD_REQUIRED'})
        self.assertEqual(view,before)
        self.assertEqual(calls,[request])
        view.update(sourceRevision=3,sourceCursor='9'*40,snapshotRevision=3,eventDigest='a'*64)
        newer=plan(view,items,visible=lambda _:True,ordinary_resolver=resolve)
        self.assertEqual(newer['status'],'PLAN_READY')
        self.assertEqual(newer['ordinaryBuildBinding'],witness)
        self.assertNotEqual(newer['planFingerprint'],result['planFingerprint'])
        self.assertEqual(calls,[request,request])

    def test_public_batch_static_pins_single_mixed_and_pair_without_ordinary_witness(self):
        view,items,request,receipt=self.registered_view()
        for item in items:
            item['source']['artifactSha256']='a'*64
            k=key(item['subject'])
            view['states'][k]['desired']['source']=copy.deepcopy(item['source'])
            view['profiles'][k]['build'].update(recipeDigest='b'*64,configDigest='c'*64)
        third={'repository':self.proposal['repository'],'targetId':'gateway-owner-controller',
               'environment':'windows-owner'}
        k=key(third);source=copy.deepcopy(items[0]['source'])
        view['profiles'][k]={**copy.deepcopy(view['profiles'][key(items[0]['subject'])]),
            'subject':third,'build':None,'resources':['controller']}
        view['states'][k]={'subject':third,'desired':{'source':source,'evidenceVerified':True},
            'activeAttempt':None,'outstandingActions':['windows-update']}
        triple=items+[{'subject':third,'source':source}]
        registry=next(i for i in items if i['subject']['targetId']=='fortis-registry-pilot')
        for selected,groups in (([registry],1),(triple,2),(items,2)):
            with self.subTest(targets=[i['subject']['targetId'] for i in selected]):
                base=plan(view,selected,visible=lambda _:True)
                candidate=plan(view,selected,visible=lambda _:True,ordinary_resolver=lambda _:None)
                self.assertEqual(candidate,base)
                self.assertEqual(candidate['status'],'PLAN_READY')
                self.assertEqual(len(candidate['buildGroups']),groups)
                self.assertNotIn('ordinaryBuildBinding',candidate)
                self.assertFalse(candidate['deploymentAuthorized'])
        # A conflicting dynamic proof must not overwrite independently
        # reviewed static pins, or supply a private resource witness.
        conflict=plan(view,items,visible=lambda _:True,ordinary_resolver=lambda _:self.derive())
        self.assertEqual(conflict,plan(view,items,visible=lambda _:True))
        # Unpinned partial and mixed selections remain UNKNOWN.
        view['profiles'][key(registry['subject'])]['build'].update(recipeDigest=None,configDigest=None)
        for selected in ([registry],triple):
            result=plan(view,selected,visible=lambda _:True,ordinary_resolver=lambda _:None)
            self.assertEqual(result['status'],'UNKNOWN')
            self.assertNotIn('ordinaryBuildBinding',result)

    def test_registered_binding_refuses_missing_stale_hidden_conflicting_and_wrong_receipt(self):
        view,items,request,receipt=self.registered_view();inputs=self.derive()
        def check(v=view,selected=items,resolver=lambda _:inputs,visible=lambda _:True):
            result=plan(v,selected,visible=visible,ordinary_resolver=resolver)
            self.assertNotEqual(result['status'],'PLAN_READY')
            self.assertNotIn('ordinaryBuildBinding',result)
        check(resolver=lambda _:None)
        check(selected=items[:1],resolver=lambda _:self.fail('partial pair read'))
        check(selected=items[:1],visible=lambda s:s==items[0]['subject'],
              resolver=lambda _:self.fail('hidden pair read'))
        changed=copy.deepcopy(view)
        changed['profiles'][key(items[0]['subject'])]['build']['recipeDigest']='9'*64
        check(v=changed)
        changed=copy.deepcopy(view)
        changed['states'][key(items[1]['subject'])]['desired']['sourceEventDigest']='9'*64
        check(v=changed,resolver=lambda _:self.fail('split desired read'))
        changed=copy.deepcopy(view)
        changed['sourceOperations'][request['operationId']][1]['requestDigest']='9'*64
        check(v=changed)
        changed=copy.deepcopy(view)
        changed['sourceOperations'][request['operationId']][0]['kind']='ENROLLMENT_EDGE'
        check(v=changed,resolver=lambda _:self.fail('manual event read'))
        changed=copy.deepcopy(items);changed[0]['source']['sourceSha']='9'*40
        check(selected=changed,resolver=lambda _:self.fail('stale selection read'))
        wrong=copy.deepcopy(inputs);wrong['treeSha']='1'*40
        check(resolver=lambda _:wrong)

    def test_retained_evidence_warm_cache_and_missing_proof(self):
        from pathlib import Path
        from fortis_approvals.registry.protected_source_write import ProtectedSourceWrite
        from fortis_approvals.integrations.registry_contracts import merge_evidence as proof
        from unittest.mock import patch
        import os
        view,items,request,receipt=self.registered_view()
        # The original proposal's body hash must match the retained header.
        import hashlib
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        from fortis_approvals.integrations.registry_contracts.source_lineage_contract import merge_expansion
        from fortis_approvals.registry.source_event_journal import source_receipt
        from types import SimpleNamespace
        body='fixture retained reviewed body'
        self.proposal['bodyDigest']=self.observed['bodyDigest']=hashlib.sha256(body.encode()).hexdigest()
        view,items,request,receipt=self.registered_view()
        merge=self.observed['mergeSha'];root=self.repo.parent/'evidence';root.mkdir()
        bundle=self.repo.parent/'transfer.bundle'
        self.git.run(['update-ref','refs/heads/transfer',merge],cwd=self.repo)
        self.git.run(['bundle','create',bundle,'refs/heads/transfer'],cwd=self.repo)
        raw=bundle.read_bytes();header=proof.make_header(self.proposal,self.observed,body,raw)
        path=root/(merge+'.proof');path.write_bytes(sc.canonical(header).encode()+b'\n'+raw);path.chmod(0o640)
        writer=object.__new__(ProtectedSourceWrite)
        writer._repository=self.proposal['repository'];writer._identity={'uid':os.getuid(),'gid':os.getgid()}
        writer._build_cache={}
        # Test seam only for real mount ownership. Actual bundle/header/import
        # and journal binding code are used, with synthetic accepted receipt.
        with patch.object(proof,'MOUNT',root),patch.object(writer,'_check_source'):
            self.assertIsNone(writer.build_inputs(request))
            writer.warm_build_binding(view)
            cached=writer.build_inputs(request)
            self.assertEqual(cached,self.derive())
            with patch.object(writer,'_evidence_repository',side_effect=AssertionError('read imported Git')):
                result=plan(view,items,visible=lambda _:True,ordinary_resolver=writer.build_inputs)
            self.assertEqual(result['status'],'PLAN_READY')
            path.unlink()
            self.assertIsNone(writer.build_inputs(request))
            self.assertEqual(plan(view,items,visible=lambda _:True,
                ordinary_resolver=writer.build_inputs)['status'],'UNKNOWN')
            writer._build_cache={}
            writer.warm_build_binding(view)
            self.assertFalse(writer._build_cache)

    def test_stock_build_binding_descriptor(self):
        import os,subprocess
        from pathlib import Path
        from uuid import uuid4
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        from fortis_approvals.extensions.successor_impact import registered_ordinary_build_binding
        pwsh=os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH')
        if not pwsh:self.skipTest('explicit stock PowerShell build-binding fixture')
        view,items,request,receipt=self.registered_view()
        inputs=self.derive()
        binding=registered_ordinary_build_binding(request,receipt,inputs)
        candidate={'releaseId':binding['releaseId'],'sourceSha':inputs['sourceSha'],
            'sourceRevision':receipt['sourceRevision'],'sourceCursor':inputs['sourceSha'],
            'treeSha':inputs['treeSha'],'catalogSha256':inputs['catalogSha256'],
            'normalDigest':'a'*64,'registrationDigest':binding['registrationDigest'],
            'proposalDigest':binding['proposalDigest'],'planDigest':'b'*64,'buildBinding':binding}
        record={'candidate':candidate,'controllerSha256':inputs['controllerSha256'],'targetNonce':str(uuid4())}
        root=self.repo.parent;archive=root/'source.zip'
        archive.write_bytes(self.git.run(['archive','--format=zip',inputs['sourceSha']],cwd=self.repo)[1])
        spec=root/'input.json';spec.write_text(sc.canonical({'record':record,'archive':str(archive),
            'area':str(root),'sourceRoot':str(self.repo)}))
        script=Path(__file__).with_name('ordinary_build_binding_fixture.ps1')
        result=subprocess.run([pwsh,'-NoProfile','-NonInteractive','-File',str(script),'-InputFile',str(spec)],
            env={**os.environ,'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT':'1',
                 'DOTNET_SYSTEM_GLOBALIZATION_PREDEFINED_CULTURES_ONLY':'0','POWERSHELL_TELEMETRY_OPTOUT':'1'},
            text=True,capture_output=True,timeout=90)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('STOCK_BUILD_BINDING_ARCHIVE_AND_ARGV_PASS',result.stdout)

    def test_archive_attributes_same_tree_missing_recipe_refused(self):
        from fortis_approvals.extensions.successor_impact import ordinary_archive_inputs
        merge=self.observed['mergeSha'];recipe=self.specs[1]['recipePath']
        baseline=self.derive()
        attr=self.repo/'.git/info/attributes';attr.parent.mkdir(exist_ok=True)
        attr.write_text(recipe+' export-ignore\n')
        self.assertEqual(self.git.text(['rev-parse',merge+'^{tree}'],cwd=self.repo),
                         baseline['treeSha'])
        altered=ordinary_archive_inputs(self.git.run(['archive','--format=zip',merge],cwd=self.repo)[1])
        self.assertNotIn(recipe,altered['files'])
        self.assertNotEqual(altered['archiveDigest'],baseline['archiveDigest'])
        with self.assertRaisesRegex(Denied,'ORDINARY_BUILD_ARCHIVE_SOURCE_CHANGED'):self.derive()

    def test_archive_rejects_unsafe_entries_and_normalizes_metadata(self):
        import io,zipfile
        from fortis_approvals.extensions.successor_impact import ordinary_archive_inputs
        def zip_bytes(rows,year=2020):
            output=io.BytesIO()
            with zipfile.ZipFile(output,'w') as archive:
                for name,data,mode in rows:
                    info=zipfile.ZipInfo(name,(year,1,1,0,0,0))
                    info.create_system=3;info.external_attr=mode<<16
                    archive.writestr(info,data)
            return output.getvalue()
        normal=[('src/',b'',0o40755),('src/x.txt',b'x',0o100644),('a',b'a',0o100644)]
        one=ordinary_archive_inputs(zip_bytes(normal))
        self.assertEqual(one,ordinary_archive_inputs(zip_bytes(list(reversed(normal)),year=2024)))
        changed=[('src/',b'',0o40755),('src/x.txt',b'y',0o100644),('a',b'a',0o100644)]
        self.assertNotEqual(one['archiveDigest'],ordinary_archive_inputs(zip_bytes(changed))['archiveDigest'])
        for rows in (normal+[('A',b'b',0o100644)],
                     normal+[('link',b'a',0o120777)],
                     normal+[('../escape',b'a',0o100644)],
                     normal+[('CON.txt',b'a',0o100644)],
                     normal+[('x<y',b'a',0o100644)],
                     normal+[('missing/parent',b'a',0o100644)]):
            with self.subTest(rows=rows),self.assertRaises(Denied):
                ordinary_archive_inputs(zip_bytes(rows))


if __name__=='__main__':
    unittest.main()
