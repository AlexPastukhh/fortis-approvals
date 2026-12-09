"""Synthetic typed READs; no provider credentials or effects."""
from copy import deepcopy
from unittest import TestCase
from unittest.mock import Mock, patch
from fortis_approvals.core import Denied
from fortis_approvals.integrations.github.repo_client.bounded_review_ci import observe_native_ci, observe_postmerge_ci, verify_postmerge_native_basis


class BoundedReviewCITests(TestCase):
    def setUp(self):
        self.p=dict(repository='Owner/fortis-approvals',number=292,baseSha='a'*40,
                    headSha='b'*40,bodyDigest='c'*64)
        self.policy=dict(schemaVersion=1,policyDigest='d'*64,rulesDigest='e'*64,
                         compositionDigest='f'*64,validatorRevision='1'*40,runs=[])
        self.c=Mock()
        p=self.p
        self.pr=dict(state='open',draft=False,merged=False,baseBranch='main',
            baseSha=p['baseSha'],headSha=p['headSha'],bodySha256=p['bodyDigest'],
            baseRepository=p['repository'],headRepository=p['repository'],headBranch='task/recovery')
        self.c.get_pr_release_impact_evidence.side_effect=lambda *a:deepcopy(self.pr)
        self.c.get_branch.return_value={'found':True,'branch':{'protected':True,'sha':p['baseSha']}}
        self.inventory=[]; self.details={}; self.jobs={}; self.checks=[]; self.check_details={}
        for i in range(4):
            run_id=100+i; job_id=200+i; name=f'job-{i}'; workflow=f'.github/workflows/w{i}.yml'
            self.policy['runs'].append(dict(workflowId=i+1,workflowPath=workflow,
                workflowSha256='2'*64,jobs=[{'name':name}]))
            row=dict(id=run_id,name=f'workflow-{i}',headSha=p['headSha'],headBranch=self.pr['headBranch'],
                event='pull_request',status='completed',conclusion='success',
                createdAt='2026-11-29T10:00:00Z',runNumber=2,runAttempt=1)
            self.inventory.append(row)
            detail=dict(id=run_id,attempt=1,workflowId=i+1,workflowPath=workflow,
                event='pull_request',headSha=p['headSha'],headBranch=self.pr['headBranch'],
                repository=p['repository'],headRepository=p['repository'],
                pullRequests=[{k:p[k] for k in ('number','headSha','baseSha')}],
                status='completed',conclusion='success')
            self.details[run_id]=detail
            self.jobs[run_id]=[dict(id=job_id,name=name,status='completed',conclusion='success')]
            check=dict(id=job_id,name=name,headSha=p['headSha'],status='completed',
                conclusion='success',startedAt='2026-11-29T10:00:00Z',
                completedAt='2026-11-29T10:01:00Z',
                url=f'https://github.com/{p["repository"]}/actions/runs/{run_id}/job/{job_id}')
            self.checks.append(check);self.check_details[job_id]=dict(check,appId=15368,appSlug='github-actions')
        # Force a second page; the oldest creation-time tie must be covered.
        self.inventory.extend([dict(self.inventory[0],id=300,name='other',headSha='3'*40),
            dict(self.inventory[0],id=301,name='older',headSha='4'*40,createdAt='2026-11-29T09:00:00Z')])
        self.c.list_workflow_runs.side_effect=self.page
        self.c.get_workflow_run.side_effect=lambda _,i,a:{'data':{'run':deepcopy(self.details[i])}}
        self.c.list_workflow_jobs.side_effect=lambda _,i,a,**kw:{'data':{'run':deepcopy(self.details[i]),
            'complete':True,'total':len(self.jobs[i]),'items':deepcopy(self.jobs[i])}}
        self.c.list_check_runs.side_effect=lambda *a:{'totalCount':len(self.checks),'items':deepcopy(self.checks)}
        self.c.get_check_run.side_effect=lambda _,i,h:{'data':{'check':deepcopy(self.check_details[i])}}
        self.c.get_commit_status.return_value={'sha':p['headSha'],'totalCount':0,'statuses':[]}

    def page(self,repo,*,page,per_page):
        self.assertEqual(per_page,5)
        return {'totalCount':len(self.inventory),'items':deepcopy(self.inventory[(page-1)*5:page*5])}

    def read(self):
        return observe_native_ci(self.c,self.p,self.policy)

    def test_exact_native_and_repeat_all_pages(self):
        result=self.read()
        self.assertEqual(len(result['runs']),4)
        self.assertEqual(len(result['checks']),4)
        self.assertEqual([x.kwargs['page'] for x in self.c.list_workflow_runs.call_args_list],[1,2,1,2])
        self.c.list_head_workflow_runs.assert_not_called()

    def test_body_changed_and_missing_pr_association(self):
        self.pr['bodySha256']='0'*64
        with self.assertRaises(Denied): self.read()
        self.pr['bodySha256']=self.p['bodyDigest']
        self.details[100]['pullRequests']=[]
        with self.assertRaises(Denied): self.read()

    def test_new_attempt_and_newer_same_head_run(self):
        self.inventory[0]['runAttempt']=2
        with self.assertRaises(Denied): self.read()
        self.inventory[0]['runAttempt']=1
        self.inventory.insert(0,dict(self.inventory[0],id=999,runNumber=3))
        with self.assertRaises(Denied): self.read()

    def test_page_drift_and_check_app(self):
        def changed(repo,*,page,per_page):
            result=self.page(repo,page=page,per_page=per_page)
            if self.c.list_workflow_runs.call_count==4:
                result['items'][0]['id']=999
            return result
        self.c.list_workflow_runs.side_effect=changed
        with self.assertRaises(Denied): self.read()
        self.c.list_workflow_runs.side_effect=self.page
        self.check_details[200]['appId']=42
        with self.assertRaises(Denied): self.read()

    def test_closed_factual_ci_no_open_endpoint(self):
        self.p['headBranch']='task/recovery'
        self.c.get_pull_request.return_value={'pullRequest':dict(number=self.p['number'],state='closed',
            merged=True,draft=False,head=dict(ref=self.p['headBranch'],sha=self.p['headSha']),
            base=dict(ref='main',sha=self.p['baseSha']))}
        self.details[100]['pullRequests']=[]
        result=observe_postmerge_ci(self.c,self.p,self.policy,expected_main=self.p['baseSha'])
        self.assertEqual(result['historicalAssociation'],'UNKNOWN')
        self.assertEqual(result['preMergeReview'],'NOT_PERFORMED')
        self.c.get_pr_release_impact_evidence.assert_not_called()
        self.details[100]['pullRequests']=[dict(number=999,headSha=self.p['headSha'],baseSha=self.p['baseSha'])]
        with self.assertRaises(Denied):
            observe_postmerge_ci(self.c,self.p,self.policy,expected_main=self.p['baseSha'])

    def test_prepare_native_basis_rechecks_receipts_ci_and_terminal(self):
        import hashlib
        import uuid
        from fortis_approvals.integrations.registry_contracts import source_lineage_contract as bc
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        self.p['number']=294
        self.p['headBranch']='task/recovery'
        body='TEST ONLY factual body'
        self.p['bodyDigest']=hashlib.sha256(body.encode()).hexdigest()
        for d in self.details.values():
            d['pullRequests']=[]
        tip='9'*40
        self.c.get_pull_request.return_value={'pullRequest':dict(number=294,state='closed',
            merged=True,draft=False,head=dict(ref=self.p['headBranch'],sha=self.p['headSha']),
            base=dict(ref='main',sha=self.p['baseSha']))}
        self.c.get_branch.return_value={'found':True,'branch':{'name':'main','protected':True,'sha':tip}}
        ci=observe_postmerge_ci(self.c,self.p,self.policy,expected_main=tip)
        ci['validatedImpactDigest']='1'*64
        p={k:self.p[k] for k in ('repository','number','baseSha','headSha','bodyDigest')}
        p.update(treeSha='3'*40,catalogSha256='4'*64,impactDigest='5'*64,pathsDigest='6'*64,
                 profileDigest='7'*64,ciDigest=sc.digest(ci),expectedSourceRevision=6,
                 classification='no-deployment',targets=[],dependencies=[],dependencyDigest=sc.digest([]))
        o={k:p[k] for k in ('repository','number','headSha','treeSha','catalogSha256',
                              'bodyDigest','impactDigest','pathsDigest','ciDigest')}
        o.update(mergeSha=tip,mainSha=tip,parents=[p['baseSha'],p['headSha']])
        details={}
        def receipt(op,params):
            ident=str(uuid.uuid4())
            result={'requestId':ident}
            row=dict(requestId=ident,state='EXECUTED',failure=None,actor='fixture',
                     request=dict(service='workspace',operation=op,target='fortis-approvals',params=params),
                     result=result)
            details[ident]=dict(schemaVersion=1,eventOffset=0,eventsTruncated=False,eventTotal=0,
                incidentClosure=None,request=row,events=[],receipt=dict(source='native-worker-job',result=result),
                worker=dict(state='DONE',actor='fixture',error=None,hasClaim=True,result=result))
            return bc.receipt_pin(details[ident])
        pub=[receipt('inspect',{'fixture':i}) for i in range(6)]
        sync=receipt('update_main_from_pr',dict(number=294,expectedHeadSha=p['baseSha'],
                  expectedPrHeadSha=p['headSha'],expectedMergeSha=tip))
        basis=dict(schemaVersion=1,sourceSha=tip,bundleSha256='8'*64,
                   edges=[dict(proposal=p,observation=o,task='recovery',publication=pub,sync=sync,ci=ci,body=body)])
        client=Mock();client.github=self.c
        client.details.side_effect=lambda ident,**kwargs:deepcopy(details[ident])
        with patch.object(bc,'MERGE_293',p['baseSha']):
            self.assertEqual(verify_postmerge_native_basis(client,basis),
                dict(result='BOOTSTRAP_POSTMERGE_NATIVE_READBACK',sourceSha=tip,basisDigest=sc.digest(basis)))
            self.assertEqual(client.details.call_count,7)
            client.command.assert_not_called()
            self.c.get_pr_release_impact_evidence.assert_not_called()
            for mutate in ('receipt','body','terminal','sync-params'):
                bad=deepcopy(basis)
                if mutate=='receipt':bad['edges'][0]['publication'][0]['receiptDigest']='0'*64
                if mutate=='body':bad['edges'][0]['body']='changed'
                if mutate=='terminal':bad['sourceSha']='0'*40
                if mutate=='sync-params':
                    ident=sync['requestId']
                    details[ident]['request']['request']['params']['number']=295
                    bad['edges'][0]['sync']=bc.receipt_pin(details[ident])
                with self.assertRaises(Denied,msg=mutate):
                    verify_postmerge_native_basis(client,bad)
