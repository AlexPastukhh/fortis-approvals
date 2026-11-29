"""Synthetic typed READs; no provider credentials or effects."""
from copy import deepcopy
from unittest import TestCase
from unittest.mock import Mock
from fortis_approvals.core import Denied
from fortis_approvals.integrations.github.repo_client.bounded_review_ci import observe_native_ci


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
