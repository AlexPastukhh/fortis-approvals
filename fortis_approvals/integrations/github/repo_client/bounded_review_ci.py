"""Bounded protected-review CI observation via existing typed READ.

No write, grant, review proof or historical rules assertion. Used by the
owner preparation package before the successor source is installed.
"""
from fortis_approvals.integrations.registry_contracts import semantic_contract as sc

_ASSOC_FIELDS=('id','attempt','workflowId','workflowPath','event','headSha','repository',
               'headRepository','pullRequests','status','conclusion')
def association(ci,rows,p):
    sc.need(type(rows) is list and len(rows)==len(ci['runs']),'BOOTSTRAP_CI_ASSOCIATION')
    expected={r['runId']:r for r in ci['runs']}
    for row in rows:
        sc.fields(row,_ASSOC_FIELDS)
        want=expected.pop(row['id'],None)
        sc.need(want is not None and row['attempt']==want['attempt']
            and row['workflowId']==want['workflowId'] and row['workflowPath']==want['workflowPath']
            and row['event']=='pull_request' and row['headSha']==p['headSha']
            and row['repository']==row['headRepository']==p['repository']
            and row['pullRequests']==[{k:p[k] for k in ('number','headSha','baseSha')}]
            and row['status']=='completed' and row['conclusion']=='success','BOOTSTRAP_CI_ASSOCIATION')
    sc.need(not expected,'BOOTSTRAP_CI_ASSOCIATION')


def observe_native_ci(c, p, policy, *, expected_main=None):
    """Bounded current native reads, no specialized Publisher route.
    Scan the recent ordered prefix through all selected run IDs (including
    creation-time ties); fail closed on pagination drift or missing data.
    No assertion of historical provider rules or owner identity here.
    """
    from datetime import datetime
    repo='fortis-approvals';head=p['headSha']
    def pr():
        row=c.get_pr_release_impact_evidence(repo,p['number'],head)
        main=c.get_branch(repo,'main')
        sc.need(row['state']=='open' and not row['draft'] and not row['merged']
            and row['baseBranch']=='main' and row['baseSha']==p['baseSha'] and row['headSha']==head
            and row['bodySha256']==p['bodyDigest']
            and row['baseRepository']==row['headRepository']==p['repository']
            and main['found'] and main['branch']['protected']
            and main['branch']['sha']==(expected_main or p['baseSha']),
            'BOOTSTRAP_PR_CHANGED')
        return row
    def instant(value):
        t=datetime.fromisoformat(value.replace('Z','+00:00'))
        sc.need(t.utcoffset() is not None,'BOOTSTRAP_CI_TIME_INVALID')
        return t
    row=pr()
    expected_jobs={j['name']:w for w in policy['runs'] for j in w['jobs']}
    names=set(expected_jobs)
    checks=c.list_check_runs(repo,head)
    sc.need(checks['totalCount']==len(checks['items'])<100,'BOOTSTRAP_CI_INCOMPLETE')
    selected={}
    prefix='https://github.com/'+p['repository']+'/actions/runs/'
    import re
    for check in checks['items']:
        name=check['name']
        if name not in names:continue
        match=re.fullmatch(re.escape(prefix)+r'([1-9][0-9]*)/job/([1-9][0-9]*)',check['url'] or '')
        sc.need(name not in selected and match is not None and int(match.group(2))==check['id']
            and check['headSha']==head and check['status']=='completed' and check['conclusion']=='success'
            and instant(check['startedAt'])<=instant(check['completedAt']),'BOOTSTRAP_CI_CHECK_CHANGED')
        selected[name]=(check,int(match.group(1)))
    sc.need(set(selected)==names,'BOOTSTRAP_CI_INCOMPLETE')
    statuses=c.get_commit_status(repo,head)
    sc.need(statuses['sha']==head and statuses['totalCount']==len(statuses['statuses'])<100
        and all(x['context'] not in names for x in statuses['statuses']),'BOOTSTRAP_CI_LEGACY_STATUS_AMBIGUOUS')
    wanted={run for _,run in selected.values()}
    inventory=[];seen=set();pages=[];total=None;last=None
    for page in range(1,9):
        result=c.list_workflow_runs(repo,page=page,per_page=5)
        if not pages:total=result['totalCount']
        pages.append(result)
        sc.need(result['totalCount']==total,'BOOTSTRAP_CI_INVENTORY_CHANGED')
        for r in result['items']:
            created=instant(r['createdAt'])
            sc.need(r['id'] not in seen and (last is None or created<=last),'BOOTSTRAP_CI_INVENTORY_CHANGED')
            seen.add(r['id']);last=created;inventory.append(r)
        if wanted<=seen:
            oldest=min(instant(r['createdAt']) for r in inventory if r['id'] in wanted)
            if len(result['items'])<5 or last<oldest:break
        if len(result['items'])<5:raise RuntimeError('BOOTSTRAP_CI_INCOMPLETE')
    else:raise RuntimeError('BOOTSTRAP_CI_INVENTORY_BOUND')
    sc.need(wanted<=seen,'BOOTSTRAP_CI_INCOMPLETE')
    runs=[];out_checks=[]
    for w in policy['runs']:
        job_names={j['name'] for j in w['jobs']}
        ids={selected[n][1] for n in job_names}
        sc.need(len(ids)==1,'BOOTSTRAP_CI_JOB_SET_CHANGED')
        run_id=next(iter(ids))
        latest=[r for r in inventory if r['id']==run_id][0]
        matches=[r for r in inventory if r['headSha']==head and r['event']=='pull_request' and r['name']==latest['name']]
        sc.need(latest==max(matches,key=lambda r:(r['runNumber'],r['runAttempt']))
            and latest['headSha']==head and latest['event']=='pull_request'
            and latest['headBranch']==row['headBranch'] and latest['status']=='completed'
            and latest['conclusion']=='success','BOOTSTRAP_CI_ATTEMPT_CHANGED')
        attempt=latest['runAttempt']
        detail=c.get_workflow_run(repo,run_id,attempt)['data']['run']
        job_result=c.list_workflow_jobs(repo,run_id,attempt,page=1,per_page=20)['data']
        sc.need(detail['id']==run_id and detail['attempt']==attempt
            and detail['headBranch']==row['headBranch']
            and job_result['run']==detail and job_result['complete']
            and job_result['total']==len(job_result['items'])
            and {j['name'] for j in job_result['items']}==job_names
            and len(job_result['items'])==len(job_names),'BOOTSTRAP_CI_JOB_SET_CHANGED')
        projection={k:detail[k] for k in _ASSOC_FIELDS}
        jobs=[{k:j[k] for k in ('id','name','status','conclusion')} for j in job_result['items']]
        jobs.sort(key=lambda j:j['name'])
        out={'runId':run_id,'attempt':attempt,'workflowId':w['workflowId'],'workflowPath':w['workflowPath'],
            'workflowSha256':w['workflowSha256'],'runNumber':latest['runNumber'],'jobs':jobs,'association':projection}
        runs.append(out)
        for j in jobs:
            check,selected_run=selected[j['name']]
            actual=c.get_check_run(repo,check['id'],head)['data']['check']
            sc.need(selected_run==run_id and j['id']==check['id']
                and j['status']=='completed' and j['conclusion']=='success'
                and all(actual[k]==check[k] for k in ('id','name','headSha','status','conclusion'))
                and actual['appId']==15368 and actual['appSlug']=='github-actions','BOOTSTRAP_CI_CHECK_CHANGED')
            out_checks.append({'name':j['name'],'headSha':head,'checkRunId':j['id'],
                'appId':actual['appId'],'appSlug':actual['appSlug'],'runId':run_id,'attempt':attempt,
                'workflowId':w['workflowId'],'startedAt':check['startedAt'],'completedAt':check['completedAt'],
                'conclusion':'success'})
    out_checks.sort(key=lambda r:r['name'])
    ci={**{k:policy[k] for k in ('schemaVersion','policyDigest','rulesDigest','compositionDigest','validatorRevision')},
        **{k:p[k] for k in ('repository','number','headSha','baseSha')},'runs':runs,'checks':out_checks}
    association(ci,[r['association'] for r in runs],p)
    sc.need(all(c.list_workflow_runs(repo,page=i,per_page=5)==saved
                for i,saved in enumerate(pages,1))
        and c.list_check_runs(repo,head)==checks and c.get_commit_status(repo,head)==statuses and pr()==row,
        'BOOTSTRAP_CI_CHANGED')
    return ci


