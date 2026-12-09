"""Local SQLite fixture of closed C292 prefix + one exact new segment.
No actual owner approval, source merge or live Core operation."""
import copy,hashlib
from unittest.mock import patch
from fortis_approvals.tests import test_bootstrap_delivery_history as fixture
from fortis_approvals.tests.test_bootstrap_delivery_history import uid
from fortis_approvals.extensions import bootstrap_delivery_history as h
from fortis_approvals.integrations.registry_contracts import semantic_contract as sc, source_lineage_contract as bc
from fortis_approvals.core import Denied
import unittest

def append_recovery_publication(f,p,*,task,body):
    base=p['baseSha'];head=p['headSha']
    branch='task/'+task;paths=['fortis_approvals/fixture.py'];artifact='a'*64;tree='b'*64;index='c'*64
    clean=dict(branch=branch,headSha=base,clean=True,treeSha256=tree,indexSha256=index)
    pub=[]
    def record(service,op,p,preview,result):
        f.now+=10;pub.append(h.receipt_pin(f.submit(service,op,p,preview,result)))
    record('workspace','create_task',dict(task=task,baseSha=base,adoptHeadSha=None),{}, {'data':clean})
    record('workspace','inspect',dict(task=task),{}, {'data':clean})
    record('workspace','stage',dict(task=task,expectedHeadSha=base,expectedTreeSha256=tree,paths=paths),{}, {'data':clean})
    record('workspace','commit',dict(task=task,expectedHeadSha=base,expectedIndexSha256=index,message='fixture'),{}, {'data':{**clean,'headSha':head}})
    record('github','push_commits',dict(task=task,artifactSha256=artifact,expectedHeadSha=None,newSha=head),
        dict(baseSha=base,branch=branch,newSha=head,expectedHeadSha=None,bundleSha256=artifact,task=task,commits=[head],sensitivePaths=[],sensitivePreview=[],paths=paths),
        dict(branch=branch,sha=head,bundleSha256=artifact,paths=paths))
    record('github','create_pull_request',dict(head=branch,base='main',title='fixture',body=body,draft=False),
        dict(headSha=head,baseSha=base),dict(pullRequest=dict(number=p['number'],head=dict(ref=branch,sha=head),base=dict(ref='main',sha=base),state='open',draft=False,merged=False)))
    return pub

class RecoveryHistoryComponent(unittest.TestCase):
    def setUp(self):
        old=fixture.HistoryTests('test_exact_sync_after_review_and_no_arbitrary_events')
        old.setUp();self.addCleanup(old.doCleanups)
        self.fx=old.fx
        self.prior={'review':old.review,'delivery':old.delivery}
        self.base=old.delivery['mergeSha']
        # Synthetic prior hashes only; actual candidate pins remain exact
        # owner record hashes. No checked predicate is mocked.
        self.patch=patch.multiple(bc,MERGE_293=self.base,
            REVIEW_293=sc.digest(old.review),DELIVERY_293=sc.digest(self.prior),
            HEAD_293=old.review['proposal']['headSha'],TREE_293=old.review['proposal']['treeSha'],
            CURRENT_AUTHORITY=old.review['authorityDigest'],MERGED_293_AT=old.delivery['mergedAt'],
            REVIEWED_293_AT=old.delivery['reviewedAt'],SYNC_293=old.delivery['sync']['requestId'],
            WITNESS_293=old.delivery['deliveryWitnessDigest'])
        self.patch.start();self.addCleanup(self.patch.stop)
        self.task='new-bounded-fix';self.sync_id=uid()
        self.body='one extra fixture correction'
        self.p={**old.review['proposal'],'number':294,'baseSha':self.base,
            'headSha':'8'*40,'treeSha':'7'*40,'expectedSourceRevision':6,
            'bodyDigest':hashlib.sha256(self.body.encode()).hexdigest()}
    def append_publication(self):
        return append_recovery_publication(self.fx,self.p,task=self.task,body=self.body)
    def verify(self,pub,**overrides):
        args=dict(prior=self.prior,publication=pub,proposal=self.p,task=self.task,sync_request_id=self.sync_id)
        args.update(overrides)
        with self.fx.snapshot() as db:return h._recovery_review_history(db,**args)
    def test_exact_closed_prefix_and_new_publication(self):
        with self.fx.snapshot() as db:
            prior=h.verify_delivery_history(db,**self.prior)
            self.assertEqual(prior['deliveryWitnessDigest'],self.prior['delivery']['deliveryWitnessDigest'])
        pub=self.append_publication()
        result=self.verify(pub)
        self.assertEqual(result['continuity']['publicationDigest'],sc.digest(pub))
        self.assertEqual(result['authorityWitnessDigest'],self.fx.witness())
        with self.fx.snapshot() as db:
            with self.assertRaises(Denied):h.verify_delivery_history(db,**self.prior)
    def test_extra_between_prefix_and_publication(self):
        self.fx.now+=10;self.fx.submit('workspace','inspect',{'task':'unexpected'}, {}, {'data':{}})
        pub=self.append_publication()
        with self.assertRaises(Denied):self.verify(pub)
    def test_extra_after_publication(self):
        pub=self.append_publication()
        self.fx.now+=10;self.fx.submit('workspace','inspect',{'task':'unexpected'}, {}, {'data':{}})
        with self.assertRaises(Denied):self.verify(pub)
    def test_mutated_prior_proof(self):
        pub=self.append_publication();bad=copy.deepcopy(self.prior);bad['delivery']['sync']['receiptDigest']='0'*64
        with self.assertRaises(Denied):self.verify(pub,prior=bad)
    def test_mutated_prior_event(self):
        pub=self.append_publication()
        with self.fx.core._db() as db:db.execute("UPDATE events SET detail='{}' WHERE seq=1")
        with self.assertRaises(Denied):self.verify(pub)
    def test_changed_authority(self):
        pub=self.append_publication()
        with self.fx.core._db() as db:db.execute("UPDATE owner_local_policy_v2_meta SET authority=?",('9'*64,))
        with self.assertRaises(Denied):self.verify(pub)
    def test_wrong_base_or_revision(self):
        pub=self.append_publication()
        for bad in ({**self.p,'baseSha':'0'*40},{**self.p,'expectedSourceRevision':5}):
            with self.assertRaises(Denied):self.verify(pub,proposal=bad)
    def test_existing_planned_sync_id(self):
        pub=self.append_publication()
        with self.assertRaises(Denied):self.verify(pub,sync_request_id=pub[-1]['requestId'])

    def complete_sync(self,recover=False):
        pub=self.append_publication()
        reviewed=self.verify(pub);at=self.fx.now+10;merged=at+10;merge='6'*40
        self.fx.now=merged+10
        receipt=h.receipt_pin(self.fx.sync(self.p['number'],self.base,self.p['headSha'],merge,self.sync_id,recover=recover))
        return dict(prior=self.prior,proposal=self.p,authority_digest=self.fx.authority,
            reviewed_witness=reviewed['authorityWitnessDigest'],continuity=reviewed['continuity'],
            publication=pub,sync=receipt,reviewed_at=at,merged_at=merged,merge_sha=merge,
            delivery_witness=self.fx.witness())
    def verify_sync(self,args):
        with self.fx.snapshot() as db:return h._recovery_sync_history(db,**args)
    def test_exact_second_segment_and_sync(self):
        args=self.complete_sync()
        self.assertEqual(self.verify_sync(args),dict(deliveryWitnessDigest=args['delivery_witness'],deliverySourceSha=args['merge_sha']))
    def test_original_positive_reconciled_sync(self):
        args=self.complete_sync(recover='diagnostic')
        self.assertEqual(self.verify_sync(args)['deliverySourceSha'],args['merge_sha'])
    def test_wrong_sync_receipt_or_merge(self):
        args=self.complete_sync()
        for bad in ({**args,'sync':{**args['sync'],'receiptDigest':'0'*64}},
                    {**args,'merge_sha':'0'*40},{**args,'reviewed_at':args['merged_at']}):
            with self.assertRaises(Denied):self.verify_sync(bad)
    def test_extra_after_sync(self):
        args=self.complete_sync()
        self.fx.now+=10;self.fx.submit('workspace','inspect',{'task':'unexpected'}, {}, {'data':{}})
        with self.assertRaises(Denied):self.verify_sync(args)
    def test_wrong_review_witness(self):
        args=self.complete_sync();args['reviewed_witness']='0'*64
        with self.assertRaises(Denied):self.verify_sync(args)

    def test_version_four_delivery_contract(self):
        args=self.complete_sync()
        review={**self.prior['review'],'schemaVersion':4,'proposal':args['proposal'],
                'authorityWitnessDigest':args['reviewed_witness'],'continuity':args['continuity'],
                'priorReviewDigest':bc.REVIEW_293,'priorEvidenceDigest':bc.EVIDENCE_293,
                'priorDeliveryDigest':bc.DELIVERY_293,'authorityProvenanceDigest':bc.AUTHORITY_PROVENANCE}
        delivery=dict(schemaVersion=2,reviewSha256=sc.digest(review),reviewedAt=args['reviewed_at'],
                      mergedAt=args['merged_at'],mergeSha=args['merge_sha'],prior=args['prior'],
                      publication=args['publication'],sync=args['sync'],deliveryWitnessDigest=args['delivery_witness'])
        with self.fx.snapshot() as db:
            self.assertEqual(h.verify_rebind_delivery_history(db,review=review,delivery=delivery),
                             bc.rebind_delivery_projection(review,delivery))
            for field in ('priorDeliveryDigest','authorityProvenanceDigest','authorityDigest'):
                bad={**review,field:'0'*64}
                with self.assertRaises(Denied):
                    h.verify_rebind_delivery_history(db,review=bad,
                        delivery={**delivery,'reviewSha256':sc.digest(bad)})
