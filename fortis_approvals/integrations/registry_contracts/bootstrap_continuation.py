"""Finite continuation of the uninstalled #291/#292 bootstrap.

This contract has no authority to authorize writes. Original schema-2 records
remain byte-identical; only the next genuinely reviewed correction is admitted.
"""
from . import semantic_contract as sc
from . import source_lineage_contract as lc

BASE_292='b237dc049a57dd62ff44ec3caa9ce6d0e8b80fbf'
HEAD_292='860e99c3a1efe4ee0262338a000916410aa6d5ed'
TREE_292='07a452a5835f50809ba14b1ea18c434d059966d3'
MERGE_292='7bbf86bc6e0517b85296aa9645940a9d33ed02c6'
REVIEW_292='f930e88914f8f6d66573a00eaa55c8e5cc0c64be14e2a9ecdc793a1b54bbc723'
EVIDENCE_292='a8f11ad6be37e3d405209bd5e1b23152483578034f6c204354a7d7c43023a6f4'
PROOF_292='652beb978cc0da7fa2fcba45adafc27eeb1c55608dcd0d438c2948f05292471e'
ORIGINAL_WITNESS='6692e4bd02b542bf586013e61300ba3ff95ce7a8b41a7f05c2638c001555c72d'
AFTER_SYNC_WITNESS='6f3eb8b36cc97d4dbe57a61725f62cf93f91c802eba3e39aa75afa31bcdc0017'
ORIGINAL_SYNC_ID='a40e690e-34b3-4cb5-8b9e-428339c3831e'
ORIGINAL_SYNC_DETAILS='49473fc322b1a954ee9f82d911bcecbf4cce31566f69be0b0ff55f716d588ce4'
ORIGINAL_REVIEWED_AT=1795909782
ORIGINAL_MERGED_AT=1795910579
ERROR='SOURCE_BOOTSTRAP_CONTINUATION_CHANGED'
MAX_PUBLICATION_REQUESTS=20
REVIEW_FIELDS=('schemaVersion','prefix','proposal','authorityDigest','authorityWitnessDigest',
    'primaryRecordDigest','gatewayBackupDigest','registryBackupDigest','ownerReviewProofDigest',
    'reviewInputDigest','priorReviewDigest','priorEvidenceDigest','continuity')


def review_contract(review):
    sc.fields(review,REVIEW_FIELDS)
    sc.need(type(review['schemaVersion']) is int and review['schemaVersion']==3
            and review['priorReviewDigest']==REVIEW_292 and review['priorEvidenceDigest']==EVIDENCE_292,ERROR)
    for k in ('authorityDigest','authorityWitnessDigest','primaryRecordDigest','gatewayBackupDigest',
              'registryBackupDigest','ownerReviewProofDigest','reviewInputDigest'):
        sc.hex_id(review[k],64)
    p=lc.proposal(review['proposal'])
    sc.need(p['expectedSourceRevision']==5 and p['baseSha']==MERGE_292
            and p['number']>292 and p['classification']=='deployment',ERROR)
    c=review['continuity']
    sc.fields(c,('publicationDigest','task','requestRowid','eventSeq','syncRequestId'))
    sc.hex_id(c['publicationDigest'],64);sc.name(c['task']);sc.uuid_id(c['syncRequestId'])
    for k in ('requestRowid','eventSeq'):
        sc.revision(c[k]);sc.need(c[k]>0,ERROR)
    return review


def publication_size(rows):
    return type(rows) is list and 6<=len(rows)<=MAX_PUBLICATION_REQUESTS


def receipt_pin_contract(pin):
    sc.fields(pin,('requestId','requestDigest','eventsDigest','receiptDigest'))
    sc.uuid_id(pin['requestId'])
    for k in ('requestDigest','eventsDigest','receiptDigest'):sc.hex_id(pin[k],64)


def delivery_contract(review,delivery):
    review_contract(review)
    sc.fields(delivery,('schemaVersion','reviewSha256','reviewedAt','mergedAt','mergeSha',
                        'originalSync','publication','sync','deliveryWitnessDigest'))
    sc.need(type(delivery['schemaVersion']) is int and delivery['schemaVersion']==1
            and delivery['reviewSha256']==sc.digest(review)
            and type(delivery['reviewedAt']) is int and type(delivery['mergedAt']) is int
            and ORIGINAL_MERGED_AT<delivery['reviewedAt']<delivery['mergedAt']
            and sc.digest(delivery['originalSync'])==ORIGINAL_SYNC_DETAILS
            and publication_size(delivery['publication'])
            and sc.digest(delivery['publication'])==review['continuity']['publicationDigest'],ERROR)
    sc.hex_id(delivery['mergeSha'],40);sc.hex_id(delivery['deliveryWitnessDigest'],64)
    for pin in (*delivery['publication'],delivery['sync']):receipt_pin_contract(pin)
    ids=[p['requestId'] for p in (*delivery['publication'],delivery['sync'])]
    sc.need(len(set(ids))==len(ids) and ORIGINAL_SYNC_ID not in ids
            and review['continuity']['syncRequestId'] not in [p['requestId'] for p in delivery['publication']]
            and review['continuity']['syncRequestId']!=ORIGINAL_SYNC_ID,ERROR)
    return delivery


def delivery_projection(review,delivery):
    delivery_contract(review,delivery)
    return {'deliveryWitnessDigest':delivery['deliveryWitnessDigest'],
            'deliveryProofDigest':sc.digest({'review':review,'delivery':delivery}),
            'deliverySourceSha':delivery['mergeSha']}


def receipt_pin(details):
    """Existing typed details projection, no raw DB or worker claim exported."""
    row=details['request']; events=details['events']; receipt=details['receipt']
    sc.need(details['schemaVersion']==1 and details['eventOffset']==0
            and details['eventsTruncated'] is False
            and details['eventTotal']==len(events)
            and details['incidentClosure'] is None
            and row['state']=='EXECUTED' and row['failure'] is None
            and receipt=={'source':('native-worker-job' if row['request']['service']=='workspace'
                                    else 'github-receipts'),'result':row['result']},ERROR)
    if row['request']['service']=='workspace':
        worker=details['worker']
        sc.need(worker['state']=='DONE' and worker['actor']==row['actor']
                and worker['error'] is None and worker['hasClaim'] is True and worker['result']==row['result'],ERROR)
    else:
        sc.need(details['worker'] is None,ERROR)
    return {'requestId':row['requestId'],'requestDigest':sc.digest(row),
            'eventsDigest':sc.digest(events),'receiptDigest':sc.digest(receipt)}
