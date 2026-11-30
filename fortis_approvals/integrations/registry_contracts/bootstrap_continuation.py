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


# One finite continuation of the failed #293 delivery, not a recursive
# recovery protocol. Original records remain immutable; these source pins
# are from the accepted owner readback of the retained profiles and evidence.
MERGE_293='1ce9f6bee1f3338d6e5e12de1a48d366c122b1c3'
HEAD_293='62e60cff8041bc902d7419b3c6d8a68fb9240593'
TREE_293='a8981735f0d343118336c77418737667c09319ca'
REVIEW_293='c45692745d052b5d9e7524a47a9e74b2ff7db5cc55d36b26d39def19070c4c93'
EVIDENCE_293='cf31bb40e7483daeccb8a5f9fa7741a31ffd37a67a3c9452cc40454d32a4cc7e'
PROOF_293='e80fd2e617c03dc57ec62f9b7f79aa913e37f1f0589e5588d3c468894e689046'
DELIVERY_293='5943a5ad118e87e06ba4caf6765c6be5839658593324f7477734d73230aced71'
WITNESS_293='67ab1633c7811e4ab2de44f4ffd5090d1d960559d88c6d7c888cf25444c6f98f'
REVIEWED_293_AT=1795975784
MERGED_293_AT=1795976396
SYNC_293='16eb3902-a6be-4378-be69-6013913add49'
AUTHORITY_PROVENANCE='a0faa41d05e487ee758f0e544090eb8bccecca4d075051b889caefcba90925b9'
HISTORICAL_AUTHORITY='6a4018139b8887f2c2af34be26a179fb9b782059bd019134664011fa8fdfab2e'
CURRENT_AUTHORITY='bbef4725a8dfe1be78cb2b1a5603af79d33c8d96d40af03dc50ffd8f5a44b53a'
TRANSITION_287='7f8c0294cf1d0146c39022fd3e228868f3a760039fb00f29f7d0492dbd5932d3'
ORIGINAL_EVIDENCE_PINS=('af75fe3dabf0b08eeee086cde5f1afcc099448d19c95ebb4c462ad7f4fe4448e',
    '7cdd0c2c09ed9df7ec993c4a6fbf80730467e8c0580e9c592ec61565d322ef9e',
    '951431db06bdd616d40a239c83cdad0c4b210a3b80c8e7e1fd7f9a242529521b')
PREDECESSOR_POLICY='f601417ec22767d82561aaf928ebb09665411f7760e02d715e3fc933ef60d28e'
REGISTRY_289='8f299ab091d1e16e32cc5c905922b3d4e7ee95ca7ac21e17a9654b7aa0757b86'
GATEWAY_289='e12d8c21684cfbf4f4998fac5c590237a613fa4b940e0ceb0b31abe5a4f4f2e8'
REBIND_ERROR='SOURCE_BOOTSTRAP_REBIND_CHANGED'
REBIND_SCHEMA='fortis-registry-bootstrap-rebind-v4'
REBIND_DECISION='APPROVE_BOOTSTRAP_AUTHORITY_REBIND_CORRECTION'


def rebind_review_contract(review):
    sc.fields(review,REVIEW_FIELDS+('priorDeliveryDigest','authorityProvenanceDigest'))
    sc.need(type(review['schemaVersion']) is int and review['schemaVersion']==4
            and review['priorReviewDigest']==REVIEW_293 and review['priorEvidenceDigest']==EVIDENCE_293
            and review['priorDeliveryDigest']==DELIVERY_293
            and review['authorityProvenanceDigest']==AUTHORITY_PROVENANCE
            and review['authorityDigest']==CURRENT_AUTHORITY,REBIND_ERROR)
    for k in ('authorityWitnessDigest','primaryRecordDigest','gatewayBackupDigest','registryBackupDigest',
              'ownerReviewProofDigest','reviewInputDigest'):sc.hex_id(review[k],64)
    p=lc.proposal(review['proposal'])
    sc.need(p['expectedSourceRevision']==6 and p['baseSha']==MERGE_293
            and p['number']>293 and p['classification']=='deployment',REBIND_ERROR)
    c=review['continuity']
    sc.fields(c,('publicationDigest','task','requestRowid','eventSeq','syncRequestId'))
    sc.hex_id(c['publicationDigest'],64);sc.name(c['task']);sc.uuid_id(c['syncRequestId'])
    for k in ('requestRowid','eventSeq'):
        sc.revision(c[k]);sc.need(c[k]>0,REBIND_ERROR)
    return review


def closed_293_contract(prior):
    sc.fields(prior,('review','delivery'))
    review,delivery=prior['review'],prior['delivery']
    delivery_contract(review,delivery)
    sc.need(sc.digest(prior)==DELIVERY_293 and sc.digest(review)==REVIEW_293
            and review['proposal']['number']==293
            and review['proposal']['headSha']==HEAD_293 and review['proposal']['treeSha']==TREE_293
            and review['authorityDigest']==CURRENT_AUTHORITY
            and delivery['mergeSha']==MERGE_293 and delivery['mergedAt']==MERGED_293_AT
            and delivery['reviewedAt']==REVIEWED_293_AT and delivery['sync']['requestId']==SYNC_293
            and delivery['deliveryWitnessDigest']==WITNESS_293,REBIND_ERROR)
    return prior


def rebind_delivery_contract(review,delivery):
    rebind_review_contract(review)
    sc.fields(delivery,('schemaVersion','reviewSha256','reviewedAt','mergedAt','mergeSha',
                        'prior','publication','sync','deliveryWitnessDigest'))
    old=closed_293_contract(delivery['prior'])['review']
    sc.need(type(delivery['schemaVersion']) is int and delivery['schemaVersion']==2
            and delivery['reviewSha256']==sc.digest(review)
            and type(delivery['reviewedAt']) is int and type(delivery['mergedAt']) is int
            and MERGED_293_AT<delivery['reviewedAt']<delivery['mergedAt']
            and all(review[k]==old[k] for k in ('prefix','authorityDigest','primaryRecordDigest',
                                               'gatewayBackupDigest','registryBackupDigest'))
            and all(review['proposal'][k]==old['proposal'][k] for k in ('repository','catalogSha256','profileDigest'))
            and publication_size(delivery['publication'])
            and sc.digest(delivery['publication'])==review['continuity']['publicationDigest'],REBIND_ERROR)
    sc.hex_id(delivery['mergeSha'],40);sc.hex_id(delivery['deliveryWitnessDigest'],64)
    for pin in (*delivery['publication'],delivery['sync']):receipt_pin_contract(pin)
    ids=[p['requestId'] for p in (*delivery['publication'],delivery['sync'])]
    old_ids={p['requestId'] for p in (*delivery['prior']['delivery']['publication'],delivery['prior']['delivery']['sync'])}
    old_ids.add(ORIGINAL_SYNC_ID)
    sc.need(len(set(ids))==len(ids) and not old_ids.intersection(ids)
            and review['continuity']['syncRequestId'] not in old_ids
            and review['continuity']['syncRequestId'] not in ids[:-1],REBIND_ERROR)
    return delivery


def rebind_delivery_projection(review,delivery):
    rebind_delivery_contract(review,delivery)
    return {'deliveryWitnessDigest':delivery['deliveryWitnessDigest'],
            'deliveryProofDigest':sc.digest({'review':review,'delivery':delivery}),
            'deliverySourceSha':delivery['mergeSha']}


# The existing transport slots called review/evidence carry a distinct
# postmerge Prepare decision for this route, never a reconstructed Review.
POSTMERGE_VERSION=5
POSTMERGE_SCHEMA='fortis-registry-bootstrap-postmerge-prepare-v1'
POSTMERGE_DECISION='ACCOUNT_ACCEPTED_BOOTSTRAP_HISTORY'
POSTMERGE_ERROR='SOURCE_BOOTSTRAP_POSTMERGE_CHANGED'
POSTMERGE_MAX_SUFFIX=58  # six historical source events, existing 64-event journal bound


def postmerge_prepare_contract(prepare):
    sc.fields(prepare,('schemaVersion','prefix','authorityDigest','authorityWitnessDigest',
        'primaryRecordDigest','gatewayBackupDigest','registryBackupDigest',
        'ownerPrepareProofDigest','deliveryDigest','evidenceDigest','sourceSha','terminalRevision'))
    sc.need(type(prepare['schemaVersion']) is int and prepare['schemaVersion']==POSTMERGE_VERSION
            and prepare['authorityDigest']==CURRENT_AUTHORITY
            and type(prepare['terminalRevision']) is int
            and 7<=prepare['terminalRevision']<=6+POSTMERGE_MAX_SUFFIX,POSTMERGE_ERROR)
    for k in ('authorityWitnessDigest','primaryRecordDigest','gatewayBackupDigest',
              'registryBackupDigest','ownerPrepareProofDigest','deliveryDigest','evidenceDigest'):
        sc.hex_id(prepare[k],64)
    sc.hex_id(prepare['sourceSha'],40)
    return prepare


def postmerge_delivery_contract(prepare,delivery):
    postmerge_prepare_contract(prepare)
    sc.fields(delivery,('schemaVersion','prior','edges','deliveryWitnessDigest'))
    old=closed_293_contract(delivery['prior'])['review']
    edges=delivery['edges']
    sc.need(type(delivery['schemaVersion']) is int and delivery['schemaVersion']==3
            and type(edges) is list and 1<=len(edges)<=POSTMERGE_MAX_SUFFIX
            and prepare['terminalRevision']==6+len(edges)
            and sc.digest(delivery)==prepare['deliveryDigest']
            and delivery['deliveryWitnessDigest']==prepare['authorityWitnessDigest']
            and all(prepare[k]==old[k] for k in ('prefix','authorityDigest','primaryRecordDigest',
                                               'gatewayBackupDigest','registryBackupDigest')),
            POSTMERGE_ERROR)
    base=MERGE_293;previous_at=MERGED_293_AT
    ids={ORIGINAL_SYNC_ID,*[p['requestId'] for p in (*delivery['prior']['delivery']['publication'],
                                                        delivery['prior']['delivery']['sync'])]}
    numbers={291,292,293}; merges={MERGE_292,MERGE_293}
    for revision,edge in enumerate(edges,6):
        sc.fields(edge,('proposal','observation','mergedAt','task','publication','sync'))
        p=lc.proposal(edge['proposal']);o=lc.observation(edge['observation'],p)
        sc.need(p['baseSha']==base and p['expectedSourceRevision']==revision
                and p['number']>293 and p['number'] not in numbers and o['mergeSha'] not in merges
                and all(p[k]==old['proposal'][k] for k in ('repository','catalogSha256','profileDigest'))
                and type(edge['mergedAt']) is int and previous_at<edge['mergedAt']<=sc.MAX_REVISION
                and publication_size(edge['publication']),POSTMERGE_ERROR)
        sc.name(edge['task'])
        for pin in (*edge['publication'],edge['sync']):
            receipt_pin_contract(pin)
            sc.need(pin['requestId'] not in ids,POSTMERGE_ERROR)
            ids.add(pin['requestId'])
        numbers.add(p['number']);merges.add(o['mergeSha'])
        base=o['mergeSha'];previous_at=edge['mergedAt']
    sc.need(base==prepare['sourceSha'],POSTMERGE_ERROR)
    return delivery


def postmerge_delivery_projection(prepare,delivery):
    postmerge_delivery_contract(prepare,delivery)
    return {'deliveryWitnessDigest':delivery['deliveryWitnessDigest'],
            'deliveryProofDigest':sc.digest({'review':prepare,'delivery':delivery}),
            'deliverySourceSha':prepare['sourceSha']}
