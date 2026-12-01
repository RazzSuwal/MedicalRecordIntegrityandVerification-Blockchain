"""
MedChain tests.

Run from the project root with:   pytest -v
"""
import hashlib
import io

import pytest

import medchain_client
import medchain_node


# helpers
def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_wallet():
    """Generate a key pair using the client's own /wallet/new endpoint."""
    response = medchain_client.app.test_client().get('/wallet/new')
    return response.get_json()          # {'private_key': ..., 'public_key': ...}


def sign_record(issuer, patient, record_hash, record_type='lab_result',
                action='issue', previous_hash=''):
    """Build and sign a record action exactly like the client app does."""
    tx = medchain_client.MedicalRecordTransaction(
        issuer['public_key'], issuer['private_key'],
        patient['public_key'], record_hash, record_type,
        action, previous_hash)
    t = tx.to_dict()
    return {
        'confirmation_issuer_public_key': t['issuer_public_key'],
        'confirmation_patient_public_key': t['patient_public_key'],
        'confirmation_record_hash': t['record_hash'],
        'confirmation_record_type': t['record_type'],
        'confirmation_action': t['action'],
        'confirmation_previous_hash': t['previous_hash'],
        'confirmation_timestamp': str(t['timestamp']),   # forms deliver text
        'transaction_signature': tx.sign_transaction(),
    }


# fixtures
@pytest.fixture(scope='session')
def doctor():
    return make_wallet()


@pytest.fixture(scope='session')
def patient():
    return make_wallet()


@pytest.fixture(scope='session')
def stranger():
    """A key pair that is never authorized as an issuer."""
    return make_wallet()


@pytest.fixture(scope='session')
def other_doctor():
    """A second doctor who IS authorized, but did not issue the original record."""
    return make_wallet()


@pytest.fixture
def node(doctor, other_doctor):
    """A fresh, empty blockchain for every test, with both doctors authorized."""
    medchain_node.blockchain = medchain_node.MedicalBlockchain()
    medchain_node.blockchain.authorized_issuers.add(doctor['public_key'])
    medchain_node.blockchain.authorized_issuers.add(other_doctor['public_key'])
    return medchain_node.app.test_client()


def submit(node, form):
    return node.post('/transactions/new', data=form)


def issue_and_mine(node, doctor, patient, data):
    """Issue a record, mine it, and return its hash."""
    record_hash = sha256_of(data)
    assert submit(node, sign_record(doctor, patient, record_hash)).status_code == 201
    node.get('/mine')
    return record_hash


def verify(node, record_hash):
    return node.post('/records/verify', data={'record_hash': record_hash}).get_json()


# tests
def test_valid_record_is_accepted(node, doctor, patient):
    form = sign_record(doctor, patient, sha256_of(b'lab report v1'))
    response = node.post('/transactions/new', data=form)
    assert response.status_code == 201


def test_unauthorized_issuer_is_rejected(node, stranger, patient):
    form = sign_record(stranger, patient, sha256_of(b'fake report'))
    response = node.post('/transactions/new', data=form)
    assert response.status_code == 403


def test_duplicate_record_hash_is_rejected(node, doctor, patient):
    record_hash = sha256_of(b'same file twice')
    node.post('/transactions/new', data=sign_record(doctor, patient, record_hash))
    response = node.post('/transactions/new', data=sign_record(doctor, patient, record_hash))
    assert response.status_code == 409


def test_altered_record_fails_signature_check(node, doctor, patient):
    form = sign_record(doctor, patient, sha256_of(b'original'), 'lab_result')
    form['confirmation_record_type'] = 'prescription'   # changed after signing
    response = node.post('/transactions/new', data=form)
    assert response.status_code == 406


def test_verify_matches_original_file_but_not_changed_file(node, doctor, patient):
    original = b'blood test: glucose 5.2'
    node.post('/transactions/new', data=sign_record(doctor, patient, sha256_of(original)))
    node.get('/mine')

    good = node.post('/records/verify', data={'record_hash': sha256_of(original)}).get_json()
    assert good['verified'] is True

    changed = node.post('/records/verify', data={'record_hash': sha256_of(b'blood test: glucose 5.3')}).get_json()
    assert changed['verified'] is False


def test_tampering_with_an_old_block_invalidates_the_chain(node, doctor, patient):
    node.post('/transactions/new', data=sign_record(doctor, patient, sha256_of(b'record A')))
    node.get('/mine')
    node.post('/transactions/new', data=sign_record(doctor, patient, sha256_of(b'record B')))
    node.get('/mine')
    assert node.get('/chain/validate').get_json()['valid'] is True

    # Edit a record inside block 2. Block 3's previous_hash no longer matches.
    medchain_node.blockchain.chain[1]['transactions'][0]['record_type'] = 'diagnosis'
    assert node.get('/chain/validate').get_json()['valid'] is False


# amend and revoke
def test_amend_replaces_old_record_and_marks_it_superseded(node, doctor, patient):
    old_hash = issue_and_mine(node, doctor, patient, b'diagnosis v1')
    new_hash = sha256_of(b'diagnosis v2 (corrected)')

    form = sign_record(doctor, patient, new_hash, action='amend', previous_hash=old_hash)
    assert submit(node, form).status_code == 201
    node.get('/mine')

    old = verify(node, old_hash)
    assert old['verified'] is True                  # the old file is still genuine...
    assert old['record_state'] == 'superseded'      # ...but it is no longer current
    assert old['superseded_by'] == new_hash

    new = verify(node, new_hash)
    assert new['record_state'] == 'active'
    assert new['action'] == 'amend'
    assert new['previous_hash'] == old_hash


def test_revoke_marks_record_as_revoked(node, doctor, patient):
    record_hash = issue_and_mine(node, doctor, patient, b'prescription: drug X')

    form = sign_record(doctor, patient, record_hash, action='revoke')
    assert submit(node, form).status_code == 201
    node.get('/mine')

    result = verify(node, record_hash)
    assert result['verified'] is True
    assert result['record_state'] == 'revoked'
    assert result['revoked_at'] is not None


def test_cannot_amend_a_record_that_is_not_mined_yet(node, doctor, patient):
    old_hash = sha256_of(b'not mined')
    submit(node, sign_record(doctor, patient, old_hash))           # still pending
    form = sign_record(doctor, patient, sha256_of(b'new version'), action='amend', previous_hash=old_hash)
    assert submit(node, form).status_code == 409


def test_only_the_original_issuer_can_amend(node, doctor, other_doctor, patient):
    old_hash = issue_and_mine(node, doctor, patient, b'lab result')
    form = sign_record(other_doctor, patient, sha256_of(b'forged correction'),
                       action='amend', previous_hash=old_hash)
    assert submit(node, form).status_code == 403


def test_only_the_original_issuer_can_revoke(node, doctor, other_doctor, patient):
    record_hash = issue_and_mine(node, doctor, patient, b'lab result')
    form = sign_record(other_doctor, patient, record_hash, action='revoke')
    assert submit(node, form).status_code == 403


def test_cannot_amend_the_same_record_twice(node, doctor, patient):
    old_hash = issue_and_mine(node, doctor, patient, b'original')
    first = sign_record(doctor, patient, sha256_of(b'fix one'), action='amend', previous_hash=old_hash)
    second = sign_record(doctor, patient, sha256_of(b'fix two'), action='amend', previous_hash=old_hash)
    assert submit(node, first).status_code == 201
    assert submit(node, second).status_code == 409   # already being replaced (pending)


def test_revoked_record_cannot_be_amended(node, doctor, patient):
    record_hash = issue_and_mine(node, doctor, patient, b'to be revoked')
    submit(node, sign_record(doctor, patient, record_hash, action='revoke'))
    node.get('/mine')
    form = sign_record(doctor, patient, sha256_of(b'too late'), action='amend', previous_hash=record_hash)
    assert submit(node, form).status_code == 409


def test_amend_with_unknown_previous_hash_returns_404(node, doctor, patient):
    form = sign_record(doctor, patient, sha256_of(b'new'), action='amend',
                       previous_hash=sha256_of(b'never registered'))
    assert submit(node, form).status_code == 404


def test_amend_must_keep_the_same_patient(node, doctor, patient, stranger):
    old_hash = issue_and_mine(node, doctor, patient, b'record for patient')
    form = sign_record(doctor, stranger, sha256_of(b'moved to someone else'),
                       action='amend', previous_hash=old_hash)
    assert submit(node, form).status_code == 400


def test_issue_with_previous_hash_is_rejected(node, doctor, patient):
    form = sign_record(doctor, patient, sha256_of(b'x'), previous_hash=sha256_of(b'y'))
    assert submit(node, form).status_code == 400


def test_patient_records_show_current_state(node, doctor, patient):
    old_hash = issue_and_mine(node, doctor, patient, b'v1')
    new_hash = sha256_of(b'v2')
    submit(node, sign_record(doctor, patient, new_hash, action='amend', previous_hash=old_hash))
    node.get('/mine')

    records = node.post('/records/patient', data={'patient_public_key': patient['public_key']}).get_json()['records']
    states = {r['record_hash']: r['record_state'] for r in records}
    assert states == {old_hash: 'superseded', new_hash: 'active'}


def test_chain_with_amend_and_revoke_is_still_valid(node, doctor, patient):
    old_hash = issue_and_mine(node, doctor, patient, b'v1')
    new_hash = sha256_of(b'v2')
    submit(node, sign_record(doctor, patient, new_hash, action='amend', previous_hash=old_hash))
    node.get('/mine')
    submit(node, sign_record(doctor, patient, new_hash, action='revoke'))
    node.get('/mine')
    assert node.get('/chain/validate').get_json()['valid'] is True


# client signing route
def client_form(doctor, patient, record_hash, **extra):
    form = {'issuer_public_key': doctor['public_key'], 'issuer_private_key': doctor['private_key'],
            'patient_public_key': patient['public_key'], 'record_hash': record_hash,
            'record_type': 'lab_result'}
    form.update(extra)
    return form


def test_client_signs_an_amend_that_the_node_accepts(node, doctor, patient):
    """The same path the browser uses: /generate/record, then /transactions/new."""
    old_hash = issue_and_mine(node, doctor, patient, b'v1')
    form = client_form(doctor, patient, sha256_of(b'v2'), action='amend', previous_hash=old_hash)
    signed = medchain_client.app.test_client().post('/generate/record', data=form).get_json()
    t = signed['transaction']

    node_form = {'confirmation_issuer_public_key': t['issuer_public_key'],
                 'confirmation_patient_public_key': t['patient_public_key'],
                 'confirmation_record_hash': t['record_hash'],
                 'confirmation_record_type': t['record_type'],
                 'confirmation_action': t['action'],
                 'confirmation_previous_hash': t['previous_hash'],
                 'confirmation_timestamp': str(t['timestamp']),
                 'transaction_signature': signed['signature']}
    assert submit(node, node_form).status_code == 201


def test_client_rejects_amend_without_previous_hash(doctor, patient):
    form = client_form(doctor, patient, sha256_of(b'v2'), action='amend')
    response = medchain_client.app.test_client().post('/generate/record', data=form)
    assert response.status_code == 400


def test_client_rejects_previous_hash_on_revoke(doctor, patient):
    form = client_form(doctor, patient, sha256_of(b'v1'), action='revoke', previous_hash=sha256_of(b'v0'))
    response = medchain_client.app.test_client().post('/generate/record', data=form)
    assert response.status_code == 400


def test_client_rejects_unknown_action(doctor, patient):
    form = client_form(doctor, patient, sha256_of(b'v1'), action='delete')
    response = medchain_client.app.test_client().post('/generate/record', data=form)
    assert response.status_code == 400


# input validation and edge cases
def test_mining_with_no_pending_records_returns_400(node):
    response = node.get('/mine')
    assert response.status_code == 400
    assert len(medchain_node.blockchain.chain) == 1          # only the genesis block


def test_pending_record_verifies_as_pending_before_mining(node, doctor, patient):
    record_hash = sha256_of(b'waiting for a block')
    submit(node, sign_record(doctor, patient, record_hash))

    before = verify(node, record_hash)
    assert before['status'] == 'pending'
    assert before['verified'] is False                       # not confirmed yet

    node.get('/mine')
    after = verify(node, record_hash)
    assert after['status'] == 'confirmed'
    assert after['verified'] is True


@pytest.mark.parametrize('bad_hash', ['abc', 'z' * 64, 'a' * 63, ''])
def test_invalid_hash_format_returns_400(node, doctor, patient, bad_hash):
    # Submitting a record with a malformed hash
    form = sign_record(doctor, patient, bad_hash)
    assert submit(node, form).status_code == 400
    # Verifying with a malformed hash
    response = node.post('/records/verify', data={'record_hash': bad_hash})
    assert response.status_code == 400


def test_invalid_record_type_returns_400(node, doctor, patient):
    form = sign_record(doctor, patient, sha256_of(b'x-ray'), record_type='x-ray')
    assert submit(node, form).status_code == 400


def test_patient_records_endpoint_lists_only_that_patients_records(node, doctor, patient, stranger):
    # 'stranger' is only used here as a second patient key
    mine = issue_and_mine(node, doctor, patient, b'record for the first patient')
    issue_and_mine(node, doctor, stranger, b'record for the second patient')

    response = node.post('/records/patient', data={'patient_public_key': patient['public_key']})
    records = response.get_json()['records']
    assert [r['record_hash'] for r in records] == [mine]


def test_register_node_without_nodes_value_returns_400(node):
    response = node.post('/nodes/register', data={})
    assert response.status_code == 400

    # A proper request is accepted and the peer is listed
    ok = node.post('/nodes/register', data={'nodes': '127.0.0.1:5002, 127.0.0.1:5003'})
    assert ok.status_code == 200
    peers = node.get('/nodes/get').get_json()['nodes']
    assert sorted(peers) == ['127.0.0.1:5002', '127.0.0.1:5003']


def test_hash_file_endpoint_matches_hashlib():
    client = medchain_client.app.test_client()
    content = b'patient file contents'
    response = client.post('/hash/file',
                           data={'record_file': (io.BytesIO(content), 'report.txt')},
                           content_type='multipart/form-data')
    assert response.status_code == 200
    assert response.get_json()['record_hash'] == hashlib.sha256(content).hexdigest()

    # No file uploaded at all
    assert client.post('/hash/file', data={}).status_code == 400


@pytest.mark.parametrize('bad_key', ['not-a-key', 'abcd', ''])
def test_generate_record_rejects_bad_private_key(doctor, patient, bad_key):
    form = client_form(doctor, patient, sha256_of(b'x'))
    form['issuer_private_key'] = bad_key
    response = medchain_client.app.test_client().post('/generate/record', data=form)
    assert response.status_code == 400