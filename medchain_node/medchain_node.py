from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from collections import OrderedDict
from time import time
from uuid import uuid4
from urllib.parse import urlparse
import binascii
import hashlib
import json
import re
import requests
from Crypto.PublicKey import RSA
from Crypto.Signature import PKCS1_v1_5
from Crypto.Hash import SHA256

MINING_DIFFICULTY = 2
RECORD_TYPES = ['lab_result', 'prescription', 'diagnosis', 'imaging', 'vaccination', 'other']
ACTIONS = ['issue', 'amend', 'revoke']
HASH_PATTERN = re.compile(r'[0-9a-f]{64}')

# The order of these fields MUST match MedicalRecordTransaction.to_dict() in medchain_client.py,
# because the signature is checked against str() of the transaction.
TRANSACTION_ELEMENTS = ['issuer_public_key', 'patient_public_key', 'record_hash', 'record_type',
                        'action', 'previous_hash', 'timestamp']


class MedicalBlockchain:

    def __init__(self):
        self.transactions = []          # pending records (not yet mined)
        self.chain = []
        self.nodes = set()              # other hospital/lab nodes
        self.authorized_issuers = set() # permissioned network: only these keys may issue records
        self.node_id = str(uuid4()).replace('-', '')
        # Create the genesis block
        self.create_block(0, '00')

    # nodes
    def register_node(self, node_url):
        parsed_url = urlparse(node_url)
        if parsed_url.netloc:
            self.nodes.add(parsed_url.netloc)
        elif parsed_url.path:
            self.nodes.add(parsed_url.path)
        else:
            raise ValueError('Invalid URL')

    # blocks
    def create_block(self, nonce, previous_hash):
        """Add a block of record transactions to the blockchain."""
        block = {'block_number': len(self.chain) + 1,
                 'timestamp': time(),
                 'transactions': self.transactions,
                 'nonce': nonce,
                 'previous_hash': previous_hash}

        # Reset the current list of pending transactions
        self.transactions = []
        self.chain.append(block)
        return block

    @staticmethod
    def hash(block):
        # Keys must be sorted, otherwise we'd get inconsistent hashes
        block_string = json.dumps(block, sort_keys=True).encode('utf8')
        return hashlib.sha256(block_string).hexdigest()

    # signatures
    def verify_transaction_signature(self, issuer_public_key, signature, transaction):
        """Check that the issuer really signed this record transaction."""
        try:
            public_key = RSA.importKey(binascii.unhexlify(issuer_public_key))
            verifier = PKCS1_v1_5.new(public_key)
            h = SHA256.new(str(transaction).encode('utf8'))
            result = verifier.verify(h, binascii.unhexlify(signature))
            # Some library versions return True/False, others raise ValueError on failure.
            return result is not False
        except (ValueError, TypeError, IndexError):
            return False

    # proof of work
    @staticmethod
    def valid_proof(transactions, last_hash, nonce, difficulty=MINING_DIFFICULTY):
        guess = (str(transactions) + str(last_hash) + str(nonce)).encode('utf8')
        guess_hash = hashlib.sha256(guess).hexdigest()
        return guess_hash[:difficulty] == '0' * difficulty

    def proof_of_work(self):
        last_block = self.chain[-1]
        last_hash = self.hash(last_block)
        nonce = 0
        while self.valid_proof(self.transactions, last_hash, nonce) is False:
            nonce += 1
        return nonce
    
    # consensus
    def resolve_conflicts(self):
        """Replace our chain with the longest valid chain on the network."""
        new_chain = None
        max_length = len(self.chain)

        for node in self.nodes:
            try:
                response = requests.get('http://' + node + '/chain', timeout=5)
            except requests.RequestException:
                continue  # dead node: skip it instead of hanging

            if response.status_code == 200:
                length = response.json()['length']
                chain = response.json()['chain']
                if length > max_length and self.valid_chain(chain):
                    max_length = length
                    new_chain = chain

        if new_chain:
            self.chain = new_chain
            return True
        return False

    def valid_chain(self, chain):
        """
        Check hash links and proof of work for every block.
        Every transaction in a block is a medical record (there is no mining
        reward any more), so all of them are included in the proof check.
        """
        try:
            last_block = chain[0]
            current_index = 1

            while current_index < len(chain):
                block = chain[current_index]
                if block['previous_hash'] != self.hash(last_block):
                    return False

                transactions = [OrderedDict((k, tx[k]) for k in TRANSACTION_ELEMENTS)
                                for tx in block['transactions']]

                if not self.valid_proof(transactions, block['previous_hash'], block['nonce'], MINING_DIFFICULTY):
                    return False

                last_block = block
                current_index += 1
            return True
        except (KeyError, TypeError, IndexError):
            return False
        
    # records
    def _all_transactions(self):
        """Yield (transaction, block) for confirmed records, then (transaction, None) for pending ones."""
        for block in self.chain:
            for tx in block['transactions']:
                yield tx, block
        for tx in self.transactions:
            yield tx, None

    def record_state(self, record_hash, include_pending=False):
        """
        Work out the life-cycle of one record hash.
        A record is created by an 'issue' or 'amend' transaction. It becomes
        'superseded' when a later 'amend' points to it, and 'revoked' when a
        'revoke' transaction names it. Returns None if the hash was never registered.
        """
        created = None
        superseded_by = None
        revoked_at = None

        for tx, block in self._all_transactions():
            confirmed = block is not None
            action = tx.get('action', 'issue')

            if action in ('issue', 'amend') and tx.get('record_hash') == record_hash:
                if created is None:
                    created = {'confirmed': confirmed,
                               'block_number': block['block_number'] if confirmed else None,
                               'block_timestamp': block['timestamp'] if confirmed else None,
                               'issuer_public_key': tx['issuer_public_key'],
                               'patient_public_key': tx['patient_public_key'],
                               'record_type': tx['record_type'],
                               'action': action,
                               'previous_hash': tx.get('previous_hash', ''),
                               'issued_at': tx['timestamp']}
            elif confirmed or include_pending:
                if action == 'amend' and tx.get('previous_hash') == record_hash:
                    superseded_by = tx['record_hash']
                elif action == 'revoke' and tx.get('record_hash') == record_hash:
                    revoked_at = tx['timestamp']

        if created is None:
            return None

        if revoked_at is not None:
            created['record_state'] = 'revoked'
        elif superseded_by is not None:
            created['record_state'] = 'superseded'
        else:
            created['record_state'] = 'active'
        created['superseded_by'] = superseded_by
        created['revoked_at'] = revoked_at
        return created

    @staticmethod
    def _check_target(target, issuer_public_key, patient_public_key):
        """Rules for amending or revoking. Returns (message, status_code) or None if allowed."""
        if target is None:
            return 'No registered record with that hash', 404
        if not target['confirmed']:
            return 'That record is not in a block yet. Mine a block first', 409
        if target['issuer_public_key'] != issuer_public_key:
            return 'Only the original issuer can amend or revoke this record', 403
        if target['patient_public_key'] != patient_public_key:
            return 'The patient must match the original record', 400
        if target['record_state'] != 'active':
            return 'Only active records can be amended or revoked (this one is ' + target['record_state'] + ')', 409
        return None

    def submit_transaction(self, issuer_public_key, patient_public_key, signature,
                           record_hash, record_type, timestamp, action='issue', previous_hash=''):
        """
        Validate a signed record action and add it to the pending list.
        Returns (block_number, None, 201) on success, or (None, error_message, status_code).
        """
        record_hash = record_hash.strip().lower()
        previous_hash = previous_hash.strip().lower()
        action = action.strip().lower()

        if action not in ACTIONS:
            return None, 'Invalid action', 400
        if not HASH_PATTERN.fullmatch(record_hash):
            return None, 'record_hash must be a 64-character SHA-256 hex string', 400
        if action == 'amend':
            if not HASH_PATTERN.fullmatch(previous_hash):
                return None, 'previous_hash must be a 64-character SHA-256 hex string', 400
            if previous_hash == record_hash:
                return None, 'An amended record must have a different hash from the record it replaces', 400
        elif previous_hash != '':
            return None, 'previous_hash is only used when amending a record', 400
        if record_type not in RECORD_TYPES:
            return None, 'Invalid record_type', 400
        try:
            # The client signed a float timestamp; forms deliver it as text, so convert it back.
            timestamp = float(timestamp)
        except (ValueError, TypeError):
            return None, 'Invalid timestamp', 400

        if issuer_public_key not in self.authorized_issuers:
            return None, 'Issuer is not an authorized doctor/hospital/lab on this network', 403

        transaction = OrderedDict([
            ('issuer_public_key', issuer_public_key),
            ('patient_public_key', patient_public_key),
            ('record_hash', record_hash),
            ('record_type', record_type),
            ('action', action),
            ('previous_hash', previous_hash),
            ('timestamp', timestamp),
        ])

        if not self.verify_transaction_signature(issuer_public_key, signature, transaction):
            return None, 'Invalid transaction/signature', 406

        # Life-cycle rules (pending transactions count, so nobody can amend twice in one block)
        if action == 'issue':
            if self.record_state(record_hash, include_pending=True) is not None:
                return None, 'This record hash is already registered', 409
        else:
            target_hash = previous_hash if action == 'amend' else record_hash
            target = self.record_state(target_hash, include_pending=True)
            error = self._check_target(target, issuer_public_key, patient_public_key)
            if error:
                return None, error[0], error[1]
            if action == 'amend' and self.record_state(record_hash, include_pending=True) is not None:
                return None, 'The new record hash is already registered', 409

        self.transactions.append(transaction)
        return len(self.chain) + 1, None, 201

    def find_record(self, record_hash):
        """Look up a record hash. Used by the verify endpoint."""
        record = self.record_state(record_hash.strip().lower())
        if record is None:
            return None
        record['status'] = 'confirmed' if record.pop('confirmed') else 'pending'
        return record

    def get_patient_records(self, patient_public_key):
        """All confirmed records (issued or amended) for one patient, with their current state."""
        records = []
        for block in self.chain:
            for tx in block['transactions']:
                action = tx.get('action', 'issue')
                if tx.get('patient_public_key') == patient_public_key and action in ('issue', 'amend'):
                    state = self.record_state(tx['record_hash'])
                    records.append({'block_number': block['block_number'],
                                    'record_hash': tx['record_hash'],
                                    'record_type': tx['record_type'],
                                    'issuer_public_key': tx['issuer_public_key'],
                                    'issued_at': tx['timestamp'],
                                    'action': action,
                                    'previous_hash': tx.get('previous_hash', ''),
                                    'record_state': state['record_state'],
                                    'superseded_by': state['superseded_by']})
        return records

# Instantiate the Blockchain
blockchain = MedicalBlockchain()

# Instantiate the Node
app = Flask(__name__)
CORS(app)

@app.route('/')
def index():
    return render_template('./index.html')

@app.route('/configure')
def configure():
    return render_template('./configure.html')

@app.route('/transactions/get', methods=['GET'])
def get_transactions():
    return jsonify({'transactions': blockchain.transactions}), 200

@app.route('/chain', methods=['GET'])
def get_chain():
    response = {
        'chain': blockchain.chain,
        'length': len(blockchain.chain)
    }
    return jsonify(response), 200

@app.route('/chain/validate', methods=['GET'])
def validate_chain():
    """Re-check every hash link and proof of work. Useful to demo tamper detection."""
    return jsonify({'valid': blockchain.valid_chain(blockchain.chain),
                    'length': len(blockchain.chain)}), 200

@app.route('/mine', methods=['GET'])
def mine():
    if not blockchain.transactions:
        return jsonify({'message': 'No pending records to mine'}), 400

    # Run proof of work over the pending records, then seal them into a block
    nonce = blockchain.proof_of_work()
    last_block = blockchain.chain[-1]
    previous_hash = blockchain.hash(last_block)
    block = blockchain.create_block(nonce, previous_hash)

    response = {
        'message': 'New block created',
        'block_number': block['block_number'],
        'transactions': block['transactions'],
        'nonce': block['nonce'],
        'previous_hash': block['previous_hash'],
    }
    return jsonify(response), 200

@app.route('/transactions/new', methods=['POST'])
def new_transaction():
    values = request.form
    required = ['confirmation_issuer_public_key', 'confirmation_patient_public_key',
                'transaction_signature', 'confirmation_record_hash',
                'confirmation_record_type', 'confirmation_timestamp']
    if not all(k in values for k in required):
        return jsonify({'message': 'Missing values'}), 400

    block_number, error, status = blockchain.submit_transaction(
        values['confirmation_issuer_public_key'],
        values['confirmation_patient_public_key'],
        values['transaction_signature'],
        values['confirmation_record_hash'],
        values['confirmation_record_type'],
        values['confirmation_timestamp'],
        values.get('confirmation_action', 'issue'),
        values.get('confirmation_previous_hash', ''))

    if error:
        return jsonify({'message': error}), status
    return jsonify({'message': 'Record action "' + values.get('confirmation_action', 'issue') +
                    '" will be added to Block ' + str(block_number)}), 201


# verification
@app.route('/records/verify', methods=['POST'])
def verify_record():
    """
    The core feature: give it the SHA-256 of a file. If that hash is on the
    chain, the file is authentic and untouched. If not, it was altered or never registered.
    """
    record_hash = request.form.get('record_hash', '').strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}', record_hash):
        return jsonify({'message': 'record_hash must be a 64-character SHA-256 hex string'}), 400

    record = blockchain.find_record(record_hash)
    if record is None:
        return jsonify({'verified': False,
                        'message': 'No match: this record was altered or was never registered'}), 200

    record['verified'] = record['status'] == 'confirmed'
    if not record['verified']:
        record['message'] = 'Record is registered but not yet mined into a block'
    elif record['record_state'] == 'superseded':
        record['message'] = 'Record is authentic but outdated: the issuer replaced it with a newer version'
    elif record['record_state'] == 'revoked':
        record['message'] = 'Record is authentic but was revoked by the issuer'
    else:
        record['message'] = 'Record is authentic and unchanged'
    return jsonify(record), 200

@app.route('/records/patient', methods=['POST'])
def patient_records():
    patient_public_key = request.form.get('patient_public_key')
    if not patient_public_key:
        return jsonify({'message': 'Missing patient_public_key'}), 400
    return jsonify({'records': blockchain.get_patient_records(patient_public_key)}), 200

# permissioned issuers
@app.route('/issuers/register', methods=['POST'])
def register_issuer():
    """
    Authorize a doctor/hospital/lab public key to issue records.
    NOTE: unprotected for the class demo. A real network would need an admin check.
    """
    issuer_public_key = request.form.get('issuer_public_key')
    if not issuer_public_key:
        return jsonify({'message': 'Missing issuer_public_key'}), 400
    blockchain.authorized_issuers.add(issuer_public_key)
    return jsonify({'message': 'Issuer authorized',
                    'total_issuers': len(blockchain.authorized_issuers)}), 201

@app.route('/issuers/get', methods=['GET'])
def get_issuers():
    return jsonify({'issuers': list(blockchain.authorized_issuers)}), 200

# nodes
@app.route('/nodes/get', methods=['GET'])
def get_nodes():
    return jsonify({'nodes': list(blockchain.nodes)}), 200

@app.route('/nodes/resolve', methods=['GET'])
def consensus():
    replaced = blockchain.resolve_conflicts()

    if replaced:
        response = {'message': 'Our chain was replaced', 'new_chain': blockchain.chain}
    else:
        response = {'message': 'Our chain is authoritative', 'chain': blockchain.chain}
    return jsonify(response), 200

@app.route('/nodes/register', methods=['POST'])
def register_node():
    values = request.form
    # e.g. 127.0.0.1:5002,127.0.0.1:5003
    nodes_value = values.get('nodes')
    if not nodes_value:
        return jsonify({'message': 'Error: Please supply a valid list of nodes'}), 400

    for node in nodes_value.replace(' ', '').split(','):
        blockchain.register_node(node)

    response = {
        'message': 'Nodes have been added',
        'total_nodes': list(blockchain.nodes)
    }
    return jsonify(response), 200

if __name__ == '__main__':
    from argparse import ArgumentParser

    parser = ArgumentParser()
    parser.add_argument('-p', '--port', default=5001, type=int, help='port to listen to')
    args = parser.parse_args()

    app.run(host='127.0.0.1', port=args.port, debug=True)