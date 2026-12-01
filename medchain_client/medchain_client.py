from flask import Flask, render_template, jsonify, request
import Crypto
import Crypto.Random
from Crypto.PublicKey import RSA
from Crypto.Signature import PKCS1_v1_5
from Crypto.Hash import SHA256
from collections import OrderedDict
from time import time
import binascii
import hashlib
import re



RECORD_TYPES = ['lab_result', 'prescription', 'diagnosis', 'imaging', 'vaccination', 'other']
ACTIONS = ['issue', 'amend', 'revoke']

class MedicalRecordTransaction:

    """

    One signed record action. The blockchain stores only the record's

    SHA-256 hash, never the medical file itself.



    action = 'issue'  -> register a new record

    action = 'amend'  -> register a corrected record; previous_hash is the hash it replaces

    action = 'revoke' -> mark record_hash as revoked (previous_hash stays empty)

    """



    def __init__(self, issuer_public_key, issuer_private_key,

                 patient_public_key, record_hash, record_type,

                 action='issue', previous_hash='', timestamp=None):

        self.issuer_public_key = issuer_public_key      # doctor / hospital / lab

        self.issuer_private_key = issuer_private_key

        self.patient_public_key = patient_public_key

        self.record_hash = record_hash

        self.record_type = record_type

        self.action = action

        self.previous_hash = previous_hash

        self.timestamp = timestamp if timestamp is not None else time()



    def to_dict(self):

        # Field ORDER matters: the node rebuilds this dict in the same order

        # and verifies the signature against str() of it.

        return OrderedDict({

            'issuer_public_key': self.issuer_public_key,

            'patient_public_key': self.patient_public_key,

            'record_hash': self.record_hash,

            'record_type': self.record_type,

            'action': self.action,

            'previous_hash': self.previous_hash,

            'timestamp': self.timestamp

        })



    def sign_transaction(self):

        private_key = RSA.importKey(binascii.unhexlify(self.issuer_private_key))

        signer = PKCS1_v1_5.new(private_key)

        h = SHA256.new(str(self.to_dict()).encode('utf8'))

        return binascii.hexlify(signer.sign(h)).decode('ascii')



# initialize the client app

app = Flask(__name__)



@app.route('/')

def index():

    return render_template('./index.html')



@app.route('/issue/record')

def issue_record():

    return render_template('./issue_record.html')



@app.route('/verify/record')

def verify_record():

    return render_template('./verify_record.html')



@app.route('/view/records')

def view_records():

    return render_template('./view_records.html')



@app.route('/hash/file', methods=['POST'])

def hash_file():

    """Hash an uploaded medical file with SHA-256 (the file is not stored)."""

    if 'record_file' not in request.files:

        return jsonify({'message': 'No file uploaded'}), 400

    file_bytes = request.files['record_file'].read()

    return jsonify({'record_hash': hashlib.sha256(file_bytes).hexdigest()}), 200



@app.route('/generate/record', methods=['POST'])

def generate_record():

    """Build and sign a record transaction. The browser then sends it to the node."""

    required = ['issuer_public_key', 'issuer_private_key',

                'patient_public_key', 'record_hash', 'record_type']

    if not all(k in request.form for k in required):

        return jsonify({'message': 'Missing values'}), 400



    record_hash = request.form['record_hash'].strip().lower()

    record_type = request.form['record_type']

    action = request.form.get('action', 'issue').strip().lower()

    previous_hash = request.form.get('previous_hash', '').strip().lower()



    if not re.fullmatch(r'[0-9a-f]{64}', record_hash):

        return jsonify({'message': 'record_hash must be a 64-character SHA-256 hex string'}), 400

    if record_type not in RECORD_TYPES:

        return jsonify({'message': 'Invalid record_type'}), 400

    if action not in ACTIONS:

        return jsonify({'message': 'Invalid action'}), 400

    if action == 'amend':

        if not re.fullmatch(r'[0-9a-f]{64}', previous_hash):

            return jsonify({'message': 'To amend a record, enter the 64-character hash of the record it replaces'}), 400

        if previous_hash == record_hash:

            return jsonify({'message': 'The corrected file must be different from the original'}), 400

    elif previous_hash:

        return jsonify({'message': 'Previous record hash is only used when amending'}), 400



    try:

        transaction = MedicalRecordTransaction(

            request.form['issuer_public_key'],

            request.form['issuer_private_key'],

            request.form['patient_public_key'],

            record_hash,

            record_type,

            action,

            previous_hash)

        response = {'transaction': transaction.to_dict(),

                    'signature': transaction.sign_transaction()}

    except (ValueError, IndexError, TypeError):

        return jsonify({'message': 'Invalid private key'}), 400



    return jsonify(response), 200



@app.route('/wallet/new')

def new_wallet():

    random_gen = Crypto.Random.new().read

    private_key = RSA.generate(2048, random_gen)

    public_key = private_key.publickey()

    response = {

        'private_key': binascii.hexlify(private_key.exportKey(format='DER')).decode('ascii'),

        'public_key': binascii.hexlify(public_key.exportKey(format='DER')).decode('ascii')

    }

    return jsonify(response), 200



if __name__ == '__main__':

    from argparse import ArgumentParser



    parser = ArgumentParser()

    parser.add_argument('-p', '--port', default=8000, type=int, help='port')

    args = parser.parse_args()



    app.run(host='127.0.0.1', port=args.port, debug=True)