from flask import Flask, render_template, request, redirect, session, url_for, flash, jsonify
import json
import requests
import threading
import time
import uuid
import base64
import logging
from logging.handlers import RotatingFileHandler

from blockchain_core.blockchain_engine import Blockchain, Block
from blockchain_core.transaction_pool import TransactionPool
from blockchain_core.encryption import *

with open('nodes_config.json') as f:
    all_nodes_config = json.load(f)

with open("data/accounts.json") as f:
    akun = json.load(f)


DOKTER_PUBLIC_KEYS = {}
for dokter, data in akun.get("dokter", {}).items():
    DOKTER_PUBLIC_KEYS[data["address"]] = data["public_key"]

CURRENT_PORT = int(input("Masukkan PORT node ini (contoh: 5001): "))
config = all_nodes_config[str(CURRENT_PORT)]

SELF_PORT = config['self_port']
PEERS = config['peers']

logger = logging.getLogger("NodeLogger")
logger.setLevel(logging.INFO)

formatter = logging.Formatter('[%(asctime)s] [%(levelname)s] %(message)s')

file_handler = RotatingFileHandler(f'log_node_{SELF_PORT}.log', maxBytes=1000000, backupCount=3)
file_handler.setFormatter(formatter)

console_handler = logging.StreamHandler()
console_handler.setFormatter(formatter)

logger.addHandler(file_handler)
logger.addHandler(console_handler)

VALIDATOR_REGISTRY = {}
VALIDATOR_ADDRESS = None
VALIDATOR_PRIVKEY = None

IS_VALIDATOR = config.get('is_validator', False)

IS_VALIDATOR = config.get('is_validator', False)

if IS_VALIDATOR:
    VALIDATOR_KEY_FILE = config.get("validator_key_file", f"data/validator_keys_{SELF_PORT}.json")
    try:
        with open(VALIDATOR_KEY_FILE, 'r') as f:
            validator_keys = json.load(f)
            VALIDATOR_ADDRESS = validator_keys['validator_address']
            VALIDATOR_PRIVKEY = validator_keys['private_key']
            VALIDATOR_REGISTRY[VALIDATOR_ADDRESS] = {
                "public_key": validator_keys["public_key"]
            }
    except Exception as e:
        logger.error(f"[STARTUP ERROR] Gagal memuat kunci validator lokal: {e}")
        exit(1)

# Load global validator registry (only public keys)
try:
    with open("data/validator_registry.json") as f:
        registry_data = json.load(f)
        for entry in registry_data:
            addr = entry["validator_address"]
            pubkey = entry["public_key"]
            if addr not in VALIDATOR_REGISTRY:
                VALIDATOR_REGISTRY[addr] = {"public_key": pubkey}
except Exception as e:
    logger.warning(f"[BOOTSTRAP] Gagal memuat validator_registry.json: {e}")

blockchain_file = f"blockchain_{SELF_PORT}.json"
mempool_file = f"mempool_{SELF_PORT}.json"

app = Flask(__name__)
app.secret_key = 'node-rahasia'

with open('data/accounts.json') as f:
    akun = json.load(f)

blockchain = Blockchain(blockchain_file)
mempool = TransactionPool(mempool_file)
active_peers = list(PEERS)

def sync_mempool_with_chain():
    tx_in_chain = set()
    for block in blockchain.chain:
        for tx in block.transactions:
            tx_in_chain.add(tx["record_id"])

    filtered = [
        tx for tx in mempool.get_all_transactions()
        if tx["record_id"] not in tx_in_chain
    ]

    if len(filtered) != len(mempool.mempool):
        mempool.mempool = filtered
        mempool.save_mempool()
        logger.info("[SYNC] Mempool disinkronisasi berdasarkan isi blockchain.")

sync_mempool_with_chain()

@app.route('/')
def index():
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    role = request.form['role']

    if role in akun and username in akun[role]:
        if akun[role][username]['password'] == password:
            session['username'] = username
            session['role'] = role
            if role == 'dokter':
                return redirect(url_for('dashboard_dokter'))
            else:
                return redirect(url_for('dashboard_pasien'))
        else:
            flash('Password salah!')
    else:
        flash('Akun tidak ditemukan!')
    return redirect(url_for('index'))

@app.route('/dashboard_dokter')
def dashboard_dokter():
    if 'username' in session and session['role'] == 'dokter':
        return render_template('dashboard_dokter.html', user=session['username'])
    return redirect(url_for('index'))

@app.route('/dashboard_pasien')
def dashboard_pasien():
    if 'username' in session and session['role'] == 'pasien':
        return render_template('dashboard_pasien.html', user=session['username'])
    return redirect(url_for('index'))

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/chain_ui')
def view_chain():
    chain_data = []
    for block in blockchain.chain:
        chain_data.append({
            'index': block.index,
            'transactions': block.transactions,
            'timestamp': block.timestamp,
            'prev_hash': block.prev_hash,
            'hash': block.hash,
            'validator': getattr(block, 'validator_address', None),
            'signature': getattr(block, 'block_signature', None),
            'merkle_root': getattr(block, 'merkle_root', None)
        })
    return render_template('chain.html', chain=chain_data)

def chain_ui():
    blockchain = Blockchain(f"blockchain_{SELF_PORT}.json")

    # Load validator keys
    validator_keys_path = "data/validator_keys_5001.json"
    with open(validator_keys_path) as f:
        validator_keys = json.load(f)

    validator_private_keys = {
        validator_keys["validator_address"]: validator_keys["private_key"]
    }

    is_valid, message = blockchain.is_chain_valid(validator_private_keys)

    return render_template(
        "chain.html",
        chain=blockchain.chain,
        validation_results=session.get("validation_results", {}),
        chain_validation=(is_valid, message)
    )

@app.route('/mempool')
def view_mempool():
    if 'username' not in session or session['role'] != 'dokter':
        return redirect(url_for('index'))

    dokter_username = session['username']
    dokter_address = akun['dokter'][dokter_username]['address']
    daftar_mempool = []

    for tx in mempool.get_all_transactions():
        tx_copy = tx.copy()

        # Cek apakah dokter saat ini yang membuat transaksi
        if tx['signerAddress'] == dokter_address:
            try:
                aes_key_b64 = tx['authorization']['aes_key']
                aes_key = base64.b64decode(aes_key_b64)
                decrypted_json = decrypt_data_AES(tx['signed_data']['encryptedMedicalRecordData'], aes_key)
                tx_copy['decrypted_record'] = json.loads(decrypted_json)
            except Exception as e:
                tx_copy['decrypted_record'] = {'error': f'Gagal dekripsi: {str(e)}'}
        else:
            tx_copy['decrypted_record'] = None  # Dokter lain tidak bisa lihat isi

        daftar_mempool.append(tx_copy)

    return render_template('mempool.html', mempool=daftar_mempool)

@app.route('/edit_tx/<record_id>', methods=['GET', 'POST'])
def edit_tx(record_id):
    if 'username' not in session or session['role'] != 'dokter':
        return redirect(url_for('index'))

    dokter_username = session['username']
    dokter_address = akun['dokter'][dokter_username]['address']

    tx_found = None
    for tx in mempool.get_all_transactions():
        if tx['record_id'] == record_id and tx['signerAddress'] == dokter_address and tx['authorization']['status'] == 'pending':
            tx_found = tx
            break

    if not tx_found:
        flash("Transaksi tidak ditemukan atau Anda tidak berhak mengedit.")
        return redirect(url_for('view_mempool'))

    if request.method == 'POST':
        subjective = request.form['subjective']
        objective = request.form['objective']
        assessment = request.form['assessment']
        plan = request.form['plan']

        record_plain = {
            "subjective": subjective,
            "objective": objective,
            "assessment": assessment,
            "plan": plan
        }

        aes_key = base64.b64decode(tx_found['authorization']['aes_key'])
        encrypted_record = encrypt_data_AES(json.dumps(record_plain), aes_key)

        tx_found['signed_data']['encryptedMedicalRecordData'] = encrypted_record
        tx_found['timestamp'] = time.time()

        # Perbarui hash dan signature
        hashable = get_transaction_signable_dict(tx_found)
        raw = json.dumps(hashable, sort_keys=True)
        new_hash = hashlib.sha256(raw.encode()).hexdigest()
        signature = sign_message_ecdsa(new_hash, akun['dokter'][dokter_username]['private_key'])

        tx_found['hash'] = new_hash
        tx_found['signature'] = signature

        mempool.save_mempool()

        flash("Transaksi berhasil diperbarui.")
        return redirect(url_for('view_mempool'))

    # Form edit
    aes_key = base64.b64decode(tx_found['authorization']['aes_key'])
    rm_json = decrypt_data_AES(tx_found['signed_data']['encryptedMedicalRecordData'], aes_key)
    record = json.loads(rm_json)

    return render_template("edit_rekam_medis.html", record=record, record_id=record_id)

@app.route('/delete_tx/<record_id>', methods=['POST'])
def delete_tx(record_id):
    if 'username' not in session or session['role'] != 'dokter':
        return redirect(url_for('index'))

    dokter_username = session['username']
    dokter_address = akun['dokter'][dokter_username]['address']

    new_pool = []
    deleted = False
    for tx in mempool.get_all_transactions():
        if tx['record_id'] == record_id:
            if tx['signerAddress'] == dokter_address and tx['authorization']['status'] == 'pending':
                deleted = True
                continue  # skip this tx (delete)
        new_pool.append(tx)

    if deleted:
        mempool.mempool = new_pool
        mempool.save_mempool()
        flash("Transaksi berhasil dihapus.")
    else:
        flash("Tidak dapat menghapus transaksi.")

    return redirect(url_for('view_mempool'))

@app.route('/api/mempool', methods=['GET'])
def api_get_mempool():
    return jsonify(mempool.get_all_transactions()), 200

@app.route('/input_rekam_medis', methods=['GET', 'POST'])
def input_rekam_medis():
    if 'username' not in session or session['role'] != 'dokter':
        return redirect(url_for('index'))

    if request.method == 'POST':
        pasien = request.form['pasien']
        subjective = request.form['subjective']
        objective = request.form['objective']
        assessment = request.form['assessment']
        plan = request.form['plan']

        record_plain = {
            "subjective": subjective,
            "objective": objective,
            "assessment": assessment,
            "plan": plan
        }

        aes_key = get_random_bytes(32)
        encrypted_record = encrypt_data_AES(json.dumps(record_plain), aes_key)
        aes_key_str = base64.b64encode(aes_key).decode()

                # Bangun transaksi awal
        tx = {
            "record_id": str(uuid.uuid4()),
            "signerAddress": akun['dokter'][session['username']]['address'],
            "timestamp": time.time(),
            "signed_data": {
                "patientAddress": akun['pasien'][pasien]['address'],
                "encryptedMedicalRecordData": encrypted_record
            },
            "authorization": {
                "status": "pending",
                "aes_key": aes_key_str,
                "patient_username": pasien
            },
            "encryptedSymmetricKey": None
        }
        # Buat salinan tx untuk hashing — tanpa 'hash' dan 'signature'
        private_key = akun['dokter'][session['username']]['private_key']

        hashable = {
            "record_id": tx["record_id"],
            "signerAddress": tx["signerAddress"],
            "timestamp": tx["timestamp"],
            **tx["signed_data"]
        }
        raw = json.dumps(hashable, sort_keys=True)
        logger.info(f"[TX BUAT] Raw hash input dokter: {raw}")

        hash_tx = hashlib.sha256(raw.encode()).hexdigest()
        signature = sign_message_ecdsa(hash_tx, private_key)

        # Tambahkan hash & signature setelahnya
        tx['hash'] = hash_tx
        tx['signature'] = signature

        logger.info(f"[TX BUAT] Hash: {hash_tx}")
        logger.info(f"[TX BUAT] Signature: {signature}")
        logger.info(f"[TX BUAT] Public Key: {akun['dokter'][session['username']]['public_key']}")
        mempool.add_transaction(tx)
        broadcast_transaction(tx)

        flash("Rekam medis berhasil dikirim. Menunggu otorisasi dari pasien.")
        return redirect(url_for('dashboard_dokter'))

    return render_template('input_rekam_medis.html')

@app.route('/transactions/new', methods=['POST'])
def receive_transaction():
    tx = request.get_json()
    mempool.add_transaction(tx)
    logger.info(f"Transaksi baru diterima: {tx['record_id']} dari {tx['signerAddress']}")
    return jsonify({"message": "Transaksi diterima"}), 200

def broadcast_transaction(tx):
    for peer in active_peers:
        try:
            requests.post(f"{peer}/transactions/new", json=tx, timeout=5)
        except:
            continue

def broadcast_rejection(tx_hash):
    for peer in active_peers:
        try:
            requests.post(f"{peer}/transactions/reject", json={"hash": tx_hash}, timeout=5)
        except:
            continue

@app.route('/transactions/reject', methods=['POST'])
def receive_rejection():
    data = request.get_json()
    tx_hash = data.get('hash')
    mempool.mempool = [tx for tx in mempool.mempool if tx['hash'] != tx_hash]
    mempool.save_mempool()
    logger.info(f"Transaksi {tx_hash} ditolak dan dihapus dari mempool.")
    return jsonify({"message": "Transaksi ditolak"}), 200

def broadcast_block(block):
    block_data = block.__dict__
    for peer in active_peers:
        try:
            logger.info(f"Menyebarkan blok #{block.index} ke {peer}")
            requests.post(f"{peer}/blocks/new", json=block_data, timeout=5)
        except Exception as e:
            logger.warning(f"Gagal menyebarkan blok ke {peer}: {e}")
            continue

def create_block_poA():
    authorized_txs = mempool.get_authorized_transactions()
    if not authorized_txs:
        return

    # HANYA gunakan transaksi yang valid secara signature
    valid_txs = []
    for tx in authorized_txs:
        if verify_tx_signature(tx):
            valid_txs.append(tx)
        else:
            logger.warning(f"[BLOCK CREATE] Transaksi {tx['record_id']} dilewati karena signature tidak valid.")

    if not valid_txs:
        logger.info("Tidak ada transaksi dengan signature valid untuk diblok.")
        return

    tx_hashes = [hash_transaction(tx) for tx in valid_txs]
    merkle_root = build_merkle_root(tx_hashes)

    new_block = Block(
        index=len(blockchain.chain),
        transactions=valid_txs,
        timestamp=time.time(),
        prev_hash=blockchain.latest_block().hash,
        merkle_root=merkle_root,
        validator_address=VALIDATOR_ADDRESS
    )

    header_hash = new_block.compute_hash()
    new_block.block_signature = sign_message_ecdsa(header_hash, VALIDATOR_PRIVKEY)
    new_block.hash = header_hash

    blockchain.add_block(new_block)
    mempool.remove_transactions(valid_txs)
    broadcast_block(new_block)
    logger.info(f"Blok baru dibuat oleh validator {VALIDATOR_ADDRESS} dengan {len(valid_txs)} transaksi")

def auto_block_loop():
    while True:
        if IS_VALIDATOR:
            txs = mempool.get_authorized_transactions()
            if len(txs) >= 10 or time.time() - blockchain.latest_block().timestamp >= 30:
                create_block_poA()
        time.sleep(5)

@app.route('/transactions/update_status', methods=['POST'])
def receive_transaction_status_update():
    data = request.get_json()
    tx_id = data.get('record_id')
    new_status = data.get('new_status')
    new_encrypted_key = data.get('encryptedSymmetricKey')
    mempool.update_transaction_status(tx_id, new_status, new_encrypted_key)
    logger.info(f"Status transaksi {tx_id} diperbarui menjadi {new_status}")
    return jsonify({"message": "Status transaksi diperbarui"}), 200

def broadcast_status_update(tx_id, new_status, new_encrypted_key):
    update_payload = {
        "record_id": tx_id,
        "new_status": new_status,
        "encryptedSymmetricKey": new_encrypted_key
    }
    for peer in active_peers:
        try:
            requests.post(f"{peer}/transactions/update_status", json=update_payload, timeout=5)
        except Exception:
            continue

@app.route('/lihat_rekam_medis', methods=['GET', 'POST'])
def lihat_rekam_medis():
    if 'username' not in session or session['role'] != 'pasien':
        return redirect(url_for('index'))

    pasien_username = session['username']
    address_pasien = akun['pasien'][pasien_username]['address']
    password_pasien = akun['pasien'][pasien_username]['password']

    if request.method == 'POST':
        hash_tx = request.form['hash']

        tx_found = None
        for block in blockchain.chain:
            for tx in block.transactions:
                if tx.get('signed_data', {}).get('patientAddress') == address_pasien and tx['hash'] == hash_tx:
                    tx_found = tx
                    break

        if not tx_found:
            flash("Transaksi tidak ditemukan!")
            return redirect(url_for('lihat_rekam_medis'))

        try:
            master_key = derive_key_from_password(password_pasien)
            aes_key_str = decrypt_data_AES(tx_found['encryptedSymmetricKey'], master_key)
            aes_key = base64.b64decode(aes_key_str)
            rm_json = decrypt_data_AES(tx_found['signed_data']['encryptedMedicalRecordData'], aes_key)
            record = json.loads(rm_json)
            return render_template("detail_rekam_medis.html", record=record, tx=tx_found)
        except Exception as e:
            flash("Gagal mendekripsi! Data kemungkinan rusak.")
            return redirect(url_for('lihat_rekam_medis'))

    daftar_tx = []
    for block in blockchain.chain:
        for tx in block.transactions:
            if (
                tx.get('signed_data', {}).get('patientAddress') == address_pasien and
                tx.get('authorization', {}).get('status') == 'authorized'
            ):
                daftar_tx.append({
                    'hash': tx['hash'],
                    'timestamp': tx['timestamp'],
                    'signer': tx['signerAddress']
                })

    return render_template("lihat_rekam_medis.html", daftar=daftar_tx)

@app.route('/lihat_rekam_medis_dokter', methods=['GET', 'POST'])
def lihat_rekam_medis_dokter():
    if 'username' not in session or session['role'] != 'dokter':
        return redirect(url_for('index'))

    if request.method == 'POST':
        pasien = request.form['pasien']
        password = request.form['password']

        if pasien not in akun['pasien']:
            flash("Pasien tidak ditemukan.")
            return redirect(url_for('lihat_rekam_medis_dokter'))

        if password != akun['pasien'][pasien]['password']:
            flash("Password salah untuk pasien tersebut.")
            return redirect(url_for('lihat_rekam_medis_dokter'))

        address_pasien = akun['pasien'][pasien]['address']

        daftar_tx = []
        for block in blockchain.chain:
            for tx in block.transactions:
                if (
                    tx.get('signed_data', {}).get('patientAddress') == address_pasien and
                    tx.get('authorization', {}).get('status') == 'authorized'
                ):
                    daftar_tx.append(tx)

        hasil_dekripsi = []
        try:
            master_key = derive_key_from_password(password)
            for tx in daftar_tx:
                aes_key_str = decrypt_data_AES(tx['encryptedSymmetricKey'], master_key)
                aes_key = base64.b64decode(aes_key_str)
                rm_json = decrypt_data_AES(tx['signed_data']['encryptedMedicalRecordData'], aes_key)
                record = json.loads(rm_json)
                hasil_dekripsi.append({
                    "record": record,
                    "tx": tx
                })

        except Exception:
            flash("Gagal mendekripsi. Password salah atau data rusak.")
            return redirect(url_for('lihat_rekam_medis_dokter'))

        return render_template('rekam_medis_dokter_detail.html',
                               hasil=hasil_dekripsi,
                               pasien=pasien)

    return render_template('lihat_rekam_medis_dokter.html',
                           pasien_list=akun['pasien'].keys())

@app.route('/api/chain', methods=['GET'])
def api_get_chain():
    chain_data = []
    for block in blockchain.chain:
        block_dict = {
            "index": block.index,
            "transactions": block.transactions,
            "timestamp": block.timestamp,
            "prev_hash": block.prev_hash,
            "hash": block.hash
        }
        # Sertakan juga merkle_root, validator_address, dll jika perlu
        if hasattr(block, 'merkle_root'):
            block_dict['merkle_root'] = block.merkle_root
        if hasattr(block, 'validator_address'):
            block_dict['validator_address'] = block.validator_address
        if hasattr(block, 'block_signature'):
            block_dict['block_signature'] = block.block_signature
        chain_data.append(block_dict)

    return jsonify({
        "length": len(chain_data),
        "chain": chain_data
    }), 200

@app.route('/blocks/new', methods=['POST'])
def receive_block():
    data = request.get_json()
    if data['prev_hash'] != blockchain.latest_block().hash:
        logger.warning("Blok ditolak: alasan - prev_hash tidak cocok.")
        return jsonify({"message": "Blok ditolak: prev_hash tidak cocok."}), 400

    tx_hashes = [hash_transaction(tx) for tx in data['transactions']]
    expected_merkle = build_merkle_root(tx_hashes)
    if data.get('merkle_root') != expected_merkle:
        logger.warning("Blok ditolak: alasan - Merkle root tidak valid.")
        return jsonify({"message": "Blok ditolak: Merkle root tidak valid."}), 400

    validator_address = data.get('validator_address')
    if validator_address not in VALIDATOR_REGISTRY:
        logger.warning("Blok ditolak: alasan - validator tidak dikenali.")
        return jsonify({"message": "Blok ditolak: validator tidak dikenali."}), 400

    header = Block(
        index=data['index'],
        transactions=[],
        timestamp=data['timestamp'],
        prev_hash=data['prev_hash'],
        merkle_root=data['merkle_root'],
        validator_address=validator_address
    )
    header_hash = header.compute_hash()
    if not verify_signature_ecdsa(header_hash, data['block_signature'], VALIDATOR_REGISTRY[validator_address]['public_key']):
        logger.warning("Blok ditolak: alasan - signature tidak valid.")
        return jsonify({"message": "Blok ditolak: signature tidak valid."}), 400


    for tx in data['transactions']:
        if not verify_tx_signature(tx):
            logger.warning("Blok ditolak: signature dokter tidak valid.")
            return jsonify({"message": "Blok ditolak: transaksi tidak valid."}), 400

    block_temp = Block(
        index=data['index'],
        transactions=[],  # kosong karena hanya untuk header hash
        timestamp=data['timestamp'],
        prev_hash=data['prev_hash'],
        merkle_root=data['merkle_root'],
        validator_address=data['validator_address'],
        block_signature=data['block_signature'],
        hash=data.get('hash')
    )

    if not verify_block_signature(block_temp):
        logger.warning("Blok ditolak: signature validator tidak valid.")
        return jsonify({"message": "Blok ditolak: signature validator tidak valid."}), 400

    block = Block(
        index=data['index'],
        transactions=data['transactions'],
        timestamp=data['timestamp'],
        prev_hash=data['prev_hash'],
        merkle_root=data['merkle_root'],
        validator_address=validator_address,
        block_signature=data['block_signature'],
        hash=data['hash']
    )

    blockchain.add_block(block)
    mempool.remove_transactions(data['transactions'])
    logger.info(f"Blok #{block.index} dari validator {validator_address} diterima dan valid")
    return jsonify({"message": "Blok diterima dan ditambahkan."}), 200

@app.route('/status', methods=['GET'])
def status():
    return jsonify({
        "self_port": SELF_PORT,
        "peers": active_peers,
        "block_height": len(blockchain.chain),
        "last_block_hash": blockchain.latest_block().hash,
        "mempool_size": len(mempool.mempool)
    }), 200

@app.route('/resolve_conflicts', methods=['GET'])
def resolve_conflicts():
    global blockchain

    blockchain.load_chain()
    new_chain = None
    local_chain_valid = is_local_chain_valid()
    max_length = len(blockchain.chain)
    is_isolated = len(active_peers) == 0

    if not local_chain_valid and is_isolated:
        logger.critical("!!Blockchain lokal RUSAK dan NODE TERISOLASI. Memotong rantai ke blok valid terakhir...")
        return jsonify({"message": "Node terisolasi dan blockchain rusak. Chain dipotong lokal.", "new_length": len(blockchain.chain)}), 200

    if not local_chain_valid:
        logger.warning("[WARNING] Blockchain lokal rusak. Memaksa sinkronisasi dari peer mana pun yang valid.")
        max_length = -1  # Paksa sync meskipun panjang sama

    for peer in active_peers:
        try:
            response = requests.get(f"{peer}/api/chain", timeout=10)
            if response.status_code == 200:
                peer_chain = response.json()['chain']
                peer_length = response.json()['length']

                if peer_length > max_length and is_valid_chain(peer_chain):
                    logger.info(f"Blockchain diperbarui dari peer: panjang baru {peer_length}")
                    max_length = peer_length
                    new_chain = peer_chain

                elif not local_chain_valid and is_valid_chain(peer_chain):
                    logger.info(f"[FORCE SYNC] Chain lokal diganti dari {peer} karena rusak.")
                    new_chain = peer_chain
                    break

        except Exception as e:
            logger.warning(f"[SYNC ERROR] Tidak bisa ambil data dari peer {peer}: {e}")
            continue

    if new_chain:
        blockchain.chain = []
        for block_data in new_chain:
            block = Block(
                index=block_data['index'],
                transactions=block_data['transactions'],
                timestamp=block_data['timestamp'],
                prev_hash=block_data['prev_hash'],
                merkle_root=block_data.get('merkle_root'),
                validator_address=block_data.get('validator_address'),
                block_signature=block_data.get('block_signature'),
                hash=block_data.get('hash')
            )
            blockchain.chain.append(block)

        sync_mempool_with_chain()
        blockchain.save_chain()

        return jsonify({"message": "Blockchain diperbarui dari peer.", "new_length": len(blockchain.chain)}), 200

    else:
        logger.info("Blockchain lokal tetap digunakan.")
        sync_mempool_from_peers()
        return jsonify({"message": "Blockchain lokal tetap digunakan (sudah valid / tidak ada peer)."}), 200

def sync_mempool_from_peers():
    new_txs = []
    local_ids = {tx['record_id'] for tx in mempool.get_all_transactions()}

    for peer in active_peers:
        try:
            response = requests.get(f"{peer}/api/mempool", timeout=5)
            if response.status_code == 200:
                peer_txs = response.json()
                for tx in peer_txs:
                    if tx['record_id'] not in local_ids:
                        new_txs.append(tx)
        except Exception as e:
            logger.warning(f"[SYNC] Gagal ambil mempool dari {peer}: {e}")
            continue

    if new_txs:
        for tx in new_txs:
            mempool.add_transaction(tx)
        logger.info(f"[SYNC] Menambahkan {len(new_txs)} transaksi dari peer ke mempool lokal.")

sync_mempool_from_peers()
logger.info("[BOOTSTRAP] Sinkronisasi awal mempool dari peer selesai.")

def is_valid_chain(chain_data):
    for i in range(1, len(chain_data)):
        prev = chain_data[i - 1]
        curr = chain_data[i]

        if curr['prev_hash'] != prev['hash']:
            logger.warning(f"[TAMPER DETECTED] prev_hash tidak cocok di block index {i}. Expected: {prev['hash']} | Got: {curr['prev_hash']}")
            return False

        tx_hashes = [hash_transaction(tx) for tx in curr['transactions']]
        expected_merkle_root = build_merkle_root(tx_hashes)
        if curr.get('merkle_root') != expected_merkle_root:
            logger.warning(f"[TAMPER DETECTED] Merkle root tidak cocok di block index {i}. Expected: {expected_merkle_root} | Got: {curr.get('merkle_root')}")
            return False

        for tx in curr['transactions']:
            if not verify_tx_signature(tx):
                logger.warning(f"[TAMPER DETECTED] Signature transaksi tidak valid di block index {i}, tx_id: {tx['record_id']}")
                return False

        validator_address = curr.get('validator_address')
        if validator_address not in VALIDATOR_REGISTRY:
            logger.warning(f"[TAMPER DETECTED] Validator address tidak dikenali di block index {i}: {validator_address}")
            return False

        block_signature = curr.get('block_signature')
        header = Block(
            index=curr['index'],
            transactions=[], 
            timestamp=curr['timestamp'],
            prev_hash=curr['prev_hash'],
            merkle_root=curr.get('merkle_root'),
            validator_address=validator_address
        )
        header_hash = header.compute_hash()
        validator_key = VALIDATOR_REGISTRY[validator_address]

        if not verify_signature_ecdsa(header_hash, block_signature, validator_key['public_key']):
            logger.warning(f"[TAMPER DETECTED] Blok #{i} rusak: Signature validator tidak valid.")
            return False

        full_block = Block(
            index=curr['index'],
            transactions=curr['transactions'],
            timestamp=curr['timestamp'],
            prev_hash=curr['prev_hash'],
            merkle_root=curr.get('merkle_root'),
            validator_address=validator_address,
            block_signature=block_signature
        )
        if full_block.compute_hash() != curr['hash']:
            logger.warning(f"[TAMPER DETECTED] Hash block tidak sesuai di index {i}. Expected: {full_block.compute_hash()} | Got: {curr['hash']}")
            return False

    logger.info("[CHAIN VALIDATION] Chain dari peer valid secara struktur dan signature.")
    return True

def is_local_chain_valid():
    chain = blockchain.chain
    for i in range(1, len(chain)):
        prev = chain[i - 1]
        curr = chain[i]

        if curr.prev_hash != prev.hash:
            logger.warning(f"[TAMPER DETECTED] Blok #{i} rusak: prev_hash mismatch.")
            blockchain.chain = chain[:i]
            blockchain.save_chain()
            return False

        tx_hashes = [hash_transaction(tx) for tx in curr.transactions]
        expected_merkle = build_merkle_root(tx_hashes)
        if curr.merkle_root != expected_merkle:
            logger.warning(f"[TAMPER DETECTED] Blok #{i} rusak: Merkle root mismatch.")
            blockchain.chain = chain[:i]
            blockchain.save_chain()
            return False

        for tx in curr.transactions:
            if not verify_tx_signature(tx):
                logger.warning(f"[TAMPER DETECTED] Signature transaksi tidak valid di blok #{i}, tx_id: {tx['record_id']}")
                blockchain.chain = chain[:i]
                blockchain.save_chain()
                return False

        validator_address = curr.validator_address
        if validator_address not in VALIDATOR_REGISTRY:
            logger.warning(f"[TAMPER DETECTED] Blok #{i} rusak: Validator tidak dikenal.")
            blockchain.chain = chain[:i]
            blockchain.save_chain()
            return False

        block_signature = curr.block_signature
        header = Block(
            index=curr.index,
            transactions=[],
            timestamp=curr.timestamp,
            prev_hash=curr.prev_hash,
            merkle_root=curr.merkle_root,
            validator_address=validator_address
        )
        header_hash = header.compute_hash()
        validator_key = VALIDATOR_REGISTRY[validator_address]

        if not verify_signature_ecdsa(header_hash, block_signature, validator_key['public_key']):
            logger.warning(f"[TAMPER DETECTED] Blok #{i} rusak: Signature validator tidak valid.")
            blockchain.chain = chain[:i]
            blockchain.save_chain()
            return False

        if curr.compute_hash() != curr.hash:
            logger.warning(f"[TAMPER DETECTED] Blok #{i} rusak: Hash tidak sesuai.")
            blockchain.chain = chain[:i]
            blockchain.save_chain()
            return False

    return True

def get_doctor_public_key(address):
    for d in akun['dokter'].values():
        if d['address'] == address:
            return d['public_key']
    return None

def verify_tx_signature(tx):
    address = tx["signerAddress"]
    public_key = DOKTER_PUBLIC_KEYS.get(address)
    if not public_key:
        logger.warning(f"[VERIFIKASI TX] Public key untuk {address} tidak ditemukan.")
        return False

    hash_tx = hash_transaction(tx)
    hashable = get_transaction_hashable_dict(tx)
    raw = json.dumps(hashable, sort_keys=True)
    logger.warning(f"[VERIFIKASI TX] Raw hash input validator: {raw}")
    hash_tx = hashlib.sha256(raw.encode()).hexdigest()
    is_valid = verify_signature_ecdsa(hash_tx, tx["signature"], public_key)
    
    if not is_valid:
        logger.warning(f"[VERIFIKASI TX] Signature TIDAK VALID untuk TX {tx['record_id']}")
        logger.warning(f"[VERIFIKASI TX]     Hash: {hash_tx}")
        logger.warning(f"[VERIFIKASI TX]     Signature: {tx['signature']}")
        logger.warning(f"[VERIFIKASI TX]     Public Key: {public_key}")
    return is_valid

def verify_block_signature(block):
    header = Block(
        index=block.index,
        transactions=[],
        timestamp=block.timestamp,
        prev_hash=block.prev_hash,
        merkle_root=block.merkle_root,
        validator_address=block.validator_address
    )
    header_hash = header.compute_hash()
    validator_info = VALIDATOR_REGISTRY.get(block.validator_address)

    if not validator_info:
        logger.warning(f"[VERIFY FAIL] Validator tidak dikenali: {block.validator_address}")
        return False

    return verify_signature_ecdsa(header_hash, block.block_signature, validator_info['public_key'])

def auto_resolve_conflict_loop():
    while True:
        try:
            print("[AUTO SYNC] Menjalankan resolve_conflicts() otomatis...")
            res = requests.get(f"http://localhost:{SELF_PORT}/resolve_conflicts", timeout=5)
            print(f"[AUTO SYNC] {res.json()['message']}")
        except Exception as e:
            print(f"[AUTO SYNC ERROR] Gagal resolve: {e}")
        time.sleep(30) 

@app.route('/ping')
def ping():
    return jsonify({"message": f"Node {SELF_PORT} is alive"})

def peer_heartbeat_loop():
    global active_peers
    while True:
        active_peers = []
        for peer in PEERS:
            try:
                r = requests.get(f"{peer}/ping", timeout=3)
                if r.status_code == 200:
                    active_peers.append(peer)
            except:
                continue
        time.sleep(5)

@app.route("/cek_validasi_blok", methods=["POST"])
def cek_validasi_blok():
    index = int(request.form["index"])
    blockchain = Blockchain(f"blockchain_{SELF_PORT}.json")

    with open("data/validator_keys_5001.json") as f:
        validator_keys = json.load(f)

    validator_private_keys = {
        validator_keys["validator_address"]: validator_keys["private_key"]
    }

    block = blockchain.chain[index]
    msg = ""

    if index == 0:
        msg = "Genesis block selalu valid."
    else:
        prev = blockchain.chain[index - 1]
        if block.prev_hash != prev.hash:
            msg = "Prev hash tidak cocok."
        elif block.hash != block.compute_hash():
            msg = "Hash blok tidak valid."
        elif not verify_signature_ecdsa(block.hash, block.block_signature, validator_private_keys[block.validator_address]['public_key']):
            msg = "Signature tidak valid."
        else:
            msg = "Blok valid."

    if "validation_results" not in session:
        session["validation_results"] = {}
    session["validation_results"][str(index)] = msg  # ✅ string key
    session.modified = True

    print(f"[VALIDASI] Blok {index} => {msg}")
    return redirect(url_for("chain_ui"))  # pastikan endpoint-nya sesuai

@app.route('/otorisasi_rekam_medis', methods=['GET', 'POST'])
def otorisasi_rekam_medis():
    if 'username' not in session or session['role'] != 'pasien':
        return redirect(url_for('index'))

    pasien = session['username']
    address_pasien = akun['pasien'][pasien]['address']

    if request.method == 'POST':
        tx_hash = request.form['hash']
        action = request.form['action']
        password = request.form.get('password')

        if action == 'authorize':
            if password != akun['pasien'][pasien]['password']:
                flash("Password tidak sesuai dengan akun Anda!")
                return redirect(url_for('otorisasi_rekam_medis'))

            for tx in mempool.get_all_transactions():
                if tx['hash'] == tx_hash and tx.get('signed_data', {}).get('patientAddress') == address_pasien:
                    master_key = derive_key_from_password(password)
                    aes_key = base64.b64decode(tx['authorization']['aes_key'])
                    encrypted_aes_key = encrypt_data_AES(base64.b64encode(aes_key).decode(), master_key)

                    mempool.update_transaction_status(tx['record_id'], "authorized", encrypted_aes_key)
                    broadcast_status_update(tx['record_id'], "authorized", encrypted_aes_key)
                    flash("Otorisasi berhasil. Transaksi siap masuk blockchain.")
                    break
            else:
                flash("Transaksi tidak ditemukan atau bukan milik Anda.")

        elif action == 'reject':
            mempool.mempool = [tx for tx in mempool.mempool if tx['hash'] != tx_hash]
            mempool.save_mempool()
            broadcast_rejection(tx_hash)
            flash("Transaksi ditolak dan dihapus dari mempool.")

        return redirect(url_for('otorisasi_rekam_medis'))

    daftar_pending = []
    for tx in mempool.get_all_transactions():
        if tx.get('authorization', {}).get('status') == 'pending' and tx.get('signed_data', {}).get('patientAddress') == address_pasien:
            try:
                aes_key = base64.b64decode(tx['authorization']['aes_key'])
                rm_json = decrypt_data_AES(tx['signed_data']['encryptedMedicalRecordData'], aes_key)
                record = json.loads(rm_json)
            except Exception:
                record = None

            daftar_pending.append({
                'hash': tx['hash'],
                'record_id': tx['record_id'],
                'signerAddress': tx['signerAddress'],
                'timestamp': tx['timestamp'],
                'record': record
            })

    return render_template('otorisasi_pasien.html', daftar=daftar_pending)

if __name__ == '__main__':
    threading.Thread(target=peer_heartbeat_loop, daemon=True).start()
    threading.Thread(target=auto_block_loop, daemon=True).start()
    threading.Thread(target=auto_resolve_conflict_loop, daemon=True).start()
    app.run(host='0.0.0.0', port=SELF_PORT)
