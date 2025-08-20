from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from ecdsa import SigningKey, VerifyingKey, SECP256k1
import base64
import hashlib
import json
import logging
logger = logging.getLogger("NodeLogger")

def derive_key_from_password(password):
    return hashlib.sha256(password.encode()).digest()

def encrypt_data_AES(data, key):
    data_bytes = data.encode()
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data_bytes)
    return {
        'ciphertext': base64.b64encode(ciphertext).decode(),
        'nonce': base64.b64encode(cipher.nonce).decode(),
        'tag': base64.b64encode(tag).decode()
    }

def decrypt_data_AES(enc_dict, key):
    cipher = AES.new(key, AES.MODE_EAX, nonce=base64.b64decode(enc_dict['nonce']))
    plaintext = cipher.decrypt_and_verify(
        base64.b64decode(enc_dict['ciphertext']),
        base64.b64decode(enc_dict['tag'])
    )
    return plaintext.decode()

# def hash_transaction(tx): 
#     return hashlib.sha256(json.dumps(get_transaction_hashable_dict(tx), sort_keys=True).encode()).hexdigest()

def hash_transaction(tx):
    hashable = get_transaction_signable_dict(tx)
    raw = json.dumps(hashable, sort_keys=True)
    logger.debug(f"[HASH DEBUG] Raw hash input (signable): {raw}")
    return hashlib.sha256(raw.encode()).hexdigest()

def sign_transaction(hash_tx, private_key):
    return hashlib.sha256((hash_tx + private_key).encode()).hexdigest()

def build_merkle_root(hashes):
    if not hashes:
        return ""
    while len(hashes) > 1:
        temp = []
        for i in range(0, len(hashes), 2):
            left = hashes[i]
            right = hashes[i+1] if i+1 < len(hashes) else left
            combined = left + right
            temp.append(hashlib.sha256(combined.encode()).hexdigest())
        hashes = temp
    return hashes[0]

def generate_key_pair_ecdsa():
    sk = SigningKey.generate(curve=SECP256k1)
    vk = sk.verifying_key
    return (
        base64.b64encode(sk.to_string()).decode(),
        base64.b64encode(vk.to_string()).decode()
    )

def sign_message_ecdsa(message: str, base64_privkey: str) -> str:
    sk_bytes = base64.b64decode(base64_privkey)
    sk = SigningKey.from_string(sk_bytes, curve=SECP256k1)
    signature = sk.sign(message.encode())
    return base64.b64encode(signature).decode()

def verify_signature_ecdsa(message: str, signature_b64: str, base64_pubkey: str) -> bool:
    try:
        vk_bytes = base64.b64decode(base64_pubkey)
        vk = VerifyingKey.from_string(vk_bytes, curve=SECP256k1)
        signature = base64.b64decode(signature_b64)
        return vk.verify(signature, message.encode())
    except Exception:
        return False
    
def get_transaction_hashable_dict(tx):
    """
    Ambil subset dari transaksi yang digunakan untuk proses hashing dan verifikasi signature.
    """
    return {
        "record_id": tx["record_id"],
        "signerAddress": tx["signerAddress"],
        "timestamp": tx["timestamp"],
        "patientAddress": tx.get("signed_data", {}).get("patientAddress"),
        "encryptedMedicalRecordData": tx.get("signed_data", {}).get("encryptedMedicalRecordData")
    }

def get_transaction_signable_dict(tx):
    return {
        "record_id": tx["record_id"],
        "signerAddress": tx["signerAddress"],
        "timestamp": tx["timestamp"],
        **tx["signed_data"]
    }