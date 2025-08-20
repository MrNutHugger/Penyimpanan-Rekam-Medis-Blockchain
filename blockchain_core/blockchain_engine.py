import hashlib
import json
import time
import os
from blockchain_core.encryption import verify_signature_ecdsa
from blockchain_core.encryption import sign_message_ecdsa, hash_transaction

class Block:
    def __init__(self, index, transactions, timestamp, prev_hash,
             merkle_root=None, validator_address=None, block_signature=None, hash=None):
        self.index = index
        self.merkle_root = merkle_root
        self.validator_address = validator_address
        self.block_signature = block_signature
        self.transactions = transactions
        self.timestamp = timestamp
        self.prev_hash = prev_hash
        if hash:
            self.hash = hash  
        else:
            self.hash = self.compute_hash()

    def compute_hash(self):
        block_string = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root,
            "validator_address": self.validator_address
        }, sort_keys=True)
        return hashlib.sha256(block_string.encode()).hexdigest()
    
    def to_dict(self):
        return {
            'index': self.index,
            'transactions': self.transactions,
            'timestamp': self.timestamp,
            'prev_hash': self.prev_hash,
            'merkle_root': self.merkle_root,
            'validator_address': self.validator_address,
            'block_signature': self.block_signature,
            'hash': self.hash
        }


class Blockchain:
    def __init__(self, storage_file):
        self.storage_file = storage_file
        self.chain = []
        self.load_chain()

    def create_genesis_block(self):
        genesis_block = Block(
            index=0,
            transactions=[],
            timestamp=0,
            prev_hash="0"
        )
        self.chain.append(genesis_block)
        self.save_chain()

    def save_chain(self):
        with open(self.storage_file, 'w') as f:
            json.dump([block.__dict__ for block in self.chain], f, indent=2)

    def load_chain(self):
        if os.path.exists(self.storage_file):
            with open(self.storage_file, 'r') as f:
                chain_data = json.load(f)
            self.chain = [Block(**block_data) for block_data in chain_data]
        else:
            self.create_genesis_block()

    def latest_block(self):
        return self.chain[-1]

    def add_block(self, block):
        block.prev_hash = self.latest_block().hash
        block.hash = block.compute_hash()
        self.chain.append(block)
        self.save_chain()

    def is_chain_valid(self):
        for i in range(1, len(self.chain)):
            prev = self.chain[i - 1]
            curr = self.chain[i]
            if curr.prev_hash != prev.hash:
                return False
            if curr.hash != curr.compute_hash():
                return False
        return True
