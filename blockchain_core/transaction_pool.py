import json
import os

class TransactionPool:
    def __init__(self, storage_file):
        self.storage_file = storage_file
        self.mempool = []
        self.load_mempool()

    def save_mempool(self):
        with open(self.storage_file, 'w') as f:
            json.dump(self.mempool, f, indent=2)

    def load_mempool(self):
        if os.path.exists(self.storage_file):
            with open(self.storage_file, 'r') as f:
                self.mempool = json.load(f)
        else:
            self.mempool = []
            self.save_mempool()

    def add_transaction(self, tx):
        if not any(existing_tx['record_id'] == tx['record_id'] for existing_tx in self.mempool):
            self.mempool.append(tx)
            self.save_mempool()

    def update_transaction_status(self, tx_id, new_status, new_encrypted_key):
        for tx in self.mempool:
            if tx['record_id'] == tx_id:
                tx['authorization']['status'] = new_status
                tx['encryptedSymmetricKey'] = new_encrypted_key
                self.save_mempool()
                break

    def remove_transactions(self, transactions):
        ids_to_remove = [tx['record_id'] for tx in transactions]
        self.mempool = [tx for tx in self.mempool if tx['record_id'] not in ids_to_remove]
        self.save_mempool()

    def get_authorized_transactions(self):
        return [tx for tx in self.mempool if tx.get('authorization', {}).get('status') == 'authorized']

    def get_all_transactions(self):
        return self.mempool
