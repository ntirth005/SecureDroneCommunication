import hashlib
import os
import json

class Authentication:
    def __init__(self, db_file="data/database.json"):
        self.db_file = db_file
        self.drone_db = {}
        # Ensure data directory exists
        os.makedirs(os.path.dirname(self.db_file), exist_ok=True)
        self.load_database()

    def load_database(self):
        """Loads the drone database from the JSON file."""
        if os.path.exists(self.db_file):
            with open(self.db_file, 'r') as f:
                data = json.load(f)
                # Convert hex strings back to bytes
                for drone_id, creds in data.items():
                    self.drone_db[drone_id] = {
                        'salt': bytes.fromhex(creds['salt']),
                        'hash': bytes.fromhex(creds['hash'])
                    }
            print(f"[Auth] Loaded database with {len(self.drone_db)} registered drones from {self.db_file}.")

    def save_database(self):
        """Saves the drone database to the JSON file."""
        data = {}
        for drone_id, creds in self.drone_db.items():
            # Convert bytes to hex strings for JSON serialization
            data[drone_id] = {
                'salt': creds['salt'].hex(),
                'hash': creds['hash'].hex()
            }
        with open(self.db_file, 'w') as f:
            json.dump(data, f, indent=4)
        print(f"[Auth] Database updated and saved to {self.db_file}")

    def register_drone(self, drone_id, password):
        """
        Registers a drone by hashing and salting its password, then saving to file.
        """
        if drone_id in self.drone_db:
            print(f"[Auth] Drone {drone_id} is already registered.")
            return

        salt = os.urandom(16)
        # Using PBKDF2 with HMAC-SHA256 for secure password hashing
        key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
        self.drone_db[drone_id] = {'salt': salt, 'hash': key}
        print(f"[Auth] Drone {drone_id} registered successfully.")
        self.save_database()

    def authenticate_drone(self, drone_id, provided_password):
        """
        Verifies the provided password against the stored hash and salt.
        """
        if drone_id not in self.drone_db:
            return False
        
        stored = self.drone_db[drone_id]
        salt = stored['salt']
        stored_hash = stored['hash']
        
        # Hash the provided password with the stored salt
        provided_hash = hashlib.pbkdf2_hmac('sha256', provided_password.encode('utf-8'), salt, 100000)
        
        return provided_hash == stored_hash
