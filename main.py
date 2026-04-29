import time
import json
import os
from authentication import Authentication
from key_exchange import KeyExchange
from encryption import CryptoToolkit

def main():
    print("┌──────────────────────────────────────────────┐")
    print("│ Secure Drone Communication System Simulation │")
    print("└──────────────────────────────────────────────┘")
    print("")
    

    # 1. Setup & Authentication (Section 3.3)

    print("--- Phase 1: Authentication & Registration ---")
    
    # This will load existing database or create an empty one
    auth_system = Authentication(db_file="data/ground_station/database.json")
    
    # Pre-register a default drone if not already registered
    if "DR001" not in auth_system.drone_db:
        auth_system.register_drone("DR001", "SuperSecurePassword123")
    
    print("\n[Ground Station] Do you want to register a new drone?")
    reg_choice = input("Enter 'y' to register a new drone, or press Enter to skip: ").strip().lower()
    
    if reg_choice == 'y':
        new_id = input("  Enter NEW Drone ID: ").strip()
        new_pass = input("  Enter NEW Drone Password: ").strip()
        if new_id and new_pass:
            auth_system.register_drone(new_id, new_pass)
            print(f"\n--- Hint for testing: Use your new Drone ID '{new_id}' and Password '{new_pass}' ---")
        else:
            print("[System] Invalid input, skipping new registration.")
            print("\n--- Hint for testing: Use default Drone ID 'DR001' and Password 'SuperSecurePassword123' ---")
    else:
        print("\n--- Hint for testing: Use default Drone ID 'DR001' and Password 'SuperSecurePassword123' ---")
    
    # Drone attempts to authenticate interactively
    print("\n[Drone] Initiating connection", end="", flush=True)
    for _ in range(5):
        time.sleep(0.2)
        print(".", end="", flush=True)
    print()
    entered_id = input("Enter Drone ID to connect [Default: DR001]: ").strip() or "DR001"
    entered_password = input("Enter Drone Password [Default: SuperSecurePassword123]: ").strip() or "SuperSecurePassword123"
    
    print(f"\n[Drone] Attempting to authenticate as {entered_id}", end="", flush=True)
    for _ in range(5):
        time.sleep(0.4)
        print(".", end="", flush=True)
    print()
    is_authenticated = auth_system.authenticate_drone(entered_id, entered_password)
    if not is_authenticated:
        print("[Ground Station] Authentication Failed! Invalid credentials. Connection Terminated.")
        return
    print("[Ground Station] Authentication Successful!\n")


    # 2. Key Exchange (Section 3.1)

    print("--- Phase 2: Key Exchange (ECC) ---")
    print("[System] Performing ECC Key Exchange", end="", flush=True)
    for _ in range(5):
        time.sleep(0.4)
        print(".", end="", flush=True)
    print()
    drone_kx = KeyExchange()
    station_kx = KeyExchange()
    
    # Both parties derive the same shared secret mathematically (ECDH)
    drone_shared_secret = drone_kx.derive_shared_secret(station_kx.get_public_key())
    station_shared_secret = station_kx.derive_shared_secret(drone_kx.get_public_key())
    
    if drone_shared_secret == station_shared_secret:
        print("[System] ECC Key Exchange successful. Shared secret established.\n")
    else:
        print("[System] ECC Key Exchange failed!")
        return

    # 3. Hybrid Encryption Setup (Section 3.2)

    print("--- Phase 3: Hybrid Encryption Setup ---")
    print("[System] Generating RSA and ECC keys", end="", flush=True)
    for _ in range(5):
        time.sleep(0.4)
        print(".", end="", flush=True)
    print()
    
    # A. Station generates RSA key pair and saves them to a folder
    station_rsa_priv, station_rsa_pub = CryptoToolkit.generate_rsa_keys()
    CryptoToolkit.save_rsa_keys(station_rsa_priv, station_rsa_pub, folder="data/ground_station", prefix="ground_station")
    
    # B. Drone generates its ECC key pair for Digital Signatures and saves them to a folder
    drone_ecc_priv, drone_ecc_pub = CryptoToolkit.generate_ecc_keys()
    CryptoToolkit.save_ecc_keys(drone_ecc_priv, drone_ecc_pub, folder=f"data/drone_{entered_id.lower()}", prefix="drone")

    # C. Drone generates AES session key for encrypting large data payloads
    aes_session_key = CryptoToolkit.generate_aes_key()
    
    # D. Drone encrypts AES session key using Station's RSA public key (Hybrid Encryption)
    encrypted_aes_key = CryptoToolkit.rsa_encrypt(station_rsa_pub, aes_session_key)
    print("[Drone] Generated AES key and encrypted it with Station's RSA public key.")
    
    # E. Station receives encrypted AES key and decrypts it using its RSA private key
    decrypted_aes_key = CryptoToolkit.rsa_decrypt(station_rsa_priv, encrypted_aes_key)
    if aes_session_key == decrypted_aes_key:
        print("[Ground Station] Successfully decrypted AES session key via RSA.\n")
    else:
        print("[Ground Station] Failed to decrypt AES session key!")
        return


    # 4. Data Transmission (Sections 3.4, 3.5, 3.6)

    print("--- Phase 4: Secure Data Transmission ---")
    
    print("\n[Drone] Enter current sensor data to transmit (press Enter to use defaults):")
    lat_input = input("  Enter Latitude (e.g., 12.97) [Default: 12.97]: ").strip()
    lon_input = input("  Enter Longitude (e.g., 77.59) [Default: 77.59]: ").strip()
    speed_input = input("  Enter Speed in km/h (e.g., 45) [Default: 45]: ").strip()

    # Drone prepares Telemetry Data dynamically
    telemetry_data = {
        "drone_id": entered_id,
        "latitude": float(lat_input) if lat_input else 12.97,
        "longitude": float(lon_input) if lon_input else 77.59,
        "speed": int(speed_input) if speed_input else 45
    }
    
    # [Section 3.6] Add Timestamp for Replay Attack Protection
    current_time = time.time()
    telemetry_data["timestamp"] = current_time
    
    plaintext_data = json.dumps(telemetry_data).encode('utf-8')
    print(f"\n[Drone] Original Telemetry Payload:\n{json.dumps(telemetry_data, indent=4)}")
    
    # [Section 3.2] Step A: Encrypt data using AES CTR mode
    nonce, ciphertext = CryptoToolkit.aes_encrypt(aes_session_key, plaintext_data)
    print(f"[Drone] Data encrypted with AES (CTR mode).")
    
    # [Section 3.5] Step B: Generate MAC for integrity using the ECDH shared secret
    mac_value = CryptoToolkit.generate_mac(drone_shared_secret, ciphertext)
    print(f"[Drone] MAC generated for ciphertext to ensure integrity.")
    
    # [Section 3.4] Step C: Sign the MAC using Drone's ECC private key (ECDSA)
    signature = CryptoToolkit.ecdsa_sign_data(drone_ecc_priv, mac_value)
    print(f"[Drone] Data signed with Drone's ECC private key (ECDSA).")
    
    # --- Transmission over network ---
    print("\n--- Sending payload (nonce, ciphertext, mac, signature) over network", end="", flush=True)
    for _ in range(5):
        time.sleep(0.4)
        print(".", end="", flush=True)
    print("\n")
    

    # 5. Data Reception & Verification at Ground Station

    print("--- Phase 5: Ground Station Verification & Decryption ---")
    
    # [Section 3.4] Step A: Verify Digital Signature using ECC (ECDSA)
    is_signature_valid = CryptoToolkit.ecdsa_verify_signature(drone_ecc_pub, mac_value, signature)
    if not is_signature_valid:
        print("[Ground Station] ALERT: ECC Digital Signature verification failed!")
        return
    print("[Ground Station] ECC Digital Signature verified (Authenticity confirmed).")
    
    # [Section 3.5] Step B: Verify MAC
    is_mac_valid = CryptoToolkit.verify_mac(station_shared_secret, ciphertext, mac_value)
    if not is_mac_valid:
        print("[Ground Station] ALERT: MAC verification failed! Data tampered.")
        return
    print("[Ground Station] MAC verified (Integrity confirmed).")
    
    # [Section 3.2] Step C: Decrypt Data using AES CTR
    decrypted_data = CryptoToolkit.aes_decrypt(decrypted_aes_key, nonce, ciphertext)
    received_telemetry = json.loads(decrypted_data.decode('utf-8'))
    print(f"[Ground Station] Data decrypted successfully from AES CTR.")
    
    # [Section 3.6] Step D: Replay Attack Protection Check (Timestamp)
    received_timestamp = received_telemetry.get("timestamp", 0)
    current_station_time = time.time()
    
    # Reject messages older than 5 seconds
    if current_station_time - received_timestamp > 5:
        print("[Ground Station] ALERT: Replay attack detected! Message is too old.")
        return
    print("[Ground Station] Timestamp valid (Replay protection passed).")
    
    print(f"\n[Ground Station] Processed Secure Data:\n{json.dumps(received_telemetry, indent=4)}")


    # BONUS: Simulate Attack Scenarios (Section 8)


    print("\n\n┌────────────────────────┐")
    print("│ Attack Simulation Menu │")
    print("└────────────────────────┘")
    print("1. Simulate Replay Attack (Send old intercepted message)")
    print("2. Simulate Man-in-the-Middle Attack (Tamper with data)")
    print("3. Simulate Eavesdropping (Sniffing) Attack")
    print("4. No attack (Exit)")
    choice = input("\nSelect an attack to simulate (1/2/3/4) [Default: 1]: ").strip() or "1"

    if choice == "1":
        print("\n[Attacker] Intercepted the exact payload! Waiting 6 seconds to resend...")
        time.sleep(6) # Wait for timestamp to expire
        
        print("[Attacker] Resending intercepted payload to Ground Station...")
        
        # Station receives the exact same payload again and processes it
        is_signature_valid_replay = CryptoToolkit.ecdsa_verify_signature(drone_ecc_pub, mac_value, signature)
        is_mac_valid_replay = CryptoToolkit.verify_mac(station_shared_secret, ciphertext, mac_value)
        
        if is_signature_valid_replay and is_mac_valid_replay:
            decrypted_data_replay = CryptoToolkit.aes_decrypt(decrypted_aes_key, nonce, ciphertext)
            received_telemetry_replay = json.loads(decrypted_data_replay.decode('utf-8'))
            
            # Check Timestamp
            received_timestamp_replay = received_telemetry_replay.get("timestamp", 0)
            current_station_time_replay = time.time()
            time_difference = current_station_time_replay - received_timestamp_replay
            
            if time_difference > 5:
                print(f"\n[Ground Station] ALERT: Replay attack detected!")
                print(f"   -> Original Message Timestamp: {received_timestamp_replay:.2f}")
                print(f"   -> Current Ground Station Time: {current_station_time_replay:.2f}")
                print(f"   -> Time Difference: {time_difference:.2f} seconds")
                print(f"   -> Reason: The message is older than the allowed 5-second freshness window.")
                print("   -> Action: Payload Rejected")
            else:
                print("[Ground Station] Payload accepted.")

    elif choice == "2":
        print("\n[Attacker] Intercepted the payload! Modifying the ciphertext to fake the telemetry data...")
        # Tamper with the ciphertext (flip a bit in the last byte)
        tampered_ciphertext = ciphertext[:-1] + bytes([ciphertext[-1] ^ 0xFF])
        
        print(f"[Attacker] Original Ciphertext (last 8 bytes): {ciphertext[-8:].hex()}")
        print(f"[Attacker] Tampered Ciphertext (last 8 bytes): {tampered_ciphertext[-8:].hex()}")
        
        print("\n[Attacker] Sending tampered payload to Ground Station...")
        # Station receives tampered payload
        is_signature_valid_mitm = CryptoToolkit.ecdsa_verify_signature(drone_ecc_pub, mac_value, signature)
        
        # MAC is checked against the tampered ciphertext but using the original mac_value
        is_mac_valid_mitm = CryptoToolkit.verify_mac(station_shared_secret, tampered_ciphertext, mac_value)
        
        if not is_mac_valid_mitm:
            expected_mac_hex = mac_value.hex()
            computed_mac_hex = CryptoToolkit.generate_mac(station_shared_secret, tampered_ciphertext).hex()
            
            print("\n[Ground Station] ALERT: MAC verification failed!")
            print(f"   -> Expected MAC (from signature): {expected_mac_hex[:16]}...")
            print(f"   -> Computed MAC (from tampered data): {computed_mac_hex[:16]}...")
            print("   -> Reason: The computed MAC does not match the expected MAC. Data has been tampered with in transit.")
            print("   -> Action: Payload Rejected (Man-in-the-Middle detected)")
        else:
            print("[Ground Station] Tampered payload accepted (THIS SHOULD NOT HAPPEN).")

    elif choice == "3":
        print("\n[Attacker] Intercepting network traffic (packet sniffing)...")
        time.sleep(1.5)
        print(f"[Attacker] Captured Payload:")
        print(f"   -> Nonce (Hex): {nonce.hex()}")
        print(f"   -> Ciphertext (Hex): {ciphertext.hex()[:32]}... (truncated)")
        print(f"   -> MAC (Hex): {mac_value.hex()[:32]}...")
        print(f"   -> Signature (Hex): {signature.hex()[:32]}...")
        
        print("\n[Attacker] Attempting to read telemetry data...")
        time.sleep(1.5)
        print("[!] [Attacker] ERROR: Data is encrypted with AES-256-CTR. The AES session key is unknown.")
        
        print("\n[Attacker] Attempting to intercept AES session key from earlier handshake...")
        time.sleep(1.5)
        print("[!] [Attacker] ERROR: AES session key was encrypted using Ground Station's RSA-2048 Public Key.")
        
        print("\n[Security Analysis] Reason: Without the Ground Station's RSA Private Key, the AES key cannot be recovered.")
        print("[Security Analysis] Result: Confidentiality maintained. Eavesdropping attack failed.")

    else:
        print("\n[System] Exiting simulation safely without attacks.")

if __name__ == "__main__":
    main()
