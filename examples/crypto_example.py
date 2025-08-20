"""
Python cryptographic example for testing AlgoAudit
This file contains various crypto operations that should be flagged
"""

import hashlib
import hmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from Crypto.Cipher import DES, AES
from Crypto.Hash import MD5, SHA1

def insecure_hash_examples():
    """Examples of insecure hash functions"""
    
    # MD5 - should be flagged as forbidden
    md5_hash = hashlib.md5(b"test data")
    print(f"MD5: {md5_hash.hexdigest()}")
    
    # SHA1 - should be flagged as deprecated  
    sha1_hash = hashlib.sha1(b"test data")
    print(f"SHA1: {sha1_hash.hexdigest()}")
    
    # Using Crypto library MD5
    crypto_md5 = MD5.new()
    crypto_md5.update(b"test data")
    print(f"Crypto MD5: {crypto_md5.hexdigest()}")
    
    # Using Crypto library SHA1
    crypto_sha1 = SHA1.new()
    crypto_sha1.update(b"test data")
    print(f"Crypto SHA1: {crypto_sha1.hexdigest()}")

def insecure_cipher_examples():
    """Examples of insecure cipher usage"""
    
    # DES - should be flagged as forbidden
    key = b"12345678"  # 8 bytes for DES
    des_cipher = DES.new(key, DES.MODE_ECB)
    encrypted = des_cipher.encrypt(b"testdata")
    print(f"DES encrypted: {encrypted.hex()}")
    
    # AES with ECB mode - should be flagged as insecure mode
    aes_key = b"1234567890123456"  # 16 bytes for AES-128
    aes_cipher = AES.new(aes_key, AES.MODE_ECB)
    aes_encrypted = aes_cipher.encrypt(b"testdata12345678")
    print(f"AES ECB: {aes_encrypted.hex()}")

def weak_random_examples():
    """Examples of weak random number generation"""
    import random
    
    # Weak random - should be flagged
    weak_random = random.random()
    print(f"Weak random: {weak_random}")
    
    # Better approach would be using secrets module
    # import secrets
    # secure_random = secrets.randbits(32)

def hmac_examples():
    """HMAC examples - some secure, some not"""
    
    # HMAC with MD5 - should be flagged
    hmac_md5 = hmac.new(b"secret", b"message", hashlib.md5)
    print(f"HMAC-MD5: {hmac_md5.hexdigest()}")
    
    # HMAC with SHA1 - should be flagged as deprecated
    hmac_sha1 = hmac.new(b"secret", b"message", hashlib.sha1)
    print(f"HMAC-SHA1: {hmac_sha1.hexdigest()}")
    
    # HMAC with SHA256 - should be allowed
    hmac_sha256 = hmac.new(b"secret", b"message", hashlib.sha256)
    print(f"HMAC-SHA256: {hmac_sha256.hexdigest()}")

if __name__ == "__main__":
    print("Testing Python crypto patterns")
    insecure_hash_examples()
    insecure_cipher_examples()
    weak_random_examples()
    hmac_examples()
