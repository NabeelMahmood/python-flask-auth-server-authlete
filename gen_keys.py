import time
import json
import os
import secrets
from authlib.jose import jwt, jwk
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

def generate_new_keys(alg='RS256'):
    """Generates a fresh RSA key pair and JWKS."""
    print(f"✨ Generating fresh RSA key pair for {alg}...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    
    # Save Private Key
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open("private_key.pem", "wb") as f:
        f.write(private_pem)
    
    # Create JWK
    public_key = private_key.public_key()
    jwk_obj = jwk.dumps(public_key, kty='RSA')
    
    # Generate 'kid'
    from hashlib import sha256
    import base64
    thumb = jwk_obj['n'].encode() + jwk_obj['e'].encode()
    kid = base64.urlsafe_b64encode(sha256(thumb).digest()).decode().rstrip('=')
    
    jwk_obj['kid'] = kid
    jwk_obj['use'] = 'sig'
    jwk_obj['alg'] = alg
    
    jwks = {"keys": [jwk_obj]}
    with open("jwks.json", "w") as f:
        json.dump(jwks, f, indent=2)
        
    print(f"✅ Keys generated! Key ID (kid): {kid}")
    return private_pem, kid, jwks, alg

def get_keys():
    """Tries to load existing keys, or generates new ones if missing."""
    if os.path.exists("private_key.pem") and os.path.exists("jwks.json"):
        print("🔄 Loading existing keys...")
        with open("private_key.pem", "rb") as f:
            private_pem = f.read()
        with open("jwks.json", "r") as f:
            jwks = json.load(f)
        kid = jwks["keys"][0]["kid"]
        alg = jwks["keys"][0].get("alg", "RS256")
        return private_pem, kid, jwks, alg
    else:
        return generate_new_keys()

def generate_client_assertion(client_id, private_pem, kid, audience, alg):
    # Header and Payload
    header = {"alg": alg, "kid": kid}
    now = int(time.time())
    payload = {
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "jti": secrets.token_hex(16),
        "iat": now,
        "exp": now + 864000  # 10 days for extensive testing
    }
    
    # Sign JWT
    assertion = jwt.encode(header, payload, private_pem)
    token_str = assertion.decode('utf-8')
    
    print("\n" + "="*50)
    print("STEP 1: AUTHLETE CONSOLE - CLIENT CONFIGURATION")
    print("="*50)
    print("1. Go to: Client Settings -> Key Management -> JWK Set")
    print("2. REPLACE with this JSON:")
    with open("jwks.json", "r") as f:
        print("\n" + f.read())
    print(f"\n3. In 'Tokens and Claims' section, ensure 'Token Endpoint Auth Signing Alg' matches: {alg}")
    
    print("\n" + "="*50)
    print("STEP 2: AUTHLETE CONSOLE - SERVICE CONFIGURATION (FIX A405201)")
    print("="*50)
    print("The A405201 error means your SERVICE (not client) needs a signing key.")
    print(f"1. Go to: Service Settings -> JWK Set (at the service level)")
    print(f"2. Ensure there is an RSA key there. If not, click 'Generate fresh keys'.")
    print(f"3. Make sure the Service key supports the algorithm: {alg}")
    
    print("\n" + "="*50)
    print("STEP 3: TEST CLIENT ASSERTION (JWT)")
    print("="*50)
    print("Copy this value into the 'Client Assertion' field:")
    print("\n" + token_str)
    print("\n" + "="*50)

if __name__ == "__main__":
    # 0. Algorithm Choice
    print("Algorithms: RS256 (standard) or PS256 (required for FAPI)")
    alg = input("Choose algorithm [RS256]: ").upper() or "RS256"
    
    # 1. Fresh generation?
    choice = input("Generate fresh keys? (y/N): ").lower()
    if choice == 'y' or not (os.path.exists("private_key.pem")):
        private_pem, kid, jwks, alg = generate_new_keys(alg)
    else:
        private_pem, kid, jwks, alg = get_keys()
    
    # 2. Client ID
    client_id = input("\nEnter your Client ID [3210840066]: ") or "3210840066"
    
    # 3. Audience
    audience = input("Enter Audience [https://authlete.com]: ") or "https://authlete.com"
    
    # 4. Generate
    generate_client_assertion(client_id, private_pem, kid, audience, alg)
