from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from Crypto.Cipher import AES, DES, ARC4, PKCS1_OAEP
from Crypto.PublicKey import RSA, DSA
from Crypto.Signature import DSS
from Crypto.Hash import SHA256
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import base64
import os

app = Flask(__name__, static_folder='static')
CORS(app)

# Helper to encode/decode bytes for JSON
def to_b64(data):
    return base64.b64encode(data).decode('utf-8')

def from_b64(data):
    return base64.b64decode(data.encode('utf-8'))

@app.route('/')
def index():
    return send_from_directory('static', 'index.html')

@app.route('/<path:path>')
def static_files(path):
    return send_from_directory('static', path)

# --- Symmetric Algorithms ---

@app.route('/api/symmetric/encrypt', methods=['POST'])
def sym_encrypt():
    data = request.json
    algo = data.get('algo')
    key_str = data.get('key')
    plaintext = data.get('plaintext')

    try:
        key = key_str.encode('utf-8')
        pt = plaintext.encode('utf-8')
        
        if algo == 'AES':
            # AES requires 16, 24, or 32 byte keys. We'll pad or truncate for demo simplicity if needed, 
            # but better to enforce or hash the key. Let's hash key to 32 bytes (AES-256).
            key_hash = SHA256.new(key).digest()
            cipher = AES.new(key_hash, AES.MODE_CBC)
            ct_bytes = cipher.encrypt(pad(pt, AES.block_size))
            iv = to_b64(cipher.iv)
            ct = to_b64(ct_bytes)
            return jsonify({'ciphertext': ct, 'iv': iv})

        elif algo == 'DES':
            # DES requires 8 byte key.
            key_hash = SHA256.new(key).digest()[:8]
            cipher = DES.new(key_hash, DES.MODE_CBC)
            ct_bytes = cipher.encrypt(pad(pt, DES.block_size))
            iv = to_b64(cipher.iv)
            ct = to_b64(ct_bytes)
            return jsonify({'ciphertext': ct, 'iv': iv})

        elif algo == 'RC4':
            # RC4 variable key length
            cipher = ARC4.new(key)
            ct_bytes = cipher.encrypt(pt)
            ct = to_b64(ct_bytes)
            return jsonify({'ciphertext': ct})

        else:
            return jsonify({'error': 'Unknown algorithm'}), 400

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/symmetric/decrypt', methods=['POST'])
def sym_decrypt():
    data = request.json
    algo = data.get('algo')
    key_str = data.get('key')
    ciphertext = data.get('ciphertext')
    iv_str = data.get('iv') # Optional for RC4

    try:
        key = key_str.encode('utf-8')
        ct = from_b64(ciphertext)
        
        if algo == 'AES':
            key_hash = SHA256.new(key).digest()
            iv = from_b64(iv_str)
            cipher = AES.new(key_hash, AES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ct), AES.block_size)
            return jsonify({'plaintext': pt.decode('utf-8')})

        elif algo == 'DES':
            key_hash = SHA256.new(key).digest()[:8]
            iv = from_b64(iv_str)
            cipher = DES.new(key_hash, DES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ct), DES.block_size)
            return jsonify({'plaintext': pt.decode('utf-8')})

        elif algo == 'RC4':
            cipher = ARC4.new(key)
            pt = cipher.decrypt(ct)
            return jsonify({'plaintext': pt.decode('utf-8')})

        else:
            return jsonify({'error': 'Unknown algorithm'}), 400

    except Exception as e:
        return jsonify({'error': str(e)}), 500

# --- Asymmetric Algorithms ---

@app.route('/api/asymmetric/rsa/keygen', methods=['POST'])
def rsa_keygen():
    try:
        key = RSA.generate(2048)
        private_key = key.export_key().decode('utf-8')
        public_key = key.publickey().export_key().decode('utf-8')
        return jsonify({'publicKey': public_key, 'privateKey': private_key})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/asymmetric/rsa/encrypt', methods=['POST'])
def rsa_encrypt():
    data = request.json
    pub_key_str = data.get('publicKey')
    plaintext = data.get('plaintext')
    try:
        recipient_key = RSA.import_key(pub_key_str)
        cipher_rsa = PKCS1_OAEP.new(recipient_key)
        ct = cipher_rsa.encrypt(plaintext.encode('utf-8'))
        return jsonify({'ciphertext': to_b64(ct)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/asymmetric/rsa/decrypt', methods=['POST'])
def rsa_decrypt():
    data = request.json
    priv_key_str = data.get('privateKey')
    ciphertext = data.get('ciphertext')
    try:
        private_key = RSA.import_key(priv_key_str)
        cipher_rsa = PKCS1_OAEP.new(private_key)
        pt = cipher_rsa.decrypt(from_b64(ciphertext))
        return jsonify({'plaintext': pt.decode('utf-8')})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/asymmetric/dsa/keygen', methods=['POST'])
def dsa_keygen():
    try:
        key = DSA.generate(2048)
        private_key = key.export_key().decode('utf-8')
        public_key = key.publickey().export_key().decode('utf-8')
        return jsonify({'publicKey': public_key, 'privateKey': private_key})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/asymmetric/dsa/sign', methods=['POST'])
def dsa_sign():
    data = request.json
    priv_key_str = data.get('privateKey')
    plaintext = data.get('plaintext')
    try:
        key = DSA.import_key(priv_key_str)
        h = SHA256.new(plaintext.encode('utf-8'))
        signer = DSS.new(key, 'fips-186-3')
        signature = signer.sign(h)
        return jsonify({'signature': to_b64(signature)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/asymmetric/dsa/verify', methods=['POST'])
def dsa_verify():
    data = request.json
    pub_key_str = data.get('publicKey')
    plaintext = data.get('plaintext')
    signature = data.get('signature')
    try:
        key = DSA.import_key(pub_key_str)
        h = SHA256.new(plaintext.encode('utf-8'))
        verifier = DSS.new(key, 'fips-186-3')
        try:
            verifier.verify(h, from_b64(signature))
            return jsonify({'valid': True})
        except ValueError:
            return jsonify({'valid': False})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Diffie-Hellman Simulation
# Since standard DH is key exchange, we'll simulate it by generating parameters and keys.
# For simplicity, we'll use a fixed large prime or generate small ones for demo, 
# but pycryptodome doesn't have a high-level DH module like RSA.
# We'll implement a simple integer-based DH for demonstration.

@app.route('/api/asymmetric/dh/params', methods=['GET'])
def dh_params():
    # Return a fixed prime and generator for the demo
    # RFC 3526 Group 5 (1536-bit) is too big for simple demo math if we did it manually in JS, 
    # but here we can just return some safe demo values or handle it server side.
    # We'll just do server-side simulation.
    return jsonify({
        'p': 'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF',
        'g': '2'
    })

@app.route('/api/asymmetric/dh/calculate', methods=['POST'])
def dh_calculate():
    # Calculate public key: A = g^a mod p
    # or shared secret: s = B^a mod p
    data = request.json
    base = int(data.get('base'), 16)
    exponent = int(data.get('exponent'), 16)
    modulus = int(data.get('modulus'), 16)
    
    result = pow(base, exponent, modulus)
    return jsonify({'result': hex(result)[2:].upper()})

if __name__ == '__main__':
    app.run(debug=True, port=5000)
