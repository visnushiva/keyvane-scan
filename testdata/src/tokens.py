import hashlib
from cryptography.hazmat.primitives.asymmetric import ec

key = ec.generate_private_key(ec.SECP256R1())
digest = hashlib.sha1(b"data").hexdigest()
safe = hashlib.sha256(b"data").hexdigest()
