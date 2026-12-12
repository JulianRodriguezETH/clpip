"""Genera claves y un token de ejemplo para los demos, en /tmp.

Crea: /tmp/jwtdemo_priv.pem, /tmp/jwtdemo_pub.pem, /tmp/jwtdemo_sample.txt
El token de ejemplo es un RS256 valido firmado con esa clave.
"""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
priv = key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
)
pub = key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)
open("/tmp/jwtdemo_priv.pem", "wb").write(priv)
open("/tmp/jwtdemo_pub.pem", "wb").write(pub)

import jwt  # pyjwt, solo para fabricar el token valido de ejemplo

token = jwt.encode({"sub": "julian", "role": "user"}, priv, algorithm="RS256")
open("/tmp/jwtdemo_sample.txt", "w").write(token)
print("Listo: /tmp/jwtdemo_priv.pem, /tmp/jwtdemo_pub.pem, /tmp/jwtdemo_sample.txt")
