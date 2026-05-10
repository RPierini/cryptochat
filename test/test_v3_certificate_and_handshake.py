import base64
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


ROOT = os.path.dirname(os.path.dirname(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import server  # noqa: E402


def export_public_key_b64(public_key) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der).decode()


def validate_certificate(cert: dict) -> None:
    payload = {
        "username": cert["username"],
        "public_key_rsa": cert["public_key_rsa"],
        "public_key_ecdsa": cert["public_key_ecdsa"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    digest_hex = server.hashlib.sha256(canonical).hexdigest()

    assert cert["hash_sha256"] == digest_hex, "hash_sha256 do certificado não bate com o payload"

    ca_public_key = server._ca_public_key
    sig_raw = base64.b64decode(cert["ca_signature"])
    assert len(sig_raw) == 64, "assinatura ECDSA esperada em formato raw r||s (64 bytes)"
    r = int.from_bytes(sig_raw[:32], "big")
    s = int.from_bytes(sig_raw[32:], "big")
    sig_der = encode_dss_signature(r, s)

    ca_public_key.verify(
        sig_der,
        digest_hex.encode(),
        ec.ECDSA(hashes.SHA256()),
    )


def simulate_handshake(sender_cert, sender_rsa_private, receiver_cert, receiver_rsa_private):
    sender_rsa_public = serialization.load_der_public_key(base64.b64decode(sender_cert["public_key_rsa"]))
    receiver_rsa_public = serialization.load_der_public_key(base64.b64decode(receiver_cert["public_key_rsa"]))

    challenge = os.urandom(32)

    auth_reply_ciphertext = sender_rsa_public.encrypt(
        challenge,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    recovered = sender_rsa_private.decrypt(
        auth_reply_ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    assert recovered == challenge, "remetente não conseguiu decifrar o desafio"

    challenge_reply_ciphertext = receiver_rsa_public.encrypt(
        recovered,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    receiver_recovered = receiver_rsa_private.decrypt(
        challenge_reply_ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    assert receiver_recovered == challenge, "destinatário não validou corretamente o challenge_reply"


def main():
    alice_rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    alice_ecdsa_private = ec.generate_private_key(ec.SECP256R1())
    bob_rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    bob_ecdsa_private = ec.generate_private_key(ec.SECP256R1())

    alice_cert = server.issue_certificate(
        "alice@1001",
        export_public_key_b64(alice_rsa_private.public_key()),
        export_public_key_b64(alice_ecdsa_private.public_key()),
    )
    bob_cert = server.issue_certificate(
        "bob@1002",
        export_public_key_b64(bob_rsa_private.public_key()),
        export_public_key_b64(bob_ecdsa_private.public_key()),
    )

    validate_certificate(alice_cert)
    validate_certificate(bob_cert)
    simulate_handshake(alice_cert, alice_rsa_private, bob_cert, bob_rsa_private)

    print("OK: certificados emitidos/validados e handshake V3 simulados com sucesso")


if __name__ == "__main__":
    main()