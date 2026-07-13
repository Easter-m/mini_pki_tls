import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding
import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding


from cryptography.hazmat.primitives.asymmetric import rsa


def generate_key_pair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

def create_root_ca():
    private_key, public_key = generate_key_pair()

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "KE"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mini PKI Root CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Mini PKI Root CA"),
    ])

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )

    return private_key, cert

def issue_certificate(common_name, ca_private_key, ca_cert):
    private_key, public_key = generate_key_pair()

    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "KE"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mini PKI"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .sign(ca_private_key, hashes.SHA256())
    )

    return private_key, cert

def save_key(key, path):
    with open(path, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))

def validate_certificate(cert, ca_cert):
    # Check 1: Is the certificate currently within its valid date range?
    now = datetime.datetime.now(datetime.timezone.utc)
    if now < cert.not_valid_before_utc:
        return False, "Certificate is not yet valid."
    if now > cert.not_valid_after_utc:
        return False, "Certificate has expired."

    # Check 2: Was it actually signed by this CA?
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except InvalidSignature:
        return False, "Signature verification failed - not signed by this CA."

    return True, "Certificate is valid and trusted."

def generate_aes_key():
    return os.urandom(32)  # 256-bit key


def encrypt_message(message, key):
    iv = os.urandom(16)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()

    padder = sym_padding.PKCS7(128).padder()
    padded_data = padder.update(message.encode()) + padder.finalize()

    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return base64.b64encode(iv).decode(), base64.b64encode(ciphertext).decode()


def decrypt_message(iv_b64, ciphertext_b64, key):
    iv = base64.b64decode(iv_b64)
    ciphertext = base64.b64decode(ciphertext_b64)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()

    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()

    return data.decode()

def save_cert(cert, path):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

if __name__ == "__main__":
    ca_key, ca_cert = create_root_ca()

    save_key(ca_key, "certs/ca_key.pem")
    save_cert(ca_cert, "certs/ca_cert.pem")

    print("CA certificate created and saved successfully!")
    print("Subject:", ca_cert.subject)
    print("Issuer:", ca_cert.issuer)
    print("Valid until:", ca_cert.not_valid_after_utc)

    server_key, server_cert = issue_certificate("localhost", ca_key, ca_cert)

    save_key(server_key, "certs/server_key.pem")
    save_cert(server_cert, "certs/server_cert.pem")

    print()
    print("Server certificate issued and saved successfully!")
    print("Subject:", server_cert.subject)
    print("Issuer:", server_cert.issuer)

    print()
    is_valid, message = validate_certificate(server_cert, ca_cert)
    print("Validation result:", is_valid)
    print("Message:", message)
    print()
    print("---- Testing rejection of an untrusted certificate ----")

    fake_ca_key, fake_ca_cert = create_root_ca()

    is_valid, message = validate_certificate(server_cert, fake_ca_cert)
    print("Validation result:", is_valid)
    print("Message:", message)

    print()
    print("---- Testing AES encryption ----")

    aes_key = generate_aes_key()
    message = "Hello Lecturer"

    iv, ciphertext = encrypt_message(message, aes_key)
    print("Original message:", message)
    print("Ciphertext (base64):", ciphertext)

    decrypted = decrypt_message(iv, ciphertext, aes_key)
    print("Decrypted message:", decrypted)