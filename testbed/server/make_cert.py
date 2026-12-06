"""Generate a local CA + server certificate for the test bed.

Produces certs/ca.crt (install this as a system CA on the emulator),
certs/server.crt and certs/server.key.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "certs")
os.makedirs(OUT, exist_ok=True)


def write(path: str, data: bytes) -> None:
    with open(path, "wb") as fh:
        fh.write(data)
    print("wrote", path)


def main() -> None:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WebView Repro CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, key_cert_sign=True,
                          crl_sign=True, content_commitment=False,
                          key_encipherment=False, data_encipherment=False,
                          key_agreement=False, encipher_only=False,
                          decipher_only=False),
            critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "10.0.2.2")])
    san = x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.DNSName("10.0.2.2"),
        x509.IPAddress(ipaddress.ip_address("10.0.2.2")),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=825))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                       critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    write(os.path.join(OUT, "ca.key"),
          ca_key.private_bytes(serialization.Encoding.PEM,
                               serialization.PrivateFormat.TraditionalOpenSSL,
                               serialization.NoEncryption()))
    write(os.path.join(OUT, "ca.crt"), ca_cert.public_bytes(serialization.Encoding.PEM))
    write(os.path.join(OUT, "server.key"),
          srv_key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()))
    write(os.path.join(OUT, "server.crt"), srv_cert.public_bytes(serialization.Encoding.PEM))

    # Android system CA store uses <subject_hash>.0 as the file name.
    h = ca_cert.subject.public_bytes().hex()
    # subject hash must come from openssl; emit a hint instead of guessing.
    print("CA subject:", ca_cert.subject.rfc4514_string())
    print("Next: openssl x509 -inform PEM -subject_hash_old -in certs/ca.crt")


if __name__ == "__main__":
    main()
