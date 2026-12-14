"""Run the Python s7commplus emulator for the Java integration tests.

Prints the port on the first line and the PEM certificate path (or "-") on the
second, then serves until stdin closes. DB1 holds the bytes 0..15, DB7 four zero
bytes, DB3 256 bytes counting up modulo 256.

usage: emulator.py [--version 1|2|3] [--max-pdu N] [--tls] [--device S]
                   [--protection-level N] [--password P] [--username U]
"""

import argparse
import datetime
import ipaddress
import os
import sys
import tempfile

from s7commplus.protocol import ProtocolVersion
from s7commplus.server import S7CommPlusServer


def certificate(directory: str) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, "cert.pem")
    key_path = os.path.join(directory, "key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", type=int, default=1)
    parser.add_argument("--max-pdu", type=int)
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--device")
    parser.add_argument("--protection-level", type=int)
    parser.add_argument("--password")
    parser.add_argument("--username", default="")
    args = parser.parse_args()

    options: dict[str, object] = {"protocol_version": ProtocolVersion(args.version), "max_response_pdu": args.max_pdu}
    if args.device is not None:
        options["device_string"] = args.device
    if args.protection_level is not None:
        options["protection_level"] = args.protection_level
    if args.password is not None:
        options["password"] = args.password
        options["username"] = args.username
    server = S7CommPlusServer(**options)  # type: ignore[arg-type]
    server.register_raw_db(1, bytearray(range(16)))
    server.register_raw_db(3, bytearray(i % 256 for i in range(256)))
    server.register_raw_db(7, bytearray(4))
    with tempfile.TemporaryDirectory() as directory:
        if args.tls:
            cert_path, key_path = certificate(directory)
            server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert_path, tls_key=key_path)
        else:
            cert_path = "-"
            server.start(host="127.0.0.1", port=0)
        print(server.port, flush=True)
        print(cert_path, flush=True)
        try:
            sys.stdin.read()
        finally:
            server.stop()


if __name__ == "__main__":
    main()
