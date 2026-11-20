"""Private test CA + broker certificate for development/test brokers (TLS everywhere).

    uv run --project server python scripts/devtls.py deploy/tls --ip 192.168.1.10

Writes ca.crt, broker.crt, broker.key into DIR (idempotent). The CA private key is used once to
sign the broker certificate and then discarded, so it can never leak; re-run on a new DIR to
rotate. The broker key is 0644 so the unprivileged mosquitto user in the container can read
it — test use only."""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _write(path: Path, data: bytes, mode: int) -> None:
    path.write_bytes(data)
    path.chmod(mode)


def ensure(out: Path, ips: list[str] = (), dns: list[str] = ()) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    if (out / "broker.crt").exists():
        return out
    now = dt.datetime.now(dt.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WDGA EAM test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
          .not_valid_after(now + dt.timedelta(days=825))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    sans: list[x509.GeneralName] = [x509.DNSName(d) for d in ("localhost", *dns)]
    sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in ("127.0.0.1", *ips)]
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wdga-eam test broker")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            # Python 3.13 / OpenSSL strict mode require key identifiers
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem, nopw = serialization.Encoding.PEM, serialization.NoEncryption()
    _write(out / "ca.crt", ca.public_bytes(pem), 0o644)
    _write(out / "broker.crt", cert.public_bytes(pem), 0o644)
    _write(out / "broker.key", key.private_bytes(pem, serialization.PrivateFormat.PKCS8, nopw), 0o644)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", type=Path)
    ap.add_argument("--ip", action="append", default=[])
    ap.add_argument("--dns", action="append", default=[])
    a = ap.parse_args()
    print("TLS material in", ensure(a.dir, a.ip, a.dns))
