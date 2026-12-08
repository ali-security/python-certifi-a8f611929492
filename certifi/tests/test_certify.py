import base64
import hashlib
import os
import unittest

import certifi

# SHA-256 fingerprints of the distrusted e-Tugra roots (CVE-2023-37920).
ETUGRA_ROOT_FINGERPRINTS = {
    # E-Tugra Certification Authority
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c",
    # E-Tugra Global Root CA RSA v3
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2",
    # E-Tugra Global Root CA ECC v3
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13",
}

# SHA-256 fingerprints of the distrusted GLOBALTRUST roots (CVE-2024-39689).
GLOBALTRUST_ROOT_FINGERPRINTS = {
    # GLOBALTRUST 2020
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
}

# SHA-256 fingerprints of the removed emSign roots (CVE-2026-144304).
EMSIGN_ROOT_FINGERPRINTS = {
    # emSign ECC Root CA - G3
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}


def _root_fingerprints(content: str) -> set:
    fingerprints = set()
    for block in content.split("-----BEGIN CERTIFICATE-----")[1:]:
        pem = block.split("-----END CERTIFICATE-----")[0]
        der = base64.b64decode("".join(pem.split()))
        fingerprints.add(hashlib.sha256(der).hexdigest())
    return fingerprints


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_etugra_roots_removed(self) -> None:
        content = certifi.contents()
        fingerprints = _root_fingerprints(content)
        assert len(fingerprints) > 100
        assert not fingerprints & ETUGRA_ROOT_FINGERPRINTS
        assert "E-Tugra" not in content

    def test_globaltrust_roots_removed(self) -> None:
        content = certifi.contents()
        fingerprints = _root_fingerprints(content)
        assert len(fingerprints) > 100
        assert not fingerprints & GLOBALTRUST_ROOT_FINGERPRINTS
        assert "GLOBALTRUST" not in content
        assert "e-commerce monitoring GmbH" not in content

    def test_emsign_ecc_g3_root_removed(self) -> None:
        content = certifi.contents()
        fingerprints = _root_fingerprints(content)
        assert len(fingerprints) > 100
        assert not fingerprints & EMSIGN_ROOT_FINGERPRINTS
        assert "emSign ECC Root CA - G3" not in content
