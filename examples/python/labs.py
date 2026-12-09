"""Public vectors and test fixtures only; not a wire protocol or key store."""
import hmac
import unittest


def verify_sha256(key: bytes, payload: bytes, tag: bytes) -> bool:
    if len(tag) != 32:
        return False
    expected = hmac.digest(key, payload, "sha256")
    return hmac.compare_digest(expected, tag)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """Teaching expansion of RFC 5869 using the standard library HMAC."""
    if not 0 <= length <= 255 * 32:
        raise ValueError("invalid HKDF-SHA256 output length")
    prk = hmac.digest(salt or bytes(32), ikm, "sha256")
    result = bytearray()
    previous = b""
    for block in range(1, (length + 31) // 32 + 1):
        previous = hmac.digest(prk, previous + info + bytes([block]), "sha256")
        result.extend(previous)
    return bytes(result[:length])


class PublicFixtures(unittest.TestCase):
    def test_hmac_rfc4231_case1(self):
        key, msg = bytes([0x0b]) * 20, b"Hi There"
        tag = bytes.fromhex(
            "b0344c61d8db38535ca8afceaf0bf12b"
            "881dc200c9833da726e9376c2e32cff7"
        )
        self.assertTrue(verify_sha256(key, msg, tag))
        self.assertFalse(verify_sha256(key, msg + b".", tag))
        self.assertFalse(verify_sha256(key, msg, tag[:-1]))
        self.assertFalse(verify_sha256(bytes(20), msg, tag))

    def test_hkdf_rfc5869_cases_1_and_3(self):
        ikm = bytes([0x0b]) * 22
        self.assertEqual(
            hkdf_sha256(ikm, bytes(range(13)), bytes(range(0xf0, 0xfa)), 42).hex(),
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865",
        )
        self.assertEqual(
            hkdf_sha256(ikm, b"", b"", 42).hex(),
            "8da4e775a563c18f715f802a063c5a31"
            "b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8",
        )

    def test_hkdf_roles_and_limits(self):
        ikm, salt = bytes([0x0b]) * 22, bytes(range(13))
        frame = b"metering/v1/frame-auth"
        archive = b"metering/v1/archive-auth"
        a = hkdf_sha256(ikm, salt, frame, 32)
        self.assertEqual(a, hkdf_sha256(ikm, salt, frame, 32))
        self.assertNotEqual(a, hkdf_sha256(ikm, salt, archive, 32))
        for length in (0, 1, 31, 32, 33, 255 * 32):
            with self.subTest(length=length):
                self.assertEqual(len(hkdf_sha256(ikm, salt, frame, length)), length)
        for bad in (-1, 255 * 32 + 1):
            with self.assertRaises(ValueError):
                hkdf_sha256(ikm, salt, frame, bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
