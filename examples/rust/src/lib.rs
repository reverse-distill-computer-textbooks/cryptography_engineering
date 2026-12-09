//! Public test fixtures only; use a maintained protocol stack for deployments.
use hkdf::{Hkdf, InvalidLength};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub fn verify_sha256(key: &[u8], payload: &[u8], tag: &[u8]) -> bool {
    if tag.len() != 32 {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        return false;
    };
    mac.update(payload);
    mac.verify_slice(tag).is_ok()
}

pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Vec<u8>, InvalidLength> {
    if length > 255 * 32 {
        return Err(InvalidLength);
    }
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let kdf = Hkdf::<Sha256>::new(salt, ikm);
    let mut out = vec![0; length];
    kdf.expand(info, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hmac_rfc4231_case1() {
        let key = [0x0b; 20];
        let tag = hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assert!(verify_sha256(&key, b"Hi There", &tag));
        assert!(!verify_sha256(&key, b"Hi There.", &tag));
        assert!(!verify_sha256(&key, b"Hi There", &tag[..31]));
        assert!(!verify_sha256(&[0; 20], b"Hi There", &tag));
    }

    #[test]
    fn hkdf_rfc5869_cases_1_and_3() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..13).collect();
        let info: Vec<u8> = (0xf0..0xfa).collect();
        assert_eq!(
            hkdf_sha256(&ikm, &salt, &info, 42).unwrap(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
        assert_eq!(
            hkdf_sha256(&ikm, &[], &[], 42).unwrap(),
            hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
        );
    }

    #[test]
    fn hkdf_roles_and_limits() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..13).collect();
        let frame = b"metering/v1/frame-auth";
        let archive = b"metering/v1/archive-auth";
        let a = hkdf_sha256(&ikm, &salt, frame, 32).unwrap();
        assert_eq!(a, hkdf_sha256(&ikm, &salt, frame, 32).unwrap());
        assert_ne!(a, hkdf_sha256(&ikm, &salt, archive, 32).unwrap());
        for len in [0, 1, 31, 32, 33, 255 * 32] {
            assert_eq!(hkdf_sha256(&ikm, &salt, frame, len).unwrap().len(), len);
        }
        assert!(hkdf_sha256(&ikm, &salt, frame, 255 * 32 + 1).is_err());
    }
}
