//! RFC 4231 section 4.2 vectors for the SHA-2 / HMAC dependency upgrade.
//! https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2

#![cfg(any(feature = "rust_crypto", feature = "aws_lc_rs"))]

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, crypto::CryptoProvider};

fn check_vectors(provider: &CryptoProvider) {
    for (algorithm, expected) in [
        (
            Algorithm::HS256,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            Algorithm::HS384,
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        ),
        (
            Algorithm::HS512,
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
    ] {
        let expected: Vec<u8> = expected
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let key = [0x0b; 20];
        let signer =
            (provider.signer_factory)(&algorithm, &EncodingKey::from_secret(&key)).unwrap();
        let verifier =
            (provider.verifier_factory)(&algorithm, &DecodingKey::from_secret(&key)).unwrap();
        // Reusing a provider must not retain message state, including after errors.
        for _ in 0..2 {
            assert_eq!(signer.try_sign(b"Hi There").unwrap(), expected);
            verifier.verify(b"Hi There", &expected).unwrap();
            assert!(verifier.verify(b"tampered", &expected).is_err());
            let mut corrupted = expected.clone();
            corrupted[0] ^= 1;
            assert!(verifier.verify(b"Hi There", &corrupted).is_err());
            assert!(
                verifier
                    .verify(b"Hi There", &expected[..expected.len() - 1].to_vec())
                    .is_err()
            );
            assert_ne!(signer.try_sign(b"another message").unwrap(), expected);
        }
    }
}

#[cfg(feature = "rust_crypto")]
#[test]
fn rust_crypto_sha2_vectors_and_reused_providers() {
    check_vectors(&jsonwebtoken::crypto::rust_crypto::DEFAULT_PROVIDER);
}

#[cfg(feature = "aws_lc_rs")]
#[test]
fn aws_lc_sha2_vectors_and_reused_providers() {
    check_vectors(&jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER);
}
