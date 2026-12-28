//! Encryption at rest, access tokens and digests.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).expect("system randomness is available");
    b
}

pub fn b64url(b: &[u8]) -> String {
    B64.encode(b)
}

/// A random token of `N` bytes, base64url encoded.
pub fn random_token<const N: usize>() -> String {
    b64url(&random::<N>())
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, b).as_ref().try_into().expect("SHA-256 is 32 bytes")
}

pub fn sha256_hex(s: &str) -> String {
    sha256(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// The first 16 bytes of SHA-1, used only for legacy Things identifiers.
pub fn sha1_16(b: &[u8]) -> [u8; 16] {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, b).as_ref()[..16].try_into().expect("SHA-1 is 20 bytes")
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// The server's two secrets.
pub struct Keys {
    seal: LessSafeKey,
    jwt: hmac::Key,
}

const NONCE: usize = 12;

impl Keys {
    /// `credentials_key` is 32 bytes, base64url encoded; `jwt_secret` is any long string.
    pub fn new(credentials_key: &str, jwt_secret: &str) -> Result<Self, String> {
        let raw = B64.decode(credentials_key.trim().trim_end_matches('=')).ok().filter(|k| k.len() == 32);
        let raw = raw.ok_or("CREDENTIALS_KEY must be 32 bytes, base64url encoded")?;
        let jwt_secret = jwt_secret.trim();
        if jwt_secret.len() < 32 {
            return Err("JWT_SECRET must be at least 32 characters".into());
        }
        let key = UnboundKey::new(&AES_256_GCM, &raw).map_err(|_| "CREDENTIALS_KEY is not usable")?;
        Ok(Self { seal: LessSafeKey::new(key), jwt: hmac::Key::new(hmac::HMAC_SHA256, jwt_secret.as_bytes()) })
    }

    /// AES-256-GCM as nonce || ciphertext. `context` is authenticated, so a
    /// sealed value only opens where it was meant to be read.
    pub fn seal(&self, context: &str, mut data: Vec<u8>) -> Vec<u8> {
        let nonce: [u8; NONCE] = random();
        self.seal
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(context.as_bytes()), &mut data)
            .expect("data is far below the AES-GCM size limit");
        let mut out = Vec::with_capacity(NONCE + data.len());
        out.extend_from_slice(&nonce);
        out.append(&mut data);
        out
    }

    pub fn open(&self, context: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        let (nonce, ct) = sealed.split_at_checked(NONCE)?;
        let mut buf = ct.to_vec();
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let n = self.seal.open_in_place(nonce, Aad::from(context.as_bytes()), &mut buf).ok()?.len();
        buf.truncate(n);
        Some(buf)
    }

    /// An HS256 access token for `email`, issued by and meant only for this server.
    pub fn access_token(&self, base: &str, email: &str, scope: &str, now: i64, ttl: i64) -> String {
        let claims = json!({ "aud": format!("{base}/mcp"), "exp": now + ttl, "iat": now, "iss": base, "scope": scope, "sub": email });
        let input = format!("{}.{}", b64url(br#"{"alg":"HS256","typ":"JWT"}"#), b64url(claims.to_string().as_bytes()));
        let sig = hmac::sign(&self.jwt, input.as_bytes());
        format!("{input}.{}", b64url(sig.as_ref()))
    }

    /// The account email of a valid access token.
    pub fn verify_access_token(&self, base: &str, token: &str, now: i64) -> Option<String> {
        let (input, sig) = token.rsplit_once('.')?;
        hmac::verify(&self.jwt, input.as_bytes(), &B64.decode(sig).ok()?).ok()?;
        let claims: Value = serde_json::from_slice(&B64.decode(input.split_once('.')?.1).ok()?).ok()?;
        let s = |k: &str| claims.get(k).and_then(Value::as_str);
        let current = now <= claims.get("exp").and_then(Value::as_i64)?;
        let ours = s("iss") == Some(base) && s("aud").and_then(|a| a.strip_suffix("/mcp")) == Some(base);
        s("sub").filter(|sub| current && ours && !sub.is_empty()).map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::new(&b64url(&[7; 32]), &"s".repeat(40)).unwrap()
    }

    #[test]
    fn sealed_values_open_only_in_their_context() {
        let k = keys();
        let sealed = k.seal("a/1", b"secret".to_vec());
        assert_eq!(k.open("a/1", &sealed).unwrap(), b"secret");
        assert!(k.open("a/2", &sealed).is_none());
        assert!(k.open("a/1", &sealed[..10]).is_none());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(k.open("a/1", &bad).is_none());
        assert_ne!(sealed, k.seal("a/1", b"secret".to_vec()));
    }

    #[test]
    fn access_tokens() {
        let k = keys();
        let t = k.access_token("https://x", "a@b.c", "s", 1000, 60);
        assert_eq!(k.verify_access_token("https://x", &t, 1060).unwrap(), "a@b.c");
        assert!(k.verify_access_token("https://x", &t, 1061).is_none());
        assert!(k.verify_access_token("https://y", &t, 1000).is_none());
        assert!(k.verify_access_token("https://x", &format!("{t}A"), 1000).is_none());
        let other = Keys::new(&b64url(&[7; 32]), &"t".repeat(40)).unwrap();
        assert!(other.verify_access_token("https://x", &t, 1000).is_none());
        assert!(k.verify_access_token("https://x", "a.b", 1000).is_none());
    }

    #[test]
    fn weak_secrets_are_refused() {
        assert!(Keys::new("abc", &"s".repeat(40)).is_err());
        assert!(Keys::new(&b64url(&[7; 32]), "short").is_err());
    }
}
