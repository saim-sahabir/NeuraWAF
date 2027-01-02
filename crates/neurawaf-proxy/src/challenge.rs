use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{header, HeaderMap};
use neurawaf_core::config::ChallengeConfig;
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const CLEARANCE_COOKIE_NAME: &str = "neurawaf_clearance";
const CHALLENGE_TTL_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct IssuedChallenge {
    pub token: String,
    pub difficulty_bits: u8,
    pub expires_at: u64,
}

/// Stateless cryptographic SHA-256 Proof-of-Work challenge & IP-bound clearance manager.
///
/// Issues HMAC-SHA256 signed challenge tokens so bot floods cannot exhaust server memory,
/// verifies client solutions in constant time, and issues `HttpOnly` clearance cookies
/// bound to the solver's client IP address.
pub struct ChallengeManager {
    secret: [u8; 32],
    secure_cookie: bool,
    config: RwLock<ChallengeConfig>,
}

impl ChallengeManager {
    pub fn new(config: ChallengeConfig, secure_cookie: bool) -> Self {
        let mut secret = [0u8; 32];
        let u1 = Uuid::new_v4();
        let u2 = Uuid::new_v4();
        secret[..16].copy_from_slice(u1.as_bytes());
        secret[16..].copy_from_slice(u2.as_bytes());
        Self {
            secret,
            secure_cookie,
            config: RwLock::new(config),
        }
    }

    pub fn config(&self) -> ChallengeConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn update_config(&self, next: ChallengeConfig) -> Result<ChallengeConfig, String> {
        next.validate().map_err(|e| e.to_string())?;
        if let Ok(mut guard) = self.config.write() {
            *guard = next.clone();
        }
        Ok(next)
    }

    pub fn issue_challenge(&self, client_ip: IpAddr) -> IssuedChallenge {
        let cfg = self.config();
        let nonce = Uuid::new_v4().simple().to_string();
        let expires_at = unix_now_secs() + CHALLENGE_TTL_SECS;
        let difficulty_bits = cfg.difficulty_bits;
        let signing_input = format!("pow|{nonce}|{client_ip}|{expires_at}|{difficulty_bits}");
        let mac = hmac_sha256(&self.secret, signing_input.as_bytes());
        let token = format!(
            "{nonce}.{expires_at}.{difficulty_bits}.{}",
            hex_encode(&mac)
        );
        IssuedChallenge {
            token,
            difficulty_bits,
            expires_at,
        }
    }

    /// Verifies a Proof-of-Work `solution` for `token` bound to `client_ip`.
    /// Returns the signed clearance cookie value on success.
    pub fn verify_solution(
        &self,
        client_ip: IpAddr,
        token: &str,
        solution: &str,
    ) -> Result<String, &'static str> {
        if solution.is_empty() || solution.len() > 64 {
            return Err("invalid solution format");
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 4 {
            return Err("malformed challenge token");
        }
        let (nonce, exp_str, diff_str, mac_hex) = (parts[0], parts[1], parts[2], parts[3]);
        let expires_at: u64 = exp_str.parse().map_err(|_| "invalid challenge expiry")?;
        let difficulty_bits: u8 = diff_str
            .parse()
            .map_err(|_| "invalid challenge difficulty")?;

        if unix_now_secs() > expires_at {
            return Err("challenge expired");
        }
        if !(4..=24).contains(&difficulty_bits) {
            return Err("invalid challenge difficulty");
        }

        let signing_input = format!("pow|{nonce}|{client_ip}|{expires_at}|{difficulty_bits}");
        let expected_mac = hmac_sha256(&self.secret, signing_input.as_bytes());
        let provided_mac = hex_decode_32(mac_hex).ok_or("invalid challenge signature")?;
        if expected_mac.ct_eq(&provided_mac).unwrap_u8() != 1 {
            return Err("challenge signature mismatch");
        }

        // Verify SHA-256("{token}:{solution}") has >= difficulty_bits leading zero bits.
        let hash_input = format!("{token}:{solution}");
        let digest = sha256(hash_input.as_bytes());
        if leading_zero_bits(&digest) < difficulty_bits as u32 {
            return Err("proof-of-work hash does not meet required difficulty");
        }

        let cfg = self.config();
        let clearance_exp = unix_now_secs() + cfg.cookie_ttl_secs;
        let clearance_input = format!("clearance|{client_ip}|{clearance_exp}");
        let clearance_mac = hmac_sha256(&self.secret, clearance_input.as_bytes());
        Ok(format!("{clearance_exp}.{}", hex_encode(&clearance_mac)))
    }

    pub fn build_clearance_cookie(&self, cookie_value: &str) -> String {
        let cfg = self.config();
        let mut cookie = format!(
            "{CLEARANCE_COOKIE_NAME}={cookie_value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
            cfg.cookie_ttl_secs
        );
        if self.secure_cookie {
            cookie.push_str("; Secure");
        }
        cookie
    }

    /// Returns `true` if the request carries a valid, non-expired clearance cookie bound to `client_ip`.
    pub fn has_valid_clearance(&self, headers: &HeaderMap, client_ip: IpAddr) -> bool {
        let Some(val) = extract_cookie(headers, CLEARANCE_COOKIE_NAME) else {
            return false;
        };
        let Some((exp_str, mac_hex)) = val.split_once('.') else {
            return false;
        };
        let Ok(expires_at) = exp_str.parse::<u64>() else {
            return false;
        };
        if unix_now_secs() > expires_at {
            return false;
        }
        let Some(provided_mac) = hex_decode_32(mac_hex) else {
            return false;
        };
        let clearance_input = format!("clearance|{client_ip}|{expires_at}");
        let expected_mac = hmac_sha256(&self.secret, clearance_input.as_bytes());
        expected_mac.ct_eq(&provided_mac).unwrap_u8() == 1
    }

    /// Renders a self-contained HTML + WebCrypto SHA-256 Proof-of-Work verification page.
    pub fn render_challenge_html(
        &self,
        challenge: &IssuedChallenge,
        redirect_path: &str,
        request_id: &str,
    ) -> String {
        // Prevent open-redirect: only allow relative same-origin paths starting with a single '/'.
        let safe_redirect = if redirect_path.starts_with('/') && !redirect_path.starts_with("//") {
            redirect_path
        } else {
            "/"
        };
        let token_json = serde_json::to_string(&challenge.token).unwrap_or_else(|_| "\"\"".into());
        let redirect_json = serde_json::to_string(safe_redirect).unwrap_or_else(|_| "\"/\"".into());
        let req_id_escaped = html_escape(request_id);

        format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NeuraWAF — Verifying Your Browser</title>
  <style>
    :root {{ color-scheme: light; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
      background: #F4F6F8; color: #0F172A;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    .card {{
      width: 100%; max-width: 440px; background: #FFFFFF; border: 1px solid #E2E8F0;
      border-radius: 12px; padding: 28px; box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
    }}
    .badge {{
      display: inline-block; font-size: 11px; font-weight: 600; letter-spacing: 0.04em;
      text-transform: uppercase; color: #0F766E; background: #F0FDFA;
      border: 1px solid #CCFBF1; border-radius: 999px; padding: 3px 10px; margin-bottom: 12px;
    }}
    h1 {{ margin: 0 0 8px; font-size: 19px; font-weight: 600; letter-spacing: -0.02em; }}
    p {{ margin: 0 0 18px; font-size: 13.5px; color: #475569; line-height: 1.55; }}
    .progress-track {{
      height: 6px; width: 100%; background: #E2E8F0; border-radius: 999px; overflow: hidden;
      margin-bottom: 14px;
    }}
    .progress-bar {{
      height: 100%; width: 32%; background: #0F766E; border-radius: 999px;
      transition: width 180ms ease;
    }}
    .status {{ font-size: 12.5px; color: #334155; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .meta {{ margin-top: 18px; padding-top: 14px; border-top: 1px solid #E2E8F0; font-size: 11.5px; color: #64748B; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  </style>
</head>
<body>
  <main class="card" data-neurawaf-challenge="pow">
    <span class="badge">NeuraWAF Browser Check</span>
    <h1>Checking your browser before continuing</h1>
    <p>Automated traffic verification is active. Your browser is completing a brief cryptographic proof-of-work check and will redirect automatically.</p>
    <div class="progress-track"><div class="progress-bar" id="bar"></div></div>
    <div class="status" id="status">Computing SHA-256 proof-of-work ({diff} bits)…</div>
    <div class="meta">Request ID: {req_id_escaped}</div>
  </main>
  <script>
    (async () => {{
      const token = {token_json};
      const difficulty = {diff};
      const redirectTo = {redirect_json};
      const statusEl = document.getElementById("status");
      const barEl = document.getElementById("bar");
      const enc = new TextEncoder();

      function leadingZeroBits(bytes) {{
        let bits = 0;
        for (let i = 0; i < bytes.length; i++) {{
          const b = bytes[i];
          if (b === 0) {{ bits += 8; continue; }}
          for (let mask = 0x80; mask > 0; mask >>= 1) {{
            if ((b & mask) === 0) bits++; else return bits;
          }}
        }}
        return bits;
      }}

      try {{
        let nonce = 0;
        while (true) {{
          const candidate = String(nonce);
          const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(token + ":" + candidate)));
          if (leadingZeroBits(digest) >= difficulty) {{
            barEl.style.width = "82%";
            statusEl.textContent = "Proof verified locally, issuing clearance…";
            const resp = await fetch("/__neurawaf/challenge/verify", {{
              method: "POST",
              credentials: "same-origin",
              headers: {{ "Content-Type": "application/json" }},
              body: JSON.stringify({{ token, solution: candidate }})
            }});
            if (resp.ok) {{
              barEl.style.width = "100%";
              statusEl.textContent = "Verified. Redirecting…";
              window.location.replace(redirectTo);
              return;
            }}
            statusEl.textContent = "Verification failed. Reloading…";
            return;
          }}
          nonce++;
        }}
      }} catch (err) {{
        statusEl.textContent = "JavaScript WebCrypto is required to continue.";
      }}
    }})();
  </script>
</body>
</html>"#,
            diff = challenge.difficulty_bits,
            token_json = token_json,
            redirect_json = redirect_json,
            req_id_escaped = req_id_escaped,
        )
    }
}

/// Solves a challenge token on the CPU (used by unit/integration tests and CLI diagnostics).
pub fn solve_pow_token(token: &str, difficulty_bits: u8) -> String {
    let mut nonce: u64 = 0;
    loop {
        let candidate = nonce.to_string();
        let digest = sha256(format!("{token}:{candidate}").as_bytes());
        if leading_zero_bits(&digest) >= difficulty_bits as u32 {
            return candidate;
        }
        nonce += 1;
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn extract_cookie<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == cookie_name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn leading_zero_bits(bytes: &[u8; 32]) -> u32 {
    let mut count = 0u32;
    for &b in bytes {
        if b == 0 {
            count += 8;
        } else {
            count += b.leading_zeros();
            break;
        }
    }
    count
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// FIPS 180-4 SHA-256 implementation (zero external dependencies).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for (i, b) in k_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn sha256_and_hmac_match_nist_rfc_test_vectors() {
        // FIPS 180-4 SHA-256("abc")
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?")
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn issues_verifies_pow_and_binds_clearance_cookie_to_ip() {
        let mgr = ChallengeManager::new(
            ChallengeConfig {
                enabled: true,
                min_score: 0.35,
                difficulty_bits: 10,
                cookie_ttl_secs: 600,
            },
            false,
        );

        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));

        let ch = mgr.issue_challenge(ip_a);
        let solution = solve_pow_token(&ch.token, ch.difficulty_bits);

        // Wrong IP rejected
        assert!(mgr.verify_solution(ip_b, &ch.token, &solution).is_err());

        // Correct IP succeeds and yields clearance cookie
        let cookie_val = mgr.verify_solution(ip_a, &ch.token, &solution).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{CLEARANCE_COOKIE_NAME}={cookie_val}")).unwrap(),
        );

        assert!(mgr.has_valid_clearance(&headers, ip_a));
        assert!(!mgr.has_valid_clearance(&headers, ip_b));
    }
}
