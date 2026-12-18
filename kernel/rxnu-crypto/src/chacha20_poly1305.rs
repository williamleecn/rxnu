//! RFC 8439 `ChaCha20` Stream Cipher, `Poly1305` MAC & `ChaCha20-Poly1305` IETF AEAD.

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    let mut i = 0usize;
    while i < 8 {
        let j = i * 4;
        init[4 + i] = u32::from_le_bytes([key[j], key[j + 1], key[j + 2], key[j + 3]]);
        i += 1;
    }
    init[12] = counter;
    init[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    init[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    init[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut w = init;
    let mut r = 0usize;
    while r < 10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
        r += 1;
    }

    let mut out = [0u8; 64];
    let mut k = 0usize;
    while k < 16 {
        let v = w[k].wrapping_add(init[k]).to_le_bytes();
        out[k * 4..k * 4 + 4].copy_from_slice(&v);
        k += 1;
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = initial_counter;
    let mut off = 0usize;
    while off < data.len() {
        let ks = chacha20_block(key, ctr, nonce);
        let take = (data.len() - off).min(64);
        let mut i = 0usize;
        while i < take {
            data[off + i] ^= ks[i];
            i += 1;
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

struct Poly1305State {
    r: [u64; 5],
    s: [u64; 4],
    h: [u64; 5],
    pad: [u32; 4],
}

impl Poly1305State {
    fn new(otk: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([otk[0], otk[1], otk[2], otk[3]]) as u64;
        let t1 = u32::from_le_bytes([otk[4], otk[5], otk[6], otk[7]]) as u64;
        let t2 = u32::from_le_bytes([otk[8], otk[9], otk[10], otk[11]]) as u64;
        let t3 = u32::from_le_bytes([otk[12], otk[13], otk[14], otk[15]]) as u64;

        let r0 = t0 & 0x3ffffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
        let r4 = (t3 >> 8) & 0x00fffff;

        let pad = [
            u32::from_le_bytes([otk[16], otk[17], otk[18], otk[19]]),
            u32::from_le_bytes([otk[20], otk[21], otk[22], otk[23]]),
            u32::from_le_bytes([otk[24], otk[25], otk[26], otk[27]]),
            u32::from_le_bytes([otk[28], otk[29], otk[30], otk[31]]),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad,
        }
    }

    fn process_block(&mut self, blk: &[u8; 16], hibit: u64) {
        let t0 = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]) as u64;
        let t1 = u32::from_le_bytes([blk[4], blk[5], blk[6], blk[7]]) as u64;
        let t2 = u32::from_le_bytes([blk[8], blk[9], blk[10], blk[11]]) as u64;
        let t3 = u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]) as u64;

        let h0 = self.h[0] + (t0 & 0x3ffffff);
        let h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x3ffffff);
        let h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x3ffffff);
        let h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x3ffffff);
        let h4 = self.h[4] + (t3 >> 8) + hibit;

        let r0 = self.r[0] as u128;
        let r1 = self.r[1] as u128;
        let r2 = self.r[2] as u128;
        let r3 = self.r[3] as u128;
        let r4 = self.r[4] as u128;
        let s1 = self.s[0] as u128;
        let s2 = self.s[1] as u128;
        let s3 = self.s[2] as u128;
        let s4 = self.s[3] as u128;

        let d0 = (h0 as u128) * r0
            + (h1 as u128) * s4
            + (h2 as u128) * s3
            + (h3 as u128) * s2
            + (h4 as u128) * s1;
        let mut d1 = (h0 as u128) * r1
            + (h1 as u128) * r0
            + (h2 as u128) * s4
            + (h3 as u128) * s3
            + (h4 as u128) * s2;
        let mut d2 = (h0 as u128) * r2
            + (h1 as u128) * r1
            + (h2 as u128) * r0
            + (h3 as u128) * s4
            + (h4 as u128) * s3;
        let mut d3 = (h0 as u128) * r3
            + (h1 as u128) * r2
            + (h2 as u128) * r1
            + (h3 as u128) * r0
            + (h4 as u128) * s4;
        let mut d4 = (h0 as u128) * r4
            + (h1 as u128) * r3
            + (h2 as u128) * r2
            + (h3 as u128) * r1
            + (h4 as u128) * r0;

        let mut c = (d0 >> 26) as u64;
        let mut f0 = (d0 as u64) & 0x3ffffff;
        d1 += c as u128;
        c = (d1 >> 26) as u64;
        let mut f1 = (d1 as u64) & 0x3ffffff;
        d2 += c as u128;
        c = (d2 >> 26) as u64;
        let f2 = (d2 as u64) & 0x3ffffff;
        d3 += c as u128;
        c = (d3 >> 26) as u64;
        let f3 = (d3 as u64) & 0x3ffffff;
        d4 += c as u128;
        c = (d4 >> 26) as u64;
        let f4 = (d4 as u64) & 0x3ffffff;

        f0 += c * 5;
        c = f0 >> 26;
        f0 &= 0x3ffffff;
        f1 += c;

        self.h = [f0, f1, f2, f3, f4];
    }

    fn update_padded(&mut self, data: &[u8]) {
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[off..off + 16]);
            self.process_block(&blk, 1u64 << 24);
            off += 16;
        }
        if off < data.len() {
            let mut blk = [0u8; 16];
            let rem = data.len() - off;
            blk[..rem].copy_from_slice(&data[off..]);
            self.process_block(&blk, 1u64 << 24);
        }
    }

    fn update_raw(&mut self, data: &[u8]) {
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[off..off + 16]);
            self.process_block(&blk, 1u64 << 24);
            off += 16;
        }
        if off < data.len() {
            let mut blk = [0u8; 16];
            let rem = data.len() - off;
            blk[..rem].copy_from_slice(&data[off..]);
            blk[rem] = 1;
            self.process_block(&blk, 0);
        }
    }

    fn finalize(self) -> [u8; 16] {
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x3ffffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x3ffffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x3ffffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;

        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x3ffffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x3ffffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x3ffffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x3ffffff;
        let g4 = (h4 + c).wrapping_sub(1u64 << 26);

        let mask = (g4 >> 63).wrapping_sub(1); // all-1s if h >= 2^130 - 5, else 0
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let w0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
        let w1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
        let w2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
        let w3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

        let mut f = w0 + (self.pad[0] as u64);
        let o0 = f as u32;
        f = w1 + (self.pad[1] as u64) + (f >> 32);
        let o1 = f as u32;
        f = w2 + (self.pad[2] as u64) + (f >> 32);
        let o2 = f as u32;
        f = w3 + (self.pad[3] as u64) + (f >> 32);
        let o3 = f as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&o0.to_le_bytes());
        tag[4..8].copy_from_slice(&o1.to_le_bytes());
        tag[8..12].copy_from_slice(&o2.to_le_bytes());
        tag[12..16].copy_from_slice(&o3.to_le_bytes());
        tag
    }
}

pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut st = Poly1305State::new(otk);
    st.update_raw(msg);
    st.finalize()
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);

    let mut poly = Poly1305State::new(&otk);
    poly.update_padded(aad);
    poly.update_padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly.process_block(&lens, 1u64 << 24);
    poly.finalize()
}

pub fn chacha20_poly1305_encrypt_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    chacha20_xor(key, 1, nonce, buf);
    compute_aead_tag(key, nonce, aad, buf)
}

pub fn chacha20_poly1305_decrypt_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    expected_tag: &[u8; 16],
) -> bool {
    let calc = compute_aead_tag(key, nonce, aad, buf);
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 16 {
        diff |= calc[i] ^ expected_tag[i];
        i += 1;
    }
    if diff != 0 {
        return false;
    }
    chacha20_xor(key, 1, nonce, buf);
    true
}
