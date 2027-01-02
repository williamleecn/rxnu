#![forbid(unsafe_code)]

use rxnu_crypto::{
    rsa_modexp_mont, rsa_pkcs1_v15_sha256_verify, rsa_pkcs1_v15_sha384_verify,
    rsa_pss_sha256_verify, verify_apple_chunklist_rsa2048, verify_payload_with_chunklist,
    RsaPublicKeyRef, RSA_E_65537,
};

const RSA2048_MOD_BE: &str = "c67bd9a05f5f43424979dd60a1b8aa3a082a6d337eb15c277cf8f8164f5ab18aa860657fc6603e2426d94d475bd39a33d6e10a72343b7ed729b63a62c8beb31f7f9619d86c0ee7e90e9908bd1840ce5cdee4486e520a54c92bf788f16e0be8c043799477d4d7fc26d357fd4d9fcc4ea48712cb4a1c6d15b9fe83bd48c8dc581e7efea1df6f8da1f997d9141c709564edf9a08799011a9ec3c77ff19353cefb7ef1a0424740370e946d24f67002b086cbf566ff901a460a949e480401c04c14a663d115037dd457afc6542cc0bf069a84923bb2fe50058d0c68f299fe963efe324ba79266738c4d78fd27bb05a0cb0043de58b288510ec5713ce457d192c1ae8d";
const RSA2048_PKCS1_DER: &str = "3082010a0282010100c67bd9a05f5f43424979dd60a1b8aa3a082a6d337eb15c277cf8f8164f5ab18aa860657fc6603e2426d94d475bd39a33d6e10a72343b7ed729b63a62c8beb31f7f9619d86c0ee7e90e9908bd1840ce5cdee4486e520a54c92bf788f16e0be8c043799477d4d7fc26d357fd4d9fcc4ea48712cb4a1c6d15b9fe83bd48c8dc581e7efea1df6f8da1f997d9141c709564edf9a08799011a9ec3c77ff19353cefb7ef1a0424740370e946d24f67002b086cbf566ff901a460a949e480401c04c14a663d115037dd457afc6542cc0bf069a84923bb2fe50058d0c68f299fe963efe324ba79266738c4d78fd27bb05a0cb0043de58b288510ec5713ce457d192c1ae8d0203010001";
const RSA2048_SPKI_DER: &str = "30820122300d06092a864886f70d01010105000382010f003082010a0282010100c67bd9a05f5f43424979dd60a1b8aa3a082a6d337eb15c277cf8f8164f5ab18aa860657fc6603e2426d94d475bd39a33d6e10a72343b7ed729b63a62c8beb31f7f9619d86c0ee7e90e9908bd1840ce5cdee4486e520a54c92bf788f16e0be8c043799477d4d7fc26d357fd4d9fcc4ea48712cb4a1c6d15b9fe83bd48c8dc581e7efea1df6f8da1f997d9141c709564edf9a08799011a9ec3c77ff19353cefb7ef1a0424740370e946d24f67002b086cbf566ff901a460a949e480401c04c14a663d115037dd457afc6542cc0bf069a84923bb2fe50058d0c68f299fe963efe324ba79266738c4d78fd27bb05a0cb0043de58b288510ec5713ce457d192c1ae8d0203010001";
const SIG_PKCS1_SHA256: &str = "50fcd6a4542d88d9d094c4fb512a5ee642d328d8c45ae3d11a2ce740d224c9767693830ef77caae80bcd6248e65d37f5ac17ce2944edcbb49e0c368422422aec1fa80973a8ea931f89e65e993d39a6311d8722032750179bb6f986cad7676cde8f83b89dedad87952b2357e95b0cce39b4b27909eeb8769dbe94c6d07a2666a990bc7cf400226f5a84b1f68432f12b89992aabca468d720c6ece3335d59abebe79f95b9d651fc117465ee74ffc7fbdde930e67b930ee09b44c02d6edb5d9f40e1b3baab0054dcf80664ce87a7c8637129123f1f2e8da10803add89ef620bd0fff04c6069d46962be6b90409eca2c8f6b8b0f89660d9b781a5ab97d0e980b8081";
const SIG_PKCS1_SHA384: &str = "1a7cc54dff4887ce16c68443b3f4251fdbb0b8b79afb17da28e4a94c97d1f530469e4a1d2832994b3112335142eb4fc3f57f8e9d5db607f9804fdaecd928a00e6b79269b530d3e6c2b3427499bb8fddf9ca8d466d7952f34aeacee5a31ab1e383d1ed523ebb8d206b17eee2b02b603fb086e740a448ecf5d7755b23a3a1cd16fda94320351ca9a61981b5e1f19ae76fc72e4e57ee9e8f8a1a7f3a624d5f29cf97bec382089e5819de816c4807caeeba5ce7e9c7c7d196319cedec33dc20c52d9b0544ce1afe5b763d3b760cfd1db34319f253141915d2b35d5864610ebabeafb488d3812e57c2ad6c683fc6918574ee0d958f2528d02c8e6199faa16f29bcfea";
const SIG_PSS_SHA256: &str = "bee519ee2e98e4c5a473ac5b33752a9bf8384e60664c567534582f09351822e1a250156702546bef43c3be2ff32096c692f6b4d9357cca57ba328dd0bfc029057fc321b9a942e73c2973dcb1df2036c120acbb739d53f2bd7121435745ee71d2fc62411edb3b36da45e8c72d8cb819d60fac587394f170628c6ba9725fb562e394a83513379ce1a0e6fded75b80bbc5a638a4fe2c6d6193df3321afe5b5abf968f62cb8adca7993ab7e86d46a9fd6ae4fffbc3e4ef0b6fe55165e100fb2293c195be5ce280bc53f7c743e30e03046f9a95bb3711f2143f1d2de90f6855c6ae46004c4747e216b4247b67f12a424238b2e232ab26b352b7401be5b9c9e5831bbf";
const SIG_BAD_TRAILING: &str = "247ba8d4bf5701fdf3f12ae49f4830dea912e42b0957a3d03ce777727c4e668fd0c6847c1985416d90f92d48a8d3d8f878d87e9acf148aba0552aadcaea1afa1e279d9b0589c772111e839aafec5bff0fb52c5c508d45c0192a9edc4e829276c9f033168915c4b3e8b3049d32d1b781a0d4c171eda270dbd0819dc56bddedea6b3f874f411ce9a750e8a4b0584889f63faf16d2110f3738bdda1a498de3619a162b8d83d950bfd2a994d1a1c0957482ff506eb008c5ea35c07d61a6744ad67a41b2382bec013fe9e0a4411a4c576a42f57aaab2f62ff93e9c5f024528c4d69eaa60eca710b844c8e65a46087c42cfc0cc3ce4906ffeb6a4e19939c7d48ccdffa";
const SIGNED_CHUNKLIST: &str = "434e4b4c2400000001010100020000000000000024000000000000006c0000000000000040000000e7a402f6bfefa6ff48bc1fe1bb5b77e5c9c24ca9185937a8cf07a8fdaf2424f024000000263c904af9e2a3852560524480e42e902911db2564aa79f4a102a132ac36b1b24984fa85ca50950b4ad2815d7c09cae018dbbf025df78d18a4e167b2cd9517e235a8d25953112216be205a4bb62c5457fee78ca92c532cbfa45bebf6f978b96a15c3d8995b06629f6f399ad4133bd2541710844c30da81a48005520659d190b956230ab1607435cfee1303e5a27b96c93f1c12cd449b01bcdd27daa0f76af4b74404d22c663feeb291d912e71d13677ad2367329d49d7d736ef4f2b51f9afa55e7d092b3ace5cc46518bdfeb386b267befb9a7956fcf6bf4dc9f1807f331682a1c5e99f3af621afc5d98e8f9395380a64133d7fdd8a47ae9a26a70a8a24ff30f91fa44473ee8f1e719cc1fb787c17ada0f6f71e8776e05a42939a096fb870da8";

const MSG: &[u8] = b"RXNU Darwin 25 RSA verification test message";

fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
    let bytes = hex.as_bytes();
    assert_eq!(bytes.len(), N * 2);
    let mut out = [0u8; N];
    let nibble = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex digit"),
    };
    for i in 0..N {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
    }
    out
}

#[test]
fn der_pkcs1_and_spki_parsing() {
    let pkcs1 = hex_to_bytes::<270>(RSA2048_PKCS1_DER);
    let spki = hex_to_bytes::<294>(RSA2048_SPKI_DER);
    let k1 = RsaPublicKeyRef::from_der(&pkcs1).unwrap();
    let k2 = RsaPublicKeyRef::from_der(&spki).unwrap();
    assert_eq!(k1, k2);
    assert_eq!(k1.modulus_bits(), 2048);
    assert_eq!(k1.exponent_be, &RSA_E_65537);

    // Reject trailing byte in DER
    let mut bad = [0u8; 295];
    bad[..294].copy_from_slice(&spki);
    assert_eq!(RsaPublicKeyRef::from_der(&bad), None);
}

#[test]
fn rsa2048_pkcs1_v15_sha256_and_sha384_verify() {
    let n = hex_to_bytes::<256>(RSA2048_MOD_BE);
    let pk = RsaPublicKeyRef::from_modulus_exponent(&n, &RSA_E_65537).unwrap();
    let sig256 = hex_to_bytes::<256>(SIG_PKCS1_SHA256);
    let sig384 = hex_to_bytes::<256>(SIG_PKCS1_SHA384);

    assert!(rsa_pkcs1_v15_sha256_verify(&pk, MSG, &sig256));
    assert!(rsa_pkcs1_v15_sha384_verify(&pk, MSG, &sig384));
    assert!(!rsa_pkcs1_v15_sha256_verify(&pk, b"tampered", &sig256));
    assert!(!rsa_pkcs1_v15_sha384_verify(&pk, b"tampered", &sig384));
}

#[test]
fn rsa2048_pss_mgf1_sha256_verify() {
    let n = hex_to_bytes::<256>(RSA2048_MOD_BE);
    let pk = RsaPublicKeyRef::from_modulus_exponent(&n, &RSA_E_65537).unwrap();
    let sig = hex_to_bytes::<256>(SIG_PSS_SHA256);

    assert!(rsa_pss_sha256_verify(&pk, MSG, &sig, 32));
    assert!(!rsa_pss_sha256_verify(&pk, MSG, &sig, 20));
    assert!(!rsa_pss_sha256_verify(&pk, b"tampered", &sig, 32));
    let mut flipped = sig;
    flipped[10] ^= 0x01;
    assert!(!rsa_pss_sha256_verify(&pk, MSG, &flipped, 32));
}

#[test]
fn rejects_bleichenbacher_trailing_byte_and_bad_rsavp1() {
    let n = hex_to_bytes::<256>(RSA2048_MOD_BE);
    let pk = RsaPublicKeyRef::from_modulus_exponent(&n, &RSA_E_65537).unwrap();
    let bad_trail = hex_to_bytes::<256>(SIG_BAD_TRAILING);
    assert!(!rsa_pkcs1_v15_sha256_verify(&pk, MSG, &bad_trail));

    // RSAVP1 rejects sig == n
    assert_eq!(rsa_modexp_mont(&n, &RSA_E_65537, &n), None);
    // Rejects even modulus and e < 3
    let mut even_n = n;
    even_n[255] &= !1;
    assert_eq!(RsaPublicKeyRef::from_modulus_exponent(&even_n, &RSA_E_65537), None);
    assert_eq!(RsaPublicKeyRef::from_modulus_exponent(&n, &[1]), None);
    assert_eq!(RsaPublicKeyRef::from_modulus_exponent(&n, &[2]), None);
}

#[test]
fn apple_chunklist_rsa2048_rev1_end_to_end() {
    let n = hex_to_bytes::<256>(RSA2048_MOD_BE);
    let cl = hex_to_bytes::<364>(SIGNED_CHUNKLIST);
    let mut payload = [0u8; 100];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i.wrapping_mul(29).wrapping_add(7) & 0xFF) as u8;
    }

    assert!(verify_apple_chunklist_rsa2048(&cl, &n));
    assert_eq!(verify_payload_with_chunklist(&cl, &payload), Ok(2));

    // Flip byte in chunklist header/entry -> signature fails
    let mut bad_cl = cl;
    bad_cl[40] ^= 0x01;
    assert!(!verify_apple_chunklist_rsa2048(&bad_cl, &n));

    // Flip byte in signature -> signature fails
    let mut bad_sig = cl;
    bad_sig[363] ^= 0x80;
    assert!(!verify_apple_chunklist_rsa2048(&bad_sig, &n));
}

#[test]
fn rsa_modexp_rejects_short_modulus() {
    let small_n = [0xFFu8; 64]; // 512-bit < 1024-bit floor
    let sig = [0x01u8; 64];
    assert_eq!(rsa_modexp_mont(&sig, &RSA_E_65537, &small_n), None);
}
