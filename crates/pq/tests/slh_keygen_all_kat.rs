//! SLH-DSA keyGen KATs for the remaining FIPS 205 parameter sets.
//!
//! ACVP `SLH-DSA-keyGen-FIPS203/205` internal vectors; public and private
//! keys are compared through SHA-256 digests.

use orion_crypto::sha256;

fn hex_to_bytes(text: &str, out: &mut [u8]) {
    assert_eq!(text.len(), out.len() * 2, "hex length");
    for (index, slot) in out.iter_mut().enumerate() {
        let high = value(text.as_bytes()[2 * index]);
        let low = value(text.as_bytes()[2 * index + 1]);
        *slot = (high << 4) | low;
    }
}

fn value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

fn digest_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in sha256(bytes) {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

macro_rules! keygen_kat {
    ($name:ident, $scheme:ty, $n:expr, $sk_len:expr,
     $seed:expr, $prf:expr, $pk_seed:expr, $pk_hash:expr, $sk_hash:expr) => {
        #[test]
        fn $name() {
            let mut seed = [0_u8; 32];
            let mut prf = [0_u8; 32];
            let mut pk_seed = [0_u8; 32];
            hex_to_bytes($seed, &mut seed[..$n]);
            hex_to_bytes($prf, &mut prf[..$n]);
            hex_to_bytes($pk_seed, &mut pk_seed[..$n]);
            let mut secret = [0_u8; 128];
            let mut public = [0_u8; 64];
            <$scheme>::generate_from_seeds(
                &seed[..$n], &prf[..$n], &pk_seed[..$n],
                &mut secret[..$sk_len], &mut public[..2 * $n],
            ).expect("keygen");
            assert_eq!(digest_hex(&public[..2 * $n]), $pk_hash, "public key");
            assert_eq!(digest_hex(&secret[..$sk_len]), $sk_hash, "secret key");
        }
    };
}

keygen_kat!(
    sha2_128s, orion_pq::slh_dsa::SlhDsaSha2_128s, 16, 64,
    "1010A04FBDBBE331EF54E52B4E58BCB0", "0A7334AC5998AF386CD155D989D6246C",
    "50DB57E8F03F02B7C670E4611F07C8CF",
    "1b81680d683498ceecb740fad5a33de5bbf63e49a241008ebdafb26447be9b82",
    "f59a4129b39ada25735df2658e91db5db2eaf171b9e7504dec5d9455390a2596"
);
keygen_kat!(
    sha2_192s, orion_pq::slh_dsa::SlhDsaSha2_192s, 24, 96,
    "D08BB6F89D7DE5CD278A63DB307E7B1E03B451581F4C96D2",
    "FC2A0A9952B69F67B0D6F36F9FFB7B187B5950B1A717C96C",
    "DAB8EB6860170221CE520C3A8EB37B0B1C5A2DC4AF309F50",
    "4f098a0fda9f704d863187283c0cab47899759fec0a4d5cd049abbdda9e15f47",
    "dcfb2a099f772deeae08c6690f24454b8c98b9300c5565d29df68254b14d1933"
);
keygen_kat!(
    sha2_256s, orion_pq::slh_dsa::SlhDsaSha2_256s, 32, 128,
    "D4466E3880072ADAB7912C3F611586DFAB5A1EB795AC29346DBB3EBC78A99886",
    "C5353A37929DF10759C1563B51F6B220D9181F9FD048247038059561EC0B2C79",
    "350173F770E5B16B2399F47885602D12BA18C1E41AF0DC814A496E128B1CD7E2",
    "0051e60135e2d448c327cffc6d54f7ff2b6f8116ed942e2a238219b33188c3e4",
    "64f15fcd90508acbfebe770f6d6f095c716d23cc1885e3b2912574dca5c44ce3"
);
keygen_kat!(
    shake_128s, orion_pq::slh_dsa::SlhDsaShake128s, 16, 64,
    "C13B555BAD20C172B8702E3089583B24", "BE3132E870DF144768C86F9CF7C03005",
    "54196874E067B61054299203378DF038",
    "c5046588a25e288f7d3f3097e9ff6d3f1dfa4315f3e061e566aeaa9c1f7cb7bb",
    "a6f1d036c84bd7f792f787a59d12b23002afbd3880181c0545930108d1bbc7ef"
);
keygen_kat!(
    shake_192f, orion_pq::slh_dsa::SlhDsaShake192f, 24, 96,
    "34CE82763FACA5C55561F7C757403F752965B3DE6A244299",
    "D376FCB8FA65F0C8191C7A9B0D16F468A0B84F34503C9C74",
    "4BBA54E1D3EF9F8725F5147641F6EF7417B8969C3A42E82F",
    "c02ea6146c61bb23c90414a5f73eec55e51460aec4d667a8425e92b4de545ae4",
    "3a556cabaf33844d992efd61578e054205693e229c68e91da79e2cd6a2d053b5"
);
keygen_kat!(
    shake_192s, orion_pq::slh_dsa::SlhDsaShake192s, 24, 96,
    "4714A7BFA4DDBCF724A11B7CD6006B664B9E9F533A487115",
    "E5F3A9EA93B669D91175FCB484F614893B5E8AC276AA9A76",
    "FB6F1C24674CC50CDB8827F5B9C4005C6EF76358D2D8E1B8",
    "32a4a71d6758eecea91a58e813575d2a03a4a4a10f38f6e0658e18d3beca09a8",
    "8dfb674eccba73b21eabc0562ca579ebb9a91c960d8f167e39163cae62d4113e"
);
keygen_kat!(
    shake_256s, orion_pq::slh_dsa::SlhDsaShake256s, 32, 128,
    "FF5F8FB96649E664D83377719C089390AF3372B8CE8FB1CDB5BC309FFA4C5B9C",
    "3EFB56E7B995742825B3E54F49C262BEEA0E448D0ACD9C583895A7D43F73D755",
    "0251DB115F174D2470AF15CC57A75ED71F4A28A9D544CFFEE9DBF3FFE1788F52",
    "271f17cb02a4a83092700acfd0ef3e41469f53ba6380bb92efc61eb3514bcedd",
    "fdf046954d338faf27c54aaa271b70449096a6c0121beabe9930bb288f2f9aee"
);
