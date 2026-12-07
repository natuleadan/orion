//! SLH-DSA-SHA2-128f known-answer tests (NIST ACVP FIPS 205).
//!
//! keyGen tcId 21 and sigGen internal deterministic tcId 117.
//! Keys and signature are compared through SHA-256 digests.

use orion_crypto::sha256;
use orion_pq::slh_dsa::SlhDsaSha2_128f;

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

#[test]
fn acvp_keygen_sha2_128f() {
    let mut sk_seed = [0_u8; 16];
    let mut sk_prf = [0_u8; 16];
    let mut pk_seed = [0_u8; 16];
    hex_to_bytes(SK_SEED, &mut sk_seed);
    hex_to_bytes(SK_PRF, &mut sk_prf);
    hex_to_bytes(PK_SEED, &mut pk_seed);
    let mut secret = [0_u8; 64];
    let mut public = [0_u8; 32];
    SlhDsaSha2_128f::generate_from_seeds(&sk_seed, &sk_prf, &pk_seed, &mut secret, &mut public)
        .expect("keygen");
    assert_eq!(digest_hex(&public), PK_HASH, "public key");
    assert_eq!(digest_hex(&secret), SK_HASH, "secret key");
}

#[test]
fn acvp_siggen_sha2_128f() {
    let mut secret = [0_u8; 64];
    let mut message = [0_u8; 1];
    hex_to_bytes(SIG_SK, &mut secret);
    hex_to_bytes("4C", &mut message);
    let mut signature = vec![0_u8; SlhDsaSha2_128f::SIGNATURE_LEN];
    SlhDsaSha2_128f::sign_deterministic(&secret, &message, &mut signature).expect("sign");
    assert_eq!(digest_hex(&signature), SIG_HASH, "signature");
}

macro_rules! slh_kat {
    ($name:ident, $scheme:ty, $n:expr, $sk_len:expr, $sig_len:expr,
     $seed:expr, $prf:expr, $pk_seed:expr, $pk_hash:expr, $sk_hash:expr,
     $sig_sk:expr, $msg:expr, $sig_hash:expr) => {
        #[test]
        fn $name() {
            let mut seed = [0_u8; $n];
            let mut prf = [0_u8; $n];
            let mut pk_seed = [0_u8; $n];
            hex_to_bytes($seed, &mut seed);
            hex_to_bytes($prf, &mut prf);
            hex_to_bytes($pk_seed, &mut pk_seed);
            let mut secret = [0_u8; 128];
            let mut public = [0_u8; 64];
            <$scheme>::generate_from_seeds(
                &seed, &prf, &pk_seed,
                &mut secret[..$sk_len], &mut public[..2 * $n],
            ).expect("keygen");
            assert_eq!(digest_hex(&public[..2 * $n]), $pk_hash, "public key");
            assert_eq!(digest_hex(&secret[..$sk_len]), $sk_hash, "secret key");

            let mut signer = [0_u8; 128];
            let mut message = [0_u8; 1];
            hex_to_bytes($sig_sk, &mut signer[..$sk_len]);
            hex_to_bytes($msg, &mut message);
            let mut signature = vec![0_u8; $sig_len];
            <$scheme>::sign_deterministic(&signer[..$sk_len], &message, &mut signature).expect("sign");
            assert_eq!(digest_hex(&signature), $sig_hash, "signature");
        }
    };
}

slh_kat!(
    acvp_sha2_192f, orion_pq::slh_dsa::SlhDsaSha2_192f, 24, 96, 35664,
    "B27AE7A63B7A295414C67ED07A71DE294CA8B787AB3E7296",
    "FAEF2A73B959DDD85927461B7D55139CDB371FB2392BED80",
    "0DF84829BDDE95A709996F8C9A2A8CF7AF25B8380426CF4A",
    "94e1bfed2bc2eb7615c4728436d95abb57ce2cb6bb35cff9abb4f5d8c0b23d5a",
    "89390bb105fcdd07af8d97729daf5285be07520bde5febd54ff1bd8c9e9939a8",
    "2CD2764055695A38E8D48A0DEB6E87EA26D3F718C962D10AF28968706D9AF7B837B279FD885992C6BCD23134CB479F6FBEEB4B307A24B2B4B8F207B0795A35FF94689C0A36481A202836672E7947A438651B5281A627D48B23579EDA8416A6C5",
    "A7",
    "0f9a8e3bc7cab06c066337ced1d3d7d61912abb6f07df48254ef1175d5fe0ef0"
);

slh_kat!(
    acvp_sha2_256f, orion_pq::slh_dsa::SlhDsaSha2_256f, 32, 128, 49856,
    "C4711BDE138615EA3FB84B813EEF63B512F375956FAC116688F9533128232564",
    "4BA9E6CD1B3EE36C195B76BD61BFAEE3A40D9FCE630ADB99A08306984C59B3F9",
    "B3D367C8B4DF405782060F5B302FE1074A715540A5A44EE0AF79A71CE176E7A0",
    "b9c931700e41fe819e81a4b805ffcddaf4b1836d8a6442e372d10d9a6bdba14d",
    "bd7ddb83f0611af846aceb9ed1896fe19910a35202b030726f542b4ca2fb9828",
    "371AAFB12DBE8893C0059A2C1115C549E33BA3F90DA8C8DC642B4BE3853BB0F82DB2FD8D5BF27BAA5D31E6F7B4618BCD9C718F13521DC5D27D7D28827C538A09D4F0223506D1F6592240654D2660211603ADB37D663E97472161BE506F0470AEAA0849D15409D47D24F1B41D88CD93D33158A5525924502CD20BF847BDBFB76F",
    "13",
    "5e3a7c2f6d5bc821353216961536ca94626c1b7aced7aa930bc876481b403686"
);

slh_kat!(
    acvp_shake_128f, orion_pq::slh_dsa::SlhDsaShake128f, 16, 64, 17088,
    "F90D489F34B126B49FA16C118464C33A",
    "59BB92C38104A17EC8A779A284F1C881",
    "4DA13165D75C1AB54DE5EF827CD52E57",
    "711d9a9781c9e8da13b73b52194b682d53f5988752c7f2cdafc3aaebff2329ee",
    "b5e18adf88360c79218cd8176894aa2f3a8433941605e89b5a9e16de3b800911",
    "0C9B64F10EFF9A51A416DCB955B2E43ECE98D40F7E6F14909B394345CB5B518DBFF54077EDF166D0AD0A40145D4D16673CDE0603F3AC2F36E6E4121873BC8753",
    "BA",
    "40960c22332345a6597638100b700ce34e4d508959289861a756a6e9e2bd8a6d"
);

slh_kat!(
    acvp_shake_256f, orion_pq::slh_dsa::SlhDsaShake256f, 32, 128, 49856,
    "8D2961B709D8E78FC87292D681889C88B3A641FF2B8B7D478FD80C09560A838B",
    "E6D7CE3422C74210F9AA6D694B4E02543F8FCD664094BEA369E0FC8D7CFBC538",
    "D435BD344B6C021BCB24DE12B5B59857C26132FD17DD1FBC8B252A453AF3FD53",
    "1280b4c486db223f3911fc5f06c2d7e171462711e85f8b02df16c51648ccf9c5",
    "0f7ab453b40ea3a1d8db07a4dd87652cde7132379dc1c3422329b3d6833793ba",
    "08B6F5850F6CB8688FE5D43AFCF415B8F395EFE29F1B6EA3FB053DBAB6F2DCFCAE76F5D1024D63F628A2F083AF92A61697A727C2FB06482249F6CDC557DDE81D2C77F47F6260B5452C850662DFF9D41040CCE9CEF1DAAB1FEB2E3D12FA8112B8806AAC47FAD5DDF769F4B7DA47CEE2DD60271DB1B8BD1DAB9E248ED0B9AD98AA",
    "D2",
    "72eea7b80505ba5aab0c74ccbafbbd49bd5c0eb779d3c9c1500897b96ab1a8d2"
);

const SK_SEED: &str = "E5A7E79DC46B94BDE6CBFFC93ECAD53C";
const SK_PRF: &str = "2598A43798E5E2B37CE6554EE2E0B94A";
const PK_SEED: &str = "0FE9F62E3BFE273BA8E205BF8B4D8E24";
const SIG_SK: &str = "904752C006BE939C4016F2FD2B077FD0C488A19EB3ADCA41AED312D2D2E5AB9444A2895FA0CD6B645353172800A6349419ABE76AA1BF60DE9DE4FA77CDCE56A5";
const PK_HASH: &str = "34882da3bd979aeafabcee7836fb847c918fa99744944a41d97c17928519b1ab";
const SK_HASH: &str = "5eaa51a619207997a21c9a5ec0b5ef1b8279ddc2933ca2fd189d7c8b90f026b2";
const SIG_HASH: &str = "758ffa2a7ac4e902f260f8ae27e2e77e04968e25b3b78eb7853cfd3ddfce6c26";
