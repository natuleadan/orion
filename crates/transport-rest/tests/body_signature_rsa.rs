#![cfg(feature = "tls")]
#![allow(missing_docs, reason = "integration test")]

use orion_transport_rest::body_signature::{BodySigner, RsaBodySigner};
use orion_transport_rest::RestError;

// Test-only key pair generated for this fixture; never use in production.
const PRIVATE_PKCS8_HEX: &str = "308204be020100300d06092a864886f70d0101010500048204a8308204a40201000282010100c66e8be65a7b3f1b20311a55dd2465c00116a411196f4c9f39d5393d9c532ff7e8e67f46247b37b006a188e671bda8610b402c878875859517c815df70103f19ddc9c987ba4db9079e11a10d26bb741c790d7d0b19f61eba50bec2fb3db1b8ceb354460f85e33efe2b0658462e35fdd96fc41eea1fd30a4838c5f062181e40729f4f1d917e0d665ef36aa9bca495efce9bdef8aebc589ae9a8e36c001f957290e4d87932249ff38ac199b35b896dea074a1fadcf360c246bb36980fba91bc71fc2c49adb16cc996e86b1756b5380b00f6fd05d819978c660921fbdabad6539a49fedf387a59efb634c922eee4de48996f7f8a5a014be7d361e5a5433442fd12102030100010282010051b14f4d5db0e1d12416b315e87e4499a09916a0a78d07c981c0c3d91693b4eae66a86b974e9798ab1a02d415a504f92ec53d641522fb7f8229b504df5cfea7a96b1ad938062e12b3eab595795bb94d8e80962928074b03fda603edbba9181592fc1213ae0cf26aef33da077fc2c643ef16197aca1bf7bbb320c63a3aef43d6978d2605260c47f8d7d158ae9d3e06a47bf6df2c5c8848f8000f692c5c425201d5f37314c8f377fad08ad47926b7bce30c3013354a53d02c129d2be679c2885f047871ffe76233ec113d9c66bd17e41288bac1e899de1c57ddfeefe1598099e0a23e052199fb2e0da7cd7fe185800a1b7d5daf41e002d0678cc0ae1987d1f1de502818100f68fd89b24b7f3d9551248e2c1b227f2c5246a691526f63a082673349c18a2cec6a29469e280963644f1a588ffc73f271a79f717b7cb33e28ceda275caef6cccd5644c934f88d8d663404b51e2d5c2c1af8969eea3bc2dfcf7d0270bf5ef583aededbc70556254fc7c6e3a6a6fb710ce3b404b1a79e12eb93d3b25346b2cdd8b02818100ce070e3082b19f2c60596c0b2b765f0aa0ad75cdfec4300fce112e885de0a4bbf76fc1cfaec07be7c23fc6da954809229c61c8eaa103161b7158a811287e23cc1fe326eafe0fc21bfd5936b8f4b1d8de3d056a2db531cef575cfab3a030cf5b0fd798a5e8146c4c50d6435a37db159b24d3eea3871c7cf4cfcde44df2683b983028181009010aabab3f0bc0daff4781bee9b7f560db4e26c360cc6f04f94cfd9dc9f5479c77c75858cf01f54e461e19c33ffa2b9e171845c1a6b240cead56b08b2a3c509c661cd9081776f638d28a319dc95942f81b6a3ebe945ea0516734c6d63ad0efb97cc423fccd420de4a8249a5a952e901e783009f1eb9e18820ebef283abb43530281804681ab9d765c8af888d09165112ea53fe1d4fae7d0341bae8cfadc4dd6b2b62d8d743583796e6df8d645352c40c2323e21fe64dfc6d2639268abca7874bf164918f087b50bd520bcab6b088b2b5261c14c68b9f98274d53ab362aa5a6408df5bfea2c573aa1229ecb5b48196bdc11fcd211a52d5963aa6fad5decafb0317393902818100ecc0b71cfefcf71dc36f8d77e8d87e2c3f78f3e157d4d49a12e5ad44410fd39902c873d79e0b96bccbe1e3fd34d8dc8bc17ede5775db7a4a8d9b01fc21c1bf82f6478a9ebaa362f29e78122b91f60c23e4764f14a5e9262615646804c768509b28f31593cfede126094e32f3b93b9364f0c0b499b7fb244c83a5befa30be6c1d";
const PUBLIC_DER_HEX: &str = "3082010a0282010100c66e8be65a7b3f1b20311a55dd2465c00116a411196f4c9f39d5393d9c532ff7e8e67f46247b37b006a188e671bda8610b402c878875859517c815df70103f19ddc9c987ba4db9079e11a10d26bb741c790d7d0b19f61eba50bec2fb3db1b8ceb354460f85e33efe2b0658462e35fdd96fc41eea1fd30a4838c5f062181e40729f4f1d917e0d665ef36aa9bca495efce9bdef8aebc589ae9a8e36c001f957290e4d87932249ff38ac199b35b896dea074a1fadcf360c246bb36980fba91bc71fc2c49adb16cc996e86b1756b5380b00f6fd05d819978c660921fbdabad6539a49fedf387a59efb634c922eee4de48996f7f8a5a014be7d361e5a5433442fd1210203010001";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex fixture"))
        .collect()
}

#[test]
fn rsa_signer_roundtrips_and_rejects_forgeries() {
    let signer = RsaBodySigner::try_new("rsa-1", unhex(PUBLIC_DER_HEX))
        .expect("verify-only signer")
        .with_signing_key("rsa-1", unhex(PRIVATE_PKCS8_HEX))
        .expect("signing key");
    let canonical = b"{\"amount\":42}";
    let signature = signer.sign("rsa-1", canonical).expect("sign");
    signer.verify("rsa-1", canonical, &signature).expect("verify own signature");
    assert_eq!(
        signer.verify("rsa-1", b"{\"amount\":43}", &signature),
        Err(RestError::BadRequest("body signature mismatch"))
    );
    assert_eq!(
        signer.verify("unknown", canonical, &signature),
        Err(RestError::BadRequest("body signature mismatch"))
    );
    let verify_only = RsaBodySigner::try_new("rsa-1", unhex(PUBLIC_DER_HEX)).expect("verify-only");
    assert!(verify_only.sign("rsa-1", canonical).is_err(), "verify-only signer cannot sign");
    verify_only.verify("rsa-1", canonical, &signature).expect("verify-only still verifies");
}
