//! The name `RustCrypto` names the provider the build asked for: the development provider
//! in every ordinary build, and the provider under test when the gate sets
//! `k5p_crypto_test_provider` (lib.rs, "A cfg for tests"). The gate runs this before
//! k5-p's tests under each provider, so a cfg that didn't take is caught here.

// Built when the name `RustCrypto` exists: with the development provider, or with the
// test cfg that points the name at a fast one.
#![cfg(any(
    feature = "dev-provider",
    k5p_crypto_test_provider = "ring",
    k5p_crypto_test_provider = "aws-lc"
))]

#[test]
fn the_name_rustcrypto_is_the_provider_the_build_asked_for() {
    let name = std::any::type_name::<k5p_crypto::RustCrypto>();
    println!("k5p_crypto::RustCrypto is {name}");
    #[cfg(not(any(k5p_crypto_test_provider = "ring", k5p_crypto_test_provider = "aws-lc")))]
    let want = "k5p_crypto::rustcrypto::RustCrypto";
    #[cfg(k5p_crypto_test_provider = "ring")]
    let want = "k5p_crypto::ring_provider::Ring";
    #[cfg(k5p_crypto_test_provider = "aws-lc")]
    let want = "k5p_crypto::awslc_provider::AwsLc";
    assert_eq!(name, want);

    // And the provider a program starts with is that one too, whatever the CPU (the
    // data loop and the fuzz targets take theirs from here).
    let start = k5p_crypto::Selected::at_start_up();
    println!(
        "Selected::at_start_up() is {} ({})",
        start.provider, start.reason
    );
    #[cfg(k5p_crypto_test_provider = "ring")]
    assert_eq!(start.provider, k5p_crypto::Selected::Ring);
    #[cfg(k5p_crypto_test_provider = "aws-lc")]
    assert_eq!(start.provider, k5p_crypto::Selected::AwsLc);
    #[cfg(not(any(k5p_crypto_test_provider = "ring", k5p_crypto_test_provider = "aws-lc")))]
    assert_eq!(start, k5p_crypto::Selected::for_this_machine());
    if let Ok(expected) = std::env::var("K5P_CRYPTO_EXPECT") {
        let short = match expected.as_str() {
            "rustcrypto" => "k5p_crypto::rustcrypto::RustCrypto",
            "ring" => "k5p_crypto::ring_provider::Ring",
            "aws-lc" => "k5p_crypto::awslc_provider::AwsLc",
            other => panic!("K5P_CRYPTO_EXPECT={other}: not a provider"),
        };
        assert_eq!(name, short, "the gate asked for {expected}");
    }
}
