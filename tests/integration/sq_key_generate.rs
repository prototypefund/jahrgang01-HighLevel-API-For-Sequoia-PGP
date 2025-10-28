use std::time;

use sequoia_openpgp as openpgp;
use openpgp::Result;
use openpgp::types::PublicKeyAlgorithm;

use super::common;
use super::common::UserIDArg;
use super::common::NO_USERIDS;

#[test]
fn sq_key_generate_no_userid() -> Result<()> {
    let sq = common::Sq::new();

    // Stateless key generation.
    let (cert, _, _) = sq.key_generate::<&str>(&[], &[]);
    assert_eq!(cert.userids().count(), 0);

    // Stateful key generation.
    let mut cmd = sq.command();
    cmd.args(["key", "generate", "--own-key", "--no-userids",
              "--without-password"]);
    sq.run(cmd, true);

    Ok(())
}

#[test]
fn sq_key_generate_creation_time() -> Result<()>
{
    let sq = common::Sq::new();

    // $ date +'%Y%m%dT%H%M%S%z'; date +'%s'
    let iso8601 = "20220120T163236+0100";
    let t = 1642692756;

    let (result, _, _) = sq.key_generate(&[
        "--time", iso8601,
        "--expiration", "never",
    ], NO_USERIDS);
    let vc = result.with_policy(common::STANDARD_POLICY, None)?;

    assert_eq!(vc.primary_key().key().creation_time(),
               time::UNIX_EPOCH + time::Duration::new(t, 0));
    assert!(vc.primary_key().key_expiration_time().is_none());

    Ok(())
}

#[test]
fn sq_key_generate_name_email() -> Result<()> {
    let sq = common::Sq::new();
    let (cert, _, _) = sq.key_generate(
        &[],
        &[
            UserIDArg::Name("Joan Clarke"),
            UserIDArg::Name("Joan Clarke Murray"),
            UserIDArg::Email("joan@hut8.bletchley.park"),
        ]);

    assert_eq!(cert.userids().count(), 3);
    assert!(cert.userids().any(|u| u.userid().value() == b"Joan Clarke"));
    assert!(cert.userids().any(|u| u.userid().value() == b"Joan Clarke Murray"));
    assert!(
        cert.userids().any(|u| u.userid().value() == b"<joan@hut8.bletchley.park>"));

    Ok(())
}

#[test]
fn sq_key_generate_with_password() -> Result<()> {
    let sq = common::Sq::new();

    let password = "hunter2";
    let path = sq.base().join("password");
    std::fs::write(&path, password)?;

    let (cert, _, _) = sq.key_generate(&[
        "--new-password-file", &path.display().to_string(),
    ], NO_USERIDS);

    assert!(cert.is_tsk());

    let password = password.into();
    for key in cert.keys() {
        let secret = key.key().optional_secret().unwrap();
        assert!(secret.is_encrypted());
        assert!(secret.clone().decrypt(key.key(), &password).is_ok());
    }

    Ok(())
}

#[test]
fn sq_key_generate_with_profiles() -> Result<()> {
    let sq = common::Sq::new();

    for (profile, algo) in [
        ("draft-ietf-openpgp-pqc-12-v4-ed25519-mlkem768x25519", PublicKeyAlgorithm::Ed25519),
        ("draft-ietf-openpgp-pqc-12-v6-ed25519-mlkem768x25519", PublicKeyAlgorithm::Ed25519),
        ("draft-ietf-openpgp-pqc-12-v6-mldsa65-ed25519-mlkem768x25519", PublicKeyAlgorithm::MLDSA65_Ed25519),
        ("draft-ietf-openpgp-pqc-12-v6-mldsa87-ed448-mlkem1024x448", PublicKeyAlgorithm::MLDSA87_Ed448),
        ("draft-ietf-openpgp-pqc-12-v6-slhdsa128s", PublicKeyAlgorithm::SLHDSA128s),
        ("draft-ietf-openpgp-pqc-12-v6-slhdsa128f", PublicKeyAlgorithm::SLHDSA128f),
        ("draft-ietf-openpgp-pqc-12-v6-slhdsa256s", PublicKeyAlgorithm::SLHDSA256s),
        ] {

        let (cert, _, _) = sq.key_generate(
            &["--profile", profile],
            NO_USERIDS);

        let vc = cert.with_policy(common::STANDARD_POLICY, None)?;

        assert_eq!(vc.primary_key().key().pk_algo(), algo);
    }

    Ok(())
}
