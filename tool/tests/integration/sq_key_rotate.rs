use sequoia::openpgp;
use openpgp::types::ReasonForRevocation;
use openpgp::types::KeyFlags;

use crate::integration::common::STANDARD_POLICY;
use crate::integration::common::Sq;
use crate::integration::common::check_certifications;

#[test]
fn rotate() {
    let s = &KeyFlags::signing();
    let a = &KeyFlags::authentication();
    let es = &KeyFlags::storage_encryption();
    let ec = &KeyFlags::transport_encryption();

    for kf in [
        &(&(s | a) | &(es | ec)),
        s,
        &(s | es),
        &(s | ec),
        a
    ] {
        let mut sq = Sq::new();

        let mut args = Vec::new();
        if kf.for_signing() {
            args.push("--can-sign");
        } else {
            args.push("--cannot-sign");
        }
        if kf.for_authentication() {
            args.push("--can-authenticate");
        } else {
            args.push("--cannot-authenticate");
        }
        match (kf.for_storage_encryption(), kf.for_transport_encryption()) {
            (true, true) => args.push("--can-encrypt=universal"),
            (true, false) => args.push("--can-encrypt=storage"),
            (false, true) => args.push("--can-encrypt=transport"),
            (false, false) => args.push("--cannot-encrypt"),
        }

        // The original certificate.
        let alice_email = "alice@example.org";
        let alice_userid = &format!("Alice <{}>", alice_email);
        let alice_email2 = "alice@other.org";
        let alice_userid2 = &format!("Alice <{}>", alice_email2);
        let (alice, alice_pgp, _alice_rev)
            = sq.key_generate(&args, &[ alice_userid, alice_userid2 ]);
        sq.key_import(&alice_pgp);

        // Link a user ID.
        sq.pki_link_add(&[], alice.key_handle(), &[ alice_userid ]);
        assert!(sq.pki_authenticate(
            &[], &alice.key_handle().to_string(), alice_userid).is_ok());
        assert!(sq.pki_authenticate(
            &[], &alice.key_handle().to_string(), alice_userid2).is_err());

        let bob_email = "bob@example.org";
        let bob_userid = &format!("Bob <{}>", bob_email)[..];
        let bob_email2 = "bob@other.org";
        let bob_userid2 = &format!("Bob <{}>", bob_email2)[..];
        let (bob, bob_pgp, _bob_rev)
            = sq.key_generate(&[], &[ bob_userid, bob_userid2 ]);
        sq.key_import(&bob_pgp);

        // Alice certifies Bob.
        sq.tick(1);
        sq.pki_vouch_add(
            &["--amount", "1"],
            &alice.key_handle(), &bob.key_handle(), &[bob_userid],
            None);

        // And do the rotation...
        sq.tick(1);
        sq.key_rotate(&[], alice.key_handle().into(), None);

        // Extract the updated certificates.
        let certs = sq.cert_export_all();
        assert_eq!(certs.len(), 3);
        let mut alice2 = None;
        let mut bob2 = None;
        let mut alice_new = None;
        for cert in certs.iter() {
            if cert.fingerprint() == alice.fingerprint() {
                alice2 = Some(cert);
            } else if cert.fingerprint() == bob.fingerprint() {
                bob2 = Some(cert);
            } else {
                alice_new = Some(cert);
            }
        }

        drop(alice);
        drop(bob);

        let alice2 = alice2.unwrap();
        let alice2_vc = alice2.with_policy(STANDARD_POLICY, sq.now()).unwrap();
        let bob2 = bob2.unwrap();
        let alice_new = alice_new.unwrap();
        let alice_new_vc = alice_new.with_policy(STANDARD_POLICY, sq.now()).unwrap();

        // Check the key structure.
        let alice2_kf = alice2_vc.keys().fold(KeyFlags::empty(), |kf, ka| {
            if let Some(subkeys_kf) = ka.key_flags() {
                &kf | &subkeys_kf
            } else {
                kf
            }
        });
        assert!(alice2_kf != KeyFlags::empty());
        let alice_new_kf = alice_new_vc.keys().fold(KeyFlags::empty(), |kf, ka| {
            if let Some(subkeys_kf) = ka.key_flags() {
                &kf | &subkeys_kf
            } else {
                kf
            }
        });
        assert_eq!(alice2_kf, alice_new_kf);

        // Check the user IDs.
        let mut alice2_userids
            = alice2_vc.userids().map(|ua| ua.userid()).collect::<Vec<_>>();
        assert!(alice2_userids.len() > 0);
        alice2_userids.sort();

        let mut alice_new_userids
            = alice_new_vc.userids().map(|ua| ua.userid()).collect::<Vec<_>>();
        alice_new_userids.sort();

        assert_eq!(alice2_userids, alice_new_userids);

        // Check the certifications.
        check_certifications(
            &certs,
            &[
                (alice2.fingerprint(), bob2.fingerprint(), bob_userid, 1, 1),

                // Cross sigs.
                (alice2.fingerprint(), alice_new.fingerprint(), alice_userid, 120, 1),
                (alice2.fingerprint(), alice_new.fingerprint(), alice_userid2, 120, 1),
                (alice_new.fingerprint(), alice2.fingerprint(), alice_userid, 120, 1),
                (alice_new.fingerprint(), alice2.fingerprint(), alice_userid2, 120, 1),

                // The replayed signature.
                (alice_new.fingerprint(), bob2.fingerprint(), bob_userid, 1, 1),
            ][..]);

        // Make sure the links were copied.
        assert!(sq.pki_authenticate(
            &[], &alice2.key_handle().to_string(), alice_userid).is_ok());
        assert!(sq.pki_authenticate(
            &[], &alice2.key_handle().to_string(), alice_userid2).is_err());

        assert!(sq.pki_authenticate(
            &[], &alice_new.key_handle().to_string(), alice_userid).is_ok());
        assert!(sq.pki_authenticate(
            &[], &alice_new.key_handle().to_string(), alice_userid2).is_err());

        // Alice should have exactly one revocation certificate.  It
        // should say the certificate is retired, and it should contain
        // the fingerprint of the new certificate.
        let revs = alice2_vc.primary_key().self_revocations().collect::<Vec<_>>();
        assert_eq!(revs.len(), 1);
        let rev = revs.into_iter().next().unwrap();
        let (reason, message)
            = rev.reason_for_revocation().expect("have revocation reason");
        assert_eq!(reason, ReasonForRevocation::KeyRetired);
        assert!(String::from_utf8_lossy(message)
                .contains(&alice_new.fingerprint().to_string()));
    }
}

/// Generates a certificate with `generate_args`, rotates it with
/// `rotate_args`, and returns the new certificate's shape: the primary
/// key's key flags, and its subkeys' key flags.
///
/// The subkeys' key flags are sorted: a certificate's subkey order
/// depends on the keys' public key material, not on creation order.
fn rotate_shape(generate_args: &[&str], rotate_args: &[&str])
    -> (KeyFlags, Vec<KeyFlags>)
{
    let mut sq = Sq::new();

    let userid = "Alice <alice@example.org>";
    let (old, old_pgp, _old_rev) = sq.key_generate(generate_args, &[userid]);
    sq.key_import(&old_pgp);

    sq.tick(1);
    sq.key_rotate(rotate_args, old.key_handle().into(), None);

    let certs = sq.cert_export_all();
    let new = certs.iter()
        .find(|cert| cert.fingerprint() != old.fingerprint())
        .expect("have a new certificate");
    let new_vc = new.with_policy(STANDARD_POLICY, sq.now()).expect("valid cert");

    let mut subkey_flags: Vec<KeyFlags> = new_vc.keys().subkeys()
        .map(|ka| ka.key_flags().unwrap_or(KeyFlags::empty()))
        .collect();
    subkey_flags.sort();

    (new_vc.primary_key().key_flags().expect("have key flags"),
     subkey_flags)
}

/// Rotation moves a signing-capable primary key's signing capability
/// to a subkey, unless `--primary-can-sign` is given.
#[test]
fn rotate_primary_can_sign() {
    let c = KeyFlags::empty().set_certification();
    let cs = KeyFlags::empty().set_certification().set_signing();
    let s = KeyFlags::signing();

    // By default, a signing-capable primary key with no subkeys does
    // not keep its shape: the new primary key only certifies, and the
    // signing capability moves to a subkey rather than being dropped.
    let primary_signs = &["--primary-can-sign", "--cannot-sign",
                          "--cannot-authenticate", "--cannot-encrypt"];
    assert_eq!(rotate_shape(primary_signs, &[]),
               (c.clone(), vec![s.clone()]));

    // --primary-cannot-sign is the default, and says so explicitly.
    assert_eq!(rotate_shape(primary_signs, &["--primary-cannot-sign"]),
               (c.clone(), vec![s.clone()]));

    // --primary-can-sign preserves the old shape.  It requires
    // --cannot-sign, so there is no signing subkey.
    assert_eq!(rotate_shape(primary_signs,
                            &["--primary-can-sign", "--cannot-sign"]),
               (cs.clone(), vec![]));

    // A certificate that signs with a subkey keeps doing that...
    let subkey_signs = &["--cannot-authenticate", "--cannot-encrypt"];
    assert_eq!(rotate_shape(subkey_signs, &[]),
               (c.clone(), vec![s.clone()]));

    // ... and --primary-can-sign --cannot-sign moves the signing
    // capability onto the primary key, whatever the old shape.
    assert_eq!(rotate_shape(subkey_signs,
                            &["--primary-can-sign", "--cannot-sign"]),
               (cs.clone(), vec![]));

    // The interaction rules; see --primary-can-sign's long_help.  clap
    // rejects these before the certificate is looked up, so the
    // all-zeros fingerprint below need not exist.
    let sq = Sq::new();
    for (args, expected) in [
        (&["--primary-can-sign"][..],
         "required arguments were not provided:\n  --cannot-sign"),
        (&["--primary-can-sign", "--can-sign"][..],
         "cannot be used with '--can-sign'"),
        (&["--primary-can-sign", "--primary-cannot-sign"][..],
         "cannot be used with '--primary-cannot-sign'"),
    ] {
        let mut cmd = sq.command();
        cmd.args(["key", "rotate", "--without-password",
                  "--cert", "0000000000000000000000000000000000000000"]);
        cmd.args(args);
        let output = sq.run(cmd, false);

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected),
                "`sq key rotate {}`: expected {:?} in stderr, got:\n{}",
                args.join(" "), expected, stderr);
    }

    // Rotating with --primary-can-sign warns that the key certifying
    // the user IDs is now also used online.
    let mut sq = Sq::new();
    let (alice, alice_pgp, _alice_rev) = sq.key_generate(
        &["--primary-can-sign", "--cannot-sign"],
        &["Alice <alice@example.org>"]);
    sq.key_import(&alice_pgp);

    sq.tick(1);
    let mut cmd = sq.command();
    cmd.args(["key", "rotate", "--without-password",
              "--primary-can-sign", "--cannot-sign"]);
    cmd.arg("--cert").arg(alice.fingerprint().to_string());
    let output = sq.run(cmd, true);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("`--primary-can-sign`"),
            "expected a hint about --primary-can-sign, got:\n{}", stderr);
}
