#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
cleanup "$T"

cd artifacts

# Import Alice's and Bob's keys, but don't mark them as authenticated.
setup_sq key import keys/alice.pgp keys/bob.pgp


# Have the local user retract a specific link for Alice's certificate,
# which they never made.  This will fail since they never actually
# certified Alice's certificate.
expect failure pki link retract --cert $ALICE_FPR --userid alice

# Have the local user retract a specific link for Alice's certificate,
# which they never made and which is not self-signed.  This will fail
# since they never actually certified Alice's certificate.
expect failure pki link retract --cert $ALICE_FPR --email not-alice@example.org

# Have the local user retract any links for Alice's certificate, which
# they never made.  This will emit a warning, since we are using
# --all and not specifying a particular user ID.
expect success pki link retract --cert $ALICE_FPR --all

# Have Bob retract a specific vouch for Alice's certificate, which he
# never made.  This will fail since he never actually certified
# Alice's certificate.
expect failure pki vouch add --amount 0 \
       --certifier $BOB_FPR --cert $ALICE_FPR --userid alice

# Have Bob retract any links for Alice's certificate, which he never
# made.  This will emit a warning, since we are using --all and not
# specifying a particular user ID.
expect success pki vouch add --amount 0 \
       --certifier $BOB_FPR --cert $ALICE_FPR --all

# Since neither Alice nor Bob's key is authenticated, we won't be able
# to verify a message that either of them signed.
expect failure verify --message signed-message-alice-bob.pgp

# Mark Alice's key as authenticated.... for now.
expect success pki link add --temporary --cert $ALICE_FPR --all

# Since Alice's key is marked as authenticated, we should be able to
# authenticate the message.
expect success verify --message signed-message-alice-bob.pgp

# We only marked Alice's key as temporarily authenticated.  In a week
# it will only be partially authenticated, and we won't be able to use
# it to verify messages.
expect failure --time +1y verify --message signed-message-alice-bob.pgp

# Now require two authenticated signatures.  This will fail since only
# Alice's certificate is marked as authenticated.
expect failure verify --signatures 2 --message signed-message-alice-bob.pgp

# Have Alice mark Bob's certificate as authenticated.
expect success pki vouch add --certifier $ALICE_FPR --cert $BOB_FPR --all

# Verifying the message won't work.  Although Alice's certificate is
# considered authenticated, and Alice certified Bob's certificate, the
# local user doesn't consider Alice to be a trusted introducer and
# thus Bob's certificate is not considered authenticated.
expect failure verify --signatures 2 --message signed-message-alice-bob.pgp

# Mark Alice as a trusted introducer.
expect success pki link authorize --cert $ALICE_FPR --all --unconstrained

# Alice is a trusted introducer and introduces Bob.  Verifying the
# message will now work.
expect success verify --signatures 2 --message signed-message-alice-bob.pgp

# Alice retract's her certification of Bob's certificate.
expect success pki vouch add --amount 0 --certifier $ALICE_FPR --cert $BOB_FPR --all

# Since Bob's certificate is not considered authenticated, we can no
# longer verify the message.
expect failure verify --signatures 2 --message signed-message-alice-bob.pgp

# Link Bob's certificate to a petname for a short period of time.
expect success pki link add --cert $BOB_FPR --add-userid "Boyfriend ❤️" --expiration 10d

# Now Alice and Bob's certificate are authenticated so we should be
# able to verify the message.
expect success verify --signatures 2 --message signed-message-alice-bob.pgp

# Alice and Bob's certificate are authenticated NOW, but Bob's
# certification expires in 10 days.
expect failure verify --time +10d --signatures 2 --message signed-message-alice-bob.pgp

# Mark Bob's certificate as partially authenticated.
expect success pki link add --amount 60 --cert $BOB_FPR --add-userid "Boyfriend ❤️" --expiration 10d

# Alice's certificate is authenticated, but Bob's certificate is only
# partially authenticated.
expect failure verify --signatures 2 --message signed-message-alice-bob.pgp

# Completely retract the link for Bob's certificate.
expect success pki link retract --cert $BOB_FPR --userid "Boyfriend ❤️"

# Only Alice's certificate is considered authenticated now.
expect failure verify --signatures 2 --message signed-message-alice-bob.pgp

# A certificate can't certify itself.
expect failure pki vouch add --certifier $ALICE_FPR --cert $ALICE_FPR --all


# Retract all of the links to Alice's certificates.
setup_sq pki link retract --cert $ALICE_FPR --all

# Revoke one of Alice's user IDs.
setup_sq key userid revoke --cert $ALICE_FPR --email $ALICE_EMAIL \
         --reason retired --message gone

# We shouldn't be able to link that user ID.
# XXX
#expect failure pki link add --cert $ALICE_FPR --email $ALICE_EMAIL

# If we link everything, then the revoke user ID should be silently
# ignored.
expect success pki link add --cert $ALICE_FPR --all

# Revoke Alice's second user ID.
setup_sq key userid revoke --cert $ALICE_FPR --userid Alice \
         --reason retired --message gone

# All self-signed user IDs are revoked.  This should still succeed.
expect success pki link add --cert $ALICE_FPR --all

# Make sure we can't link an unusable key.
setup_sq key import keys/only-sha1-priv.pgp
expect failure pki link add --cert $ONLY_SHA1_FPR --all
expect failure pki link add --cert $ONLY_SHA1_FPR --email $ONLY_SHA1_EMAIL

# Try with a hard-revoked certificate.
setup_sq key import keys/hard-revoked.pgp
# XXX: Should fail
expect success pki link add --cert $HARD_REVOKED_FPR --all
expect success pki link add --cert $HARD_REVOKED_FPR --email $HARD_REVOKED_EMAIL

# Try with a soft-revoked certificate.
setup_sq key import keys/soft-revoked.pgp
# XXX: Should fail
expect success pki link add --cert $SOFT_REVOKED_FPR --all
expect success pki link add --cert $SOFT_REVOKED_FPR --email $SOFT_REVOKED_EMAIL

# Try with a certificate that is not yet born.
setup_sq key import keys/not-born.pgp
expect failure pki link add --cert $NOT_BORN_FPR --all
expect failure pki link add --cert $NOT_BORN_FPR --email $NOT_BORN_EMAIL

# Try with a certificate that is expired.
setup_sq key import keys/expired.pgp
# XXX: Should fail
expect success pki link add --cert $EXPIRED_FPR --all
expect success pki link add --cert $EXPIRED_FPR --email $EXPIRED_EMAIL

# Try with a certificate that has not user IDs.
setup_sq key import keys/certification-only.pgp
# XXX: Should fail
expect success pki link add --cert $CERTIFICATION_ONLY_FPR --all

