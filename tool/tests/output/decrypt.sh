#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
cleanup "$T"

cd artifacts

# Decrypt a message using a public key.
expect success decrypt encrypted-message-alice-bob-paul-peter-1-2.pgp --recipient-file keys/alice.pgp

# Make sure --batch mode fails when we require a password.
expect failure decrypt --batch encrypted-message-alice-bob-paul-peter-1-2.pgp
expect failure decrypt --batch encrypted-message-alice-bob-paul-peter-1-2.pgp --recipient-file keys/peter.pgp
# Use a password.
echo -n 1 >$T
expect success decrypt --batch --password-file $T encrypted-message-alice-bob-paul-peter-1-2.pgp

# Public key not available.
expect failure decrypt signed-encrypted-bob-from-alice.pgp
# Public key available.
expect success decrypt signed-encrypted-bob-from-alice.pgp --recipient-file keys/bob.pgp
# Public key available, but signer key not available.
expect failure decrypt --signatures 1 signed-encrypted-bob-from-alice.pgp --recipient-file keys/bob.pgp
# Public key available, and signer key available.
expect success decrypt --signatures 1 signed-encrypted-bob-from-alice.pgp --recipient-file keys/bob.pgp --signer-file keys/alice.pgp

# Import Bob's key.
setup_sq key import keys/bob.pgp

# Decrypt a message that requires Alice or Bob's key.
expect success decrypt --batch encrypted-message-alice-bob-paul-peter-1-2.pgp

# Import Alice's certificate, but don't mark it as authenticated.
setup_sq cert import keys/alice.pgp

# Decrypt a message for Bob and signed by Alice.  Note: By default we
# don't need any valid signatures.
expect success decrypt signed-encrypted-bob-from-alice.pgp
expect failure decrypt --signatures 1 signed-encrypted-bob-from-alice.pgp

# Mark Alice's certificate as authenticated.
setup_sq pki link add --cert $ALICE_FPR --all

expect success decrypt --signatures 1 signed-encrypted-bob-from-alice.pgp

# Decrypt using a session key.
expect success decrypt --batch --session-key $ENCRYPTED_MESSAGE_1_2_SK encrypted-message-1-2.pgp

# Dump the session key.

# When using a key in a file.
echo -n peter >$T
expect success decrypt --dump-session-key --batch --password-file $T --recipient-file keys/peter.pgp encrypted-message-paul-peter-1-2.pgp
# When using a key on the keystore.
expect success decrypt --dump-session-key signed-encrypted-bob-from-alice.pgp
# When using a password.
echo -n 1 >$T
expect success decrypt --dump-session-key --batch --password-file $T encrypted-message-alice-bob-paul-peter-1-2.pgp
# When using a session key.
expect success decrypt --dump-session-key --batch --session-key $ENCRYPTED_MESSAGE_1_2_SK encrypted-message-1-2.pgp
