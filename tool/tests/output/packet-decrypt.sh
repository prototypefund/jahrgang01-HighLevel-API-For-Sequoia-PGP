#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
cleanup "$T"

cd artifacts

# Test sq packet decrypt.

# When using a key in a file.
echo -n peter >$T
expect success packet decrypt --batch --password-file $T --recipient-file keys/peter.pgp encrypted-message-paul-peter-1-2.pgp
expect success packet decrypt --dump-session-key --batch --password-file $T --recipient-file keys/peter.pgp encrypted-message-paul-peter-1-2.pgp

# When using a password.
echo -n 1 >$T
expect success packet decrypt --batch --password-file $T encrypted-message-alice-bob-paul-peter-1-2.pgp
expect success packet decrypt --dump-session-key --batch --password-file $T encrypted-message-alice-bob-paul-peter-1-2.pgp

# When using a session key.
expect success packet decrypt --batch --session-key 78F32D1C52DF9C7361A87B3ECBBDDEC35A7AC37AA0644AEA99B4D279BBED07CD encrypted-message-1-2.pgp
expect success packet decrypt --dump-session-key --batch --session-key 78F32D1C52DF9C7361A87B3ECBBDDEC35A7AC37AA0644AEA99B4D279BBED07CD encrypted-message-1-2.pgp

# When using a key that is not on the key store.
expect failure packet decrypt signed-encrypted-bob-from-alice.pgp
expect failure packet decrypt --dump-session-key signed-encrypted-bob-from-alice.pgp

# Import Bob's key.
setup_sq key import keys/bob.pgp

# When using a key on the keystore.
expect success packet decrypt signed-encrypted-bob-from-alice.pgp
expect success packet decrypt --dump-session-key signed-encrypted-bob-from-alice.pgp


# When we can't decrypt the message.
expect failure packet decrypt --batch encrypted-message-paul-peter-1-2.pgp
expect failure packet decrypt --batch encrypted-message-paul-peter.pgp
