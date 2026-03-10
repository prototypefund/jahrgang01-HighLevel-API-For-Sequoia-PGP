#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
cleanup "$T"

cd artifacts

# Things to try:
#   - Correct password
#   - Wrong password
#   - Empty password
#   - Batch mode

# Password encryption.
headline "Correct password is 1 or 2"
sq decrypt encrypted-message-1-2.pgp --recipient-file keys/paul.pgp

# Password for locked public key
headline "Correct password is paul"
sq decrypt encrypted-message-alice-bob-paul-peter-1-2.pgp --recipient-file keys/paul.pgp

# One password
sq encrypt --without-signature --with-password
# Two passwords
sq encrypt --without-signature --with-password --with-password

sq key generate --own-key --email test@example.org --output /dev/null --rev-cert /dev/null

sq key subkey add --cert-file keys/paul.pgp --can-sign --output /dev/null

sq --keyring keys/peter.pgp key subkey bind --cert-file keys/paul.pgp --key BBAD6AEF172ABADC1CF5A3B4DF7C23F5E365BD1C --can-sign --output /dev/null

sq key password --cert-file keys/peter.pgp --output /dev/null

sq key subkey password --cert-file keys/peter.pgp --key 347FBE4D523B44A9DF8B9C2F2DDF940A2F7CF2DE --output /dev/null

echo foo | sq sign --message --signer-file keys/peter.pgp


export SEQUOIA_HOME=$(mktemp -d)
sq key import keys/alice.pgp keys/bob.pgp keys/peter.pgp keys/paul.pgp

sq decrypt encrypted-message-paul-peter-1-2.pgp

sq key generate --own-key --email test@example.org

# Paul
sq key subkey add --cert 0223FEB0ED7E40412EA1446AF07E4319D8AE252D --can-sign

# Bind one of peter's keys to paul's certificate.
sq key subkey bind --cert 0223FEB0ED7E40412EA1446AF07E4319D8AE252D --key BBAD6AEF172ABADC1CF5A3B4DF7C23F5E365BD1C

# Paul
sq key password --cert 0223FEB0ED7E40412EA1446AF07E4319D8AE252D

# Paul
sq key subkey password --cert 0223FEB0ED7E40412EA1446AF07E4319D8AE252D --key CA856E9B4B3ECE1B38798911CBBFC673FB92C1EC

# Paul
echo foo | sq sign --message --signer 0223FEB0ED7E40412EA1446AF07E4319D8AE252D
