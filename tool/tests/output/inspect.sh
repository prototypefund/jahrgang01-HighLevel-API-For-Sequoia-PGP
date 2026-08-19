#! /bin/bash

bad=0

. common.sh

# RSA key.
cmp inspect neal.asc

# Unusable key.
cmp inspect dsa1024.pgp

# Private key.
cmp inspect private-key.pgp
cmp inspect private-key.rev

# Private key, password protected.
cmp inspect private-key-1234.pgp
cmp inspect private-key-1234.rev

# Detached sig.
cmp inspect message.sig

# Inline message.
cmp inspect inline-signed.pgp

# Text file.
cmp inspect message.txt

# Encrypted message
cmp inspect message.pgp

