# This file contains common code used by the unit tests.
set -e

REF_SQ=${REF_SQ:-/usr/bin/sq}
NEW_SQ=${NEW_SQ:-~/bin/sq}

echo "Using $REF_SQ as the reference sq (set REF_SQ to override):"
$REF_SQ version 2>&1
echo "Using $NEW_SQ as the new sq (set NEW_SQ to override):"
$NEW_SQ version 2>&1

# Some helpful constants for generated artifacts.
. artifacts/artifacts.sh
# Some helpful constants for fixtures.
ONLY_SHA1_FPR=D38F953AD1E55386CE66E3566B8782D55B19E932
ONLY_SHA1_EMAIL="only-sha1@example.org"


# Additional arguments to diff.
DIFF_ARGS="" # "-1000" # Show a 1000 lines of context.

# Any files add to this will be deleted on exit.
CLEANUP=

VERBOSE=0
while getopts ":v" opt
do
    case $opt in
         v)
             VERBOSE=1
             ;;
         ?)
             echo "Invalid option: -$opt"
             exit 1
             ;;
    esac
done

# Automatically run at exit.
cleanup_at_exit() {
    echo "Cleaning up temporary directories"
    for d in $CLEANUP
    do
        echo "Removing $d"
        rm -rf "$d"
    done
    echo "done"
}
trap cleanup_at_exit EXIT

cleanup() {
    CLEANUP="$CLEANUP $@"
}

# Use an empty file for the crypto policy.
export SEQUOIA_CRYPTO_POLICY=$(mktemp)
cleanup $SEQUOIA_CRYPTO_POLICY

# Configures a temporary home directory.
#
# This is automatically done when this file is sourced, but you can
# use this function to create another one.
new_sequoia_home() {
    SEQUOIA_HOME_REF=$(mktemp -d sq-test-output.XXXXXXXXXX --tmpdir)
    cleanup $SEQUOIA_HOME_REF
    SEQUOIA_HOME_NEW=$(mktemp -d sq-test-output.XXXXXXXXXX --tmpdir)
    cleanup $SEQUOIA_HOME_NEW
}
new_sequoia_home

headline() {
    echo -e "\e[32m==============================================\e[0m"
    echo -en "\e[32m"
    echo "$@"
    echo -e "\e[0m"
}

log_error() {
    echo -e "\e[0;91merror: $@\e[0m"
}

# Runs a setup command.  We note that the command is being run, but
# only emit the output if it fails in which case we also abort.
setup() {
    headline "SETUP: Running $@"

    if test "x$1" = "xsq"
    then
        echo "Use setup_sq instead"
        exit 1
    fi

    TIME=$(date -u '+%Y-%m-%d %H:%M:%S' -d "$TIME UTC + 1 second")

    T=$(mktemp)
    if ! TZ=utc faketime -f "$TIME x0.1" $@ >$T 2>&1
    then
        cat $T
        rm -f $T
        echo Aborting.
        exit 1
    else
        echo "Success (output suppressed)."
        rm -f $T
    fi
}

# Runs the reference sq against the reference home directory.  Any
# changes are persisted.
#
# The new sq is not used.
#
# Use --output to save the output of the command.
setup_sq() {
    T=$(mktemp)

    OUTPUT=$T
    while true
    do
        if test x"$1" = x"--output"
        then
            OUTPUT=$2
            shift; shift
            continue
        fi
        break
    done

    headline "SETUP: Running $@"

    TIME=$(date -u '+%Y-%m-%d %H:%M:%S' -d "$TIME UTC + 1 second")

    if ! SEQUOIA_HOME=$SEQUOIA_HOME_REF TZ=utc faketime -f "$TIME x0.1" $REF_SQ $@ >"$OUTPUT" 2>&1
    then
        cat "$OUTPUT"
        rm -f $T
        echo Aborting.
        exit 1
    else
        if test x$VERBOSE = x1
        then
            echo "Success, reference sq:"
            cat "$OUTPUT"
        else
            echo "Success, reference sq (output suppressed)."
        fi
        rm -f $T
    fi
}

# Anonymize fingerprints in one or more files.
#
# The fingerprints are rewritten to 0...00, 0...01, etc. according to
# their order.  Later occurrences are mapped to the same anonymous
# fingerprint.
anonymize_fingerprints() {
    # We split the input into one word per line.  We then filter out
    # all lines that are not fingerprints.  We record the order that
    # we saw the fingerprints and then we deduplicate by fingerprint,
    # and restore the original order.  Finally, we anonymize the
    # fingerprints.
    SED_SCRIPT=$(cat "$@" \
        | tr ' ' '\n' \
        | awk 'BEGIN { n = 0; } /^[0-9A-F]{40,64}$/ { print $1, n; n ++; }' \
        | sort \
        | awk '{ print $2, $1 }' \
        | uniq -f 1 \
        | sort -n \
        | awk 'BEGIN { n = 0; } { printf("-e s/"$2"/%040d/\n", n);; n ++; }')

    # echo sed script:
    # echo "$SED_SCRIPT"

    if test -n "$SED_SCRIPT"
    then
        for file in "$@"
        do
            sed --in-place $SED_SCRIPT $file
        done
    fi
}

# The time.  For each command we advance the time by one second.
TIME=$(date -u '+%Y-%m-%d %H:%M:%S')

# Runs "sq $@" and compares the output (stdout, stderr, and exit code)
# with the reference implementation.
#
# The first argument is the exit status to expect: success, or failure.
#
# Runs the command as given, with -q (quiet), and with -v (verbose).
#
# Pass --ignore-fingerprints as the first argument to rewrite the
# fingerprints.
expect() {
    ignore_fingerprints=0
    once=0
    while true
    do
        if test x"$1" = x"--ignore-fingerprints"
        then
            ignore_fingerprints=1
            shift
            continue
        fi
        if test x"$1" = x"--once"
        then
            once=1
            shift
            continue
        fi
        break
    done

    expect=$1
    shift

    headline "Expecting $expect when running: sq $@"

    TIME=$(date -u '+%Y-%m-%d %H:%M:%S' -d "$TIME UTC + 1 second")
    echo "Wall clock set to: $TIME UTC"

    REF_STDOUT=$(mktemp)
    NEW_STDOUT=$(mktemp)
    REF_STDERR=$(mktemp)
    NEW_STDERR=$(mktemp)

    if test x$once = x1
    then
        verbosity=("-v")
    else
        verbosity=("" "-q" "-v")
    fi

    for verbosity in "${verbosity}"
    do
        echo -e "\e[33m----------------------------------------------\e[0m"
        if test x$once = x1
        then
           echo -e "\e[33mrunning ONCE with verbosity flag: $verbosity\e[0m"
        else
           echo -e "\e[33mverbosity flag: $verbosity\e[0m"
        fi

        # Remove the new home directory and clone the ref home
        # directory.  This way both invocations start with the same
        # state.
        rm -rf "$SEQUOIA_HOME_NEW"
        mkdir -p "$SEQUOIA_HOME_REF"
        cp -rp "$SEQUOIA_HOME_REF" "$SEQUOIA_HOME_NEW"

        # x0.1 also makes the clock run at 10%.  This limits false
        # positives to changes in the time.
        set +e
        SEQUOIA_HOME=$SEQUOIA_HOME_REF TZ=utc faketime -f "$TIME x0.1" $REF_SQ $verbosity "$@" >$REF_STDOUT 2>$REF_STDERR
        REF_EC=$?
        SEQUOIA_HOME=$SEQUOIA_HOME_NEW TZ=utc faketime -f "$TIME x0.1" $NEW_SQ $verbosity "$@" >$NEW_STDOUT 2>$NEW_STDERR
        NEW_EC=$?
        set -e

        if test x$VERBOSE = x1
        then
            echo "ref stdout:"
            cat $REF_STDOUT
            echo "ref stderr:"
            cat $REF_STDERR
            echo "........................................"
            echo "new stdout:"
            cat $NEW_STDOUT
            echo "new stderr:"
            cat $NEW_STDERR
        fi

        if test x"$ignore_fingerprints" = x1
        then
            anonymize_fingerprints $REF_STDOUT $REF_STDERR
            anonymize_fingerprints $NEW_STDOUT $NEW_STDERR
        fi

        differences=0
        if test $REF_EC != $NEW_EC
        then
            log_error "exit codes diff (ref: $REF_EC new: $NEW_EC)"
            differences=1
        fi
        if ! diff $DIFF_ARGS --label ref-stdout --label new-stdout -u $REF_STDOUT $NEW_STDOUT
        then
            log_error stdout differs.
            differences=1
        fi
        if ! diff $DIFF_ARGS --label ref-stderr --label new-stderr -u $REF_STDERR $NEW_STDERR
        then
            log_error stderr differs.
            differences=1
        fi

        case "$expect" in
            success)
                if test $REF_EC != 0
                then
                    log_error "Reference command failed, but should have succeeded!"
                    if test $NEW_EC != 0
                    then
                        log_error "New command failed, but should have succeeded!"
                    else
                        echo "New command succeeded as expected!"
                    fi
                    echo "old stdout:"
                    cat $REF_STDOUT
                    if diff -q $REF_STDOUT $NEW_STDOUT
                    then
                        echo "new stdout: identical"
                    else
                        echo "new stdout:"
                        cat $NEW_STDOUT
                        diff $DIFF_ARGS --label ref-stdout --label new-stdout -u $REF_STDOUT $NEW_STDOUT || true
                    fi
                    echo "old stderr:"
                    cat $REF_STDERR
                    if diff -q $REF_STDERR $NEW_STDERR
                    then
                        echo "new stderr: identical"
                    else
                        echo "new stderr:"
                        cat $NEW_STDERR
                        diff $DIFF_ARGS --label ref-stderr --label new-stderr -u $REF_STDERR $NEW_STDERR || true
                    fi
                    exit 1
                fi
                ;;
            failure)
                if test $REF_EC == 0
                then
                    log_error "Reference command succeeded, but should have failed!"
                    if test $NEW_EC == 0
                    then
                        echo "New command failed as expected!"
                    else
                        log_error "New command succeeded, but should have succeeded!"
                    fi
                    echo "old stdout:"
                    cat $REF_STDOUT
                    if diff -q $REF_STDOUT $NEW_STDOUT
                    then
                        echo "new stdout: identical"
                    else
                        echo "new stdout:"
                        cat $NEW_STDOUT
                        diff $DIFF_ARGS --label ref-stdout --label new-stdout -u $REF_STDOUT $NEW_STDOUT || true
                    fi
                    echo "old stderr:"
                    cat $REF_STDERR
                    if diff -q $REF_STDERR $NEW_STDERR
                    then
                        echo "new stderr: identical"
                    else
                        echo "new stderr:"
                        cat $NEW_STDERR
                        diff $DIFF_ARGS --label ref-stderr --label new-stderr -u $REF_STDERR $NEW_STDERR || true
                    fi
                    exit 1
                fi
                ;;
            *)
                log_error "Invalid argument: expected success or failure, got $expect"
                ;;
        esac

        if test $differences = 1
        then
            log_error "OUTPUT MISMATCH"
            bad=$(expr $bad + $differences)
        fi
    done

    # Clean up the temp files.
    rm -f $REF_STDOUT $NEW_STDOUT $REF_STDERR $NEW_STDERR
}
