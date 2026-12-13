#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# dar-diff-size.sh <older_archive> <newer_archive> [top_n]
#
# (venv) $ dar-backup -d demoArchive -l might show something like this: 
#
# (venv) $ dar-backup -d demoArchive -l
# demoArchive_FULL_2026-01-10 : 417,274 MB
# demoArchive_DIFF_2026-08-01 :  15,055 MB
# demoArchive_DIFF_2026-09-01 :  38,091 MB
# demoArchive_DIFF_2026-10-01 :  23,726 MB
# demoArchive_INCR_2026-10-25 :  21,718 MB
# demoArchive_INCR_2026-10-28 :     344 MB
# demoArchive_INCR_2026-10-31 :     373 MB
# demoArchive_INCR_2026-11-02 :     343 MB
# demoArchive_INCR_2026-11-04 :     534 MB
# demoArchive_DIFF_2026-11-07 :  45,854 MB
#
# You might wonder what happened between 2026-10-01 and 2026-10-25
# and why the 2026-10-28 archive is so small (344 MB).
#
# You might also wonder about 2026-11-07, which increased in size
# by 22,128 MB (45,854 - 23,726).
#
# What happened for the author was that a mounted disk was in place on
# some backup runs, and not on others. The mounted disk contained a lot
# of data, and thus the archives sizes differed significantly.
#
# The author was able to identify the issue quickly using this script.
#
# This script will help you find the largest additions/changes between
# two archives, e.g. between demoArchive_DIFF_2026-10-01 and demoArchive_DIFF_2026-11-07. 
#
#

set -euo pipefail

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") <older_archive_base> <newer_archive_base> [top_n]
Example: $(basename "$0") pCloudDrive_DIFF_2026-10-01 pCloudDrive_DIFF_2026-11-07 30
EOF
    exit 1
}

die() {
    echo "Error: $*" >&2
    exit 1
}

# 1. Validate argument count
[[ "$#" -ge 2 && "$#" -le 3 ]] || usage

ARCHIVE_OLD="$1"
ARCHIVE_NEW="$2"
TOP_N="${3:-30}"

# 2. Verify required external commands
for cmd in dar awk sort comm grep tail cut mktemp realpath; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command '$cmd' not found."
done

# 3. Reject empty args or leading dashes (option injection)
[[ -n "$ARCHIVE_OLD" && -n "$ARCHIVE_NEW" ]] || die "Archive names cannot be empty."
[[ "$ARCHIVE_OLD" != -* && "$ARCHIVE_NEW" != -* ]] || die "Archive names cannot start with '-'."

# 4. Validate TOP_N is a positive integer > 0
[[ "$TOP_N" =~ ^[1-9][0-9]*$ ]] || die "top_n must be a positive integer (got '$TOP_N')."

# 5. Strip accidental '.<slice>.dar' or '.dar' suffix
ARCHIVE_OLD="${ARCHIVE_OLD%.[0-9]*.dar}"
ARCHIVE_OLD="${ARCHIVE_OLD%.dar}"
ARCHIVE_NEW="${ARCHIVE_NEW%.[0-9]*.dar}"
ARCHIVE_NEW="${ARCHIVE_NEW%.dar}"

# 6. Verify slice 1 exists and is readable
[[ -r "${ARCHIVE_OLD}.1.dar" ]] || die "Cannot read '${ARCHIVE_OLD}.1.dar'."
[[ -r "${ARCHIVE_NEW}.1.dar" ]] || die "Cannot read '${ARCHIVE_NEW}.1.dar'."

# 7. Ensure archives aren't the exact same file via relative path or symlink
REAL_OLD="$(realpath -- "${ARCHIVE_OLD}.1.dar")"
REAL_NEW="$(realpath -- "${ARCHIVE_NEW}.1.dar")"
[[ "$REAL_OLD" != "$REAL_NEW" ]] || die "Older and newer archives point to the same file."

# 8. Secure temp workspace with guaranteed cleanup
TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

extract_saved() {
    local archive="$1"
    local outfile="$2"
    local rawfile="$TMP_DIR/raw.out"

    # -n: numeric UID/GID (consistent across users/systems)
    # </dev/null: fail immediately instead of hanging if dar prompts for input
    dar -n -l "$archive" -as </dev/null > "$rawfile"

    # Extract [Saved] lines; allow grep exit 1 if zero files were saved
    grep '^\[Saved\]' "$rawfile" | LC_ALL=C sort > "$outfile" || true
}

extract_saved "$ARCHIVE_OLD" "$TMP_DIR/old.list"
extract_saved "$ARCHIVE_NEW" "$TMP_DIR/new.list"

echo "Comparing '$ARCHIVE_NEW' against '$ARCHIVE_OLD' (Top $TOP_N largest additions/changes)..." >&2
echo "--------------------------------------------------------------------------------" >&2

LC_ALL=C comm -13 "$TMP_DIR/old.list" "$TMP_DIR/new.list" \
| awk -F'\t' '
NF < 4 {
    printf "Error: Unexpected dar output format on line %d (possible newline in filename): %s\n", NR, $0 > "/dev/stderr"
    exit 1
}
{
    count++
    if ($3 == "0") {
        printf "%018.0f\t%s\n", 0, $0
        next
    }

    split($3, a, " ")
    if (length(a) != 2 || a[1] !~ /^[0-9]+([.][0-9]+)?$/) {
        printf "Error: Unparseable size field \"%s\" on line %d\n", $3, NR > "/dev/stderr"
        exit 1
    }

    val = a[1] + 0
    unit = a[2]

    # Binary IEC units (1024^n)
    if      (unit == "o")   mult = 1
    else if (unit == "kio") mult = 1024
    else if (unit == "Mio") mult = 1024^2
    else if (unit == "Gio") mult = 1024^3
    else if (unit == "Tio") mult = 1024^4
    else if (unit == "Pio") mult = 1024^5
    # Decimal SI units (1000^n)
    else if (unit == "ko")  mult = 1000
    else if (unit == "Mo")  mult = 1000^2
    else if (unit == "Go")  mult = 1000^3
    else if (unit == "To")  mult = 1000^4
    else if (unit == "Po")  mult = 1000^5
    else {
        printf "Error: Unknown size unit \"%s\" on line %d\n", unit, NR > "/dev/stderr"
        exit 1
    }

    bytes = val * mult
    total_bytes += bytes
    printf "%018.0f\t%s\n", bytes, $0
}' \
| LC_ALL=C sort -n \
| tail -n "$TOP_N" \
| cut -f2-

