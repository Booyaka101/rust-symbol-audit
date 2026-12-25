#!/usr/bin/env bash
# review.sh — append a sign-off entry to the review ledger.
#
# Signing off a (crate, version) tells rust-symbol-audit you have vetted that
# version's capability surface, so future audits stay green for it and only
# alarm on the UNREVIEWED delta (the ratchet).
#
# Usage: review.sh <crate> <version> [reviewed_by] [notes]
#   REVIEWS   env override for the ledger path (default .rust-symbol-audit/reviews.toml)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/lib.sh"

CRATE="${1:?usage: review.sh <crate> <version> [reviewed_by] [notes]}"
VERSION="${2:?version required}"
BY="${3:-${USER:-unknown}}"
NOTES="${4:-}"
LEDGER="${REVIEWS:-.rust-symbol-audit/reviews.toml}"

"$(rsa_bin)" review-append "$LEDGER" "$CRATE" "$VERSION" "$BY" "$NOTES"
