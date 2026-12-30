#!/usr/bin/env bash
# check-leaks.sh — no internal reference in this repository: a private host, a
# ticket, a project's name, a path nobody here can open.
#
# The patterns name what they guard against, so they are not in the repository:
# they come from LEAK_PATTERNS, a secret of its CI, one a line — `i <ERE>`
# ignores case, `s <ERE>` does not, `n <ERE>` is matched against file names.
# The log is public too: a hit is reported by file and line, never by its text
# or the pattern. A maintainer sees the text with the pre-push hook
# (.githooks/pre-push).
#
# Exit 1 on a hit, and when there was nothing to check with: a run without the
# secret (a fork's pull request) checked nothing, and says so.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

if [ -z "${LEAK_PATTERNS:-}" ]; then
	echo "check-leaks: NOT CHECKED — LEAK_PATTERNS is not set. A pull request from a fork gets no secrets; a maintainer checks it before merging." >&2
	exit 1
fi

# Checksums, and plugin trees vendored from another repository.
excludes=(':!**/go.sum' ':!**/package-lock.json' ':!*/proto/plugins/**' ':!*/src/plugins/**')
hits="" n=0
while IFS= read -r line; do
	line="${line%$'\r'}"
	[ -n "$line" ] || continue
	n=$((n + 1))
	re="${line#? }"
	# -P: the git of macOS matches no \b with -E, and would find nothing.
	# stderr is dropped: a message about a broken pattern would quote it.
	case "$line" in
	"i "?*) out="$(git grep -n -I -i -P -e "$re" -- . "${excludes[@]}" 2>/dev/null)"; rc=$? ;;
	"s "?*) out="$(git grep -n -I -P -e "$re" -- . "${excludes[@]}" 2>/dev/null)"; rc=$? ;;
	"n "?*) out="$(git ls-files | grep -i -E -e "$re" 2>/dev/null)"; rc=$? ;;
	*) out="" rc=2 ;;
	esac
	[ "$rc" -le 1 ] || { echo "check-leaks: pattern $n of LEAK_PATTERNS cannot be read" >&2; exit 1; }
	[ -z "$out" ] || hits="$hits$(cut -d: -f1,2 <<<"$out")"$'\n'
done <<<"$LEAK_PATTERNS"
[ "$n" -gt 0 ] || { echo "check-leaks: LEAK_PATTERNS holds no pattern" >&2; exit 1; }

if [ -n "$hits" ]; then
	echo "check-leaks: an internal reference in:"
	sort -u <<<"$hits" | sed '/^$/d; s/^/   /'
	echo "Say the technical reason instead. Maintainers: the pre-push hook shows the text (git config core.hooksPath .githooks)."
	exit 1
fi
echo "check-leaks ok ($n patterns)"
