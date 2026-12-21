#!/usr/bin/env bash
# check-changelog.sh <base-ref> — a pull request that changes a plugin says
# what changed, in a fragment: <plugin>/changes/<name>.md, a `### ` heading
# and a few lines for the plugin's users. tools/release-pr.sh collects the
# fragments into the CHANGELOG when the plugin is released, so pull requests
# never edit the same CHANGELOG lines and never conflict over them.
#
# Exempt:
#   - a release pull request (branch release/<plugin>-v<version>, or
#     release/plugins-… for several plugins), which collects them. A branch
#     name is anyone's to choose, so the exemption holds only for the shape
#     tools/release-pr.sh produces: for every plugin it touches, the version
#     line of <plugin>/plugin.yaml, <plugin>/CHANGELOG.md opening with that
#     version, and deleted fragments of that plugin, nothing else;
#   - a pull request labelled no-changelog (CI passes NO_CHANGELOG=1): a change
#     a plugin's user cannot notice, such as tests or comments.
set -euo pipefail
BASE="${1:?usage: $0 <base-ref>}"
# --no-renames: a file moved out of a plugin changes that plugin too, and a
# fragment that resembles a deleted one is still an added fragment.
# core.quotePath=false: a name with a non-ASCII character comes out as is.
changed_files() { git -c core.quotePath=false diff --no-renames --name-only "$@" "$BASE"...HEAD; }
changed="$(changed_files)"

# release_shape <plugin> <files>: the plugin's part of a release pull request
# is its version line, its CHANGELOG.md opening with that version, and deleted
# fragments. Prints what else it changes; fails when the version is wrong.
release_shape() {
	local p="$1" manifest top manifest_edits deleted f
	manifest="$(sed -n 's/^version:[[:space:]]*//p' "$p/plugin.yaml" | head -1 | tr -d "\"' ")"
	top="$(grep -m1 '^## ' "$p/CHANGELOG.md" 2>/dev/null || true)"
	[ "$top" = "## $manifest" ] || { echo "!! $p/CHANGELOG.md opens with '$top', the manifest releases $manifest" >&2; return 1; }
	# The manifest's version and requires_sdk lines are the only ones a release
	# changes: tools/release-pr.sh sets requires_sdk to the SDK of the version's
	# line (0.3.0-rc.1 went out naming SDKs of older lines).
	manifest_edits="$(git diff --no-renames -U0 "$BASE"...HEAD -- "$p/plugin.yaml" | grep -E '^[-+]' | grep -vE '^(\+\+\+|---) ' | grep -vE '^[-+](version|requires_sdk):' || true)"
	if [ -n "$manifest_edits" ]; then
		echo "!! a release pull request changes only the version in $p/plugin.yaml; this one also changes:" >&2
		printf '%s\n' "$manifest_edits" >&2
		return 1
	fi
	deleted="$(changed_files --diff-filter=D)"
	while IFS= read -r f; do
		[ -n "$f" ] || continue
		case "$f" in
		"$p/plugin.yaml" | "$p/CHANGELOG.md") continue ;;
		"$p"/changes/*.md) grep -qxF -- "$f" <<<"$deleted" && continue ;;
		esac
		echo "$f"
	done < <(grep "^$p/" <<<"$changed" || true)
	echo "release: $p v$manifest" >&2
}

# A release pull request: release/<plugin>-v<version> for one plugin, or
# release/plugins-… for several (tools/release-pr.sh). Every plugin it touches
# must be in the release shape, and it touches nothing outside them.
single='^release/(.+)-v(0\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?)$'
if { [[ "${HEAD_REF:-}" =~ $single ]] && [ -f "${BASH_REMATCH[1]}/plugin.yaml" ]; } || [[ "${HEAD_REF:-}" == release/plugins-* ]]; then
	released=()
	for m in */plugin.yaml; do
		p="${m%/plugin.yaml}"
		grep -q "^$p/" <<<"$changed" && released+=("$p")
	done
	if [[ "$HEAD_REF" =~ $single ]] && [ -f "${BASH_REMATCH[1]}/plugin.yaml" ]; then
		p="${BASH_REMATCH[1]}" version="${BASH_REMATCH[2]}"
		manifest="$(sed -n 's/^version:[[:space:]]*//p' "$p/plugin.yaml" | head -1 | tr -d "\"' ")"
		[ "$manifest" = "$version" ] || { echo "!! $p/plugin.yaml says $manifest, the branch releases $version"; exit 1; }
		[ "${released[*]}" = "$p" ] || { echo "!! the branch releases $p; this pull request changes ${released[*]:-no plugin}"; exit 1; }
	fi
	[ ${#released[@]} -gt 0 ] || { echo "!! a release pull request that releases no plugin"; exit 1; }
	stray=""
	for p in "${released[@]}"; do
		out="$(release_shape "$p")" || exit 1
		stray+="${out:+$out$'\n'}"
	done
	outside="$(grep -vE "^($(IFS='|'; echo "${released[*]}"))/" <<<"$changed" || true)"
	stray+="${outside:+$outside$'\n'}"
	if [ -n "$stray" ]; then
		echo "!! a release pull request changes each plugin's plugin.yaml version and CHANGELOG.md and deletes its changes/*.md, nothing else; this one also changes:"
		printf '%s' "$stray"
		exit 1
	fi
	echo "release pull request for ${released[*]}: fragments are collected, not added"
	exit 0
fi
[ "${NO_CHANGELOG:-0}" = 1 ] && { echo "labelled no-changelog"; exit 0; }

bad=0
for m in */plugin.yaml; do
	p="${m%/plugin.yaml}"
	touched="$(grep "^$p/" <<<"$changed" | grep -v "^$p/changes/" || true)"
	[ -n "$touched" ] || continue
	if grep -qxF "$p/CHANGELOG.md" <<<"$touched"; then
		echo "!! $p/CHANGELOG.md is edited directly: add $p/changes/<name>.md instead (the release collects it)"
		bad=1
	fi
	# Only <plugin>/changes/<name>.md is collected: one in a subdirectory,
	# without .md, or hidden (.<name>.md) would never reach the CHANGELOG.
	added="$(changed_files --diff-filter=A | grep -E "^$p/changes/[^/.][^/]*\.md$" || true)"
	if [ -z "$added" ]; then
		echo "!! $p changed and no fragment was added: add $p/changes/<name>.md, or label the pull request no-changelog"
		bad=1
		continue
	fi
	while IFS= read -r f; do
		head -1 "$f" | grep -q '^### ' || { echo "!! $f must start with a '### ' heading"; bad=1; }
		# A `## ` or `# ` line would end the release section it is collected into.
		if grep -Eq '^#{1,2}[[:space:]]' "$f"; then echo "!! $f has a '#' or '## ' heading: only '### ' and below belong in a fragment"; bad=1; fi
	done <<<"$added"
done
exit $bad
