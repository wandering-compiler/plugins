#!/usr/bin/env bash
# release-pr.sh — open the pull request that releases one or more plugins.
#
#   usage: tools/release-pr.sh <plugin>[@<version>]...   (or: all)
#
# Several plugins go out in ONE pull request, so main gets one merge, one CI
# run and one release run for all of them (the release workflow releases every
# plugin a merge commit releases). One per pull request meant one CI run on
# main per plugin, queued behind each other.
#
# The version released is the plugin's own @<version>, else $VERSION when it is
# given (0.1.0, 0.2.0-rc.1: a release, or the first candidate of the next
# minor); otherwise the
# manifest's when no tag carries it yet (a bump that already landed), the
# next rc after an rc, or the next patch after a release. It must be newer
# than the newest tag. For each plugin, the pull request:
#   - sets that version in <plugin>/plugin.yaml;
#   - collects <plugin>/changes/*.md into <plugin>/CHANGELOG.md under
#     `## <version>` (an `## Unreleased` section at the top becomes that
#     section; an existing section for the version gets the fragments added);
#   - deletes the fragments.
# A plugin with nothing to collect is released only when it has no version of
# that kind on the minor line yet: the line's first candidate, or its first
# release. Every plugin has a release in each line of the platform (0.x is a
# major until 1.x), so compatibility is read off the version. Its section then
# says it is the release for that line, and what it is the same as.
#
# Merging it is the release decision. Nothing here tags, signs or pushes main:
# the branch goes up, and the pull request goes through CI like any other.
#   env: DRY_RUN=1  prepare the commit on a local branch, push nothing; from
#                   any HEAD (for trying it out), so delete the branch after
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[ $# -gt 0 ] || { echo "usage: $0 <plugin>... (or: all)" >&2; exit 1; }
if [ "$*" = all ]; then
	all=()
	for m in */plugin.yaml; do all+=("${m%/plugin.yaml}"); done
	set -- "${all[@]}"
fi
declare -A WANT=()
names=()
for a in "$@"; do
	names+=("${a%@*}")
	[[ "$a" != *@* ]] || WANT["${a%@*}"]="${a#*@}"
done
set -- "${names[@]}"
for p in "$@"; do
	[ -f "$p/plugin.yaml" ] || { echo "!! no plugin $p here" >&2; exit 1; }
done
[ -z "$(git status --porcelain)" ] || { echo "!! the working tree is not clean" >&2; exit 1; }
git fetch --quiet origin main --tags
if [ "${DRY_RUN:-0}" != 1 ] && [ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]; then
	echo "!! HEAD is not origin/main — check out main as merged and pull first" >&2; exit 1
fi

# A version: 0.MINOR.PATCH, a release candidate of one with -rc.N.
VERRE='^0\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$'
# newest prints the newest of its stdin's versions, a release above its own
# candidates (sort -V alone puts 0.1.0 below 0.1.0-rc.1; ~ sorts first).
newest() { sed 's/-rc\./~rc./' | sort -V | tail -1 | sed 's/~rc\./-rc./'; }
# The newest tag on a version's minor line: the line is what one release of the
# platform works with, and a tag on another line (cluster's 0.2.0-rc.N, cut by
# mistake and immutable since) neither blocks nor follows it.
# (cluster's 0.2 line starts at 0.2.0-rc.11 for that reason.)
line() { echo "$1" | cut -d. -f1,2; }
newest_on() { git tag -l "$1/v$2.*" | sed "s|^$1/v||" | grep -E "$VERRE" | newest || true; }

# plan <plugin>: the version it releases, or a refusal. Prints "<version> <mode>",
# mode "changes" (fragments or an open section to collect) or "line" (nothing
# changed; the first release of the plugin on this minor line).
plan() {
	local p="$1" manifest version last top want
	want="${WANT[$1]:-${VERSION:-}}"
	manifest="$(sed -n 's/^version:[[:space:]]*//p' "$p/plugin.yaml" | head -1 | tr -d "\"' ")"
	echo "$manifest" | grep -Eq "$VERRE" || { echo "!! $p/plugin.yaml says $manifest, not a version (0.MINOR.PATCH, or -rc.N of one)" >&2; return 1; }
	if [ -n "$want" ]; then
		version="${want#v}"
		last="$(newest_on "$p" "$(line "$version")")"
	else
		last="$(newest_on "$p" "$(line "$manifest")")"
		if [ -z "$last" ] || [ "$(printf '%s\n%s\n' "$manifest" "$last" | newest)" != "$last" ]; then
			version="$manifest" # a bump that landed already, not yet tagged
		elif [[ "$last" == *-rc.* ]]; then
			version="${last%-rc.*}-rc.$(( ${last##*.} + 1 ))"
		else
			IFS=. read -r ma mi pa <<<"$last"
			version="$ma.$mi.$((pa + 1))"
		fi
	fi
	echo "$version" | grep -Eq "$VERRE" || { echo "!! $p: $version is not a version (0.MINOR.PATCH, or -rc.N of one)" >&2; return 1; }
	if [ -n "$last" ] && { [ "$version" = "$last" ] || [ "$(printf '%s\n%s\n' "$version" "$last" | newest)" != "$version" ]; }; then
		echo "!! $p: $version is not newer than the newest tag $last" >&2; return 1
	fi
	shopt -s nullglob
	local fragments=("$p"/changes/*.md)
	top="$(grep -m1 '^## ' "$p/CHANGELOG.md" 2>/dev/null || true)"
	if [ ${#fragments[@]} -gt 0 ] || [ "$top" = "## Unreleased" ] || [ "$top" = "## $version" ]; then
		echo "$version changes"
	elif [ -z "$last" ] || { [[ "$version" != *-rc.* ]] && [[ "$last" == *-rc.* ]]; }; then
		echo "$version line"
	else
		echo "!! $p has no change fragments and no unreleased changelog section, and v$version is neither its first candidate nor its first release on the $(line "$version") line — nothing to release" >&2
		return 1
	fi
}

# sdk_for <version>: the SDK release a plugin of that version requires — the
# oldest go/ tag on the same minor line whose go/ tree is the newest one's,
# or $REQUIRES_SDK when it is given. requires_sdk is what `w17ctl plugin dev`
# pins the engine by, and a plugin built against a line's SDK (0.3: typed
# request metadata, no OpenTelemetry) does not build on an older one: 0.3.0-rc.1
# went out still saying v0.1.0-rc.73 (cluster) and v0.2.2 (auth), so plugin dev
# generated v0.2 code and smoke-built it against the 0.3 SDK. Not simply the
# newest tag: an SDK tag is cut for all four languages, so a release that
# changed TypeScript only (v0.3.5) tags an unchanged go/, and requiring it
# refused every project still pinned to the release before (plugins v0.3.1).
# A candidate requires its own SDK exactly.
SDK_FLOOR_DIR="$(mktemp -d)"
trap 'rm -rf "${SDK_FLOOR_DIR:?}"' EXIT
sdk_for() {
	local want tags newest tree t floor
	if [ -n "${REQUIRES_SDK:-}" ]; then echo "v${REQUIRES_SDK#v}"; return; fi
	want="$(line "$1")"
	tags="$(git ls-remote --tags --refs "${SDK_REPO_URL:-https://github.com/wandering-compiler/sdk.git}" "refs/tags/go/v$want.*" |
		sed 's|.*refs/tags/go/v||' | grep -E "$VERRE" | sed 's/-rc\./~rc./' | sort -V | sed 's/~rc\./-rc./' || true)"
	newest="$(tail -1 <<<"$tags")"
	[ -n "$newest" ] || return 0
	case "$newest" in *-rc.*) echo "v$newest"; return ;; esac
	[ -d "$SDK_FLOOR_DIR/sdk.git" ] ||
		git clone -q --bare --filter=blob:none "${SDK_REPO_URL:-https://github.com/wandering-compiler/sdk.git}" "$SDK_FLOOR_DIR/sdk.git" ||
		{ echo "!! cannot clone the SDK to find its go/ floor" >&2; exit 1; }
	tree="$(git -C "$SDK_FLOOR_DIR/sdk.git" rev-parse "go/v$newest^{commit}:go")"
	floor="$newest"
	for t in $(grep -v -- -rc <<<"$tags" | sort -rV); do
		[ "$t" = "$newest" ] && continue
		[ "$(git -C "$SDK_FLOOR_DIR/sdk.git" rev-parse --quiet --verify "go/v$t^{commit}:go" || true)" = "$tree" ] || break
		floor="$t"
	done
	echo "v$floor"
}

declare -a PLUGINS VERSIONS MODES
for p in "$@"; do
	out="$(plan "$p")" || exit 1
	PLUGINS+=("$p"); VERSIONS+=("${out% *}"); MODES+=("${out#* }")
done

# One plugin keeps the branch the release check knows it by; several share one.
if [ ${#PLUGINS[@]} -eq 1 ]; then
	branch="release/${PLUGINS[0]}-v${VERSIONS[0]}"
	title="release: ${PLUGINS[0]} v${VERSIONS[0]}"
else
	vs="$(printf '%s\n' "${VERSIONS[@]}" | sort -u)"
	if [ "$(wc -l <<<"$vs")" -eq 1 ]; then
		branch="release/plugins-v$vs" title="release: plugins v$vs"
	else
		branch="release/plugins-$(git rev-parse --short origin/main)" title="release: plugins"
	fi
	names="${PLUGINS[*]}"
	title+=" (${names// /, })"
fi
if git rev-parse --verify --quiet "refs/heads/$branch" >/dev/null; then
	echo "!! a local branch $branch exists already (a DRY_RUN's?) — delete it: git branch -D $branch" >&2; exit 1
fi
if git ls-remote --exit-code --heads origin "refs/heads/$branch" >/dev/null 2>&1; then
	echo "!! $branch is on origin already — its pull request is open, or was merged or closed without deleting the branch" >&2; exit 1
fi
git switch --quiet -c "$branch"

# collect <plugin> <version> <mode>: the version line, the changelog section,
# the fragments deleted.
collect() {
	local p="$1" version="$2" mode="$3" body="" prev
	shopt -s nullglob
	local fragments=("$p"/changes/*.md)
	[ -f "$p/CHANGELOG.md" ] || printf '# %s — changelog\n' "$p" > "$p/CHANGELOG.md"
	sed -i "s/^version:.*/version: $version/" "$p/plugin.yaml"
	local sdk
	sdk="$(sdk_for "$version")"
	[ -n "$sdk" ] || { echo "!! no go/ tag of the SDK on the $(line "$version") line — tag the SDK first, or give REQUIRES_SDK" >&2; exit 1; }
	sed -i "s/^requires_sdk:.*/requires_sdk: $sdk/" "$p/plugin.yaml"
	if [ "$mode" = line ]; then
		# What it is the same as: the line's newest candidate for its release
		# (what changed on the line is in the candidates' sections), else the
		# newest release of an older line.
		prev="$(newest_on "$p" "$(line "$version")")"
		[ -n "$prev" ] || prev="$(git tag -l "$p/v*" | sed "s|^$p/v||" | grep -E "$VERRE" | grep -v -- -rc | newest || true)"
		body="### The release for the w17 $(line "$version") line"$'\n\n'
		body+="The same plugin as ${prev:-its previous release}, released on the line of w17 $(line "$version"), so a project on"$'\n'
		body+="$(line "$version") installs a $(line "$version") version. Nothing changed${prev:+ since $prev}; a project on an older line"$'\n'
		body+="can stay where it is."$'\n\n'
	fi
	# The fragments in file-name order, each separated by a blank line.
	for f in "${fragments[@]}"; do
		body+="$(cat "$f")"$'\n\n'
	done
	python3 - "$p/CHANGELOG.md" "$version" "$body" <<'PY'
import sys
path, version, body = sys.argv[1], sys.argv[2], sys.argv[3].rstrip("\n")
lines = open(path).read().split("\n")
head = "## " + version
idx = next((i for i, l in enumerate(lines) if l.startswith("## ")), None)
if idx is not None and lines[idx] in ("## Unreleased", head):
    lines[idx] = head
    if body:
        # Fragments go first in the section: they are the newest changes.
        rest = lines[idx + 1:]
        while rest and rest[0] == "":
            rest.pop(0)
        lines[idx + 1:] = [""] + body.split("\n") + ([""] + rest if rest else [""])
else:
    if idx is None:
        # No release yet: the section goes after the title, at the end.
        while lines and lines[-1] == "":
            lines.pop()
        lines += [""] if lines else []
        idx = len(lines)
    lines[idx:idx] = [head, ""] + body.split("\n") + [""]
text = "\n".join(lines)
open(path, "w").write(text if text.endswith("\n") else text + "\n")
PY
	[ ${#fragments[@]} -eq 0 ] || git rm --quiet "${fragments[@]}"
	git add "$p/plugin.yaml" "$p/CHANGELOG.md"
	echo ">> $p v$version: ${#fragments[@]} fragment(s)$([ "$mode" = line ] && echo ", the release for the $(line "$version") line")"
}

lines=""
for i in "${!PLUGINS[@]}"; do
	collect "${PLUGINS[$i]}" "${VERSIONS[$i]}" "${MODES[$i]}"
	lines+="- ${PLUGINS[$i]} v${VERSIONS[$i]}"$'\n'
done
# Empty when the bump and the changelog landed already: merging is still the
# release decision, so the pull request exists anyway.
git commit --quiet --allow-empty -m "$title"
echo ">> $branch"

[ "${DRY_RUN:-0}" = 1 ] && { echo ">> DRY_RUN: not pushed; inspect with git show"; exit 0; }
git push --quiet -u origin "$branch"
gh pr create --base main --head "$branch" --title "$title" \
	--body "Releases, each with its version in plugin.yaml and its changelog collected from <plugin>/changes/:
$lines
Merging this is the release decision: the release workflow signs and tags every one of them from the merge commit."
