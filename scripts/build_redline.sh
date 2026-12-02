#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

base_ref="${BASE:-${1:-}}"
if [[ -z "$base_ref" ]]; then
  echo "Usage: make redline BASE=<git-ref>" >&2
  exit 2
fi

latexpand_tool="${LATEXPAND:-latexpand}"
latexdiff_tool="${LATEXDIFF:-latexdiff}"

for tool in git tar python3 "$latexpand_tool" "$latexdiff_tool" latexmk; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Missing required tool: $tool" >&2
    echo "For TeX Live, install the redline tools with: tlmgr install latexdiff latexpand" >&2
    exit 2
  fi
done

base_commit="$(git rev-parse --verify "${base_ref}^{commit}")"
base_short="$(git rev-parse --short=12 "$base_commit")"
current_short="$(git rev-parse --short=12 HEAD)"

redline_dir="$repo_root/build/redline"
scratch_dir="$(mktemp -d "${TMPDIR:-/tmp}/osdp-piv-redline.XXXXXX")"
trap 'rm -rf "$scratch_dir"' EXIT

mkdir -p "$redline_dir" "$scratch_dir/base"
git archive "$base_commit" | tar -x -C "$scratch_dir/base"

# Include change-history edits by default; callers can request a clean changelog.
if [[ "${REDLINE_CHANGELOG:-1}" == "0" ]]; then
  cp sections/00-changelog.tex "$scratch_dir/base/sections/00-changelog.tex"
fi

(
  cd "$scratch_dir/base"
  "$latexpand_tool" main.tex
) > "$redline_dir/base.tex"

"$latexpand_tool" main.tex > "$redline_dir/current.tex"

python3 scripts/expand_redline_rows.py "$redline_dir/base.tex" "$redline_dir/current.tex"

"$latexdiff_tool" \
  --encoding=utf8 \
  --type=UNDERLINE \
  "$redline_dir/base.tex" \
  "$redline_dir/current.tex" \
  > "$redline_dir/osdp-piv-proposal-redline.tex"

python3 scripts/expand_redline_rows.py --clean-column-specs \
  "$redline_dir/osdp-piv-proposal-redline.tex"

# Break up crowded change markup and keep the long challenge label inside the margin.
perl -0pi \
  -e 's/\\DIFdelend \\DIFaddbegin/\\DIFdelend \\allowbreak\\DIFaddbegin/g;' \
  -e 's@/\\DIFdelbegin@/\\allowbreak\\DIFdelbegin@g;' \
  -e 's/(label \})(?=\\code\{OSDP-PIV-AUTO-CHALLENGE-v2\})/$1\\linebreak/g;' \
  "$redline_dir/osdp-piv-proposal-redline.tex"

perl -0pi -e \
  's/\\date\{\\today\}/\\date\{Redline: '"$base_short"' to '"$current_short"' working tree\\\\\\today\}/' \
  "$redline_dir/osdp-piv-proposal-redline.tex"

# Deleted headings can reuse counters; give redline links unique destinations.
perl -0pi -e 's/\\begin\{document\}/\\hypersetup{hypertexnames=false}\n\\begin{document}/' \
  "$redline_dir/osdp-piv-proposal-redline.tex"

latexmk \
  -xelatex \
  -interaction=nonstopmode \
  -halt-on-error \
  -outdir="$redline_dir" \
  "$redline_dir/osdp-piv-proposal-redline.tex"

echo "Redline PDF: $redline_dir/osdp-piv-proposal-redline.pdf"
