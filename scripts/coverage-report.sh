#!/usr/bin/env sh
# Summarise a Go coverage profile per package as a Markdown table and fail
# when total statement coverage is below the threshold.
#
#   scripts/coverage-report.sh coverage.out [threshold-percent]
#
# A profile written with -coverpkg by several test binaries lists the same
# block once per binary; a block counts as covered if any binary ran it.
set -eu
profile=${1:?usage: coverage-report.sh coverage.out [threshold]}
threshold=${2:-70}
awk -v threshold="$threshold" '
  NR == 1 { next }                      # "mode: ..." line
  {
    split($1, loc, ":"); file = loc[1]
    pkg = file; sub(/\/[^\/]*$/, "", pkg); sub(/^github.com\/meridian-observability\/meridian\//, "", pkg)
    if (!($1 in stmts)) { stmts[$1] = $2; owner[$1] = pkg }
    if ($3 > 0) hit[$1] = 1
  }
  END {
    for (b in stmts) {
      p = owner[b]; total[p] += stmts[b]; all += stmts[b]
      if (b in hit) { covered[p] += stmts[b]; allCovered += stmts[b] }
    }
    print "| Package | Statements | Coverage |"
    print "|---|---:|---:|"
    n = 0; for (p in total) names[++n] = p
    for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (names[j] < names[i]) { t = names[i]; names[i] = names[j]; names[j] = t }
    for (i = 1; i <= n; i++) { p = names[i]; printf "| %s | %d | %.1f%% |\n", p, total[p], 100 * covered[p] / total[p] }
    pct = all ? 100 * allCovered / all : 0
    printf "| **total** | **%d** | **%.1f%%** |\n\n", all, pct
    if (pct < threshold) { printf "Coverage %.1f%% is below the %s%% threshold.\n", pct, threshold; exit 1 }
    printf "Coverage %.1f%% meets the %s%% threshold.\n", pct, threshold
  }' "$profile"
