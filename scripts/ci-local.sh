#!/usr/bin/env bash
# Local mirror of the three GitHub CI workflows (backend + both FE apps).
# Run before pushing anything anywhere.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"

echo "== backend: mvnw verify"
(cd "$root/backend" && ./mvnw -B -q verify)

for fe in helloauth-account-center helloauth-web; do
    echo "== $fe: lint + build"
    (cd "$root/frontend/$fe" && npm run lint >/dev/null && npm run build >/dev/null)
done

echo "ALL GREEN"
