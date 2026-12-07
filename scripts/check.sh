#!/bin/sh
# Local quality gate (replaces hosted CI, which this project does not use).
# Usage: sh scripts/check.sh
set -e
cd "$(dirname "$0")/.."

echo "== engine"
cd engine
test -z "$(gofmt -l .)" || { gofmt -l .; echo "gofmt: files need formatting"; exit 1; }
go vet ./...
go test -count=1 ./...
cd ..

echo "== web"
cd web
npx next typegen >/dev/null
npx tsc --noEmit
npx eslint src
npm run build
cd ..

echo "== decoys"
(cd packages/veyl-decoys && node --test)

echo "all checks passed"
