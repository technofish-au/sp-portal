#!/usr/bin/env bash
# make-notices.sh — render this repo's third-party notices into
# dist/notices/ (R9-1). Legs enabled by env vars:
#
#   GO_PKGS="./cmd/sp-server"   go-licenses leg (Go module deps)
#   NPM_DIR="web"               license-checker leg (production npm deps)
#
# Output:
#   dist/notices/go-licenses.csv          module -> license report
#   dist/notices/go-licenses/             full license texts per Go dep
#   dist/notices/npm-licenses.json        license-checker report
#   dist/notices/npm-licenses/            license files per npm package
#   dist/notices/THIRD-PARTY-NOTICES.md   composed summary
#
# Tool versions are pinned. Docker is used when the host toolchain is
# absent; either way the repo is the only input.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${NOTICES_DIR:-dist/notices}"
VERSION="${NOTICES_VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"

GO_LICENSES="${GO_LICENSES:-github.com/google/go-licenses@v1.6.0}"
LICENSE_CHECKER="${LICENSE_CHECKER:-license-checker@25.0.1}"
GO_IMAGE="${GO_IMAGE:-golang:1.26-trixie}"
NODE_IMAGE="${NODE_IMAGE:-node:24-trixie-slim}"

GO_PKGS="${GO_PKGS:-}"
# Module dir relative to repo root (the appliance's console lives at
# console/); "." by default.
GO_DIR="${GO_DIR:-.}"
# First-party packages carry no OSS license file — go-licenses fails the
# run on "unknown" licenses without --ignore.
GO_IGNORE="${GO_IGNORE:-}"
NPM_DIR="${NPM_DIR:-}"

mkdir -p "$ROOT/$OUT"

have() { command -v "$1" >/dev/null 2>&1; }

# --- Go leg -----------------------------------------------------------------
# go-licenses report: CSV "pkg,license-url,license-name".
# go-licenses save:   copies each dep's license file into go-licenses/.
if [ -n "$GO_PKGS" ]; then
	echo "== go leg: $GO_PKGS"
	ignore_flag=()
	if [ -n "$GO_IGNORE" ]; then
		ignore_flag=(--ignore "$GO_IGNORE")
	fi
	if have go; then
		# shellcheck disable=SC2086
		(cd "$ROOT/$GO_DIR" && env GOWORK=off GOFLAGS=-buildvcs=false \
			go run "$GO_LICENSES" report $GO_PKGS "${ignore_flag[@]}") \
			>"$ROOT/$OUT/go-licenses.csv"
		# shellcheck disable=SC2086
		(cd "$ROOT/$GO_DIR" && env GOWORK=off GOFLAGS=-buildvcs=false \
			go run "$GO_LICENSES" save $GO_PKGS \
				--save_path "$ROOT/$OUT/go-licenses" --force "${ignore_flag[@]}")
	elif have docker; then
		mkdir -p "$ROOT/$OUT/.gomodcache" "$ROOT/$OUT/.gocache"
		# /go/pkg/sumdb is tmpfs'd like the test compose stack — `go run
		# tool@ver` module verification fails without a writable dir there.
		docker run --rm \
			-e GOWORK=off -e GOFLAGS=-buildvcs=false -e HOME=/tmp \
			-e GOCACHE=/cache/go-build \
			--tmpfs /go/pkg/sumdb \
			-v "$ROOT:/src" -v "$ROOT/$OUT/.gomodcache:/go/pkg/mod" \
			-v "$ROOT/$OUT/.gocache:/cache" \
			-w "/src/$GO_DIR" -u "$(id -u):$(id -g)" "$GO_IMAGE" \
			bash -c "go run $GO_LICENSES report $GO_PKGS ${ignore_flag[*]}" \
			>"$ROOT/$OUT/go-licenses.csv"
		docker run --rm \
			-e GOWORK=off -e GOFLAGS=-buildvcs=false -e HOME=/tmp \
			-e GOCACHE=/cache/go-build \
			--tmpfs /go/pkg/sumdb \
			-v "$ROOT:/src" -v "$ROOT/$OUT/.gomodcache:/go/pkg/mod" \
			-v "$ROOT/$OUT/.gocache:/cache" \
			-w "/src/$GO_DIR" -u "$(id -u):$(id -g)" "$GO_IMAGE" \
			bash -c "go run $GO_LICENSES save $GO_PKGS \
				--save_path /src/$OUT/go-licenses --force ${ignore_flag[*]}"
	else
		echo "FATAL: need go or docker for the go leg" >&2; exit 1
	fi
	rows=$(wc -l <"$ROOT/$OUT/go-licenses.csv" | tr -d ' ')
	echo "   go-licenses.csv: $rows deps"
fi

# --- npm leg ----------------------------------------------------------------
# license-checker --json --production over the installed tree; the
# --relativeLicensePath entries are then copied into npm-licenses/ so the
# artifact carries the actual license texts.
if [ -n "$NPM_DIR" ]; then
	echo "== npm leg: $NPM_DIR"
	if [ -d "$ROOT/$NPM_DIR/node_modules" ]; then
		(cd "$ROOT/$NPM_DIR" && npx --yes "$LICENSE_CHECKER" \
			--json --production --relativeLicensePath) \
			>"$ROOT/$OUT/npm-licenses.json"
	elif have docker; then
		# node_modules goes in a named volume so a Linux container never
		# mixes binaries into a host (e.g. macOS) install.
		nmvol="sp-notices-$(basename "$ROOT")-node_modules"
		docker run --rm \
			-e HOME=/tmp -e npm_config_cache=/tmp/.npm -e CI=true \
			-v "$ROOT:/src" -v "$nmvol:/src/$NPM_DIR/node_modules" \
			-w "/src/$NPM_DIR" "$NODE_IMAGE" \
			sh -c "npm ci --no-audit --no-fund >/dev/null && \
				npx --yes $LICENSE_CHECKER --json --production --relativeLicensePath" \
			>"$ROOT/$OUT/npm-licenses.json"
	else
		echo "FATAL: need $NPM_DIR/node_modules or docker for the npm leg" >&2
		exit 1
	fi
	# Copy each package's license file out of node_modules next to the JSON.
	# Emitted as a tar on stdout so the files land with host ownership.
	if [ -d "$ROOT/$NPM_DIR/node_modules" ]; then
		node "$ROOT/scripts/collect-npm-licenses.mjs" "$ROOT/$NPM_DIR" \
			<"$ROOT/$OUT/npm-licenses.json" | tar -x -C "$ROOT/$OUT"
	else
		docker run --rm -i \
			-v "$ROOT:/src" -v "$nmvol:/src/$NPM_DIR/node_modules" \
			-w "/src/$NPM_DIR" "$NODE_IMAGE" \
			node "/src/scripts/collect-npm-licenses.mjs" "/src/$NPM_DIR" \
			<"$ROOT/$OUT/npm-licenses.json" | tar -x -C "$ROOT/$OUT"
	fi
	rows=$(node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8"));console.log(Object.keys(d).length)' \
		<"$ROOT/$OUT/npm-licenses.json" 2>/dev/null || echo '?')
	echo "   npm-licenses.json: $rows packages"
fi

# --- THIRD-PARTY-NOTICES.md ---------------------------------------------------
md="$ROOT/$OUT/THIRD-PARTY-NOTICES.md"
{
	echo "# Third-party notices"
	echo
	echo "Product component: \`$(basename "$ROOT")\`  ·  version \`$VERSION\`"
	echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo
	echo "This file lists third-party dependencies shipped in this component."
	echo "Full license texts are included alongside it in this directory."
	if [ -n "$GO_PKGS" ]; then
		echo
		echo "## Go modules"
		echo
		awk -F, '{ gsub(/"/, ""); printf "- `%s` — %s\n", $1, $3 }' \
			"$ROOT/$OUT/go-licenses.csv"
		echo
		echo "License texts: \`go-licenses/\`"
	fi
	if [ -n "$NPM_DIR" ]; then
		echo
		echo "## npm packages (production dependencies)"
		echo
		# shellcheck disable=SC2016
		node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8"));for(const [k,v]of Object.entries(d))console.log(`- \`${k}\` — ${v.licenses}`)' \
			<"$ROOT/$OUT/npm-licenses.json"
		echo
		echo "License texts: \`npm-licenses/\`"
	fi
} >"$md"
echo "== wrote $md"
