#!/bin/sh
# Builds release archives into dist/ with their checksums. Nothing is published.
set -eu
cd "$(dirname "$0")/.."
GO=${GO:-go}
version=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' agent/daemon/agent.go)
server=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' central/server/config.go)
[ -n "$version" ] && [ "$version" = "$server" ] || {
	echo "agent version '$version' and server version '$server' differ" >&2
	exit 1
}
[ ! -e "dist/$version" ] || {
	echo "dist/$version exists already; move it away first" >&2
	exit 1
}
(cd dashboard && npm ci --ignore-scripts --no-audit --no-fund && npm run typecheck && npm run build)
out=dist/$version
mkdir -p "$out"
for target in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64; do
	os=${target%/*}
	arch=${target#*/}
	name=dsf-$version-$os-$arch
	mkdir "$out/$name"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch "$GO" build -trimpath -ldflags="-s -w" -o "$out/$name/" ./agent/cmd/dsf-agent
	# The server is supported on Linux only.
	if [ "$os" = linux ]; then
		CGO_ENABLED=0 GOOS=$os GOARCH=$arch "$GO" build -trimpath -ldflags="-s -w" -o "$out/$name/" ./central/cmd/dsf-server
		cp -r dashboard/dist "$out/$name/dashboard"
		cp -r deployment/systemd "$out/$name/systemd"
	fi
	cp LICENSE README.md SECURITY.md CHANGELOG.md configs/dsf.example.json "$out/$name/"
	tar -C "$out" --sort=name --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" "$name"
	rm -r "${out:?}/$name"
done
(cd "$out" && sha256sum -- *.tar.gz >SHA256SUMS)
echo "release files are in $out"
