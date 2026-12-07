#!/usr/bin/env bash
# Build a portable, self-contained ZorpInvader suite.
#
#   packaging/portable/build-suite.sh
#
# Output (under <repo>/dist, override with ZI_SUITE_DIST):
#   zorpinvader-suite-<VERSION>-x86_64-linux/       the tree
#   zorpinvader-suite-<VERSION>-x86_64-linux.tar.gz  the archive
#   zorpinvader-suite-<VERSION>-x86_64-linux.tar.gz.sha256
#
# The suite has no distro dependencies: a static musl zorpinvader, an Alpine
# musl tor + curl run through the bundled loader, the shared objects they need
# and a CA bundle. It needs no root and no package manager.
#
# Downloads are cached, so re-running is cheap and offline-safe once warm.
# Environment knobs:
#   ZI_SUITE_CACHE  download/staging cache (default: packaging/portable/.cache)
#   ZI_SUITE_DIST   output directory          (default: <repo>/dist)
#   CARGO_TARGET_DIR target dir               (default: /root/.hermes/cache/scratch/portable-target)

set -euo pipefail

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=${REPO_ROOT:-$(cd -- "$SCRIPT_DIR/../.." && pwd)}
[ -f "$REPO_ROOT/Cargo.toml" ] || die "no Cargo.toml at $REPO_ROOT"

CACHE_DIR=${ZI_SUITE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/zorpinvader-suite}
DIST_DIR=${ZI_SUITE_DIST:-$REPO_ROOT/dist}
TARGET_DIR=${CARGO_TARGET_DIR:-/root/.hermes/cache/scratch/portable-target}
APK_CACHE=$CACHE_DIR/apk
IDX_CACHE=$CACHE_DIR/index
STAGE=$CACHE_DIR/rootfs

ALPINE_BRANCH=v3.22
ALPINE_ARCH=x86_64
MAIN_URL=https://dl-cdn.alpinelinux.org/alpine/$ALPINE_BRANCH/main/$ALPINE_ARCH
COMMUNITY_URL=https://dl-cdn.alpinelinux.org/alpine/$ALPINE_BRANCH/community/$ALPINE_ARCH

# Packages needed for tor + curl (verified combination). Resolved against the
# live APKINDEX so versions may drift without breaking the script; if a name is
# gone the script fails loudly with the index URL it used.
MAIN_PKGS=(
  libevent zlib xz-libs zstd-libs openssl libssl3 libcrypto3 libseccomp
  libcap2 musl ca-certificates-bundle curl libcurl brotli-libs c-ares
  libidn2 libpsl libunistring nghttp2-libs
)
COMMUNITY_PKGS=(tor nghttp3)

fetch() { # fetch <url> <dest>
  local url=$1 dest=$2
  if [ -s "$dest" ]; then
    log "cached $(basename "$dest")"
    return 0
  fi
  log "download $url"
  curl -fsSL --retry 3 --connect-timeout 20 -o "$dest.part" "$url" \
    || die "download failed: $url"
  mv "$dest.part" "$dest"
}

fetch_index() { # fetch_index <repo-name> <base-url> ; sets INDEX_<NAME>
  local name=$1 base=$2 tarball=$IDX_CACHE/$1-APKINDEX.tar.gz
  mkdir -p "$IDX_CACHE"
  fetch "$base/APKINDEX.tar.gz" "$tarball"
  # The index is a tar.gz with an APKINDEX member; keep just that.
  tar -xzf "$tarball" -O APKINDEX > "$IDX_CACHE/$name-APKINDEX" 2>/dev/null \
    || die "cannot unpack $tarball"
}

# pkg_filename <index> <name> -> prints P:name's exact file name
pkg_filename() {
  python3 - "$1" "$2" <<'PY'
import sys
index, want = sys.argv[1], sys.argv[2]
with open(index, encoding="utf-8", errors="replace") as fh:
    cur = {}
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            if cur.get("P") == want:
                print("%s-%s.apk" % (cur["P"], cur["V"]))
                raise SystemExit(0)
            cur = {}
            continue
        if line[:2] in ("P:", "V:"):
            cur[line[0]] = line[2:]
    if cur.get("P") == want:
        print("%s-%s.apk" % (cur["P"], cur["V"]))
        raise SystemExit(0)
raise SystemExit(1)
PY
}

log "repo:   $REPO_ROOT"
VERSION=$(cd "$REPO_ROOT" && cargo metadata --no-deps --format-version 1 2>/dev/null \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["packages"][0]["version"])')
[ -n "$VERSION" ] || die "cannot read version from cargo metadata"
SUITE_NAME=zorpinvader-suite-$VERSION-x86_64-linux
SUITE=$DIST_DIR/$SUITE_NAME
log "version: $VERSION"

mkdir -p "$APK_CACHE" "$IDX_CACHE" "$DIST_DIR"

log "step 1/7: resolve Alpine package indexes"
fetch_index main "$MAIN_URL"
fetch_index community "$COMMUNITY_URL"

log "step 2/7: download Alpine packages"
for pkg in "${MAIN_PKGS[@]}"; do
  file=$(pkg_filename "$IDX_CACHE/main-APKINDEX" "$pkg") \
    || die "package '$pkg' missing from $MAIN_URL/APKINDEX.tar.gz"
  fetch "$MAIN_URL/$file" "$APK_CACHE/$file"
done
for pkg in "${COMMUNITY_PKGS[@]}"; do
  file=$(pkg_filename "$IDX_CACHE/community-APKINDEX" "$pkg") \
    || die "package '$pkg' missing from $COMMUNITY_URL/APKINDEX.tar.gz"
  fetch "$COMMUNITY_URL/$file" "$APK_CACHE/$file"
done

log "step 3/7: stage extracted packages"
rm -rf "$STAGE"
mkdir -p "$STAGE"
for apk in "$APK_CACHE"/*.apk; do
  tar --warning=no-unknown-keyword -xzf "$apk" -C "$STAGE" 2>/dev/null \
    || tar -xzf "$apk" -C "$STAGE" 2>/dev/null \
    || die "cannot extract $apk"
done

log "step 4/7: build static musl zorpinvader"
mkdir -p "$TARGET_DIR"
(cd "$REPO_ROOT" && CARGO_TARGET_DIR="$TARGET_DIR" \
  cargo build --release --target x86_64-unknown-linux-musl --bin zorpinvader)
BIN=$TARGET_DIR/x86_64-unknown-linux-musl/release/zorpinvader
[ -x "$BIN" ] || die "build produced no binary at $BIN"
file "$BIN" | grep -q 'static-pie linked\|statically linked' \
  || die "$BIN is not statically linked (not portable)"

log "step 5/7: assemble $SUITE_NAME"
rm -rf "$SUITE"
mkdir -p "$SUITE/bin" "$SUITE/tor" "$SUITE/lib" "$SUITE/share"
cp "$BIN" "$SUITE/bin/zorpinvader"
chmod 0755 "$SUITE/bin/zorpinvader"

# Loader and every shared object, flattened, symlinks dereferenced so each
# SONAME is a real file and nothing depends on the build host's layout.
for d in lib usr/lib; do
  [ -d "$STAGE/$d" ] || continue
  find "$STAGE/$d" -maxdepth 1 \( -type f -o -type l \) -name '*.so*' -print0 \
    | while IFS= read -r -d '' so; do
        cp -Lf "$so" "$SUITE/lib/"
      done
done
[ -e "$SUITE/lib/ld-musl-x86_64.so.1" ] || die "musl loader missing from lib/"
chmod 0755 "$SUITE/lib"/ld-musl-x86_64.so.1

cp -L "$STAGE/usr/bin/tor" "$SUITE/tor/tor.bin"
cp -L "$STAGE/usr/bin/curl" "$SUITE/bin/curl.bin"
chmod 0755 "$SUITE/tor/tor.bin" "$SUITE/bin/curl.bin"

CA_SRC=$STAGE/etc/ssl/certs/ca-certificates.crt
[ -f "$CA_SRC" ] || die "no CA bundle at $CA_SRC"
cp "$CA_SRC" "$SUITE/share/ca-certificates.crt"
if [ -d "$STAGE/etc/ssl/certs/ca-certificates" ]; then
  cp -a "$STAGE/etc/ssl/certs/ca-certificates" "$SUITE/share/"
fi

# --- launchers -------------------------------------------------------------
cat > "$SUITE/zi" <<'SH'
#!/bin/sh
# ZorpInvader portable launcher: run the suite from wherever it was unpacked.
# Pure shell: works with an empty PATH (only builtins are used).
set -e
self=$0
# Resolve symlinks when readlink exists; with an empty PATH we keep $0 as-is
# (only builtins are used, so the launcher still works without /usr/bin).
while [ -L "$self" ] && command -v readlink >/dev/null 2>&1; do
  target=$(readlink "$self")
  case $target in
    /*) self=$target ;;
    *)  case $self in */*) self=${self%/*}/$target ;; *) self=$target ;; esac ;;
  esac
done
case $self in
  */*) selfdir=${self%/*} ;;
  *)   selfdir=. ;;
esac
root=$(CDPATH= cd -- "$selfdir" && pwd -P)
exec "$root/bin/zorpinvader" "$@"
SH
chmod 0755 "$SUITE/zi"

cat > "$SUITE/bin/curl" <<'SH'
#!/bin/sh
# Bundled curl: Alpine musl build run through the suite's own loader.
# Pure shell: works with an empty PATH (only builtins are used).
set -e
self=$0
while [ -L "$self" ] && command -v readlink >/dev/null 2>&1; do
  target=$(readlink "$self")
  case $target in
    /*) self=$target ;;
    *)  case $self in */*) self=${self%/*}/$target ;; *) self=$target ;; esac ;;
  esac
done
case $self in
  */*) selfdir=${self%/*} ;;
  *)   selfdir=. ;;
esac
root=$(CDPATH= cd -- "$selfdir/.." && pwd -P)
: "${SSL_CERT_FILE:=$root/share/ca-certificates.crt}"
export SSL_CERT_FILE
exec "$root/lib/ld-musl-x86_64.so.1" --library-path "$root/lib" "$root/bin/curl.bin" "$@"
SH
chmod 0755 "$SUITE/bin/curl"

cat > "$SUITE/tor/tor" <<'SH'
#!/bin/sh
# Bundled tor: Alpine musl build run through the suite's own loader.
# Pure shell: works with an empty PATH (only builtins are used).
set -e
self=$0
while [ -L "$self" ] && command -v readlink >/dev/null 2>&1; do
  target=$(readlink "$self")
  case $target in
    /*) self=$target ;;
    *)  case $self in */*) self=${self%/*}/$target ;; *) self=$target ;; esac ;;
  esac
done
case $self in
  */*) selfdir=${self%/*} ;;
  *)   selfdir=. ;;
esac
root=$(CDPATH= cd -- "$selfdir/.." && pwd -P)
exec "$root/lib/ld-musl-x86_64.so.1" --library-path "$root/lib" "$root/tor/tor.bin" "$@"
SH
chmod 0755 "$SUITE/tor/tor"

# --- docs ------------------------------------------------------------------
cp "$REPO_ROOT/LICENSE" "$SUITE/LICENSE"
cp "$SCRIPT_DIR/THIRD-PARTY.md" "$SUITE/THIRD-PARTY.md"

cat > "$SUITE/README.md" <<EOF
# ZorpInvader portable suite $VERSION (x86_64 Linux)

A self-contained build of ZorpInvader and the programs it shells out to. It
needs **no root, no package manager and no installed libraries**: the main
binary is statically linked against musl, and tor and curl are Alpine musl
builds run through the loader in \`lib/\`.

    zi                      launcher (use this)
    bin/zorpinvader         static musl binary
    bin/curl, bin/curl.bin  bundled curl + wrapper
    tor/tor, tor/tor.bin    bundled tor + wrapper
    lib/                    musl loader and shared objects
    share/ca-certificates.crt

Unpack anywhere you can write and call \`./zi\`; nothing is installed
system-wide. \`zi\` finds its own directory, and the binary puts \`bin/\` and
\`tor/\` on \`PATH\` for itself, so its curl/tor lookups hit the bundled copies
even when neither is installed.

## Run a worker without root

A worker (client) only opens TCP connections, so it does not need root:

    ./zi --client http://CONTROLLER:19000 --connect \\
         --client-name my-node \\
         --results-dir ./results --state ./results/node.progress

\`--connect\` forces the unprivileged connect-scan engine. Results land in
\`--results-dir\` (\`open_ports.csv\`). A user without a home directory should
point \`HOME\` at a writable place, e.g. \`HOME=/tmp ./zi ...\`.

Onion controllers work too (\`--client http://xxxx.onion ...\` uses the bundled
tor); tor's state goes next to \`--state\` or into \`--tor-dir\`.

## Run the controller

The controller never transmits and needs no privileges:

    ./zi --server 0.0.0.0:19000 --range 10.0.0.0/8 -p 22,80,443 \\
         --results-dir ./results --state ./results/controller.progress

It serves a status panel over HTTP on that port; open
\`http://CONTROLLER:19000/\` in a browser to watch workers and found ports.
Put it behind a TLS proxy (Caddy/nginx/cloudflared) if it is exposed.
Add \`--token SECRET\` so only workers that know the token can join, and
\`--tor\` to publish it as an onion service instead of opening a port.

Licensed AGPL-3.0; see LICENSE.
EOF

log "step 6/7: create tarball"
TARBALL=$DIST_DIR/$SUITE_NAME.tar.gz
rm -f "$TARBALL" "$TARBALL.sha256"
tar -C "$DIST_DIR" -czf "$TARBALL" "$SUITE_NAME"

log "step 7/7: checksum"
(cd "$DIST_DIR" && sha256sum "$SUITE_NAME.tar.gz" > "$SUITE_NAME.tar.gz.sha256")

# A versionless alias, so the install one-liner can point at
# releases/latest/download/zorpinvader-suite-x86_64-linux.tar.gz and keep working
# across releases. Tar it from the same tree so both archives are identical
# content, and checksum it the same way.
ALIAS_NAME=zorpinvader-suite-x86_64-linux
(
  rm -rf "$DIST_DIR/$ALIAS_NAME"
  cp -a "$SUITE" "$DIST_DIR/$ALIAS_NAME"
  rm -f "$DIST_DIR/$ALIAS_NAME.tar.gz" "$DIST_DIR/$ALIAS_NAME.tar.gz.sha256"
  tar -C "$DIST_DIR" -czf "$DIST_DIR/$ALIAS_NAME.tar.gz" "$ALIAS_NAME"
  (cd "$DIST_DIR" && sha256sum "$ALIAS_NAME.tar.gz" > "$ALIAS_NAME.tar.gz.sha256")
  rm -rf "$DIST_DIR/$ALIAS_NAME"
)

log "done"
printf '  suite:   %s\n' "$SUITE"
printf '  tarball: %s (%s)\n' "$TARBALL" "$(du -h "$TARBALL" | cut -f1)"
printf '  sha256:  %s\n' "$(cut -d' ' -f1 "$TARBALL.sha256")"
printf '  alias:   %s\n' "$DIST_DIR/$ALIAS_NAME.tar.gz"
