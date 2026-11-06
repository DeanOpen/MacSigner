#!/usr/bin/env bash
# Build OpenSC 0.27.1 + opensc-viettel.patch as a relocatable PKCS#11 module for macOS.
#
# Output (OUT_DIR, default ./out/opensc):
#   opensc-pkcs11.so       PKCS#11 module (Mach-O bundle, the name OpenSC itself uses on macOS)
#   libopensc.13.dylib     its only non-system dependency, referenced as @loader_path/libopensc.13.dylib
#   token-connectors.json  manifest for scripts/prepare-token-bundle.mjs (hashes of the files above)
#   LICENSE-OpenSC.txt, SOURCE.txt, opensc-viettel.patch   LGPL-2.1 material that must travel with the binaries
# Drop the directory at <MacSigner>/pkcs11/opensc/ (next to the executable) or bundle it, see README.md.
#
# Environment (all optional):
#   ARCHS          "arm64" (default), "x86_64", or "arm64 x86_64" for a universal module
#   OUT_DIR        output directory (must not exist or must be empty)
#   WORK_DIR       scratch directory (default: a new mktemp dir, removed on success unless KEEP_WORK=1)
#   SOURCES_DIR    directory holding opensc-0.27.1.tar.gz and openssl-3.5.9.tar.gz; missing files are
#                  downloaded there. Every file is verified against the SHA-256 below either way.
#   SIGN_IDENTITY  codesign identity ("-" = ad hoc, the default). A Developer ID identity also enables the
#                  hardened runtime and a secure timestamp, which notarization needs.
#   EVIDENCE       "static-only" (default) | "certificates-read" | "signing-tested": copied into the manifest.
#                  Raise it only after you tested that level with a real token.
#   MACOSX_DEPLOYMENT_TARGET  default 11.0
#   JOBS           parallel make jobs (default: CPU count)
set -euo pipefail

OPENSC_VERSION=0.27.1
OPENSC_URL="https://github.com/OpenSC/OpenSC/releases/download/${OPENSC_VERSION}/opensc-${OPENSC_VERSION}.tar.gz"
OPENSC_SHA256=976f4a23eaf3397a1a2c3a7aac80bf971a8c3d829c9a79f06145bfaeeae5eca7
OPENSSL_VERSION=3.5.9
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"
OPENSSL_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCH="$HERE/opensc-viettel.patch"
ARCHS="${ARCHS:-arm64}"
OUT_DIR="${OUT_DIR:-$PWD/out/opensc}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
EVIDENCE="${EVIDENCE:-static-only}"
JOBS="${JOBS:-$(sysctl -n hw.ncpu)}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"

die() { echo "error: $*" >&2; exit 1; }
log() { printf '\n==> %s\n' "$*"; }

[ "$(uname -s)" = Darwin ] || die "this script builds a macOS module and must run on macOS"
for tool in curl shasum tar patch make cc lipo install_name_tool otool codesign file; do
  command -v "$tool" >/dev/null || die "missing tool: $tool (install the Xcode command line tools)"
done
[ -f "$PATCH" ] || die "missing $PATCH"
case "$EVIDENCE" in static-only | certificates-read | signing-tested) ;; *) die "bad EVIDENCE: $EVIDENCE" ;; esac
for arch in $ARCHS; do
  case "$arch" in arm64 | x86_64) ;; *) die "unsupported arch: $arch (use arm64 and/or x86_64)" ;; esac
done
if [ -e "$OUT_DIR" ] && [ -n "$(ls -A "$OUT_DIR" 2>/dev/null)" ]; then
  die "OUT_DIR $OUT_DIR is not empty; refusing to overwrite"
fi

if [ -z "${WORK_DIR:-}" ]; then
  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/opensc-viettel.XXXXXX")"
  CLEAN_WORK=1
else
  mkdir -p "$WORK_DIR"
  CLEAN_WORK=0
fi
WORK_DIR="$(cd "$WORK_DIR" && pwd)"
SOURCES_DIR="${SOURCES_DIR:-$WORK_DIR/sources}"
mkdir -p "$SOURCES_DIR"
SOURCES_DIR="$(cd "$SOURCES_DIR" && pwd)"

# fetch <file name> <url> <sha256>: use the cached file if it verifies, else download and verify.
fetch() {
  local name="$1" url="$2" sha="$3" file="$SOURCES_DIR/$1"
  if [ -f "$file" ] && [ "$(shasum -a 256 "$file" | cut -d' ' -f1)" = "$sha" ]; then
    echo "have $name (sha256 ok)"
    return
  fi
  [ ! -f "$file" ] || echo "cached $name does not match the expected sha256; downloading again"
  curl -fL --retry 3 -o "$file.part" "$url"
  mv "$file.part" "$file"
  [ "$(shasum -a 256 "$file" | cut -d' ' -f1)" = "$sha" ] || die "sha256 mismatch for $name"
  echo "downloaded $name (sha256 ok)"
}

log "Sources"
fetch "opensc-${OPENSC_VERSION}.tar.gz" "$OPENSC_URL" "$OPENSC_SHA256"
fetch "openssl-${OPENSSL_VERSION}.tar.gz" "$OPENSSL_URL" "$OPENSSL_SHA256"

build_arch() {
  local arch="$1" root="$WORK_DIR/$1"
  local ossl="$root/ossl" prefix="$root/opensc"
  local cflags="-arch $arch -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
  rm -rf "$root"
  mkdir -p "$root"

  log "[$arch] OpenSSL ${OPENSSL_VERSION} (static, private to this build)"
  tar -xzf "$SOURCES_DIR/openssl-${OPENSSL_VERSION}.tar.gz" -C "$root"
  (
    cd "$root/openssl-${OPENSSL_VERSION}"
    local target=darwin64-arm64-cc
    [ "$arch" = x86_64 ] && target=darwin64-x86_64-cc
    ./Configure "$target" no-shared no-tests no-docs no-apps "-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET" \
      --prefix="$ossl" --openssldir="$ossl/ssl" >"$root/openssl-configure.log" 2>&1
    make -j"$JOBS" >"$root/openssl-build.log" 2>&1
    make install_sw >"$root/openssl-install.log" 2>&1
  ) || { tail -30 "$root"/openssl-*.log >&2; die "OpenSSL build failed for $arch (logs in $root)"; }
  local libdir="$ossl/lib"
  [ -f "$libdir/libcrypto.a" ] || libdir="$ossl/lib64"
  [ -f "$libdir/libcrypto.a" ] || die "OpenSSL did not produce libcrypto.a"

  log "[$arch] OpenSC ${OPENSC_VERSION} + opensc-viettel.patch"
  tar -xzf "$SOURCES_DIR/opensc-${OPENSC_VERSION}.tar.gz" -C "$root"
  local src="$root/opensc-${OPENSC_VERSION}"
  (cd "$src" && patch -p1 --forward <"$PATCH") || die "patch does not apply to OpenSC ${OPENSC_VERSION}"
  # pkcs15-feitian.c is #included from pkcs15-syn.c; without dependency tracking make would not notice it.
  touch "$src/src/libopensc/pkcs15-syn.c"
  (
    cd "$src"
    local host_args=()
    if [ "$arch" != "$(uname -m)" ]; then
      host_args=(--host="$arch-apple-darwin" --build="$(uname -m)-apple-darwin")
    fi
    CC="cc" CFLAGS="-O2 $cflags" \
      LDFLAGS="-arch $arch -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET -Wl,-headerpad_max_install_names" \
      OPENSSL_CFLAGS="-I$ossl/include" OPENSSL_LIBS="-L$libdir -lssl -lcrypto" \
      ZLIB_CFLAGS="" ZLIB_LIBS="-lz" \
      ./configure --prefix="$prefix" ${host_args[@]+"${host_args[@]}"} \
        --disable-readline --disable-man-pages --disable-doc --disable-notify \
        --disable-tests --disable-cmocka --disable-dependency-tracking >"$root/opensc-configure.log" 2>&1
    make -j"$JOBS" >"$root/opensc-build.log" 2>&1
    make install >"$root/opensc-install.log" 2>&1
  ) || { tail -40 "$root"/opensc-*.log >&2; die "OpenSC build failed for $arch (logs in $root)"; }
  [ -f "$prefix/lib/opensc-pkcs11.so" ] && [ -f "$prefix/lib/libopensc.13.dylib" ] \
    || die "OpenSC install lacks opensc-pkcs11.so or libopensc.13.dylib (SONAME changed? update this script)"
}

for arch in $ARCHS; do build_arch "$arch"; done

log "Assemble $OUT_DIR"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
set -- $ARCHS
if [ "$#" -eq 1 ]; then
  cp "$WORK_DIR/$1/opensc/lib/opensc-pkcs11.so" "$WORK_DIR/$1/opensc/lib/libopensc.13.dylib" "$OUT_DIR/"
else
  for f in opensc-pkcs11.so libopensc.13.dylib; do
    inputs=()
    for arch in $ARCHS; do inputs+=("$WORK_DIR/$arch/opensc/lib/$f"); done
    lipo -create "${inputs[@]}" -output "$OUT_DIR/$f"
  done
fi
chmod u+w "$OUT_DIR"/*

# The build tree's absolute install name must become @loader_path, or the module only loads on this machine.
# A universal file has one absolute path per slice, so change every distinct one.
ORIGINAL_DEPS="$(otool -L "$OUT_DIR/opensc-pkcs11.so" | awk '/libopensc\.13\.dylib/ && $1 !~ /^@/ {print $1}' | sort -u)"
[ -n "$ORIGINAL_DEPS" ] || die "opensc-pkcs11.so does not reference libopensc.13.dylib"
install_name_tool -id "@loader_path/libopensc.13.dylib" "$OUT_DIR/libopensc.13.dylib"
while IFS= read -r dep; do
  install_name_tool -change "$dep" "@loader_path/libopensc.13.dylib" "$OUT_DIR/opensc-pkcs11.so"
done <<<"$ORIGINAL_DEPS"

# install_name_tool invalidates signatures (arm64 refuses unsigned code), so sign again.
sign_args=(--force --sign "$SIGN_IDENTITY")
[ "$SIGN_IDENTITY" = "-" ] || sign_args+=(--options runtime --timestamp)
codesign "${sign_args[@]}" "$OUT_DIR/libopensc.13.dylib" "$OUT_DIR/opensc-pkcs11.so"

# Nothing but system libraries may remain, and no path may point into the build tree.
for f in opensc-pkcs11.so libopensc.13.dylib; do
  bad="$(otool -L "$OUT_DIR/$f" | grep -E '^[[:space:]]' | awk '{print $1}' | grep -Ev '^(/usr/lib/|/System/Library/|@loader_path/)' || true)"
  [ -z "$bad" ] || die "$f still has non-relocatable dependencies: $bad"
  codesign --verify --strict "$OUT_DIR/$f" || die "$f signature is invalid"
done

cp "$WORK_DIR/$1/opensc-${OPENSC_VERSION}/COPYING" "$OUT_DIR/LICENSE-OpenSC.txt"
cp "$PATCH" "$OUT_DIR/opensc-viettel.patch"
cat >"$OUT_DIR/SOURCE.txt" <<TXT
This directory contains OpenSC ${OPENSC_VERSION} (LGPL-2.1-or-later) built with the opensc-viettel patch.
Corresponding source:
  OpenSC ${OPENSC_VERSION}: ${OPENSC_URL}
    sha256 ${OPENSC_SHA256}
  patch: opensc-viettel.patch (this directory; also third_party/opensc-viettel/ in the MacSigner repository)
  OpenSSL ${OPENSSL_VERSION} (Apache-2.0), statically linked: ${OPENSSL_URL}
    sha256 ${OPENSSL_SHA256}
Build script: third_party/opensc-viettel/build-opensc-macos.sh (ARCHS="${ARCHS}", deployment target ${MACOSX_DEPLOYMENT_TARGET}).
The library is not affiliated with, or endorsed by, the OpenSC project, Feitian or Viettel-CA.
TXT

case "$ARCHS" in
  arm64) MANIFEST_ARCH=aarch64 ;;
  x86_64) MANIFEST_ARCH=x86_64 ;;
  *) MANIFEST_ARCH=universal ;;
esac
sha() { shasum -a 256 "$OUT_DIR/$1" | cut -d' ' -f1; }
cat >"$OUT_DIR/token-connectors.json" <<JSON
{
  "schema": 1,
  "connectors": [
    {
      "id": "opensc",
      "platform": "macos",
      "architecture": "$MANIFEST_ARCH",
      "evidence": "$EVIDENCE",
      "files": [
        { "name": "opensc-pkcs11.so", "source": "opensc-pkcs11.so", "sha256": "$(sha opensc-pkcs11.so)" },
        { "name": "libopensc.13.dylib", "source": "libopensc.13.dylib", "sha256": "$(sha libopensc.13.dylib)" },
        { "name": "LICENSE-OpenSC.txt", "source": "LICENSE-OpenSC.txt", "sha256": "$(sha LICENSE-OpenSC.txt)" },
        { "name": "SOURCE.txt", "source": "SOURCE.txt", "sha256": "$(sha SOURCE.txt)" },
        { "name": "opensc-viettel.patch", "source": "opensc-viettel.patch", "sha256": "$(sha opensc-viettel.patch)" }
      ]
    }
  ]
}
JSON

[ "$CLEAN_WORK" = 1 ] && [ "${KEEP_WORK:-0}" != 1 ] && rm -rf "$WORK_DIR"
log "Done"
file "$OUT_DIR/opensc-pkcs11.so" "$OUT_DIR/libopensc.13.dylib"
otool -L "$OUT_DIR/opensc-pkcs11.so"
(cd "$OUT_DIR" && shasum -a 256 opensc-pkcs11.so libopensc.13.dylib)
