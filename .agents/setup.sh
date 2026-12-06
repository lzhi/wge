#!/usr/bin/env bash
set -euo pipefail

# Idempotent, non-interactive cloud environment setup for lzhi/wge (Ubuntu 24.04+).

# 1. Install required system packages (skip apt-get if all are already installed)
REQUIRED_PKGS=(
  ragel
  pkg-config
  zip
  unzip
  tar
  curl
  automake
  autoconf
  libtool
  bison
  flex
  nasm
  python3
  libyajl-dev
  liblzma-dev
  libxml2-dev
  libcurl4-openssl-dev
  libpcre3-dev
  libhyperscan-dev
)
MISSING_PKGS=()
for pkg in "${REQUIRED_PKGS[@]}"; do
  if ! dpkg -s "$pkg" >/dev/null 2>&1; then
    MISSING_PKGS+=("$pkg")
  fi
done
if [ "${#MISSING_PKGS[@]}" -gt 0 ]; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${MISSING_PKGS[@]}"
fi

# 2. Install ANTLR 4.13.2 jar into user-local lib (no root write to /usr/local/lib needed)
ANTLR_JAR="$HOME/.local/lib/antlr-4.13.2-complete.jar"
mkdir -p "$HOME/.local/lib" "$HOME/.local/bin"
if [ ! -f "$ANTLR_JAR" ]; then
  curl -fsSL "https://www.antlr.org/download/antlr-4.13.2-complete.jar" -o "${ANTLR_JAR}.tmp"
  mv "${ANTLR_JAR}.tmp" "$ANTLR_JAR"
fi

# Transparently rewrite /usr/local/lib/antlr-4.13.2-complete.jar when not present in system path
cat <<EOF > "$HOME/.local/bin/java"
#!/usr/bin/env bash
args=()
for arg in "\$@"; do
  if [ ! -f "/usr/local/lib/antlr-4.13.2-complete.jar" ]; then
    arg="\${arg//\/usr\/local\/lib\/antlr-4.13.2-complete.jar/$ANTLR_JAR}"
  fi
  args+=("\$arg")
done
exec /usr/bin/java "\${args[@]}"
EOF
chmod +x "$HOME/.local/bin/java"

# 3. Install & bootstrap stone-rhino/vcpkg
VCPKG_DIR="$HOME/vcpkg"
if [ ! -d "$VCPKG_DIR/.git" ]; then
  git clone --depth 1 https://github.com/stone-rhino/vcpkg.git "$VCPKG_DIR"
fi
if [ ! -x "$VCPKG_DIR/vcpkg" ]; then
  "$VCPKG_DIR/bootstrap-vcpkg.sh" -disableMetrics
fi

# 4. Overlay port wrapping system libhyperscan-dev 5.4.2 + transitive Boost header deps
OVERLAY_DIR="$HOME/vcpkg-overlay-ports"
mkdir -p "$OVERLAY_DIR/hyperscan"
cat <<'EOF' > "$OVERLAY_DIR/hyperscan/vcpkg.json"
{
  "name": "hyperscan",
  "version": "5.4.2",
  "port-version": 1,
  "description": "System libhyperscan-dev 5.4.2 wrapper",
  "dependencies": [
    "boost-property-tree",
    "boost-algorithm"
  ]
}
EOF
cat <<'EOF' > "$OVERLAY_DIR/hyperscan/portfile.cmake"
set(VCPKG_POLICY_EMPTY_PACKAGE enabled)
file(MAKE_DIRECTORY "${CURRENT_PACKAGES_DIR}/include/hs")
file(COPY "/usr/include/hs/" DESTINATION "${CURRENT_PACKAGES_DIR}/include/hs")
file(MAKE_DIRECTORY "${CURRENT_PACKAGES_DIR}/lib/pkgconfig")
file(COPY "/usr/lib/x86_64-linux-gnu/libhs.a" "/usr/lib/x86_64-linux-gnu/libhs_runtime.a" DESTINATION "${CURRENT_PACKAGES_DIR}/lib")
file(COPY "/usr/lib/x86_64-linux-gnu/pkgconfig/libhs.pc" DESTINATION "${CURRENT_PACKAGES_DIR}/lib/pkgconfig")
vcpkg_install_copyright(FILE_LIST "/usr/share/doc/libhyperscan-dev/copyright")
EOF

# Build leaf compiled dependencies in release-only mode to halve cold-start compile time
TRIPLET_FILE="$VCPKG_DIR/triplets/x64-linux.cmake"
if ! grep -q 'abseil|re2|libxml2' "$TRIPLET_FILE"; then
  cat <<'EOF' >> "$TRIPLET_FILE"
if(PORT MATCHES "^(abseil|re2|libxml2|pcre2|spdlog|fmt|libinjection)$")
    set(VCPKG_BUILD_TYPE release)
endif()
EOF
fi

# 5. Persist environment exports idempotently in ~/.bashrc (for non-interactive & interactive shells)
sed -i '/case \$- in/,/esac/d' "$HOME/.bashrc" 2>/dev/null || true
persist_export() {
  local line="$1"
  grep -qxF "$line" "$HOME/.bashrc" || echo "$line" >> "$HOME/.bashrc"
}
persist_export "export VCPKG_ROOT=\"$VCPKG_DIR\""
persist_export 'export VCPKG_DEFAULT_TRIPLET="x64-linux"'
persist_export "export VCPKG_OVERLAY_PORTS=\"$OVERLAY_DIR\""
persist_export "export CLASSPATH=\".:$ANTLR_JAR:\${CLASSPATH:-}\""
persist_export 'export PATH="$HOME/.local/bin:$VCPKG_ROOT:$PATH"'

export VCPKG_ROOT="$VCPKG_DIR"
export VCPKG_DEFAULT_TRIPLET="x64-linux"
export VCPKG_OVERLAY_PORTS="$OVERLAY_DIR"
export CLASSPATH=".:$ANTLR_JAR:${CLASSPATH:-}"
export PATH="$HOME/.local/bin:$VCPKG_ROOT:$PATH"

# 6. Initialize OWASP CRS submodule and configure CMake release preset
git submodule update --init --depth 1 test/test_data/coreruleset
cmake --preset=release
