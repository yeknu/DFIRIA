#!/usr/bin/env bash
# DFIRIA: installs the incident-response toolkit into an image. Shared by the
# panel image (Dockerfile) and the per-task worker image (Dockerfile.worker) so
# both run the same tools. Every download is pinned by version and SHA-256 in
# this file (the trust decision is not taken from the download channel), and
# releases younger than two weeks at pin time are held back.
#
# Usage: install-dfir-tools.sh <requirements-dfir.lock> [pip-extra-args...]
set -euo pipefail

lock="$1"
shift
arch="${TARGETARCH:-}"
if [ -z "$arch" ]; then
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
  esac
fi

# --- Debian packages (signed by the Debian archive) -----------------------
# yara: rule scanning; sleuthkit: file systems and disk images (fls, icat,
# mactime…); ewf-tools: E01 images; regripper: registry hives; exiftool:
# metadata; ssdeep: fuzzy hashes; tshark: reading pcap files (no live capture:
# setuid bits are stripped by the image); file/p7zip-full: triage of archives.
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  yara sleuthkit ewf-tools regripper libimage-exiftool-perl ssdeep tshark \
  file p7zip-full unzip ca-certificates curl
rm -rf /var/lib/apt/lists/*

# --- Python libraries (every dependency pinned with hashes) ----------------
# Installed before the release binaries: python-evtx ships a console script
# also named evtx_dump, which the Rust binary below replaces.
python3 -m pip install --no-cache-dir --require-hashes "$@" -r "$lock"

# --- Pinned release binaries ------------------------------------------------
fetch() { # url sha256 dest
  local url="$1" want="$2" dest="$3" got
  curl -fsSL "$url" -o "$dest"
  got="$(sha256sum "$dest" | cut -d' ' -f1)"
  if [ "$want" != "$got" ]; then
    echo "checksum mismatch for $url: want $want got $got" >&2
    exit 1
  fi
}

# evtx_dump (omerbenamram/evtx): EVTX to JSON/XML.
EVTX_VERSION=0.16.1
case "$arch" in
  amd64) evtx_asset="evtx_dump-v${EVTX_VERSION}-x86_64-unknown-linux-gnu"
         evtx_sha=87b0a64cdff224dfa28e98dda709100d2158948c805a611f71860dddfe6073bb ;;
  arm64) evtx_asset="evtx_dump-v${EVTX_VERSION}-aarch64-unknown-linux-gnu"
         evtx_sha=fda0a50f35d80f4e32ad19d444afb87a72bd2c0af160749453d11b390d342863 ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac
fetch "https://github.com/omerbenamram/evtx/releases/download/v${EVTX_VERSION}/${evtx_asset}" "$evtx_sha" /usr/local/bin/evtx_dump
chmod 0755 /usr/local/bin/evtx_dump

# Hayabusa (Yamato-Security): Sigma-based EVTX hunting and timelines, with the
# rule set shipped in the release. Rules stay at this release's version.
HAYABUSA_VERSION=4.5.0
case "$arch" in
  amd64) hb_asset="hayabusa-${HAYABUSA_VERSION}-lin-x64-musl"
         hb_sha=ab4e29062b2b9f8fce9aa179a65a25f6f4072cd8ff28bd3408c49db28bc231a6 ;;
  arm64) hb_asset="hayabusa-${HAYABUSA_VERSION}-lin-aarch64-musl"
         hb_sha=425f0c070e4ce32b5615720a34097f22a5a05e359178af0b70831148d85b6a46 ;;
esac
fetch "https://github.com/Yamato-Security/hayabusa/releases/download/v${HAYABUSA_VERSION}/${hb_asset}.zip" "$hb_sha" /tmp/hayabusa.zip
rm -rf /opt/hayabusa
mkdir -p /opt/hayabusa
unzip -q /tmp/hayabusa.zip -d /opt/hayabusa
rm -f /tmp/hayabusa.zip
mv "/opt/hayabusa/${hb_asset}" /opt/hayabusa/hayabusa
chmod -R a+rX /opt/hayabusa
chmod 0755 /opt/hayabusa/hayabusa
# Hayabusa resolves rules/ and config/ against the working directory, so the
# wrapper runs it from /opt/hayabusa; relative input/output paths are made
# absolute against the caller's directory first.
cat > /usr/local/bin/hayabusa <<'WRAP'
#!/usr/bin/env bash
set -euo pipefail
caller="$PWD"
args=()
expect_path=0
for a in "$@"; do
  if [ "$expect_path" = 1 ] && [ "${a#/}" = "$a" ]; then
    a="$caller/$a"
  fi
  expect_path=0
  case "$a" in
    -d|--directory|-f|--file|-o|--output|-r|--rules) expect_path=1 ;;
  esac
  args+=("$a")
done
cd /opt/hayabusa
exec /opt/hayabusa/hayabusa "${args[@]}"
WRAP
chmod 0755 /usr/local/bin/hayabusa

# --- Smoke test: every tool must start --------------------------------------
yara --version
fls -V
ewfinfo -V
command -v regripper >/dev/null || command -v rip.pl >/dev/null
exiftool -ver
ssdeep -V
tshark --version | head -1
evtx_dump --version
/opt/hayabusa/hayabusa help >/dev/null
python3 -c 'import yara, Evtx, pefile, regipy, oletools, volatility3; print("python dfir libs ok")'
vol -h >/dev/null
olevba -h >/dev/null 2>&1 || olevba --help >/dev/null
echo "DFIRIA toolkit installed"
