#!/bin/sh
# ipgo installer: detects OS/arch, downloads the matching release
# binary from GitHub, verifies its checksum, and installs it so
# `ipgo` works globally.
#
#   curl -fsSL https://raw.githubusercontent.com/heibailouzhu/IPGo/main/install.sh | sh
#
# Options (environment variables):
#   IPGO_VERSION=v0.1.0        install a specific version (default: latest)
#   IPGO_INSTALL_DIR=/opt/bin  install directory (default: /usr/local/bin,
#                              falling back to ~/.local/bin without sudo)
set -eu

REPO="heibailouzhu/IPGo"

os=$(uname -s)
case "$os" in
  Darwin) os=darwin ;;
  Linux)  os=linux ;;
  *) echo "不支持的系统：$os（Windows 请下载 ipgo-windows-*.zip 手动安装）" >&2; exit 1 ;;
esac

arch=$(uname -m)
case "$arch" in
  x86_64|amd64)  arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo "不支持的架构：$arch" >&2; exit 1 ;;
esac

version="${IPGO_VERSION:-}"
if [ -z "$version" ]; then
  version=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
    | grep '"tag_name"' | head -1 | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/')
fi
if [ -z "$version" ]; then
  echo "查不到最新版本（仓库还没有发布 release？）" >&2
  exit 1
fi

asset="ipgo-$os-$arch.tar.gz"
url="https://github.com/$REPO/releases/download/$version/$asset"

if [ "${1:-}" = "--dry-run" ]; then
  echo "系统：$os/$arch"
  echo "版本：$version"
  echo "下载：$url"
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "下载 ipgo $version ($os/$arch)…"
curl -fsSL "$url" -o "$tmp/$asset"
curl -fsSL "https://github.com/$REPO/releases/download/$version/checksums.txt" -o "$tmp/checksums.txt"

# Verify checksum when a sha256 tool is available.
expected=$(grep " $asset\$" "$tmp/checksums.txt" | awk '{print $1}')
if [ -n "$expected" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$tmp/$asset" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')
  else
    actual=""
  fi
  if [ -n "$actual" ] && [ "$actual" != "$expected" ]; then
    echo "校验和不匹配，下载文件可能损坏或被篡改，已中止" >&2
    exit 1
  fi
fi

tar -xzf "$tmp/$asset" -C "$tmp"

dir="${IPGO_INSTALL_DIR:-/usr/local/bin}"
if [ -w "$dir" ] || [ -w "$(dirname "$dir")" ]; then
  mkdir -p "$dir"
  install -m 0755 "$tmp/ipgo" "$dir/ipgo"
elif command -v sudo >/dev/null 2>&1; then
  echo "安装到 $dir 需要管理员权限…"
  sudo mkdir -p "$dir"
  sudo install -m 0755 "$tmp/ipgo" "$dir/ipgo"
else
  dir="$HOME/.local/bin"
  mkdir -p "$dir"
  install -m 0755 "$tmp/ipgo" "$dir/ipgo"
fi

# macOS: clear the quarantine flag so Gatekeeper does not block it.
if [ "$os" = darwin ]; then
  xattr -cr "$dir/ipgo" 2>/dev/null || true
fi

echo "已安装：$dir/ipgo"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "注意：$dir 不在 PATH 里，把它加进 shell 配置后才能全局使用" ;;
esac
echo "还差数据库文件 ipgo.db：放到程序同目录、~/.ipgo/ 下，或用 --db / IPGO_DB 指定。"
"$dir/ipgo" version || true
