#!/usr/bin/env bash
# Installeert bouwafhankelijkheden uit de officiële AlmaLinux 8-repositories
# (RPM-handtekeningen worden door dnf gecontroleerd: gpgcheck=1) en controleert
# dat de toolchain overeenkomt met DA01.
# Gebruik: install-build-deps.sh <repo-root> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; OUT="$2"; mkdir -p "$OUT"
. "$ROOT/build/build.env"
. "$ROOT/scripts/lib/annotate.sh"
if ! grep -q '^gpgcheck=1' /etc/yum.repos.d/almalinux.repo || grep -q '^gpgcheck=0' /etc/yum.repos.d/almalinux*.repo; then
  annotate error "dnf" "gpgcheck staat niet overal aan"; exit 1
fi
dnf -y -q install dnf-plugins-core
dnf config-manager --set-enabled powertools
mapfile -t PKGS < <(grep -vE '^\s*(#|$)' "$ROOT/build/packages-build.txt")
dnf -y -q --setopt=install_weak_deps=False install "${PKGS[@]}"

gccv="$(gcc -dumpfullversion)"
pcre="$(rpm -q pcre2)"
ssl="$(rpm -q openssl-libs)"
{
  echo "gcc: $(gcc --version | head -1)"
  echo "gcc-rpm: $(rpm -q gcc)"
  echo "glibc: $(rpm -q glibc)"
  echo "pcre2: $pcre"
  echo "openssl-libs: $ssl"
  echo "autoconf: $(rpm -q autoconf)"
  echo "automake: $(rpm -q automake)"
  echo "libtool: $(rpm -q libtool)"
  echo "almalinux: $(cat /etc/almalinux-release)"
} | tee "$OUT/toolchain.txt"
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SIGPGP:pgpsig}\n' | LC_ALL=C sort > "$OUT/build-packages.tsv"

case "$gccv" in "$EXPECT_GCC_PREFIX"*) ;; *) annotate error "Toolchain" "GCC $gccv, verwacht $EXPECT_GCC_PREFIX"; exit 1;; esac
case "$pcre" in pcre2-10.32-*) ;; *) annotate error "Toolchain" "PCRE2 $pcre, verwacht 10.32"; exit 1;; esac
[ "$pcre" = "$EXPECT_PCRE2" ] || annotate warning "PCRE2-release" "$pcre wijkt af van DA01 ($EXPECT_PCRE2); Dovecot 2.4.1 gebruikt PCRE2 niet"
case "$ssl" in "$EXPECT_OPENSSL_PREFIX"*) ;; *) annotate warning "OpenSSL" "$ssl wijkt af van verwachting $EXPECT_OPENSSL_PREFIX";; esac
grep -q 'release 8\.' /etc/almalinux-release || { annotate error "OS" "geen AlmaLinux 8"; exit 1; }
