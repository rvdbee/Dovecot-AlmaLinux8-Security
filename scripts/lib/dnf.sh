# shellcheck shell=bash
# dnf-hulpfuncties (gesourced). Alleen officiële AlmaLinux 8-repositories;
# gpgcheck moet aan staan. Een trage of hangende mirror mag een job niet
# eindeloos laten wachten: harde tijdslimiet, minimale snelheid, 3 pogingen.
dnf_check_gpg() {
  if ! grep -q '^gpgcheck=1' /etc/yum.repos.d/almalinux.repo || grep -q '^gpgcheck=0' /etc/yum.repos.d/*.repo; then
    annotate error "dnf" "gpgcheck staat niet overal aan"; return 1
  fi
}
dnf_install() {
  local i
  for i in 1 2 3; do
    if timeout 900 dnf -y -q --setopt=install_weak_deps=False --setopt=minrate=20k --setopt=timeout=60 install "$@"; then
      return 0
    fi
    annotate warning "dnf" "installatiepoging $i mislukt of te traag; metadata opnieuw ophalen"
    dnf clean metadata > /dev/null 2>&1 || true
    sleep 15
  done
  annotate error "dnf" "pakketten konden niet worden geïnstalleerd: $*"
  return 1
}
