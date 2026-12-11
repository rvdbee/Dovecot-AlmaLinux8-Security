# shellcheck shell=bash
# apt-hulpfunctie voor GitHub-hosted Ubuntu-runners (gesourced). Gebruikt
# alleen het officiële Ubuntu-archief uit /etc/apt/sources.list(.d/ubuntu.sources).
# De runner-image heeft daarnaast bronnen van derden (onder meer
# packages.microsoft.com) die de tests niet nodig hebben; op 11 december 2026
# liet een 403 van packages.microsoft.com 'apt-get update' en daarmee een
# VM-job falen. Gebruik: apt_ubuntu update; apt_ubuntu install -y <pakketten>
apt_ubuntu() {
  local d="${RUNNER_TEMP:-/tmp}/apt-ubuntu-bronnen"
  if [ ! -d "$d" ]; then
    mkdir -p "$d"
    if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
      cp /etc/apt/sources.list.d/ubuntu.sources "$d/"
    fi
  fi
  sudo DEBIAN_FRONTEND=noninteractive apt-get -qq -o Dir::Etc::SourceParts="$d" "$@"
}
