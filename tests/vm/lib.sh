# shellcheck shell=bash
# Hulpfuncties voor een tijdelijke, geïsoleerde AlmaLinux 8-VM (KVM) op een
# GitHub-hosted runner. De VM is alleen via 127.0.0.1 (SSH-poortdoorsturing)
# bereikbaar en verdwijnt met de runner. Geen verbinding met DA01.
#
# Gebruik (gesourced):
#   . tests/vm/lib.sh
#   vm_host_setup
#   vm_image "$RUNNER_TEMP/img"            # officieel image, handtekening en SHA-256 gecontroleerd
#   vm_start "$RUNNER_TEMP/vm" "$RUNNER_TEMP/img/base.qcow2"
#   vm_ssh 'sudo ...'; vm_put lokaal /tmp/doel; vm_get /tmp/bron lokaal
#   vm_stop
VM_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/vm/versions.env
. "$VM_ROOT/tests/vm/versions.env"
# shellcheck source=scripts/lib/apt.sh
. "$VM_ROOT/scripts/lib/apt.sh"
VM_CURL=(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --retry-delay 5
         --connect-timeout 30 --max-time 1800)
VM_W=""
VM_PORT="${VM_PORT:-2222}"

vm_host_setup() {
  # KVM voor de runner-gebruiker (methode uit de GitHub-documentatie voor
  # hardwareversnelling op Linux-runners).
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' \
    | sudo tee /etc/udev/rules.d/99-kvm4all.rules > /dev/null
  sudo udevadm control --reload-rules
  sudo udevadm trigger --name-match=kvm
  sudo udevadm settle --timeout=30 || true
  for _ in $(seq 1 15); do [ -w /dev/kvm ] && break; sleep 2; done
  # udev kan na de trigger achterlopen; de regel hierboven zet dezelfde rechten.
  if [ ! -w /dev/kvm ] && [ -c /dev/kvm ]; then sudo chmod 0666 /dev/kvm; fi
  if [ ! -w /dev/kvm ]; then
    echo "::error::/dev/kvm niet beschikbaar ($(ls -l /dev/kvm 2>&1); CPU-vlaggen vmx/svm: $(grep -cE 'vmx|svm' /proc/cpuinfo))"
    return 1
  fi
  apt_ubuntu update
  apt_ubuntu install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils > /dev/null
}

# Officieel AlmaLinux 8 GenericCloud-image: CHECKSUM ondertekend met de
# AlmaLinux 8-sleutel (vingerafdruk vastgezet), image-SHA-256 vastgezet.
vm_image() {
  local d="$1" base k fpr ok=0
  mkdir -p "$d"
  [ -f "$d/base.qcow2.ok" ] && return 0
  for base in "$ALMA_IMAGE_BASE" "${ALMA_IMAGE_VAULT:-}"; do
    [ -n "$base" ] || continue
    if "${VM_CURL[@]}" -o "$d/CHECKSUM" "$base/CHECKSUM" && "${VM_CURL[@]}" -o "$d/CHECKSUM.asc" "$base/CHECKSUM.asc" \
       && grep -q " $ALMA_IMAGE\$\|($ALMA_IMAGE)" "$d/CHECKSUM"; then
      ok=1; break
    fi
  done
  [ "$ok" = 1 ] || { echo "::error::$ALMA_IMAGE niet (meer) aangeboden; werk tests/vm/versions.env bij"; return 1; }
  "${VM_CURL[@]}" -o "$d/key.asc" https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-8
  k="$(mktemp -d)"
  # Het sleutelbestand kan meer AlmaLinux 8-sleutels bevatten (#1 uit 2021 en
  # #2 uit 2023). Vertrouwd wordt alleen de vastgezette sleutel: die moet erin
  # staan en de handtekening onder CHECKSUM moet daarvan zijn.
  fpr="$(gpg --homedir "$k" --batch --with-colons --show-keys "$d/key.asc" | awk -F: '$1=="fpr"{print $10}')"
  printf '%s\n' "$fpr" | grep -qx "$ALMA_KEY_FPR" \
    || { echo "::error::vastgezette sleutel $ALMA_KEY_FPR staat niet in het sleutelbestand (wel: $(echo $fpr))"; return 1; }
  gpg --homedir "$k" --batch --quiet --import "$d/key.asc"
  gpg --homedir "$k" --batch --status-fd 1 --verify "$d/CHECKSUM.asc" "$d/CHECKSUM" 2>/dev/null \
    | grep -q "^\[GNUPG:\] VALIDSIG .*$ALMA_KEY_FPR" || { echo "::error::handtekening van CHECKSUM ongeldig"; return 1; }
  grep -F "$ALMA_IMAGE" "$d/CHECKSUM" | grep -q "$ALMA_IMAGE_SHA256" \
    || { echo "::error::vastgezette SHA-256 staat niet in de ondertekende CHECKSUM"; return 1; }
  "${VM_CURL[@]}" -o "$d/base.qcow2" "$base/$ALMA_IMAGE"
  echo "$ALMA_IMAGE_SHA256  $d/base.qcow2" | sha256sum -c --quiet - || { echo "::error::SHA-256 van het image wijkt af"; return 1; }
  touch "$d/base.qcow2.ok"
  echo "Image gecontroleerd: $ALMA_IMAGE (handtekening $ALMA_KEY_FPR, sha256 $ALMA_IMAGE_SHA256)"
}

vm_start() {
  VM_W="$1"; local img="$2" mem="${3:-4096}" cpus="${4:-2}" t0=$SECONDS
  mkdir -p "$VM_W"
  qemu-img create -q -f qcow2 -F qcow2 -b "$img" "$VM_W/disk.qcow2" 30G
  rm -f "$VM_W/id" "$VM_W/id.pub"
  ssh-keygen -q -t ed25519 -N '' -f "$VM_W/id"
  cat > "$VM_W/user-data" <<EOC
#cloud-config
users:
  - name: ci
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $(cat "$VM_W/id.pub")
EOC
  printf 'instance-id: da8-test-1\nlocal-hostname: %s\n' "${VM_HOSTNAME:-mailtest}" > "$VM_W/meta-data"
  cloud-localds "$VM_W/seed.iso" "$VM_W/user-data" "$VM_W/meta-data"
  # Netwerk: alleen uitgaand (pakketten) en SSH via 127.0.0.1 van de runner.
  qemu-system-x86_64 -enable-kvm -cpu host -smp "$cpus" -m "$mem" -display none \
    -drive "file=$VM_W/disk.qcow2,if=virtio" -drive "file=$VM_W/seed.iso,if=virtio,format=raw" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${VM_PORT}-:22" -device virtio-net-pci,netdev=n0 \
    -serial "file:$VM_W/console.log" -daemonize -pidfile "$VM_W/qemu.pid"
  for _ in $(seq 1 90); do
    if vm_ssh true 2>/dev/null; then
      echo "VM bereikbaar na $((SECONDS - t0)) s"
      vm_ssh 'sudo cloud-init status --wait >/dev/null 2>&1 || true'
      return 0
    fi
    sleep 4
  done
  echo "::error::VM niet bereikbaar via SSH"; tail -60 "$VM_W/console.log"; return 1
}

_vm_opts() {
  printf '%s\n' -i "$VM_W/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 -o LogLevel=ERROR -o ServerAliveInterval=15
}

vm_ssh() {
  local o; mapfile -t o < <(_vm_opts)
  ssh "${o[@]}" -p "$VM_PORT" ci@127.0.0.1 "$@"
}

# Als vm_ssh, met een tijdslimiet in seconden (voor als de VM net herstart).
vm_ssh_t() {
  local t="$1" o; shift
  mapfile -t o < <(_vm_opts)
  timeout "$t" ssh "${o[@]}" -p "$VM_PORT" ci@127.0.0.1 "$@"
}

vm_put() {
  local o; mapfile -t o < <(_vm_opts)
  scp -q -r "${o[@]}" -P "$VM_PORT" "$1" "ci@127.0.0.1:$2"
}

vm_get() {
  local o; mapfile -t o < <(_vm_opts)
  scp -q -r "${o[@]}" -P "$VM_PORT" "ci@127.0.0.1:$1" "$2"
}

# Repository (zonder .git) en invoerbestanden naar /opt/da8 in de VM.
vm_push_repo() {
  tar -C "$VM_ROOT" --exclude=.git --exclude=out --exclude='__pycache__' -czf "$VM_W/repo.tgz" .
  vm_put "$VM_W/repo.tgz" /tmp/repo.tgz
  vm_ssh 'sudo rm -rf /opt/da8 && sudo mkdir -p /opt/da8/repo /opt/da8/in && sudo tar -xzf /tmp/repo.tgz -C /opt/da8/repo && rm /tmp/repo.tgz'
}

vm_stop() {
  [ -n "$VM_W" ] && [ -f "$VM_W/qemu.pid" ] || return 0
  local pid
  pid=$(cat "$VM_W/qemu.pid" 2>/dev/null) || return 0
  vm_ssh 'sudo systemctl poweroff' >/dev/null 2>&1 || true
  for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || return 0; sleep 1; done
  kill "$pid" 2>/dev/null || true
}
