#!/usr/bin/env bash
# Onderzoek (geen onderdeel van de build): kan een tijdelijke, geïsoleerde
# AlmaLinux 8-VM met KVM in een GitHub-hosted runner draaien, met systemd en
# SELinux zoals op een echte server? Start het officiële GenericCloud-image,
# logt in via SSH (alleen localhost) en toont de basisgegevens.
set -euo pipefail
W="${1:-vm}"; mkdir -p "$W"; W="$(cd "$W" && pwd)"
sec() { echo "::group::$1"; }
end() { echo "::endgroup::"; }
CURL=(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --retry-delay 5)

sec "Runner"; uname -a; nproc; free -m; df -h /; ls -l /dev/kvm || true
grep -cE 'vmx|svm' /proc/cpuinfo || true; end

# KVM bruikbaar maken voor de runner-gebruiker (methode uit de GitHub-documentatie
# voor hardwareversnelling op Linux-runners).
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
ls -l /dev/kvm
sudo apt-get -qq update
sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y qemu-system-x86 qemu-utils cloud-image-utils >/dev/null
qemu-system-x86_64 --version | head -1

BASE=https://repo.almalinux.org/almalinux/8/cloud/x86_64/images
sec "Beschikbare GenericCloud-images"
"${CURL[@]}" "$BASE/" | grep -oE 'AlmaLinux-8-GenericCloud[^"<>]*\.qcow2' | sort -u
end
"${CURL[@]}" -o "$W/CHECKSUM" "$BASE/CHECKSUM"
sec "CHECKSUM"; cat "$W/CHECKSUM"; end
if "${CURL[@]}" -o "$W/CHECKSUM.asc" "$BASE/CHECKSUM.asc"; then
  "${CURL[@]}" -o "$W/key.asc" https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-8
  sec "Sleutel en handtekening"
  gpg --batch --show-keys --with-fingerprint "$W/key.asc" || true
  GNUPGHOME="$(mktemp -d)"; export GNUPGHOME
  gpg --batch --quiet --import "$W/key.asc"
  gpg --batch --verify "$W/CHECKSUM.asc" "$W/CHECKSUM" || echo "HANDTEKENING NIET GELDIG"
  end
else
  echo "geen CHECKSUM.asc gevonden"
fi
IMG="$(grep -oE 'AlmaLinux-8-GenericCloud-8\.[0-9]+-[0-9]+(\.[0-9]+)?\.x86_64\.qcow2' "$W/CHECKSUM" | sort -uV | tail -1)"
HASH="$(grep -F "$IMG" "$W/CHECKSUM" | grep -oE '[0-9a-f]{64}' | head -1)"
echo "gekozen image: $IMG sha256 $HASH"
t0=$SECONDS
"${CURL[@]}" -o "$W/base.qcow2" "$BASE/$IMG"
echo "$HASH  $W/base.qcow2" | sha256sum -c -
echo "download: $((SECONDS - t0)) s, $(du -h "$W/base.qcow2" | cut -f1)"

qemu-img create -q -f qcow2 -F qcow2 -b "$W/base.qcow2" "$W/disk.qcow2" 20G
ssh-keygen -q -t ed25519 -N '' -f "$W/id"
cat > "$W/user-data" <<EOC
#cloud-config
users:
  - name: ci
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $(cat "$W/id.pub")
EOC
printf 'instance-id: probe-1\nlocal-hostname: probe\n' > "$W/meta-data"
cloud-localds "$W/seed.iso" "$W/user-data" "$W/meta-data"
t0=$SECONDS
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 -display none \
  -drive "file=$W/disk.qcow2,if=virtio" -drive "file=$W/seed.iso,if=virtio,format=raw" \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 \
  -serial "file:$W/console.log" -daemonize -pidfile "$W/qemu.pid"
SSH=(ssh -i "$W/id" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR ci@127.0.0.1)
ok=0
for _ in $(seq 1 60); do
  if "${SSH[@]}" true 2>/dev/null; then ok=1; break; fi
  sleep 5
done
if [ "$ok" != 1 ]; then echo "::error::geen SSH na 300 s"; tail -50 "$W/console.log"; exit 1; fi
echo "SSH beschikbaar na $((SECONDS - t0)) s"
sec "VM"
"${SSH[@]}" 'cat /etc/os-release | head -4; uname -r; nproc; free -m; df -h /;
  timeout 120 systemctl is-system-running --wait || systemctl --failed --no-pager;
  getenforce; rpm -q systemd openssl-libs pcre2 glibc; sudo dnf -q repolist'
end
sec "Pakketinstallatie (tijd)"
t1=$SECONDS
"${SSH[@]}" 'sudo dnf -y -q install gcc make tar >/dev/null && gcc --version | head -1'
echo "dnf install: $((SECONDS - t1)) s"
end
"${SSH[@]}" 'sudo systemctl poweroff' || true
sleep 10
echo "Totale VM-test: $((SECONDS - t0)) s"
