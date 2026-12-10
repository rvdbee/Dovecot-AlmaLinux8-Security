# Herkomst

Deze bestanden komen ongewijzigd uit het officiële DirectAdmin-pakket:

- DirectAdmin 1.717, commit `69677428d75a934d607b2d220e82da79f3827660`
  (DNS TXT `current-version.directadmin.com`, opgehaald 2026-12-10)
- pakket `directadmin_69677428d75a934d607b2d220e82da79f3827660_linux_amd64.tar.gz`,
  sha256 `7c4aec90e427eda5e63423bbeb1598744090b8f4de559fd5f4ff86d4f0673074`,
  van `https://download.directadmin.com/` (DirectAdmin publiceert geen
  handtekeningen; integriteit berust op TLS en de vastgelegde checksum)
- map `custombuild/configure/dovecot`, `configure/systemd/dovecot.service`,
  `configure/logrotate/dovecot` en de dovecot-regel uit `versions.txt`

Ze worden uitsluitend gebruikt om de standaard DirectAdmin-configuratie in de
geïsoleerde testomgeving na te bouwen. Let op: dit is de configuratie van de
huidige DirectAdmin-versie (bedoeld voor Dovecot 2.4.5); de configuratie op
DA01 kan afwijken. Zie `docs/` voor de gevraagde vergelijking met DA01.

Checksums: `SHA256SUMS`. Opnieuw ophalen en vergelijken gebeurt automatisch in
de workflow *Broninventarisatie*.
