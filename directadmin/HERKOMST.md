# DirectAdmin-bestanden: herkomst en controle

De build en de tests gebruiken bestanden uit het officiële DirectAdmin-pakket:

- de standaard Dovecot 2.4-configuratie van CustomBuild
  (`custombuild/configure/dovecot/...`), de systemd-unit, het PAM- en
  logrotate-bestand, om in de geïsoleerde testomgeving een standaard
  DirectAdmin-server na te bouwen;
- `custombuild/patches/dovecot-log-pid.patch`, die DirectAdmin zelf op elke
  Dovecot-build toepast (syslog met procesnummer);
- voor de VM-integratietests ook de Exim- en Roundcube-configuratie van
  CustomBuild.

**Deze bestanden staan niet in de repository.** De licentieovereenkomst van
DirectAdmin staat het maken van kopieën van de software niet toe, behalve
waar DirectAdmin dat toestaat, en er is geen open licentie voor de
CustomBuild-bestanden. `scripts/directadmin/fetch.sh` haalt ze tijdens de
build of test op uit het pakket dat DirectAdmin zelf openbaar aanbiedt, en
controleert:

1. de SHA-256 van het pakket van de vastgezette versie (`pin.env`);
2. de SHA-256 van elk gebruikt bestand (`SHA256SUMS`, paden relatief aan
   `custombuild/` in het pakket).

DirectAdmin publiceert geen handtekeningen; de integriteit berust op TLS en
deze vastgelegde checksums. De opgehaalde bestanden worden nooit als
workflow-artifact geüpload en hun inhoud komt niet in de logs (alleen
checksums).

Vastgezette versie: DirectAdmin 1.717, commit
`69677428d75a934d607b2d220e82da79f3827660` (DNS TXT
`current-version.directadmin.com`, opgehaald 2026-12-10), pakket
`directadmin_69677428d75a934d607b2d220e82da79f3827660_linux_amd64.tar.gz`
van `https://download.directadmin.com/`.

Let op: dit is de configuratie van de huidige DirectAdmin-versie (bedoeld voor
Dovecot 2.4.5); de configuratie op DA01 kan afwijken. Het preflight-script
(`deploy/preflight-da8.sh`) vergelijkt de werkelijke configuratie op de server
met wat er getest is.

Bijwerken naar een nieuwere DirectAdmin-versie: `pin.env` en `SHA256SUMS`
aanpassen in een pull request, na beoordeling van de gewijzigde bestanden.
De workflow *Security-watch* meldt wijzigingen automatisch.
