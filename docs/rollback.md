# Rollbackprocedure (concept)

> Na een installatie met `deploy/install-da8-security.sh`:
> `/var/lib/da8-security/deploy/rollback-da8-security.sh --apply` (zie
> `deploy/LEESMIJ.md`). Dat script controleert de back-up, zet alle bestanden
> terug, verwijdert toegevoegde bestanden en controleert daarna de dienst. Het
> is in een AlmaLinux 8-VM getest, ook een rollback die zelf mislukt. Deze
> handmatige procedure hoort bij de handmatige installatie uit
> `docs/installatie-concept.md`, en is het vangnet als het script niet
> bruikbaar is. Het script geeft bij een mislukte rollback zelf de
> handmatige `tar`-opdracht voor zijn eigen back-up.

Herstelt de oorspronkelijke DirectAdmin-installatie van Dovecot/Pigeonhole
2.4.1-4 (`7d8c0e5759`) uit de back-up van `docs/installatie-concept.md` stap 2.
Maildata wordt niet aangeraakt.

## Wanneer terugdraaien

- `doveconf -n` of de start van Dovecot faalt na installatie;
- inloggen (IMAP/POP3/ManageSieve) of aflevering via LMTP werkt niet;
- herhaalde `Panic`/`Fatal`/`killed with signal` in de logs;
- onverklaarbaar hoog CPU- of geheugengebruik.

## Stappen

```sh
B=/root/dovecot-backup-<datum>        # de map uit de installatie
cd "$B" && sha256sum -c SHA256SUMS     # back-up intact?

systemctl stop dovecot

# 1. Bestanden die de nieuwe build heeft toegevoegd en die er eerst niet waren
xargs -r -d '\n' rm -f < "$B/new-files.txt"

# 2. Oorspronkelijke bestanden terugzetten
tar --acls --xattrs -xzpf "$B/dovecot-files.tar.gz" -C /
ldconfig

# 3. Controleren
/usr/sbin/dovecot --version            # verwacht exact de inhoud van $B/version.txt
doveconf -n | diff -u "$B/doveconf-n.txt" -   # verwacht: geen verschillen
systemctl start dovecot
systemctl is-active dovecot
```

Daarna dezelfde controles als in `docs/installatie-concept.md` stap 5.

Als stap 2 onvolledig blijkt (bijvoorbeeld door handmatige wijzigingen
tussendoor), kan de volledige boom worden teruggezet met
`tar --acls --xattrs -xzpf "$B/dovecot-tree.tar.gz" -C /` gevolgd door
`ldconfig`. Let op: dat archief bevat ook `/etc/dovecot`; zet dat alleen terug
als de configuratie sinds de installatie niet bewust is gewijzigd.

## Gevolgen voor data na terugdraaien

De gepatchte build kan enkele hulpbestanden in mailboxen in een nieuwer
formaat schrijven. De oorspronkelijke versie gaat daar veilig mee om:

| Bestand | Wat er gebeurt na rollback |
|---|---|
| `dovecot.index.thread` (strmap v2, CVE-2026-40017) | Versie wordt niet herkend → bestand wordt weggegooid en opnieuw opgebouwd (alleen THREAD-cache). |
| Gecompileerde Sieve-scripts (`*.svbin`) | Worden bij een afwijkende header opnieuw gecompileerd. |
| Per-gebruiker Sieve-CPU-boekhouding (nieuw bestand, CVE-2026-52681) | Wordt door de oude versie genegeerd. |

Dit gedrag wordt in CI gecontroleerd met de **rollbacktest**: de gepatchte
build wordt gebruikt (mail, THREAD, Sieve), daarna wordt de oorspronkelijke
build teruggezet en moeten dezelfde mailboxen zonder fouten werken.

## Na een rollback

- Oorzaak vastleggen (logs uit `/var/log/maillog` en `/var/log/dovecot-*.log`).
- De bekende kwetsbaarheden zijn dan weer aanwezig; de beperkende maatregelen
  uit de huidige configuratie (zie `docs/resterende-risicos.md`) blijven nodig.
