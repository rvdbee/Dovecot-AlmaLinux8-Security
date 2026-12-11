#!/usr/bin/env bash
# Onderzoek (geen onderdeel van de build): haalt het actuele DirectAdmin-pakket
# op en toont wat nodig is voor de integratietests en het plugin-onderzoek:
# versions.txt, opties, configuratiebestanden van Exim/Roundcube/Dovecot en
# tekenreeksen uit de directadmin-binary over FTS/Xapian, Exim en Roundcube.
# Draait alleen in GitHub Actions; verbindt nergens anders mee dan DirectAdmin.
set -euo pipefail
OUT="${1:-da-onderzoek}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
CURL=(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --retry-delay 5 --max-time 600)
TXT="$(dig +short -t txt current-version.directadmin.com)"
COMMIT="$(printf '%s' "$TXT" | sed -n 's/.*commit=\([0-9a-f]*\).*/\1/p' | head -1)"
echo "current-version TXT: $TXT"
FILE="directadmin_${COMMIT}_linux_amd64.tar.gz"
"${CURL[@]}" -o "$OUT/$FILE" "https://download.directadmin.com/$FILE"
sha256sum "$OUT/$FILE"
mkdir -p "$OUT/da" && tar -xzf "$OUT/$FILE" -C "$OUT/da"
CB="$(find "$OUT/da" -type d -name custombuild | head -1)"
DABIN="$(find "$OUT/da" -maxdepth 2 -type f -name directadmin | head -1)"
sec() { echo; echo "::group::$1"; }
end() { echo "::endgroup::"; }

sec "custombuild: mappen"; ( cd "$CB" && find . -maxdepth 2 -type d | sort ); end
sec "versions.txt (volledig)"; cat "$CB/versions.txt"; end
for f in options.conf options.conf.default; do
  [ -f "$CB/$f" ] && { sec "$f"; cat "$CB/$f"; end; }
done
sec "configure/: bestanden (exim, roundcube, dovecot, php, mysql, xapian, systemd)"
( cd "$CB/configure" && find . -type f \( -ipath '*exim*' -o -ipath '*roundcube*' -o -ipath '*dovecot*' -o -ipath '*xapian*' -o -ipath '*php*' -o -ipath '*mysql*' -o -ipath '*mariadb*' -o -ipath '*systemd*' \) | sort | xargs -r ls -l ); end
for f in $(cd "$CB/configure" && find . -type f -ipath '*exim*' ! -name '*.gz' | sort); do
  sec "configure/$f"; sed -n '1,400p' "$CB/configure/$f"; end
done
for f in $(cd "$CB/configure" && find . -type f -ipath '*roundcube*' ! -name '*.gz' | sort); do
  sec "configure/$f"; sed -n '1,200p' "$CB/configure/$f"; end
done
for f in $(cd "$CB/configure" && find . -type f -ipath '*xapian*' | sort); do
  sec "configure/$f"; cat "$CB/configure/$f"; end
done
sec "patches/"; find "$CB/patches" -maxdepth 1 -type f -printf "%s\t%f\n" 2>/dev/null | sort -k2 | head -100; end
if [ -n "$DABIN" ]; then
  sha256sum "$DABIN"
  for pat in 'xapian|flatcurve|fts_|fts-' 'exim[-_.][0-9]|exim\.conf|exim\.pl|exim_|eximconf' 'roundcube' 'dovecot_conf|dovecot.conf|dovecot-|configure\.dovecot|pigeonhole'; do
    sec "directadmin-binary: '$pat'"
    LC_ALL=C grep -aoiE "[[:print:]]{0,160}($pat)[[:print:]]{0,160}" "$DABIN" | sort -u | head -400
    end
  done
fi
