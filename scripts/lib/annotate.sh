#!/usr/bin/env bash
# Helpers om bevindingen zichtbaar te maken als GitHub Actions-annotaties
# en in de job-samenvatting. Wordt gesourced, niet uitgevoerd.

# gh_escape: codeert tekst volgens de regels voor workflow commands.
gh_escape() {
  local s="$1"
  s="${s//'%'/'%25'}"
  s="${s//$'\r'/'%0D'}"
  s="${s//$'\n'/'%0A'}"
  printf '%s' "$s"
}

# annotate <notice|warning|error> <titel> <tekst>
annotate() {
  local level="$1" title="$2" body="$3"
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    printf '::%s title=%s::%s\n' "$level" "$(gh_escape "$title")" "$(gh_escape "$body")"
  else
    printf '[%s] %s\n%s\n' "$level" "$title" "$body"
  fi
}

# annotate_file <level> <titel> <bestand> [max-bytes]
# Plaatst (een deel van) een bestand in één annotatie.
annotate_file() {
  local level="$1" title="$2" file="$3" max="${4:-60000}"
  annotate "$level" "$title" "$(head -c "$max" "$file")"
}

summary() {
  # Als niet-root-gebruiker is het samenvattingsbestand niet schrijfbaar;
  # dan alleen naar het log.
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -w "$GITHUB_STEP_SUMMARY" ]; then
    cat >> "$GITHUB_STEP_SUMMARY"
  else
    cat > /dev/null
  fi
}

# dump_bundle <naam> <basismap> <paden...>
# Zet bestanden als base64-gecodeerde tar.xz in het buildlog, zodat ze ook
# zonder artifact-toegang controleerbaar en reproduceerbaar zijn. De SHA-256
# van de bundel wordt ernaast vermeld.
dump_bundle() {
  local name="$1" base="$2"; shift 2
  local tmp; tmp="$(mktemp)"
  tar -C "$base" --sort=name --owner=0 --group=0 --numeric-owner --mtime='@0' -cJf "$tmp" "$@"
  echo "=====BEGIN BUNDLE $name sha256=$(sha256sum "$tmp" | cut -d' ' -f1)====="
  base64 -w 120 "$tmp"
  echo "=====END BUNDLE $name====="
  rm -f "$tmp"
}
