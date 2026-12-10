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
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat >> "$GITHUB_STEP_SUMMARY"
  else
    cat
  fi
}
