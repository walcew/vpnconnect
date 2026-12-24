#!/bin/sh
# Faz as vezes do mt.exe, que o Windows App SDK chama para juntar o manifesto dele ao app.manifest:
#   mt.sh -nologo -manifest <a> <b>... -out:<saída>
# A junção é de texto: o corpo de cada um vai para dentro do <assembly> que declara mais prefixos. Por isso
# cada elemento do app.manifest traz o próprio xmlns.
set -eu
for arg; do
  shift
  case "$arg" in
    -out:*) out="${arg#-out:}" ;;
    -nologo | -manifest) ;;
    *) set -- "$@" "$arg" ;;
  esac
done
awk '
  FNR == 1 { tag = 0 }
  /<\?xml/ { next }
  /<assembly[ >]/ { tag = 1 }
  tag { open = open $0 "\n"; if (/>/) { tag = 0; if (length(open) > length(head)) head = open; open = "" }; next }
  /<\/assembly>/ { next }
  { body = body $0 "\n" }
  END { printf "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n%s%s</assembly>\n", head, body }
' "$@" > "$out"
