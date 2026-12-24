#!/bin/sh
# Faz as vezes do link.exe para o Native AOT: o lld-link, com o CRT e o SDK que o cargo-xwin baixou. As duas
# opções tiradas do arquivo de resposta ele não conhece, e tomaria por arquivos.
set -eu
rsp="${1#@}"
sed 's@/SOURCELINK:.*@@; s@/NOEXP@@' "$rsp" > "$rsp.lld"
xwin="$XWIN_CACHE_DIR/xwin"
exec lld-link /ignore:4099 "@$rsp.lld" \
  "/libpath:$xwin/crt/lib/$XWIN_ARCH" "/libpath:$xwin/sdk/lib/um/$XWIN_ARCH" "/libpath:$xwin/sdk/lib/ucrt/$XWIN_ARCH"
