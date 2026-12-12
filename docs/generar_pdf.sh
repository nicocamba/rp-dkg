#!/bin/sh
# Regenera Registro_de_cambios.pdf (carpeta principal) a partir de docs/registro_cambios.html
# usando Microsoft Edge (o Chrome) en modo headless. Ejecutar desde la raíz del proyecto.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=$(cygpath -m "$ROOT/docs/registro_cambios.html")
OUT=$(cygpath -m "$ROOT/Registro_de_cambios.pdf")
BROWSER="/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
[ -x "$BROWSER" ] || BROWSER="/c/Program Files/Google/Chrome/Application/chrome.exe"
"$BROWSER" --headless --disable-gpu --no-pdf-header-footer \
  --print-to-pdf="$OUT" "file:///$SRC" 2>/dev/null
echo "PDF generado: $OUT"
