#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Fase 0 — Baseline de memoria de Box64 (hoja de ruta de migración a Rust).
#
# Ejecuta un binario bajo Box64 (o nativo si BOX64_BIN está vacío) y mide:
#   * VmRSS / VmHWM muestreados de /proc/<pid>/status cada MEASURE_INTERVAL_S
#   * Maximum resident set size de /usr/bin/time -v (si existe)
#
# Uso:
#   ./scripts/measure_baseline.sh <binario_objetivo> [args...]
#   BOX64_BIN=./box64/build/box64 BOX64_DYNAREC=0 ./scripts/measure_baseline.sh ./juego args
#
# Salida: results/baseline-<host>-<fecha>.txt en la raíz del workspace.
# Compara dos ejecuciones (sin Rust vs con Rust) con exactamente el mismo comando.
set -u

TARGET="${1:?Uso: $0 <binario_objetivo> [args...]}"
shift || true
BOX64_BIN="${BOX64_BIN:-}"
INTERVAL_S="${MEASURE_INTERVAL_S:-0.1}"
OUT_DIR="$(dirname "$0")/../results"
mkdir -p "$OUT_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
HOST="$(uname -m)"
OUT="$OUT_DIR/baseline-${HOST}-${STAMP}.txt"

{
    echo "== Box64 Fase 0: baseline de memoria =="
    echo "fecha:        $(date -Is)"
    echo "host:         $(uname -a)"
    echo "box64_bin:    ${BOX64_BIN:-<sin box64, ejecución nativa>}"
    echo "box64_dyna:   ${BOX64_DYNAREC:-<defecto>}"
    echo "objetivo:     $TARGET $*"
    echo "intervalo_s:  $INTERVAL_S"
    command -v "${BOX64_BIN:-$TARGET}" >/dev/null 2>&1 || true
    echo
} >"$OUT"

CMD=()
[ -n "$BOX64_BIN" ] && CMD+=("$BOX64_BIN")
CMD+=("$TARGET" "$@")
echo "Ejecutando: ${CMD[*]}" | tee -a "$OUT"

# Timeout de seguridad para que un juego colgado no bloquee la medición.
TIMEOUT_S="${MEASURE_TIMEOUT_S:-120}"
if command -v timeout >/dev/null 2>&1; then
    timeout --signal=TERM "${TIMEOUT_S}s" "${CMD[@]}" >>"$OUT" 2>&1 &
else
    "${CMD[@]}" >>"$OUT" 2>&1 &
fi
PID=$!
echo "pid muestreado: $PID" >>"$OUT"

# RSS del árbol completo (timeout -> box64 -> objetivo): sumar el RSS de
# la raíz y todos sus descendientes según `ps -eo pid,ppid,rss` (RSS en kB).
tree_rss_kb() {
    ps -eo pid=,ppid=,rss= 2>/dev/null | awk -v root="$1" '
        { pid[NR] = $1; ppid[NR] = $2; rss[NR] = $3; n = NR }
        END {
            desc[root] = 1; changed = 1
            while (changed) {
                changed = 0
                for (i = 1; i <= n; i++)
                    if ((ppid[i] in desc) && !(pid[i] in desc)) { desc[pid[i]] = 1; changed = 1 }
            }
            total = 0
            for (i = 1; i <= n; i++) if (pid[i] in desc) total += rss[i]
            print total
        }'
}

max_rss=0
samples=0
while kill -0 "$PID" 2>/dev/null; do
    rss_kb="$(tree_rss_kb "$PID")"
    if [ -n "${rss_kb:-}" ] && [ "$rss_kb" -gt 0 ]; then
        samples=$((samples + 1))
        [ "$rss_kb" -gt "$max_rss" ] && max_rss="$rss_kb"
        echo "muestra $samples: RSS_arbol=${rss_kb} kB" >>"$OUT"
    fi
    sleep "$INTERVAL_S"
done
wait "$PID"
rc=$?

{
    echo
    echo "== Resumen =="
    echo "exit_code:            $rc"
    echo "muestras:             $samples"
    echo "RSS_arbol_max:        ${max_rss} kB ($((max_rss / 1024)) MiB)"
} >>"$OUT"

cat "$OUT"
