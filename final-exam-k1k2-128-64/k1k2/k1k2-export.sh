#!/bin/bash
# Final exam: выгрузка сессии формирования ключа 128 ML-DSA-65 + 64 Ed25519.
#   K1 = 128 символов из ключа ML-DSA-65, K2 = 64 символа из ключа Ed25519,
#   результирующий ключ = 64 символа (HKDF-SHA512).
# Использование: ./k1k2-export.sh   (k1k2.py должен лежать рядом)
# Ключи хранятся в $KEYS (по умолчанию ./hybrid_keys_128_64); закрытые ключи в выгрузку НЕ попадают.
DIR=$(cd "$(dirname "$0")" && pwd)
PY="python3 $DIR/k1k2.py"
KEYGEN=${KEYGEN:-$HOME/openssh/ssh-keygen}
KEYS=${KEYS:-$DIR/hybrid_keys_128_64}
OUT=${OUT:-$DIR/exports/k1k2_128_64_$(date +%Y%m%d_%H%M%S)}
mkdir -p "$OUT"
LOG="$OUT/session.log"
IN="$OUT/inputs_128_64.txt"

run() {   # печатает команду, выполняет, пишет всё в session.log
  echo "[$(date '+%H:%M:%S')] \$ $(printf '%q ' "$@")" | tee -a "$LOG"
  "$@" 2>&1 | tee -a "$LOG"
  local rc=${PIPESTATUS[0]}
  echo "[код возврата: $rc]" | tee -a "$LOG"; echo | tee -a "$LOG"
  return $rc
}
step() { echo "=== $* ===" | tee -a "$LOG"; }

{ echo "Final exam: результирующий ключ 128 ML-DSA-65 + 64 Ed25519"
  echo "Дата: $(date '+%Y-%m-%d %H:%M:%S %Z'), хост: $(hostname), пользователь: $(whoami)"
  echo "Python: $(python3 --version 2>&1); ssh-keygen: $KEYGEN"
  echo "Метод: K1 = SHAKE256(метка|ssh-mldsa-65|ключ) 128 симв.; K2 = SHAKE256(метка|ssh-ed25519|ключ) 64 симв.;"
  echo "       результат = HKDF-SHA512(salt = K1, ikm = K2), 64 симв."
  echo; } | tee "$LOG"

if [ ! -x "$KEYGEN" ] && [ ! -f "$KEYS/mldsa65" ]; then
  echo "Ошибка: не найден ssh-keygen из сборки OQS ($KEYGEN). Укажите путь: KEYGEN=/путь/ssh-keygen $0" | tee -a "$LOG"
  exit 1
fi

step "1. Гибрид: K1 128 из ML-DSA-65 + K2 64 из Ed25519 -> результирующий ключ 64"
run $PY hybrid --generate --keys-dir "$KEYS" --keygen "$KEYGEN" --k1-len 128 --k2-len 64 --len 64 --out "$IN" --save
KEY=$(grep '^KEY=' "$IN" | cut -d= -f2)

step "2. Подтверждение ключа (verify)"
run $PY verify --input "$IN" --key "$KEY"
BAD="${KEY%?}$( [ "${KEY: -1}" = 0 ] && echo 1 || echo 0 )"
echo "Контроль: ключ с одним изменённым символом должен НЕ пройти проверку" | tee -a "$LOG"
run $PY verify --input "$IN" --key "$BAD"

step "3. Повтор с теми же ключами -> тот же результат"
run $PY hybrid --mldsa "$KEYS/mldsa65" --ed25519 "$KEYS/ed25519" --k1-len 128 --k2-len 64 --len 64 --out /dev/null

step "4. Длина выхода регулируется: те же K1 128 + K2 64, ключ 32 и 128"
for L in 32 128; do run $PY make --input "$IN" --len $L; done

step "5. Для сравнения: из открытых ключей (1952 + 32 байта) результат не секретный"
run $PY hybrid --mldsa "$KEYS/mldsa65.pub" --ed25519 "$KEYS/ed25519.pub" --k1-len 128 --k2-len 64 --len 64 --out /dev/null

step "6. Недопустимые длины отклоняются"
run $PY hybrid --mldsa "$KEYS/mldsa65" --ed25519 "$KEYS/ed25519" --k1-len 256 --k2-len 64
run $PY hybrid --mldsa "$KEYS/mldsa65" --ed25519 "$KEYS/ed25519" --k1-len 128 --k2-len 64 --len 48

# открытые ключи и отпечатки (закрытые остаются в $KEYS)
mkdir -p "$OUT/hybrid_pub" && cp "$KEYS"/*.pub "$OUT/hybrid_pub/"
for f in "$OUT"/hybrid_pub/*.pub; do "$KEYGEN" -lf "$f" 2>/dev/null || ssh-keygen -lf "$f"; done > "$OUT/hybrid_pub/fingerprints.txt"

# итоговый отчёт
K1=$(grep '^K1=' "$IN" | cut -d= -f2); K2=$(grep '^K2=' "$IN" | cut -d= -f2)
{ echo "ИТОГ: 128 ML-DSA-65 + 64 Ed25519"
  echo "K1 (${#K1} симв., ML-DSA-65): $K1"
  echo "K2 (${#K2} симв., Ed25519):   $K2"
  echo "Результирующий ключ (${#KEY} симв.): $KEY"
  echo "Проверка verify: $(grep -c 'ПОДТВЕРЖДЁН' "$LOG") подтверждён, $(grep -c 'НЕ совпадает' "$LOG") отклонён (подделка)"
  echo "Отклонено недопустимых длин: $(grep -c '^Ошибка: длина' "$LOG")"
} | tee "$OUT/report.txt"
cp "$DIR/k1k2.py" "$OUT/"
sha256sum "$DIR/k1k2.py" > "$OUT/k1k2.py.sha256"
echo; echo "Выгружено в: $OUT"; ls -l "$OUT"
