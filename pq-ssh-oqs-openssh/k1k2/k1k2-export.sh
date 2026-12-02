#!/bin/bash
# Выгрузка сессии формирования ключа K1 + K2 -> результирующий ключ.
# Использование:
#   ./k1k2-export.sh          - взять K1/K2 из существующего inputs.txt (если его нет - создать)
#   ./k1k2-export.sh --new    - сгенерировать новый рандом 128 и поделить на K1/K2
# Скрипт k1k2.py должен лежать рядом.
DIR=$(cd "$(dirname "$0")" && pwd)
PY="python3 $DIR/k1k2.py"
OUT=${OUT:-$DIR/exports/k1k2_session_$(date +%Y%m%d_%H%M%S)}
mkdir -p "$OUT"
LOG="$OUT/session.log"

run() {   # печатает команду, выполняет, пишет всё в session.log
  echo "[$(date '+%H:%M:%S')] \$ $(printf '%q ' "$@")" | tee -a "$LOG"
  "$@" 2>&1 | tee -a "$LOG"
  local rc=${PIPESTATUS[0]}
  echo "[код возврата: $rc]" | tee -a "$LOG"; echo | tee -a "$LOG"
  return $rc
}
step() { echo "=== $* ===" | tee -a "$LOG"; }

{ echo "Сессия формирования результирующего ключа (K1 + K2)"
  echo "Дата: $(date '+%Y-%m-%d %H:%M:%S %Z'), хост: $(hostname), пользователь: $(whoami)"
  echo "Python: $(python3 --version 2>&1)"
  echo "Метод: HKDF-SHA512 (RFC 5869), salt = K1, ikm = K2"
  echo; } | tee "$LOG"

step "1. Лист входных данных: рандом 128 делим на 2 -> K1 и K2 по 64"
if [ "$1" = "--new" ] || [ ! -f "$DIR/inputs.txt" ]; then
  run $PY split --random 128 --out "$DIR/inputs.txt"
else
  echo "Используется существующий лист входных данных $DIR/inputs.txt" | tee -a "$LOG"; echo | tee -a "$LOG"
fi
cp "$DIR/inputs.txt" "$OUT/inputs.txt"

step "2. Результирующий ключ из K1 и K2, длины 32 / 64 / 128"
for L in 32 64 128; do run $PY make --input "$OUT/inputs.txt" --len $L; done
KEY=$($PY make --input "$OUT/inputs.txt" --len 64 | awk '/Результирующий ключ/ {print $NF}')

step "3. Подтверждение ключа (verify)"
run $PY verify --input "$OUT/inputs.txt" --key "$KEY"
BAD="${KEY%?}$( [ "${KEY: -1}" = 0 ] && echo 1 || echo 0 )"
echo "Контроль: ключ с одним изменённым символом должен НЕ пройти проверку" | tee -a "$LOG"
run $PY verify --input "$OUT/inputs.txt" --key "$BAD"

step "4. Повтор: те же K1 и K2 дают тот же ключ"
KEY2=$($PY make --input "$OUT/inputs.txt" --len 64 | awk '/Результирующий ключ/ {print $NF}')
[ "$KEY" = "$KEY2" ] && echo "Совпадает: $KEY2" | tee -a "$LOG" || echo "НЕ совпадает: $KEY2" | tee -a "$LOG"; echo | tee -a "$LOG"

step "5. K1 задаём сами (слова через запятую), K2 рандомный"
run $PY make --k1 "kristina, ctc-262m" --k2-random 64 --len 64 --save "$OUT/result_own_k1.txt"
echo "Нормализация K1: 'kristina, ctc-262m' и 'kristina,ctc-262m' - один и тот же K1:" | tee -a "$LOG"
run $PY make --k1 "kristina,ctc-262m" --k2 "test" --len 32
run $PY make --k1 "kristina, ctc-262m" --k2 "test" --len 32

step "6. K2 из таблицы (строчный анализ) + состояние сервера и текущая дата"
cat > "$OUT/server_table.csv" <<EOF
server,status,date
$(hostname),up,$(date +%Y-%m-%d)
db01,up,$(date +%Y-%m-%d)
EOF
run $PY make --k1 "kristina, ctc-262m" --k2-file "$OUT/server_table.csv" --k2-state --len 128 --save "$OUT/result_table_k2.txt"
if [ -f "$DIR/host_key.pub" ]; then
  step "7. K1 = открытый ключ сервера ML-DSA-65 (большой K1), выход регулируется длиной"
  run $PY make --k1-file "$DIR/host_key.pub" --k2-random 128 --len 64 --save "$OUT/result_mldsa_k1.txt"
fi

KEYGEN=${KEYGEN:-$HOME/openssh/ssh-keygen}
if [ -x "$KEYGEN" ] || [ -f "$DIR/hybrid_keys/mldsa65" ]; then
  step "8. Гибрид: K1 64 из ML-DSA-65 + K2 128 из Ed25519 -> результирующий ключ"
  # используются ключи из $DIR/hybrid_keys (если их нет - создаются); закрытые ключи в выгрузку НЕ копируются
  run $PY hybrid --generate --keys-dir "$DIR/hybrid_keys" --keygen "$KEYGEN" --k1-len 64 --k2-len 128 --len 64 --out "$OUT/inputs_64_128.txt" --save
  HKEY=$(grep '^KEY=' "$OUT/inputs_64_128.txt" | cut -d= -f2)
  run $PY verify --input "$OUT/inputs_64_128.txt" --key "$HKEY"
  echo "Повтор с теми же ключами -> тот же результат:" | tee -a "$LOG"
  run $PY hybrid --mldsa "$DIR/hybrid_keys/mldsa65" --ed25519 "$DIR/hybrid_keys/ed25519" --k1-len 64 --k2-len 128 --len 64 --out /dev/null
  echo "Те же K1 64 + K2 128, выход 32 и 128 символов:" | tee -a "$LOG"
  for L in 32 128; do run $PY make --input "$OUT/inputs_64_128.txt" --len $L; done
  echo "Для сравнения - из открытых ключей (1952 + 32 байта), результат не секретный:" | tee -a "$LOG"
  run $PY hybrid --mldsa "$DIR/hybrid_keys/mldsa65.pub" --ed25519 "$DIR/hybrid_keys/ed25519.pub" --k1-len 64 --k2-len 128 --len 64 --out /dev/null
  mkdir -p "$OUT/hybrid_pub" && cp "$DIR"/hybrid_keys/*.pub "$OUT/hybrid_pub/"
  for f in "$OUT"/hybrid_pub/*.pub; do "$KEYGEN" -lf "$f" 2>/dev/null || ssh-keygen -lf "$f"; done > "$OUT/hybrid_pub/fingerprints.txt"
else
  echo "Шаг 8 (гибрид) пропущен: не найден $KEYGEN" | tee -a "$LOG"
fi

step "9. Недопустимые длины отклоняются"
run $PY make --k1 x --k2 y --len 48
run $PY hybrid --mldsa /dev/null --ed25519 /dev/null --k1-len 256
run $PY split --random 100 --out /dev/null

# итоговый отчёт
K1=$(grep '^K1=' "$OUT/inputs.txt" | cut -d= -f2-); K2=$(grep '^K2=' "$OUT/inputs.txt" | cut -d= -f2-)
{ echo "ИТОГ"
  echo "K1 (${#K1} симв.): $K1"
  echo "K2 (${#K2} симв.): $K2"
  for L in 32 64 128; do echo "Ключ $L: $($PY make --input "$OUT/inputs.txt" --len $L | awk '/Результирующий ключ/ {print $NF}')"; done
  if [ -f "$OUT/inputs_64_128.txt" ]; then
    echo "Гибрид: K1 (64, ML-DSA-65): $(grep '^K1=' "$OUT/inputs_64_128.txt" | cut -d= -f2)"
    echo "        K2 (128, Ed25519):  $(grep '^K2=' "$OUT/inputs_64_128.txt" | cut -d= -f2)"
    echo "        Результирующий ключ (64): $(grep '^KEY=' "$OUT/inputs_64_128.txt" | cut -d= -f2)"
  fi
  echo "Проверка verify: $(grep -c 'ПОДТВЕРЖДЁН' "$LOG") подтверждён, $(grep -c 'НЕ совпадает' "$LOG") отклонён (подделка)"
} | tee "$OUT/report.txt"
cp "$DIR/k1k2.py" "$OUT/"
sha256sum "$DIR/k1k2.py" > "$OUT/k1k2.py.sha256"
echo; echo "Выгружено в: $OUT"; ls -l "$OUT"
