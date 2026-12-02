#!/bin/bash
# Выгрузка данных о PQ-SSH сессии: лог протокола, отчёт, лог сервера, отпечатки ключей,
# дамп трафика и проверка шифрования. Сервер (pq-server.sh) должен быть запущен.
# Использование: pq-export.sh [KEX]
OQS=${OQS:-$HOME/openssh}
LAB=${LAB:-$HOME/pq-lab}
PORT=${PORT:-2222}
KEX=${1:-mlkem768nistp256-sha256}
OUT=${OUT:-$LAB/exports/session_$(date +%Y%m%d_%H%M%S)}
SECRET="SECRET-$RANDOM$RANDOM"
mkdir -p "$OUT"

# 1. Запись трафика (tcpdump нужны права root)
sudo -v || exit 1
sudo tcpdump -i lo -U -w "$OUT/traffic.pcap" "tcp port $PORT" 2>/dev/null &
sleep 1
SRV_FROM=$(( $(wc -l < "$LAB/sshd.log" 2>/dev/null || echo 0) + 1 ))

# 2. Подключение с полным логом протокола; SECRET уходит внутри зашифрованного канала
"$OQS/ssh" -F /dev/null -p "$PORT" -vvv -E "$OUT/client_debug.log" \
  -o KexAlgorithms="$KEX" \
  -o HostKeyAlgorithms=ssh-mldsa-65 \
  -o PubkeyAcceptedKeyTypes=ssh-mldsa-65 \
  -o PasswordAuthentication=no \
  -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new \
  -o UserKnownHostsFile="$LAB/known_hosts" \
  -i "$LAB/user_key" \
  "$(whoami)@127.0.0.1" "echo $SECRET; whoami; hostname; env | grep ^SSH_" \
  > "$OUT/session_output.txt"

# 3. Остановка записи
sleep 1
sudo pkill -INT -f "tcpdump -i lo -U -w $OUT"
wait

# 4. Отчёт, отпечатки ключей, лог сервера
grep -E 'version string|remote software version|kex: algorithm|host key algorithm:|cipher:|Server host key|is known|Permanently added|Server accepts key|Authenticated to|rekey (in|out)|Transferred' \
  "$OUT/client_debug.log" | sed 's/^debug[0-9]: //' > "$OUT/report.txt"
{ "$OQS/ssh-keygen" -lf "$LAB/host_key.pub"; "$OQS/ssh-keygen" -lf "$LAB/user_key.pub"; } > "$OUT/fingerprints.txt"
tail -n +"$SRV_FROM" "$LAB/sshd.log" > "$OUT/server.log" 2>/dev/null

# 5. Проверка шифрования по дампу
PACKETS=$(tcpdump -r "$OUT/traffic.pcap" -nn 2>/dev/null | wc -l)
KEX_SEEN=$(grep -a -c "${KEX%%@*}" "$OUT/traffic.pcap")
SECRET_SEEN=$(grep -a -c "$SECRET" "$OUT/traffic.pcap")
{
  echo "packets=$PACKETS"
  echo "kex_name_in_capture=$KEX_SEEN    (>0: алгоритмы согласуются открыто)"
  echo "secret_in_capture=$SECRET_SEEN   (0: данные сессии зашифрованы)"
} > "$OUT/encryption_check.txt"

cat "$OUT/report.txt"; echo; cat "$OUT/encryption_check.txt"; echo
echo "Выгружено в: $OUT"
ls -l "$OUT"
