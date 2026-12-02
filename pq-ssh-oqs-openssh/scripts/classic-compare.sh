#!/bin/bash
# Классическая сессия для сравнения: KEX curve25519-sha256, ключи Ed25519, порт 2223
OQS=${OQS:-$HOME/openssh}; LAB=${LAB:-$HOME/pq-lab}; PORT=2223
OUT=$LAB/exports/run_classic_curve25519
mkdir -p "$OUT"
[ -f "$LAB/host_ed25519" ] || "$OQS/ssh-keygen" -q -t ed25519 -N '' -f "$LAB/host_ed25519"
[ -f "$LAB/user_ed25519" ] || "$OQS/ssh-keygen" -q -t ed25519 -N '' -f "$LAB/user_ed25519"
cp "$LAB/user_ed25519.pub" "$LAB/authorized_keys_classic"
"$OQS/sshd" -D -e -p $PORT -f /dev/null -h "$LAB/host_ed25519" \
  -o ListenAddress=127.0.0.1 -o KexAlgorithms=curve25519-sha256 \
  -o HostKeyAlgorithms=ssh-ed25519 -o PubkeyAcceptedKeyTypes=ssh-ed25519 \
  -o AuthorizedKeysFile="$LAB/authorized_keys_classic" -o PasswordAuthentication=no \
  -o StrictModes=no -o PidFile=none -o LogLevel=VERBOSE > "$OUT/server.log" 2>&1 &
SRV=$!; sleep 1
SECRET="SECRET-$RANDOM$RANDOM"
sudo tcpdump -i lo -U -w "$OUT/traffic.pcap" "tcp port $PORT" 2>/dev/null & sleep 1
"$OQS/ssh" -F /dev/null -p $PORT -vvv -E "$OUT/client_debug.log" \
  -o KexAlgorithms=curve25519-sha256 -o HostKeyAlgorithms=ssh-ed25519 \
  -o PubkeyAcceptedKeyTypes=ssh-ed25519 -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$LAB/known_hosts_classic" \
  -i "$LAB/user_ed25519" "$(whoami)@127.0.0.1" "echo $SECRET; whoami; hostname; env | grep ^SSH_" > "$OUT/session_output.txt"
sleep 1; sudo pkill -INT -f "tcpdump -i lo -U -w $OUT"; kill $SRV; wait 2>/dev/null
grep -E 'version string|remote software version|kex: algorithm|host key algorithm:|cipher:|Server host key|is known|Permanently added|Server accepts key|Authenticated to|rekey (in|out)|Transferred' \
  "$OUT/client_debug.log" | sed 's/^debug[0-9]: //' > "$OUT/report.txt"
{ echo "packets=$(tcpdump -r "$OUT/traffic.pcap" -nn 2>/dev/null | wc -l)"
  echo "kex_name_in_capture=$(grep -a -c curve25519-sha256 "$OUT/traffic.pcap")"
  echo "secret_in_capture=$(grep -a -c "$SECRET" "$OUT/traffic.pcap")"; } > "$OUT/encryption_check.txt"
cat "$OUT/report.txt" "$OUT/encryption_check.txt"
