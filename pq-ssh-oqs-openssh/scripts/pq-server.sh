#!/bin/bash
# Пост-квантовый SSH-сервер на 127.0.0.1:2222. Остановка: Ctrl+C.
OQS=${OQS:-$HOME/openssh}
LAB=${LAB:-$HOME/pq-lab}
PORT=${PORT:-2222}
mkdir -p "$LAB"

# Ключ сервера и ключ пользователя создаются один раз
[ -f "$LAB/host_key" ] || "$OQS/ssh-keygen" -q -t ssh-mldsa-65 -N '' -f "$LAB/host_key"
[ -f "$LAB/user_key" ] || "$OQS/ssh-keygen" -q -t ssh-mldsa-65 -N '' -f "$LAB/user_key"
cp "$LAB/user_key.pub" "$LAB/authorized_keys"

echo "Ключ сервера: $("$OQS/ssh-keygen" -lf "$LAB/host_key.pub")"
echo "Слушаю 127.0.0.1:$PORT, лог: $LAB/sshd.log (Ctrl+C - остановить)"

"$OQS/sshd" -D -e -p "$PORT" -f /dev/null \
  -h "$LAB/host_key" \
  -o ListenAddress=127.0.0.1 \
  -o KexAlgorithms=mlkem768nistp256-sha256,mlkem1024nistp384-sha384,frodokem-976-aes-sha384 \
  -o HostKeyAlgorithms=ssh-mldsa-65 \
  -o PubkeyAcceptedKeyTypes=ssh-mldsa-65 \
  -o AuthorizedKeysFile="$LAB/authorized_keys" \
  -o PasswordAuthentication=no \
  -o KbdInteractiveAuthentication=no \
  -o StrictModes=no \
  -o PidFile=none \
  -o LogLevel=VERBOSE \
  2>&1 | tee -a "$LAB/sshd.log"
