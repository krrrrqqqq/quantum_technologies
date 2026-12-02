#!/bin/bash
# Подключение к PQ-серверу. Использование:
#   pq-shell.sh                      - интерактивная сессия
#   pq-shell.sh <KEX>                - то же с другим алгоритмом обмена ключами
#   pq-shell.sh <KEX> <команда...>   - выполнить команду на сервере
OQS=${OQS:-$HOME/openssh}
LAB=${LAB:-$HOME/pq-lab}
PORT=${PORT:-2222}
KEX=${1:-mlkem768nistp256-sha256}
shift

exec "$OQS/ssh" -F /dev/null -p "$PORT" $SSH_OPTS \
  -o KexAlgorithms="$KEX" \
  -o HostKeyAlgorithms=ssh-mldsa-65 \
  -o PubkeyAcceptedKeyTypes=ssh-mldsa-65 \
  -o PasswordAuthentication=no \
  -o StrictHostKeyChecking=accept-new \
  -o UserKnownHostsFile="$LAB/known_hosts" \
  -i "$LAB/user_key" \
  "$(whoami)@127.0.0.1" "$@"
