#!/bin/sh
# Credential stuffing against the lab gateway. The target is fixed: this only works inside the compose network.
target=http://gateway
echo "Site before the attack: $(curl -s -o /dev/null -w '%{http_code}' $target/)"
i=1
while [ $i -le 60 ]; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -d "user=admin&password=guess$i" $target/login)
  echo "login attempt $i: $code"
  if [ "$code" = 403 ]; then
    echo "Blocked by Watchtower after $i attempts."
    echo "Site after the block: $(curl -s -o /dev/null -w '%{http_code}' $target/)"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.2
done
echo "Never blocked. Check the shipper logs."
exit 1
