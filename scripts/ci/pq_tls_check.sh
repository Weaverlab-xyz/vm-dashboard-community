#!/usr/bin/env bash
# Do the shipped gateways and the shipped clients agree on a post-quantum key exchange?
#
# Caddy and OpenSSL both choose X25519MLKEM768 by default today, and nothing in this
# repository asks for it, so a base image or Caddy bump could drop it without a test
# noticing. This starts every Caddy image the repository pins, connects to each with the
# OpenSSL inside CLIENT_IMAGE at its default settings, and fails unless the handshake used
# the hybrid group. The agent and the dashboard share a base image, so the dashboard image
# stands for both.
#
# It covers this repository's own gateways only. A cloud load balancer or tunnel in front
# of the dashboard terminates TLS itself; test that one with
#   openssl s_client -connect <host>:443 </dev/null | grep group     (OpenSSL 3.5+)
#
# Usage: scripts/ci/pq_tls_check.sh CLIENT_IMAGE        (needs a Docker daemon)
set -euo pipefail
cd "$(dirname "$0")/../.."
CLIENT="${1:?usage: pq_tls_check.sh CLIENT_IMAGE}"
WANT=X25519MLKEM768
NET="pq-tls-$$"
WORK="$(mktemp -d)"
NAMES=()
cleanup() {
  for n in "${NAMES[@]}"; do docker rm -f "$n" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

FILES=(docker-compose.agent.yml docker-compose.ingress.yml examples/cloud-gateway/Dockerfile)
for f in "${FILES[@]}"; do
  grep -qE 'caddy:[^ ]+@sha256:[0-9a-f]{64}' "$f" || { echo "::error::$f does not pin Caddy by digest"; exit 1; }
done
mapfile -t IMAGES < <(grep -ohE 'caddy:[^ ]+@sha256:[0-9a-f]{64}' "${FILES[@]}" | sort -u)

docker network create "$NET" >/dev/null
fail=0
for i in "${!IMAGES[@]}"; do
  name="pq-gw-$$-$i"
  printf '%s {\n\ttls internal\n\trespond ok\n}\n' "$name" > "$WORK/$i"
  chmod 755 "$WORK"; chmod 644 "$WORK/$i"
  NAMES+=("$name")
  docker run -d --name "$name" --network "$NET" -v "$WORK/$i:/etc/caddy/Caddyfile:ro" "${IMAGES[$i]}" >/dev/null
  group=""
  for _ in $(seq 1 15); do
    out=$(docker run --rm --network "$NET" --entrypoint openssl "$CLIENT" \
            s_client -connect "$name:443" -servername "$name" </dev/null 2>&1 || true)
    group=$(sed -n 's/^Negotiated TLS1\.3 group: //p' <<<"$out" | head -1)
    [ -n "$group" ] && break
    sleep 1
  done
  if [ "$group" = "$WANT" ]; then
    echo "ok   ${IMAGES[$i]}: $group"
  else
    echo "::error::${IMAGES[$i]} negotiated '${group:-no TLS 1.3 group}', not $WANT"
    tail -5 <<<"$out"
    fail=1
  fi
done
exit $fail
