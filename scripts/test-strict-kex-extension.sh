#!/bin/bash
# Automated evaluation script for strict-kex (CVE-2023-48795) across
# heterogeneous (OpenSSH server) and OpenSSH-free (Dropbear / libssh server) pairings.
# Compatible with macOS bash 3.2+ and Linux bash.

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

SERVER_CONTAINER_NAME="terrapin-artifacts-server"
POC_CONTAINER_NAME="terrapin-artifacts-poc"
CLIENT_CONTAINER_NAME="terrapin-artifacts-client"

SERVER_PORT=2200
POC_PORT=2201
POC_IMAGE="terrapin-artifacts/sqn-rcv-increase"

SUMMARY_LINES=()

cleanup() {
  docker stop \
    "$SERVER_CONTAINER_NAME" \
    "$POC_CONTAINER_NAME" \
    "$CLIENT_CONTAINER_NAME" > /dev/null 2>&1 || true
  docker rm -f \
    "$SERVER_CONTAINER_NAME" \
    "$POC_CONTAINER_NAME" \
    "$CLIENT_CONTAINER_NAME" > /dev/null 2>&1 || true
}

trap cleanup EXIT

build_if_missing() {
  local image="$1"
  local context="$2"
  local target="$3"
  local version="$4"

  if ! docker image inspect "$image" > /dev/null 2>&1; then
    echo "[+] Building $image ..."
    docker build "$context" \
      --target "$target" \
      -t "$image" \
      --build-arg "VERSION=$version"
  fi
}

ensure_images() {
  echo "[+] Ensuring base artifact images exist..."
  bash "$ROOT_DIR/impl/build.sh"
  bash "$ROOT_DIR/pocs/build.sh"

  echo "[+] Ensuring patched and non-OpenSSH server images exist..."
  build_if_missing "terrapin-artifacts/openssh-server:9.6p1"   "$ROOT_DIR/impl/openssh"  "openssh-server"  "9.6p1"
  build_if_missing "terrapin-artifacts/dropbear-client:2024.84" "$ROOT_DIR/impl/dropbear" "dropbear-client" "2024.84"
  build_if_missing "terrapin-artifacts/dropbear-server:2022.83" "$ROOT_DIR/impl/dropbear" "dropbear-server" "2022.83"
  build_if_missing "terrapin-artifacts/dropbear-server:2024.84" "$ROOT_DIR/impl/dropbear" "dropbear-server" "2024.84"
  build_if_missing "terrapin-artifacts/libssh-client:0.10.6"   "$ROOT_DIR/impl/libssh"   "libssh-client"   "0.10.6"
  build_if_missing "terrapin-artifacts/libssh-server:0.10.5"   "$ROOT_DIR/impl/libssh"   "libssh-server"   "0.10.5"
  build_if_missing "terrapin-artifacts/libssh-server:0.10.6"   "$ROOT_DIR/impl/libssh"   "libssh-server"   "0.10.6"
}

run_case() {
  local label="$1"
  local server_type="$2"
  local server_image="$3"
  local client_type="$4"
  local client_image="$5"

  cleanup

  echo
  echo "================================================================================"
  echo "[*] Test: $label"
  echo "================================================================================"

  case "$server_type" in
    openssh|dropbear)
      docker run -d --rm --network host --name "$SERVER_CONTAINER_NAME" \
        "$server_image" -p "$SERVER_PORT" > /dev/null
      ;;
    libssh)
      docker run -d --rm --network host --name "$SERVER_CONTAINER_NAME" \
        "$server_image" -p "$SERVER_PORT" -k /install/host_keys/ssh_host_rsa_key 0.0.0.0 > /dev/null
      ;;
    *)
      echo "[!] Unknown server type: $server_type"
      exit 1
      ;;
  esac

  docker run -d --rm --network host --name "$POC_CONTAINER_NAME" \
    "$POC_IMAGE" --proxy-port "$POC_PORT" --server-ip 127.0.0.1 --server-port "$SERVER_PORT" -N 1 > /dev/null

  sleep 2

  local client_out=""
  case "$client_type" in
    dropbear)
      client_out="$(docker run --rm --network host --name "$CLIENT_CONTAINER_NAME" \
        "$client_image" -y -p "$POC_PORT" victim@127.0.0.1 2>&1 || true)"
      ;;
    libssh)
      client_out="$(docker run --rm --network host --name "$CLIENT_CONTAINER_NAME" \
        "$client_image" -p "$POC_PORT" victim@127.0.0.1 2>&1 || true)"
      ;;
    *)
      echo "[!] Unknown client type: $client_type"
      exit 1
      ;;
  esac

  echo "$client_out"

  local status="CHECK OUTPUT"
  if echo "$client_out" | grep -qE "Unexpected packet type 2|strict KEX mode"; then
    status="BLOCKED (strict-kex)"
  elif echo "$client_out" | grep -qE "bad packet size|Packet len too high"; then
    status="VULNERABLE (C.Rcv shifted)"
  fi

  local detail
  detail="$(echo "$client_out" | grep -m1 -E "dbclient:|Connection failed" || echo "$client_out" | head -n 1)"
  detail="$(echo "$detail" | tr -d '\r')"

  echo "[+] Verdict: $status"
  SUMMARY_LINES+=("$(printf "%-52s | %-26s | %s" "$label" "$status" "$detail")")

  cleanup
}

ensure_images

# --- Part 1: Dropbear vs. OpenSSH (2x2 strict-kex matrix) ---
run_case "Dropbear 2022.83 -> OpenSSH 9.5p1 (Neither)" \
  openssh  "terrapin-artifacts/openssh-server:9.5p1" \
  dropbear "terrapin-artifacts/dropbear-client:2022.83"

run_case "Dropbear 2024.84 -> OpenSSH 9.5p1 (Client only)" \
  openssh  "terrapin-artifacts/openssh-server:9.5p1" \
  dropbear "terrapin-artifacts/dropbear-client:2024.84"

run_case "Dropbear 2022.83 -> OpenSSH 9.6p1 (Server only)" \
  openssh  "terrapin-artifacts/openssh-server:9.6p1" \
  dropbear "terrapin-artifacts/dropbear-client:2022.83"

run_case "Dropbear 2024.84 -> OpenSSH 9.6p1 (Both)" \
  openssh  "terrapin-artifacts/openssh-server:9.6p1" \
  dropbear "terrapin-artifacts/dropbear-client:2024.84"

# --- Part 2: libssh vs. OpenSSH (2x2 strict-kex matrix) ---
run_case "libssh 0.10.5 -> OpenSSH 9.5p1 (Neither)" \
  openssh "terrapin-artifacts/openssh-server:9.5p1" \
  libssh  "terrapin-artifacts/libssh-client:0.10.5"

run_case "libssh 0.10.6 -> OpenSSH 9.5p1 (Client only)" \
  openssh "terrapin-artifacts/openssh-server:9.5p1" \
  libssh  "terrapin-artifacts/libssh-client:0.10.6"

run_case "libssh 0.10.5 -> OpenSSH 9.6p1 (Server only)" \
  openssh "terrapin-artifacts/openssh-server:9.6p1" \
  libssh  "terrapin-artifacts/libssh-client:0.10.5"

run_case "libssh 0.10.6 -> OpenSSH 9.6p1 (Both)" \
  openssh "terrapin-artifacts/openssh-server:9.6p1" \
  libssh  "terrapin-artifacts/libssh-client:0.10.6"

# --- Part 3: OpenSSH-Free Server Pairings ---
run_case "Dropbear 2022.83 -> Dropbear 2022.83 (Unpatched)" \
  dropbear "terrapin-artifacts/dropbear-server:2022.83" \
  dropbear "terrapin-artifacts/dropbear-client:2022.83"

run_case "Dropbear 2024.84 -> Dropbear 2024.84 (Patched)" \
  dropbear "terrapin-artifacts/dropbear-server:2024.84" \
  dropbear "terrapin-artifacts/dropbear-client:2024.84"

run_case "libssh 0.10.5 -> libssh 0.10.5 (Unpatched)" \
  libssh "terrapin-artifacts/libssh-server:0.10.5" \
  libssh "terrapin-artifacts/libssh-client:0.10.5"

run_case "libssh 0.10.6 -> libssh 0.10.6 (Patched)" \
  libssh "terrapin-artifacts/libssh-server:0.10.6" \
  libssh "terrapin-artifacts/libssh-client:0.10.6"

echo
echo "================================================================================"
echo "SUMMARY (RcvIncrease, N = 1)"
echo "================================================================================"
printf "%-52s | %-26s | %s\n" "Pairing" "Result" "Observed Exit"
printf "%-52s-+-%-26s-+-%s\n" \
  "----------------------------------------------------" \
  "--------------------------" \
  "----------------------------------------"
for line in "${SUMMARY_LINES[@]}"; do
  echo "$line"
done